/**
 * @file
 * Envelope keyring (security.md §5, decisions #9/#10):
 *
 *   master key --HKDF(info "plung.kek")--> KEK --AES-256-GCM--> wrapped DEKs
 *              --HKDF(info "plung.policy-auth")--> policy-auth key (Phase 3)
 *
 * The master key itself never encrypts anything. DEKs are kept wrapped and
 * are unwrapped for one operation at a time. New values are sealed with the
 * primary DEK; reads find any DEK by the key_id in the ciphertext header, so
 * rotation is: add a DEK, make it primary, and later retire the old one.
 *
 * A DEK is wrapped with AES-256-GCM(KEK, random nonce) and the associated data
 * "plung.dek" || key_id (u64 BE) || version (u32 BE), so a wrapped DEK cannot
 * be passed off under another identity.
 *
 * Changing a keyring needs exclusive access. Once published through a
 * plung_keyring_snapshot_t it must not change any more; readers may then use
 * it from any thread.
 */
#ifndef PLUNG_KEYRING_H
#define PLUNG_KEYRING_H

#include <plung/plung_bytes.h>
#include <plung/plung_crypto.h>
#include <plung/plung_serialize.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** HKDF info string of the KEK (security.md §5, LOCKED). */
#define PLUNG_KEK_INFO "plung.kek"
/** HKDF info string of the policy-auth key (security.md §5, LOCKED). */
#define PLUNG_POLICY_AUTH_INFO "plung.policy-auth"

/** Capacity of a keyring. Decision #9 asks for at least 8 active DEKs. */
#define PLUNG_KEYRING_MAX_DEKS 64u

/** State of a DEK. */
typedef enum plung_dek_status {
  PLUNG_DEK_ACTIVE = 0,      /**< may be primary: reads and writes */
  PLUNG_DEK_DECRYPT_ONLY = 1 /**< retired: opens old values, seals nothing */
} plung_dek_status_t;

/** Length of an exported keyring with `n` DEKs. */
#define PLUNG_KEYRING_EXPORT_LEN(n) ((size_t)19u + (size_t)(n) * 74u + 28u)

/** One wrapped data-encryption key. */
typedef struct plung_dek {
  uint64_t key_id;                     /**< identity stored in every ciphertext header; not 0 */
  uint32_t version;                    /**< caller-chosen version, bound into the wrap */
  uint8_t algo;                        /**< PLUNG_ALGO_* to seal with unless told otherwise */
  uint8_t status;                      /**< plung_dek_status_t */
  uint8_t wrap_nonce[PLUNG_NONCE_LEN]; /**< random nonce of the wrap */
  uint8_t wrapped[PLUNG_KEY_LEN + PLUNG_TAG_LEN]; /**< DEK under the KEK, then the tag */
} plung_dek_t;

/** A keyring. Treat the fields as read-only. */
typedef struct plung_keyring {
  uint32_t dek_count;                       /**< used entries of deks */
  uint32_t generation;                      /**< number of changes made (diagnostics) */
  uint64_t primary_key_id;                  /**< DEK for new values; 0 = none yet */
  plung_crypto_key_t kek;                   /**< derived from the master key; never exported */
  plung_dek_t deks[PLUNG_KEYRING_MAX_DEKS]; /**< entries in insertion order */
} plung_keyring_t;

/** Identity and preferences of a DEK to be created. */
typedef struct plung_dek_spec {
  uint64_t key_id;  /**< not 0, unique in the ring */
  uint32_t version; /**< caller-chosen version */
  uint8_t algo;     /**< PLUNG_ALGO_*, or 0 for AES-256-GCM */
} plung_dek_spec_t;

/* ---- lifecycle ---- */

/** Make an empty keyring with the KEK of this master key. */
int plung_keyring_init(plung_keyring_t *kr, const uint8_t master_key[PLUNG_KEY_LEN]);
/** Wipe everything, including the KEK. Accepts NULL. */
void plung_keyring_destroy(plung_keyring_t *kr);

/**
 * Create a random DEK and append it. The first one becomes primary. Returns
 * PLUNG_ERR_ARG for key_id 0, a key_id already in the ring or an unknown
 * algorithm, PLUNG_ERR_DISABLED for AES-256-SIV while it is not enabled, and
 * PLUNG_ERR_RANGE if the ring is full. The ring is unchanged on failure.
 */
int plung_keyring_add_dek(plung_keyring_t *kr, const plung_dek_spec_t *spec);

/** Seal new values with this DEK from now on. Returns PLUNG_ERR_NOT_FOUND, or
 * PLUNG_ERR_STATE if it is retired. */
int plung_keyring_set_primary(plung_keyring_t *kr, uint64_t key_id);

/** Make a DEK decrypt-only. Retiring the primary one stops sealing until
 * another is made primary. Returns PLUNG_ERR_NOT_FOUND for an unknown id. */
int plung_keyring_retire_dek(plung_keyring_t *kr, uint64_t key_id);

/** Unwrap a DEK of any status; wipe `dek_out` after use. Returns
 * PLUNG_ERR_NOT_FOUND, or PLUNG_ERR_AUTH if the entry was tampered with or
 * wrapped under another master key. `dek_out` is zeroed on failure. */
int plung_keyring_lookup(const plung_keyring_t *kr, uint64_t key_id, plung_crypto_key_t *dek_out);

/** Number of DEKs that are not retired. */
uint32_t plung_keyring_active_count(const plung_keyring_t *kr);

/* ---- database values ---- */

/** Buffer size plung_keyring_seal() needs for a value whose encoding has
 * `len` bytes (plung_serialized_size()). */
#define PLUNG_SEALED_LEN(len) ((size_t)PLUNG_CT_BLOB_MIN + (len))

/**
 * Seal a value with the primary DEK. The type tag is encrypted along with the
 * value, so opening restores the exact type (invariant I7). `algo` 0 means the
 * one preferred by the DEK.
 *
 * NULL is never encrypted (invariant I6): the call succeeds with out->len 0,
 * and the caller stores NULL.
 *
 * Returns PLUNG_ERR_NOT_FOUND if the ring is empty and PLUNG_ERR_STATE if the
 * primary DEK is retired; otherwise as plung_crypto_seal().
 */
int plung_keyring_seal(const plung_keyring_t *kr, uint8_t algo, const plung_aad_t *aad,
                       const plung_value_t *value, plung_buf_t *out);

/**
 * Open a sealed value with the DEK its header names. `plain` receives the
 * decrypted encoding, at most blob.len bytes, and must live as long as
 * `value`, whose string and bytes bodies point into it. header_out may be
 * NULL.
 *
 * Returns PLUNG_ERR_NOT_FOUND if the DEK is not in the ring and
 * PLUNG_ERR_FORMAT if the content is not exactly one non-NULL value;
 * otherwise as plung_crypto_open(). On failure `value` is zeroed, plain->len
 * is 0 and no plaintext is left in `plain`.
 */
int plung_keyring_open(const plung_keyring_t *kr, const plung_aad_t *aad, plung_bytes_t blob,
                       plung_buf_t *plain, plung_value_t *value, plung_ct_header_t *header_out);

/* ---- persistence (Phase 3 stores this in plunged_keyring) ----
 *
 *   "PKR1" | version(1) | count(2) | primary key_id(8) | generation(4)
 *   count times: key_id(8) | version(4) | algo(1) | status(1) | nonce(12) | wrapped(48)
 *   nonce(12) | tag(16)
 *
 * All integers are big-endian. The last two fields are AES-256-GCM(KEK) over
 * no plaintext, with everything before them as associated data. That
 * authenticates the parts a wrapped DEK does not cover: which key is primary,
 * status, algorithm and the set of keys. Replacing the whole export with an
 * older one is not detected.
 */

/** Serialize the ring; it contains neither the KEK nor a plaintext DEK. Needs
 * PLUNG_KEYRING_EXPORT_LEN(dek_count) bytes. */
int plung_keyring_export(const plung_keyring_t *kr, plung_buf_t *out);
/** Rebuild a ring from an export. Returns PLUNG_ERR_UNSUPPORTED for a format
 * version this build does not know, such as a backup made by a newer plung,
 * PLUNG_ERR_AUTH if it was changed or belongs to another master key, and
 * PLUNG_ERR_FORMAT if it is malformed. On failure `kr` is zeroed. */
int plung_keyring_import(plung_keyring_t *kr, const uint8_t master_key[PLUNG_KEY_LEN],
                         plung_bytes_t exported);

/* ---- policy-auth subkey (Phase 3 signs policy rows with it) ---- */

/** Derive the policy-auth key. It is independent of the KEK. */
int plung_policy_auth_key(const uint8_t master_key[PLUNG_KEY_LEN], plung_crypto_key_t *out);

/* ---- snapshot swap (read path; reclamation of old snapshots is Phase 3) ---- */

/** Holder of the currently published keyring. */
typedef struct plung_keyring_snapshot {
  _Atomic(const plung_keyring_t *) current; /**< published keyring; use the functions below */
} plung_keyring_snapshot_t;

/** Publish the first keyring, before any reader exists. */
void plung_keyring_snapshot_init(plung_keyring_snapshot_t *snap, const plung_keyring_t *initial);
/** The current keyring; lock-free (architecture.md §3.4). */
const plung_keyring_t *plung_keyring_snapshot_read(const plung_keyring_snapshot_t *snap);
/** Publish `next` and return the previous keyring. A reader may still be using
 * that one: destroy it only when none can hold it any longer. */
const plung_keyring_t *plung_keyring_snapshot_swap(plung_keyring_snapshot_t *snap,
                                                   const plung_keyring_t *next);

#ifdef __cplusplus
}
#endif

#endif /* PLUNG_KEYRING_H */
