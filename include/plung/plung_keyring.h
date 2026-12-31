/**
 * @file
 * Envelope keyring (security.md §5, decisions #9/#10):
 *
 *   master key --HKDF(info "plung.kek")--> KEK --AES-256-GCM--> wrapped DEKs
 *              --HKDF(info "plung.policy-auth")--> policy-auth key (Phase 3)
 *
 * The KEK never leaves the daemon (I3); DEKs are stored WRAPPED and only
 * unwrapped on lookup, so plaintext never touches the master key. Each
 * DEK carries key_id + version; new writes target the primary DEK and
 * reads resolve any key_id from the ciphertext header — schema-free
 * decrypt-old/add-new rotation (decision #9). The snapshot is immutable
 * once published and swaps through an atomic pointer (RCU-ready; full
 * epoch reclamation is Phase 3).
 *
 * Wrap construction: AES-256-GCM(KEK, nonce = CSPRNG, AAD =
 * "plung.dek" || key_id(u64 BE) || version(u32 BE)) over the 32-byte DEK.
 * Binding the identity into the AAD makes a swapped key_id fail to unwrap.
 *
 * DET subkeys are NOT derived here — the DET backend derives per-use
 * subkeys from the DEK (see src/crypto/backends/det_gcm_backend.c).
 */
#ifndef PLUNG_KEYRING_H
#define PLUNG_KEYRING_H

#include <plung/plung_crypto.h>
#include <plung/plung_status.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** HKDF info string of the KEK (security.md §5, LOCKED). */
#define PLUNG_KEK_INFO "plung.kek"
/** HKDF info string of the policy-auth key (security.md §5, LOCKED). */
#define PLUNG_POLICY_AUTH_INFO "plung.policy-auth"

/** Bounded keyring: ≥8 active DEKs required (decision #9), cap leaves
 * rotation headroom without ever allowing unbounded growth. */
#define PLUNG_KEYRING_MAX_DEKS 64u

/* DEK lifecycle (rotation --check/--retire land in Phase 5; the data
 * structure exists from Phase 2). */
#define PLUNG_DEK_ACTIVE 0u       /**< eligible as primary (read + write) */
#define PLUNG_DEK_DECRYPT_ONLY 1u /**< retired: opens old blobs, no writes */

/** Serialized keyring entry size:
 * key_id(8) + version(4) + algo(1) + status(1) + nonce(12) + wrapped(48) */
#define PLUNG_DEK_ENTRY_SIZE 74u
/** Export header: magic(4) "PKR1" + version(1) + count(2) + primary(8)
 * + generation(4) */
#define PLUNG_KEYRING_EXPORT_HDR 19u

/** One wrapped data-encryption key. */
typedef struct plung_dek {
  uint64_t key_id;  /**< identity stored in every ciphertext header */
  uint32_t version; /**< bound into the wrap AAD together with key_id */
  uint8_t algo;     /**< preferred algo for writes under this DEK (0 = AES-GCM) */
  uint8_t status;   /**< PLUNG_DEK_ACTIVE / PLUNG_DEK_DECRYPT_ONLY */
  uint8_t wrap_nonce[PLUNG_NONCE_LEN];            /**< random nonce of the wrap */
  uint8_t wrapped[PLUNG_KEY_LEN + PLUNG_TAG_LEN]; /**< DEK under the KEK, then the tag */
} plung_dek_t;

/**
 * An immutable keyring snapshot once published (see snapshot swap below).
 * `kek` is derived at init/import time and intentionally NOT exported.
 */
typedef struct plung_keyring {
  uint32_t dek_count;                       /**< used entries of deks */
  uint32_t active_count;                    /**< entries with status == ACTIVE */
  uint64_t primary_key_id;                  /**< target for new writes */
  uint32_t generation;                      /**< publication counter (diagnostics) */
  plung_crypto_key_t kek;                   /**< derived from the master key; never serialized */
  plung_dek_t deks[PLUNG_KEYRING_MAX_DEKS]; /**< entries in insertion order */
} plung_keyring_t;

/** Identity and preferences of a DEK to be created. */
typedef struct plung_dek_spec {
  uint64_t key_id;  /**< non-zero, unique in the ring */
  uint32_t version; /**< caller-chosen version number */
  uint8_t algo;     /**< preferred algo for writes (0 = AES-GCM) */
} plung_dek_spec_t;

/* ---- lifecycle ---- */

/** Derive the KEK from the 32-byte master key; empty keyring. */
int plung_keyring_init(plung_keyring_t *kr, const uint8_t master_key[PLUNG_KEY_LEN]);

/**
 * Generate a fresh 32-byte DEK from the CSPRNG, wrap it under the KEK and
 * append it. The first DEK added becomes primary. Fails with
 * PLUNG_ERR_RANGE when the ring is full, PLUNG_ERR_ARG on key_id 0 or a
 * duplicate key_id.
 */
int plung_keyring_add_dek(plung_keyring_t *kr, const plung_dek_spec_t *spec);

/** Point new writes at `key_id`; the DEK must exist. Returns
 * PLUNG_ERR_STATE if the target is decrypt-only (retired keys never
 * receive new ciphertext — decision #9). */
int plung_keyring_set_primary(plung_keyring_t *kr, uint64_t key_id);

/** Mark an entry decrypt-only (retire). Unknown id -> PLUNG_ERR_NOT_FOUND. */
int plung_keyring_retire_dek(plung_keyring_t *kr, uint64_t key_id);

/** Unwrap the DEK for `key_id` into `dek_out`. Works for any status
 * (old ciphertext must always open — decrypt-old/add-new). If status_out
 * is non-NULL it receives the entry status. Unknown id ->
 * PLUNG_ERR_NOT_FOUND. Wrong KEK / tampered entry -> PLUNG_ERR_AUTH. */
int plung_keyring_lookup(const plung_keyring_t *kr, uint64_t key_id, plung_crypto_key_t *dek_out,
                         uint8_t *status_out);

/** Convenience: entries with status == ACTIVE (>= 8 required by decision
 * #9; the count is asserted by tests, not enforced as a minimum here). */
uint32_t plung_keyring_active_count(const plung_keyring_t *kr);

/* ---- seal/open through the keyring (Phase 3 transform engine entry) ---- */

/**
 * Seal with the PRIMARY DEK. `algo` = PLUNG_ALGO_* (0 = the primary DEK's
 * preferred algo, itself defaulting to AES-256-GCM). Returns
 * PLUNG_ERR_STATE if the primary is retired.
 */
int plung_keyring_seal(const plung_keyring_t *kr, uint8_t algo, const uint8_t *aad, size_t aad_len,
                       const uint8_t *pt, size_t pt_len, uint8_t *out, size_t out_cap,
                       size_t *out_len);

/**
 * Open a blob: parse the header, resolve key_id via lookup, verify the
 * tag. key_id_out (optional) reports which DEK the blob was wrapped
 * under — the audit log records these, never contents.
 */
int plung_keyring_open(const plung_keyring_t *kr, uint64_t *key_id_out, const uint8_t *blob,
                       size_t blob_len, const uint8_t *aad, size_t aad_len, uint8_t *out,
                       size_t out_cap, size_t *out_len);

/* ---- persistence (Phase 3 writes this into plunged_keyring) ---- */

/** Serialize wrapped DEKs (KEK and DEK plaintexts are NOT included). */
int plung_keyring_export(const plung_keyring_t *kr, uint8_t *out, size_t cap, size_t *written);
/** Rebuild a snapshot from exported bytes, re-deriving the KEK from
 * `master_key` and verifying EVERY wrapped DEK unwraps (fail closed on
 * the first corrupt/tampered entry: PLUNG_ERR_FORMAT/PLUNG_ERR_AUTH). */
int plung_keyring_import(const uint8_t *buf, size_t len, const uint8_t master_key[PLUNG_KEY_LEN],
                         plung_keyring_t *kr);

/* ---- policy-auth subkey (exported for Phase 3 policy signing) ---- */

/** HKDF-SHA256(master_key, info "plung.policy-auth") -> out. Deterministic
 * across runs; independent of the KEK despite the shared master secret. */
int plung_policy_auth_key(const uint8_t master_key[PLUNG_KEY_LEN], plung_crypto_key_t *out);

/* ---- RCU-style snapshot swap (read path; full reclamation = Phase 3) ---- */

/** Holder of the currently published keyring. */
typedef struct plung_keyring_snapshot {
  _Atomic(const plung_keyring_t *) current; /**< published keyring; use the functions below */
} plung_keyring_snapshot_t;

/** Publish `initial` (must outlive all readers until swapped+retired). */
void plung_keyring_snapshot_init(plung_keyring_snapshot_t *snap, const plung_keyring_t *initial);
/** Lock-free acquire load — the hot read path (architecture.md §3.4). */
const plung_keyring_t *plung_keyring_snapshot_read(const plung_keyring_snapshot_t *snap);
/**
 * Atomic publish of `next`; returns the PREVIOUS snapshot. The caller
 * (Phase 3) retires the previous snapshot only after an epoch passes —
 * readers holding the old pointer must never be freed underneath them.
 */
const plung_keyring_t *plung_keyring_snapshot_swap(plung_keyring_snapshot_t *snap,
                                                   const plung_keyring_t *next);

#ifdef __cplusplus
}
#endif

#endif /* PLUNG_KEYRING_H */
