/**
 * @file
 * Crypto facade — swappable AEAD backends behind a vtable
 * (docs/v1/decisions.md #6, docs/v1/security.md §4).
 *
 * Rules this header exists to enforce:
 *   - No OpenSSL (or any backend) types appear here — backends are
 *     reached only through plung_crypto_backend_t (coding-standard §6).
 *   - Every v1 algorithm uses a 96-bit nonce and a 128-bit tag
 *     (security.md §4.1/§4.2); sizes are queried through the vtable so a
 *     future backend may differ without touching callers.
 *   - The AEAD associated data is the canonical `table.column` string
 *     (invariant I2, security.md §3) — build it with plung_crypto_aad().
 *
 * Ciphertext blob layout (security.md §3), all integers big-endian:
 *
 *   offset 0  : magic       4 bytes  "PLNG"
 *   offset 4  : version     1 byte   PLUNG_CT_VERSION
 *   offset 5  : key_id      8 bytes  uint64 (which DEK wrapped this value)
 *   offset 13 : algo        1 byte   PLUNG_ALGO_*
 *   offset 14 : nonce       12 bytes (derived, not random, in DET mode)
 *   offset 26 : ct          (blob_len - 26 - 16) bytes
 *   end   -16 : tag         16 bytes
 *
 * The header is self-describing so key rotation needs no schema change:
 * a reader picks the DEK from `key_id` and never trial-decrypts.
 */
#ifndef PLUNG_CRYPTO_H
#define PLUNG_CRYPTO_H

#include <plung/plung_status.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Key length in bytes, the same for every v1 algorithm. */
#define PLUNG_KEY_LEN 32u
/** Nonce length in bytes, the same for every v1 algorithm. */
#define PLUNG_NONCE_LEN 12u
/** Authentication tag length in bytes, the same for every v1 algorithm. */
#define PLUNG_TAG_LEN 16u

/** AES-256-GCM with a random nonce (`algo` byte of the ciphertext header). */
#define PLUNG_ALGO_AES_256_GCM 0x01u
/** ChaCha20-Poly1305 with a random nonce (`algo` byte). */
#define PLUNG_ALGO_CHACHA20_POLY1305 0x02u
/** Deterministic AES-256-GCM, experimental and off by default (`algo` byte). */
#define PLUNG_ALGO_DET_GCM_256 0x03u

/** Backend capability: AES-256-GCM. */
#define PLUNG_CAP_AES_GCM (1u << 0)
/** Backend capability: ChaCha20-Poly1305. */
#define PLUNG_CAP_CHACHA (1u << 1)
/** Backend capability: DET-GCM-256. */
#define PLUNG_CAP_DET (1u << 2)
/** Backend capability: random_bytes. */
#define PLUNG_CAP_RNG (1u << 3)
/** Backend capability: hkdf_sha256. */
#define PLUNG_CAP_HKDF (1u << 4)
/** Backend capability: hmac_sha256. */
#define PLUNG_CAP_HMAC (1u << 5)

/** First bytes of every ciphertext blob. */
#define PLUNG_CT_MAGIC "PLNG"
/** Length of PLUNG_CT_MAGIC without its terminating NUL. */
#define PLUNG_CT_MAGIC_LEN 4u
/** Ciphertext format version written by this build. */
#define PLUNG_CT_VERSION 1u
/** magic(4) + version(1) + key_id(8) + algo(1) + nonce(12) */
#define PLUNG_CT_HEADER_LEN 26u
/** Smallest legal blob: header + empty ct + tag. */
#define PLUNG_CT_BLOB_MIN (PLUNG_CT_HEADER_LEN + PLUNG_TAG_LEN)

/**
 * A key handle: exactly PLUNG_KEY_LEN bytes of key material. Deliberately a
 * plain struct (not an opaque pointer) so keys can live in fixed-size stack
 * or snapshot slots — never in unbounded heap buffers (security.md §8.5).
 */
typedef struct plung_crypto_key {
  uint8_t bytes[PLUNG_KEY_LEN]; /**< secret key material */
} plung_crypto_key_t;

/** Parsed ciphertext header (see layout above). */
typedef struct plung_ct_header {
  uint8_t version;                /**< PLUNG_CT_VERSION */
  uint64_t key_id;                /**< which DEK sealed the value */
  uint8_t algo;                   /**< PLUNG_ALGO_* */
  uint8_t nonce[PLUNG_NONCE_LEN]; /**< nonce the value was sealed with */
} plung_ct_header_t;

/**
 * Backend vtable (decision #6). One-shot seal/open: contexts are created
 * and destroyed inside the call, so a backend never exposes stateful EVP
 * types to callers. Constant-time tag comparison happens inside the
 * backend's open path (EVP verifies the tag — no caller-side memcmp).
 *
 * seal():
 *   - nonce_in != NULL  : use the caller-supplied nonce (KATs/tests).
 *   - nonce_in == NULL  : generate a fresh random 96-bit nonce (random
 *     modes) or derive it from the plaintext (DET mode); the actual nonce
 *     is always written to nonce_out so the caller can store it in the
 *     header.
 *   - ct must hold pt_len bytes; tag must hold PLUNG_TAG_LEN.
 * open():
 *   - returns PLUNG_ERR_AUTH on tag mismatch (tamper or wrong key) without
 *     writing plaintext to pt on failure.
 *
 * Optional primitives (may be NULL): random_bytes, hkdf_sha256,
 * hmac_sha256 — the first registered backend providing a primitive wins.
 */
typedef struct plung_crypto_backend {
  const char *name;                  /**< unique name in the registry */
  uint32_t caps;                     /**< PLUNG_CAP_* bits */
  int (*init)(void);                 /**< optional, called once at registration */
  void (*fini)(void);                /**< optional, called from plung_crypto_fini() */
  size_t (*nonce_len)(uint8_t algo); /**< PLUNG_NONCE_LEN, or 0 if unknown */
  size_t (*tag_len)(uint8_t algo);   /**< PLUNG_TAG_LEN, or 0 if unknown */
  /** Encrypt and authenticate, see above. */
  int (*seal)(const plung_crypto_key_t *key, uint8_t algo, const uint8_t *nonce_in,
              size_t nonce_in_len, const uint8_t *aad, size_t aad_len, const uint8_t *pt,
              size_t pt_len, uint8_t *nonce_out, size_t nonce_out_cap, size_t *nonce_out_len,
              uint8_t *ct, size_t ct_cap, size_t *ct_len, uint8_t *tag, size_t tag_cap,
              size_t *tag_len);
  /** Verify and decrypt, see above. */
  int (*open)(const plung_crypto_key_t *key, uint8_t algo, const uint8_t *nonce, size_t nonce_len,
              const uint8_t *aad, size_t aad_len, const uint8_t *ct, size_t ct_len,
              const uint8_t *tag, size_t tag_len, uint8_t *pt, size_t pt_cap, size_t *pt_len);
  /** Optional: fill out with CSPRNG bytes. */
  int (*random_bytes)(uint8_t *out, size_t len);
  /** Optional: HKDF-SHA256 extract and expand. */
  int (*hkdf_sha256)(const uint8_t *ikm, size_t ikm_len, const uint8_t *salt, size_t salt_len,
                     const uint8_t *info, size_t info_len, uint8_t *out, size_t out_len);
  /** Optional: HMAC-SHA256. */
  int (*hmac_sha256)(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t msg_len,
                     uint8_t out[32]);
} plung_crypto_backend_t;

/* ---- backend registry (bounded, fail-closed) ---- */

/** Capacity of the backend registry. */
#define PLUNG_CRYPTO_BACKEND_MAX 8u

/** Copy `backend` into the registry. Returns PLUNG_OK, PLUNG_ERR_ARG
 * (missing function pointers) or PLUNG_ERR_RANGE (full/duplicate name). */
int plung_crypto_register_backend(const plung_crypto_backend_t *backend);

/** First registered backend whose caps cover `algo`, or NULL. */
const plung_crypto_backend_t *plung_crypto_backend_for(uint8_t algo);

/** First backend providing `cap` bits (for primitive dispatch), or NULL. */
const plung_crypto_backend_t *plung_crypto_backend_with(uint32_t cap);

/** Registered backend count (tests/diagnostics). */
size_t plung_crypto_backend_count(void);

/** Test seam: clear the registry (no-op for fini of registered backends'
 * optional fini hooks). Call only from tests or before re-registration. */
void plung_crypto_reset_registry(void);

/** Run the optional init hook of every registered backend. */
int plung_crypto_init(void);
/** Run the optional fini hook of every registered backend. */
void plung_crypto_fini(void);

/**
 * Register the backends this build provides. Implemented by
 * src/crypto/backends/: with PLUNG_WITH_OPENSSL=ON it registers the
 * OpenSSL backend (AES-GCM, ChaCha, RNG, HKDF, HMAC) and the experimental
 * DET-GCM-256 backend; with it OFF it returns PLUNG_ERR_UNSUPPORTED
 * (fail closed — a build without a backend refuses to do crypto).
 */
int plung_crypto_register_default_backends(void);

/* ---- experimental DET gate (invariant I4) ---- */

/** DET-GCM-256 is OFF by default; enabling requires explicit config.
 * The daemon must log a startup warning when this returns non-zero. */
void plung_crypto_set_det_enabled(int enabled);
/** Returns 1 if DET-GCM-256 has been enabled, otherwise 0. */
int plung_crypto_det_enabled(void);

/* ---- high-level seal/open (what Phase 3's transform engine calls) ---- */

/**
 * Seal `pt` into `out` as a full self-describing blob (header||ct||tag).
 * The nonce is generated (or derived, for DET) by the backend and stored
 * in the header; `key_id` identifies the DEK for later lookup.
 * out_cap must be >= PLUNG_CT_HEADER_LEN + pt_len + PLUNG_TAG_LEN.
 * Returns PLUNG_ERR_DISABLED if `algo` is DET while DET is gated off.
 */
int plung_crypto_seal(uint8_t algo, const plung_crypto_key_t *key, uint64_t key_id,
                      const uint8_t *aad, size_t aad_len, const uint8_t *pt, size_t pt_len,
                      uint8_t *out, size_t out_cap, size_t *out_len);

/**
 * Open a blob produced by plung_crypto_seal(). The header supplies algo and
 * nonce; the key is chosen by the caller (keyring lookup on key_id).
 * On success `out` receives pt bytes and, if header_out is non-NULL, the
 * parsed header too (so audit can record key_id/algo). Authentication
 * failure returns PLUNG_ERR_AUTH and writes nothing to `out`.
 */
int plung_crypto_open(const plung_crypto_key_t *key, const uint8_t *blob, size_t blob_len,
                      const uint8_t *aad, size_t aad_len, uint8_t *out, size_t out_cap,
                      size_t *out_len, plung_ct_header_t *header_out);

/* ---- ciphertext header codec (bounds-checked both directions) ---- */

/** Write the 26-byte header; *written receives its length. */
int plung_ct_header_serialize(const plung_ct_header_t *header, uint8_t *out, size_t cap,
                              size_t *written);
/** Parses magic|version|key_id|algo|nonce; sets *header_len. Rejects short
 * buffers, bad magic, unknown version/algo with PLUNG_ERR_FORMAT. */
int plung_ct_header_parse(const uint8_t *buf, size_t len, plung_ct_header_t *header,
                          size_t *header_len);
/**
 * Split a full blob into header/ct/tag lengths. Fails closed on any
 * length that does not add up (PLUNG_ERR_FORMAT) — no partial parses.
 */
int plung_ct_blob_lengths(const uint8_t *buf, size_t len, size_t *header_len, size_t *ct_len,
                          size_t *tag_len);

/* ---- AAD (invariant I2) ---- */

/**
 * Build the canonical associated-data string "<table>.<column>" into `out`
 * (NUL-terminated, *len excludes the NUL). Bounded: returns
 * PLUNG_ERR_RANGE if it does not fit, PLUNG_ERR_ARG on empty fields or
 * embedded dots/NUL (ambiguous column names fail closed).
 */
int plung_crypto_aad(const char *table, const char *column, uint8_t *out, size_t cap, size_t *len);

/* ---- primitive helpers (dispatch to the first providing backend) ---- */

/** Fill out with CSPRNG bytes. */
int plung_crypto_random_bytes(uint8_t *out, size_t len);
/** HKDF-SHA256 (RFC 5869), extract and expand. */
int plung_crypto_hkdf_sha256(const uint8_t *ikm, size_t ikm_len, const uint8_t *salt,
                             size_t salt_len, const uint8_t *info, size_t info_len, uint8_t *out,
                             size_t out_len);
/** HMAC-SHA256 (RFC 2104). */
int plung_crypto_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t msg_len,
                             uint8_t out[32]);

#ifdef __cplusplus
}
#endif

#endif /* PLUNG_CRYPTO_H */
