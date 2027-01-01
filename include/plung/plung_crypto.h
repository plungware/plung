/**
 * @file
 * Crypto facade — swappable AEAD backends behind a vtable
 * (docs/v1/decisions.md #6, docs/v1/security.md §4).
 *
 * Rules this header exists to enforce:
 *   - No OpenSSL (or any backend) types appear here — backends are
 *     reached only through plung_crypto_backend_t (coding-standard §6).
 *   - Every v1 algorithm takes a 256-bit key and fills a 96-bit nonce field
 *     and a 128-bit tag field (security.md §4); the blob format fixes these
 *     sizes.
 *   - The AEAD associated data is the canonical `table.column` string
 *     (invariant I2, security.md §3), which plung_aad_t represents.
 *
 * Ciphertext blob layout (security.md §3), all integers big-endian:
 *
 *   offset 0  : magic       4 bytes  "PLNG"
 *   offset 4  : version     1 byte   PLUNG_CT_VERSION
 *   offset 5  : key_id      8 bytes  uint64 (which DEK wrapped this value)
 *   offset 13 : algo        1 byte   PLUNG_ALGO_*
 *   offset 14 : nonce       12 bytes (all zero for AES-256-SIV)
 *   offset 26 : ct          (blob_len - 26 - 16) bytes
 *   end   -16 : tag         16 bytes (AES-256-SIV: the synthetic IV)
 *
 * The header is self-describing so key rotation needs no schema change:
 * a reader picks the DEK from `key_id` and never trial-decrypts.
 *
 * Random nonces: NIST SP 800-38D §8.3 allows at most 2^32 seals under one key.
 * plung does not count them; rotate to a new DEK long before that.
 */
#ifndef PLUNG_CRYPTO_H
#define PLUNG_CRYPTO_H

#include <plung/plung_bytes.h>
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
/** Deterministic mode, AES-256-SIV (RFC 5297): experimental and off by default
 * (`algo` byte). */
#define PLUNG_ALGO_AES_256_SIV 0x03u

/** Backend capability: AES-256-GCM. */
#define PLUNG_CAP_AES_GCM (1u << 0)
/** Backend capability: ChaCha20-Poly1305. */
#define PLUNG_CAP_CHACHA (1u << 1)
/** Backend capability: deterministic mode, AES-256-SIV. */
#define PLUNG_CAP_DET (1u << 2)
/** Backend capability: random_bytes. */
#define PLUNG_CAP_RNG (1u << 3)
/** Backend capability: hkdf_sha256. */
#define PLUNG_CAP_HKDF (1u << 4)
/** Backend capability: hmac_sha256. */
#define PLUNG_CAP_HMAC (1u << 5)
/** Backend capability: sha256. */
#define PLUNG_CAP_SHA256 (1u << 6)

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

/** Longest table or column name in bytes. */
#define PLUNG_NAME_MAX 255u
/** Longest associated data: "<table>.<column>". */
#define PLUNG_AAD_MAX (2u * PLUNG_NAME_MAX + 1u)

/** Length of an HMAC-SHA256 result. */
#define PLUNG_HMAC_LEN 32u
/** Length of a SHA-256 result. */
#define PLUNG_SHA256_LEN 32u
/** Most output one HKDF-SHA256 call can give (RFC 5869: 255 blocks). */
#define PLUNG_HKDF_MAX ((size_t)255u * PLUNG_HMAC_LEN)

/**
 * Key material. A plain struct, so that keys live in fixed-size stack or
 * snapshot slots and never in unbounded heap buffers (security.md §8.5).
 * Wipe it with plung_memzero() after use.
 */
typedef struct plung_crypto_key {
  uint8_t bytes[PLUNG_KEY_LEN]; /**< secret key material */
} plung_crypto_key_t;

/** Associated data of one column. Build it with plung_crypto_aad() only. */
typedef struct plung_aad {
  uint8_t bytes[PLUNG_AAD_MAX]; /**< "<table>.<column>", not NUL-terminated */
  size_t len;                   /**< used bytes; never 0 */
} plung_aad_t;

/** Parsed ciphertext header (see layout above). */
typedef struct plung_ct_header {
  uint8_t version;                /**< PLUNG_CT_VERSION */
  uint64_t key_id;                /**< which DEK sealed the value */
  uint8_t algo;                   /**< PLUNG_ALGO_* */
  uint8_t nonce[PLUNG_NONCE_LEN]; /**< zero in deterministic mode */
} plung_ct_header_t;

/** Everything one AEAD operation has besides key and data. */
typedef struct plung_aead {
  uint8_t algo;                   /**< PLUNG_ALGO_* */
  uint8_t fixed_nonce;            /**< seal only: 1 = use `nonce` as given. For
                                   * known-answer tests; leave it 0 otherwise.
                                   * Refused in deterministic mode */
  uint8_t nonce[PLUNG_NONCE_LEN]; /**< seal: output unless fixed_nonce is set */
  uint8_t tag[PLUNG_TAG_LEN];     /**< seal: output; open: the expected tag. The
                                   * synthetic IV in deterministic mode */
  plung_bytes_t aad;              /**< associated data */
} plung_aead_t;

/** Inputs of HKDF-SHA256 (RFC 5869). salt and info may be empty. */
typedef struct plung_hkdf {
  plung_bytes_t ikm;  /**< input keying material */
  plung_bytes_t salt; /**< optional salt */
  plung_bytes_t info; /**< context string */
} plung_hkdf_t;

/**
 * Backend vtable (decision #6). The facade has checked the arguments before
 * it calls a backend: no pointer is NULL unless its length is 0, and `algo`
 * is one the backend declared in `caps`. A member may be NULL only if `caps`
 * does not promise it. All functions return PLUNG_OK or a negative
 * plung_status_t and are safe to call from several threads.
 */
typedef struct plung_crypto_backend {
  const char *name;   /**< unique name in the registry */
  uint32_t caps;      /**< PLUNG_CAP_* bits */
  int (*init)(void);  /**< optional, called once at registration */
  void (*fini)(void); /**< optional, called from plung_crypto_fini() */
  /** Encrypt pt into ct (same length) and fill aead->tag and aead->nonce: a
   * fresh random nonce, or zero in deterministic mode. After a failure none of
   * them holds a partial result. */
  int (*seal)(const plung_crypto_key_t *key, plung_aead_t *aead, plung_bytes_t pt, uint8_t *ct);
  /** Verify the tag in constant time and decrypt ct into pt (same length).
   * Returns PLUNG_ERR_AUTH if key, nonce, tag, associated data or ct are not
   * the ones of the seal. After a failure pt is zeroed. */
  int (*open)(const plung_crypto_key_t *key, const plung_aead_t *aead, plung_bytes_t ct,
              uint8_t *pt);
  /** Fill out with CSPRNG bytes that are fit to be a key. */
  int (*random_bytes)(uint8_t *out, size_t len);
  /** HKDF-SHA256, extract and expand. */
  int (*hkdf_sha256)(const plung_hkdf_t *hkdf, uint8_t *out, size_t out_len);
  /** HMAC-SHA256. */
  int (*hmac_sha256)(const uint8_t *key, size_t key_len, plung_bytes_t msg,
                     uint8_t out[PLUNG_HMAC_LEN]);
  /** SHA-256. */
  int (*sha256)(plung_bytes_t msg, uint8_t out[PLUNG_SHA256_LEN]);
} plung_crypto_backend_t;

/* ---- backend registry (bounded, fail-closed) ----
 *
 * Register at start, before other threads use any crypto function; the
 * registry is not locked. */

/** Capacity of the backend registry. */
#define PLUNG_CRYPTO_BACKEND_MAX 8u

/** Copy `backend` into the registry and run its init hook. Returns PLUNG_OK,
 * PLUNG_ERR_ARG (a function promised by caps is missing), PLUNG_ERR_RANGE
 * (registry full or name taken) or the error of the init hook. */
int plung_crypto_register_backend(const plung_crypto_backend_t *backend);

/** First registered backend for `algo`, or NULL. */
const plung_crypto_backend_t *plung_crypto_backend_for(uint8_t algo);

/** First backend that has all bits of `cap`, or NULL. */
const plung_crypto_backend_t *plung_crypto_backend_with(uint32_t cap);

/** Number of registered backends. */
size_t plung_crypto_backend_count(void);

/** Run the fini hooks and empty the registry. */
void plung_crypto_fini(void);

/**
 * Register the backends this build provides. Implemented by
 * src/crypto/backends/: with PLUNG_WITH_OPENSSL=ON it registers the
 * OpenSSL backend (AES-GCM, ChaCha, RNG, HKDF, HMAC) and the experimental
 * AES-256-SIV backend; with it OFF it returns PLUNG_ERR_UNSUPPORTED
 * (fail closed — a build without a backend refuses to do crypto).
 */
int plung_crypto_register_default_backends(void);

/* ---- experimental DET gate (invariant I4) ---- */

/** Allow deterministic mode (AES-256-SIV), which is OFF by default. While it is
 * off, both sealing and opening with it return PLUNG_ERR_DISABLED. Whoever
 * enables it must log a warning at start. What the mode leaks by design is in
 * security.md §4.3. */
void plung_crypto_set_det_enabled(int enabled);
/** Returns 1 if deterministic mode has been enabled, otherwise 0. */
int plung_crypto_det_enabled(void);

/* ---- seal/open of a ciphertext blob ---- */

/**
 * Seal `pt` into `out` as a self-describing blob (header, ciphertext, tag).
 * `key_id` names the key for later lookup. out->cap must be at least
 * PLUNG_CT_BLOB_MIN + pt.len, and the buffers must not overlap. On failure
 * out->len is 0 and nothing of a partial result is left in `out`.
 *
 * This seals any bytes. Database values go through plung_keyring_seal(),
 * which leaves NULL alone (invariant I6).
 */
int plung_crypto_seal(uint8_t algo, const plung_crypto_key_t *key, uint64_t key_id,
                      const plung_aad_t *aad, plung_bytes_t pt, plung_buf_t *out);

/**
 * Open a blob made by plung_crypto_seal(). `key_id` is the id of `key`; a
 * blob that names another key is refused with PLUNG_ERR_AUTH, because the tag
 * does not cover the header (security.md §3 fixes the associated data to
 * `table.column`). On success header_out, if not NULL, receives the parsed
 * header. On failure out->len is 0 and nothing was written to out->ptr or
 * header_out.
 */
int plung_crypto_open(const plung_crypto_key_t *key, uint64_t key_id, const plung_aad_t *aad,
                      plung_bytes_t blob, plung_buf_t *out, plung_ct_header_t *header_out);

/* ---- ciphertext header codec (bounds-checked both directions) ---- */

/** Write the 26-byte header to `out`. Returns PLUNG_ERR_ARG for a version or
 * algorithm this build does not know. */
int plung_ct_header_serialize(const plung_ct_header_t *header, uint8_t out[PLUNG_CT_HEADER_LEN]);
/** Parse the header of a complete blob. Returns PLUNG_ERR_FORMAT if the blob
 * is too short for a header and a tag or has a wrong magic or version, and
 * PLUNG_ERR_UNSUPPORTED for an unknown algorithm. */
int plung_ct_header_parse(plung_bytes_t blob, plung_ct_header_t *header);

/* ---- AAD (invariant I2) ---- */

/**
 * Build the associated data "<table>.<column>" (wire-spec §7.1: dotted,
 * lowercase, no quoting). A name that would not be canonical is refused
 * with PLUNG_ERR_ARG, never corrected: empty, containing a dot, a quote or
 * bracket, a control character or an ASCII capital, or not UTF-8. Returns
 * PLUNG_ERR_RANGE for a name longer than PLUNG_NAME_MAX.
 */
int plung_crypto_aad(const char *table, const char *column, plung_aad_t *out);

/* ---- primitives (dispatched to the first backend that has them) ---- */

/** Fill out with CSPRNG bytes that are fit to be a key. */
int plung_crypto_random_bytes(uint8_t *out, size_t len);
/** HKDF-SHA256 (RFC 5869), extract and expand; out_len <= PLUNG_HKDF_MAX. On
 * failure out is zeroed. */
int plung_crypto_hkdf_sha256(const plung_hkdf_t *hkdf, uint8_t *out, size_t out_len);
/** HMAC-SHA256 (RFC 2104). On failure out is zeroed. */
int plung_crypto_hmac_sha256(const uint8_t *key, size_t key_len, plung_bytes_t msg,
                             uint8_t out[PLUNG_HMAC_LEN]);
/** SHA-256 (FIPS 180-4). On failure out is zeroed. */
int plung_crypto_sha256(plung_bytes_t msg, uint8_t out[PLUNG_SHA256_LEN]);

#ifdef __cplusplus
}
#endif

#endif /* PLUNG_CRYPTO_H */
