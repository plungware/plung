/*
 * Deterministic mode: AES-256-SIV (RFC 5297), EXPERIMENTAL and off by default
 * (invariant I4, decisions #12 and #15, security.md §4.3).
 *
 *     k_siv = HKDF-SHA256(DEK, salt = empty, info = "plung.det.siv", 64 bytes)
 *     V, ct = AES-256-SIV(k_siv, AAD = table.column, plaintext)
 *
 * V, the synthetic IV, goes into the tag field of the blob. There is no nonce,
 * so that field is zero, and a blob with anything else in it is refused.
 *
 * Under one key and column, equal plaintexts give equal ciphertexts: that is
 * the purpose of the mode, and also what it leaks.
 *
 * The facade refuses this algorithm unless plung_crypto_set_det_enabled(1)
 * was called.
 *
 * OpenSSL's SIV mode differs from its other AEADs (EVP_EncryptInit(3), "SIV
 * Mode", and EVP_CIPHER-AES(7)):
 *   - A context does one operation: any number of associated-data components,
 *     one per update call, then a single update call with all the data.
 *   - The data call is needed for empty data too, because it is what computes
 *     or checks V. A NULL output would make it one more component, and a NULL
 *     input would make it the final call, so neither may be NULL.
 *   - V is read after encrypting and set before decrypting.
 */
#include "openssl_backend.h"

#include <plung/plung_bytes.h>
#include <plung/plung_crypto.h>
#include <plung/plung_mem.h>
#include <plung/plung_status.h>

#include <openssl/evp.h>
#include <openssl/types.h>

#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define SIV_INFO "plung.det.siv"

_Static_assert(PLUNG_TAG_LEN == 16U, "the tag field holds V");

/* Fetched once, when the backend is registered: SIV has no EVP_aes_... call. */
static EVP_CIPHER *siv_cipher;

static int siv_init(void) {
  siv_cipher = EVP_CIPHER_fetch(NULL, "AES-256-SIV", NULL);
  if (siv_cipher == NULL) {
    return PLUNG_ERR_NO_BACKEND;
  }
  if (EVP_CIPHER_get_key_length(siv_cipher) != (int)PLUNG_SIV_KEY_LEN) {
    EVP_CIPHER_free(siv_cipher);
    siv_cipher = NULL;
    return PLUNG_ERR_NO_BACKEND;
  }
  return PLUNG_OK;
}

static void siv_fini(void) {
  EVP_CIPHER_free(siv_cipher);
  siv_cipher = NULL;
}

/* ------------------------------------------------------------------ */
/* AES-256-SIV                                                         */
/* ------------------------------------------------------------------ */

static const uint8_t *not_null(plung_bytes_t in) {
  static const uint8_t none[1] = {0};

  return (in.ptr != NULL) ? in.ptr : none;
}

int plung_openssl_siv_seal(const plung_siv_key_t *key, plung_aead_t *aead, plung_bytes_t pt,
                           uint8_t *ct) {
  EVP_CIPHER_CTX *ctx;
  uint8_t rest[EVP_MAX_BLOCK_LENGTH]; /* stays empty */
  int len = 0;
  int ok;

  if (pt.len > (size_t)INT_MAX || aead->aad.len > (size_t)INT_MAX) {
    return PLUNG_ERR_RANGE;
  }
  ctx = EVP_CIPHER_CTX_new();
  if (ctx == NULL) {
    return PLUNG_ERR_NOMEM;
  }
  ok = EVP_EncryptInit_ex2(ctx, siv_cipher, key->bytes, NULL, NULL) == 1 &&
       EVP_EncryptUpdate(ctx, NULL, &len, not_null(aead->aad), (int)aead->aad.len) == 1 &&
       EVP_EncryptUpdate(ctx, (ct != NULL) ? ct : rest, &len, not_null(pt), (int)pt.len) == 1 &&
       (size_t)len == pt.len && EVP_EncryptFinal_ex(ctx, rest, &len) == 1 && len == 0 &&
       EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, (int)PLUNG_TAG_LEN, aead->tag) == 1;
  EVP_CIPHER_CTX_free(ctx);
  plung_stack_wipe();
  if (!ok) {
    plung_memzero(ct, pt.len);
    plung_memzero(aead->tag, sizeof(aead->tag));
    return PLUNG_ERR_STATE;
  }
  return PLUNG_OK;
}

int plung_openssl_siv_open(const plung_siv_key_t *key, const plung_aead_t *aead, plung_bytes_t ct,
                           uint8_t *pt) {
  EVP_CIPHER_CTX *ctx;
  uint8_t tag[PLUNG_TAG_LEN]; /* the ctrl call takes a non-const pointer */
  uint8_t rest[EVP_MAX_BLOCK_LENGTH];
  int len = 0;
  int rc = PLUNG_ERR_STATE;

  if (ct.len > (size_t)INT_MAX || aead->aad.len > (size_t)INT_MAX) {
    return PLUNG_ERR_RANGE;
  }
  ctx = EVP_CIPHER_CTX_new();
  if (ctx == NULL) {
    return PLUNG_ERR_NOMEM;
  }
  memcpy(tag, aead->tag, sizeof(tag));
  if (EVP_DecryptInit_ex2(ctx, siv_cipher, key->bytes, NULL, NULL) == 1 &&
      EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, (int)sizeof(tag), tag) == 1 &&
      EVP_DecryptUpdate(ctx, NULL, &len, not_null(aead->aad), (int)aead->aad.len) == 1) {
    /* Decrypts, then compares V in constant time. The final call reports the
     * result again and is what the documentation names as decisive. */
    rc = (EVP_DecryptUpdate(ctx, (pt != NULL) ? pt : rest, &len, not_null(ct), (int)ct.len) == 1 &&
          (size_t)len == ct.len && EVP_DecryptFinal_ex(ctx, rest, &len) == 1 && len == 0)
             ? PLUNG_OK
             : PLUNG_ERR_AUTH;
  }
  EVP_CIPHER_CTX_free(ctx);
  plung_stack_wipe();
  if (rc != PLUNG_OK) {
    plung_memzero(pt, ct.len);
  }
  return rc;
}

/* ------------------------------------------------------------------ */
/* Backend                                                             */
/* ------------------------------------------------------------------ */

static int derive_key(const plung_crypto_key_t *dek, plung_siv_key_t *out) {
  plung_hkdf_t hkdf;

  hkdf.ikm = plung_bytes(dek->bytes, sizeof(dek->bytes));
  hkdf.salt = plung_bytes(NULL, 0U);
  hkdf.info = plung_bytes(SIV_INFO, sizeof(SIV_INFO) - 1U);
  return plung_openssl_hkdf(&hkdf, out->bytes, sizeof(out->bytes));
}

static int det_seal(const plung_crypto_key_t *key, plung_aead_t *aead, plung_bytes_t pt,
                    uint8_t *ct) {
  plung_siv_key_t siv_key;
  int rc;

  if (aead->fixed_nonce) {
    return PLUNG_ERR_ARG; /* there is no nonce to choose */
  }
  memset(aead->nonce, 0, sizeof(aead->nonce));
  rc = derive_key(key, &siv_key);
  if (rc == PLUNG_OK) {
    rc = plung_openssl_siv_seal(&siv_key, aead, pt, ct);
  }
  plung_memzero(&siv_key, sizeof(siv_key));
  return rc;
}

static int det_open(const plung_crypto_key_t *key, const plung_aead_t *aead, plung_bytes_t ct,
                    uint8_t *pt) {
  static const uint8_t zero[PLUNG_NONCE_LEN] = {0};
  plung_siv_key_t siv_key;
  int rc;

  /* V does not cover this field, so a change would otherwise go unnoticed. */
  if (memcmp(aead->nonce, zero, sizeof(zero)) != 0) {
    plung_memzero(pt, ct.len);
    return PLUNG_ERR_AUTH;
  }
  rc = derive_key(key, &siv_key);
  if (rc == PLUNG_OK) {
    rc = plung_openssl_siv_open(&siv_key, aead, ct, pt);
  } else {
    plung_memzero(pt, ct.len);
  }
  plung_memzero(&siv_key, sizeof(siv_key));
  return rc;
}

static const plung_crypto_backend_t det_backend = {
    .name = "aes-256-siv",
    .caps = PLUNG_CAP_DET,
    .init = siv_init,
    .fini = siv_fini,
    .seal = det_seal,
    .open = det_open,
};

int plung_det_backend_register(void) { return plung_crypto_register_backend(&det_backend); }
