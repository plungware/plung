/*
 * OpenSSL EVP backend: AES-256-GCM (default), ChaCha20-Poly1305, HKDF, HMAC,
 * SHA-256 and the CSPRNG (security.md §4, decision #6: EVP only). AES-256-SIV is in
 * det_siv_backend.c.
 *
 * OpenSSL headers may be included in src/crypto/backends/ only; the CTest
 * test openssl_boundary checks that.
 */
#include "openssl_backend.h"

#include <plung/plung_bytes.h>
#include <plung/plung_crypto.h>
#include <plung/plung_mem.h>
#include <plung/plung_status.h>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <openssl/types.h>

#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* EVP takes lengths as int. */
static int fits_int(size_t len) { return len <= (size_t)INT_MAX; }

/* ------------------------------------------------------------------ */
/* AEAD                                                                */
/* ------------------------------------------------------------------ */

static int aead_seal(const EVP_CIPHER *cipher, const plung_crypto_key_t *key, plung_aead_t *aead,
                     plung_bytes_t pt, uint8_t *ct) {
  EVP_CIPHER_CTX *ctx;
  uint8_t rest[EVP_MAX_BLOCK_LENGTH]; /* stays empty: both are stream modes */
  int len = 0;
  int ok;

  if (!fits_int(pt.len) || !fits_int(aead->aad.len)) {
    return PLUNG_ERR_RANGE;
  }
  ctx = EVP_CIPHER_CTX_new();
  if (ctx == NULL) {
    return PLUNG_ERR_NOMEM;
  }
  ok = EVP_EncryptInit_ex2(ctx, cipher, key->bytes, aead->nonce, NULL) == 1;
  if (ok && aead->aad.len > 0U) {
    ok = EVP_EncryptUpdate(ctx, NULL, &len, aead->aad.ptr, (int)aead->aad.len) == 1;
  }
  if (ok && pt.len > 0U) {
    ok = EVP_EncryptUpdate(ctx, ct, &len, pt.ptr, (int)pt.len) == 1 && (size_t)len == pt.len;
  }
  ok = ok && EVP_EncryptFinal_ex(ctx, rest, &len) == 1 && len == 0 &&
       EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, (int)PLUNG_TAG_LEN, aead->tag) == 1;
  EVP_CIPHER_CTX_free(ctx);
  if (!ok) {
    plung_memzero(ct, pt.len);
    plung_memzero(aead->tag, sizeof(aead->tag));
    return PLUNG_ERR_STATE;
  }
  return PLUNG_OK;
}

static int aead_open(const EVP_CIPHER *cipher, const plung_crypto_key_t *key,
                     const plung_aead_t *aead, plung_bytes_t ct, uint8_t *pt) {
  EVP_CIPHER_CTX *ctx;
  uint8_t tag[PLUNG_TAG_LEN]; /* the ctrl call takes a non-const pointer */
  uint8_t rest[EVP_MAX_BLOCK_LENGTH];
  int len = 0;
  int ok;
  int rc = PLUNG_ERR_STATE;

  if (!fits_int(ct.len) || !fits_int(aead->aad.len)) {
    return PLUNG_ERR_RANGE;
  }
  ctx = EVP_CIPHER_CTX_new();
  if (ctx == NULL) {
    return PLUNG_ERR_NOMEM;
  }
  memcpy(tag, aead->tag, sizeof(tag));
  ok = EVP_DecryptInit_ex2(ctx, cipher, key->bytes, aead->nonce, NULL) == 1 &&
       EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, (int)sizeof(tag), tag) == 1;
  if (ok && aead->aad.len > 0U) {
    ok = EVP_DecryptUpdate(ctx, NULL, &len, aead->aad.ptr, (int)aead->aad.len) == 1;
  }
  if (ok && ct.len > 0U) {
    ok = EVP_DecryptUpdate(ctx, pt, &len, ct.ptr, (int)ct.len) == 1 && (size_t)len == ct.len;
  }
  if (ok) { /* Final compares the tag, in constant time */
    rc = (EVP_DecryptFinal_ex(ctx, rest, &len) == 1 && len == 0) ? PLUNG_OK : PLUNG_ERR_AUTH;
  }
  EVP_CIPHER_CTX_free(ctx);
  if (rc != PLUNG_OK) {
    plung_memzero(pt, ct.len);
  }
  return rc;
}

static const EVP_CIPHER *cipher_for(uint8_t algo) {
  switch (algo) {
  case PLUNG_ALGO_AES_256_GCM:
    return EVP_aes_256_gcm();
  case PLUNG_ALGO_CHACHA20_POLY1305:
    return EVP_chacha20_poly1305();
  default:
    return NULL;
  }
}

static int openssl_seal(const plung_crypto_key_t *key, plung_aead_t *aead, plung_bytes_t pt,
                        uint8_t *ct) {
  const EVP_CIPHER *cipher = cipher_for(aead->algo);
  int rc;

  if (cipher == NULL) {
    return PLUNG_ERR_UNSUPPORTED;
  }
  if (!aead->fixed_nonce && RAND_bytes(aead->nonce, (int)sizeof(aead->nonce)) != 1) {
    rc = PLUNG_ERR_IO;
  } else {
    rc = aead_seal(cipher, key, aead, pt, ct);
    plung_stack_wipe();
  }
  if (rc != PLUNG_OK) {
    plung_memzero(aead->nonce, sizeof(aead->nonce));
  }
  return rc;
}

static int openssl_open(const plung_crypto_key_t *key, const plung_aead_t *aead, plung_bytes_t ct,
                        uint8_t *pt) {
  const EVP_CIPHER *cipher = cipher_for(aead->algo);
  int rc;

  if (cipher == NULL) {
    return PLUNG_ERR_UNSUPPORTED;
  }
  rc = aead_open(cipher, key, aead, ct, pt);
  plung_stack_wipe();
  return rc;
}

/* ------------------------------------------------------------------ */
/* Random numbers, HKDF, HMAC, SHA-256                                 */
/* ------------------------------------------------------------------ */

/* Keys come from the generator OpenSSL reserves for secrets, nonces (which
 * are published) from the other one. */
static int openssl_random_bytes(uint8_t *out, size_t len) {
  if (!fits_int(len)) {
    return PLUNG_ERR_RANGE;
  }
  return (RAND_priv_bytes(out, (int)len) == 1) ? PLUNG_OK : PLUNG_ERR_IO;
}

/* OSSL_PARAM has no const variant for inputs; the KDF only reads them. */
static OSSL_PARAM input_param(const char *name, plung_bytes_t bytes) {
  return OSSL_PARAM_construct_octet_string(name, (void *)bytes.ptr, bytes.len);
}

int plung_openssl_hkdf(const plung_hkdf_t *hkdf, uint8_t *out, size_t out_len) {
  char digest[] = "SHA256";
  OSSL_PARAM params[5];
  size_t count = 0U;
  EVP_KDF *kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
  EVP_KDF_CTX *ctx = (kdf != NULL) ? EVP_KDF_CTX_new(kdf) : NULL;
  int rc = PLUNG_ERR_STATE;

  if (ctx != NULL) {
    params[count++] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest, 0U);
    params[count++] = input_param(OSSL_KDF_PARAM_KEY, hkdf->ikm);
    if (hkdf->salt.len > 0U) {
      params[count++] = input_param(OSSL_KDF_PARAM_SALT, hkdf->salt);
    }
    if (hkdf->info.len > 0U) {
      params[count++] = input_param(OSSL_KDF_PARAM_INFO, hkdf->info);
    }
    params[count] = OSSL_PARAM_construct_end();
    if (EVP_KDF_derive(ctx, out, out_len, params) == 1) {
      rc = PLUNG_OK;
    }
  }
  EVP_KDF_CTX_free(ctx);
  EVP_KDF_free(kdf);
  plung_stack_wipe();
  if (rc != PLUNG_OK) {
    plung_memzero(out, out_len);
  }
  return rc;
}

static int openssl_hmac(const uint8_t *key, size_t key_len, plung_bytes_t msg,
                        uint8_t out[PLUNG_HMAC_LEN]) {
  size_t written = 0U;
  int ok = EVP_Q_mac(NULL, "HMAC", NULL, "SHA256", NULL, key, key_len, msg.ptr, msg.len, out,
                     PLUNG_HMAC_LEN, &written) != NULL;

  plung_stack_wipe();
  if (!ok || written != PLUNG_HMAC_LEN) {
    plung_memzero(out, PLUNG_HMAC_LEN);
    return PLUNG_ERR_STATE;
  }
  return PLUNG_OK;
}

static int openssl_sha256(plung_bytes_t msg, uint8_t out[PLUNG_SHA256_LEN]) {
  unsigned int written = 0U;

  if (EVP_Digest(msg.ptr, msg.len, out, &written, EVP_sha256(), NULL) != 1 ||
      written != PLUNG_SHA256_LEN) {
    plung_memzero(out, PLUNG_SHA256_LEN);
    return PLUNG_ERR_STATE;
  }
  return PLUNG_OK;
}

static const plung_crypto_backend_t openssl_backend = {
    .name = "openssl-evp",
    .caps = PLUNG_CAP_AES_GCM | PLUNG_CAP_CHACHA | PLUNG_CAP_RNG | PLUNG_CAP_HKDF | PLUNG_CAP_HMAC |
            PLUNG_CAP_SHA256,
    .seal = openssl_seal,
    .open = openssl_open,
    .random_bytes = openssl_random_bytes,
    .hkdf_sha256 = plung_openssl_hkdf,
    .hmac_sha256 = openssl_hmac,
    .sha256 = openssl_sha256,
};

int plung_crypto_register_default_backends(void) {
  int rc;

  /* Otherwise OpenSSL reads the openssl.cnf of the machine, which can change the
   * algorithms and load a library into the process that holds the keys. */
  if (OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, NULL) != 1) {
    return PLUNG_ERR_STATE;
  }
  rc = plung_crypto_register_backend(&openssl_backend);
  return (rc == PLUNG_OK) ? plung_det_backend_register() : rc;
}
