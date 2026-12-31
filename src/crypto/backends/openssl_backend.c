/*
 * OpenSSL EVP backend — AES-256-GCM (default) and ChaCha20-Poly1305
 * (security.md §4.1/§4.2, decision #6: EVP only, no low-level APIs).
 *
 * Boundary rule: this file is the ONLY place (with det_gcm_backend.c)
 * allowed to include OpenSSL headers — enforced by the CTest boundary check
 * tests/integration/openssl_boundary_check.cmake.
 *
 * Nonces: 96-bit, CSPRNG via RAND_bytes on every seal unless the caller
 * supplies one (known-answer tests). Tags: 128-bit, compared by EVP in
 * constant time inside EVP_DecryptFinal_ex — there is no hand-written
 * memcmp anywhere on the auth path.
 *
 * Shared raw primitives (AES-GCM, HKDF) are exported through
 * openssl_backend.h for the DET backend; the symbols carry no OpenSSL
 * types so backends stay swappable behind the facade vtable.
 */
#include "openssl_backend.h"

#include <plung/plung_crypto.h>
#include <plung/plung_status.h>

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>
#include <openssl/types.h>

#include <limits.h>
#include <stdint.h>
#include <string.h>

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

/* EVP lengths are int — v1 frames are MiB-bounded, but fail closed anyway. */
static int check_int_len(size_t n) { return n <= (size_t)INT_MAX ? PLUNG_OK : PLUNG_ERR_RANGE; }

int plung_backend_aes_gcm_seal(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad,
                               size_t aad_len, uint8_t tag[16], const uint8_t *pt, size_t pt_len,
                               uint8_t *ct) {
  EVP_CIPHER_CTX *ctx;
  uint8_t dummy_ct[1];
  uint8_t *outp = ct;
  int len = 0;
  int fin = 0;
  int rc = PLUNG_ERR_STATE;

  if (key == NULL || nonce == NULL || tag == NULL || (pt == NULL && pt_len > 0U) ||
      (aad == NULL && aad_len > 0U)) {
    return PLUNG_ERR_ARG;
  }
  if (check_int_len(pt_len) != PLUNG_OK || check_int_len(aad_len) != PLUNG_OK) {
    return PLUNG_ERR_RANGE;
  }
  if (pt_len == 0U) {
    outp = dummy_ct; /* Final needs a writable pointer even for 0 bytes */
  } else if (ct == NULL) {
    return PLUNG_ERR_ARG;
  }
  ctx = EVP_CIPHER_CTX_new();
  if (ctx == NULL) {
    return PLUNG_ERR_NOMEM;
  }
  do {
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, nonce) != 1) {
      break;
    }
    if (aad_len > 0U && EVP_EncryptUpdate(ctx, NULL, &len, aad, (int)aad_len) != 1) {
      break;
    }
    if (pt_len > 0U) {
      if (EVP_EncryptUpdate(ctx, outp, &len, pt, (int)pt_len) != 1 || (size_t)len != pt_len) {
        break;
      }
    }
    if (EVP_EncryptFinal_ex(ctx, outp + len, &fin) != 1 || fin != 0) {
      break;
    }
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, PLUNG_TAG_LEN, tag) != 1) {
      break;
    }
    rc = PLUNG_OK;
  } while (0);
  EVP_CIPHER_CTX_free(ctx);
  if (rc != PLUNG_OK && pt_len == 0U) {
    memset(dummy_ct, 0, sizeof(dummy_ct));
  }
  return rc;
}

int plung_backend_aes_gcm_open(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad,
                               size_t aad_len, const uint8_t *ct, size_t ct_len,
                               const uint8_t tag[16], uint8_t *pt) {
  EVP_CIPHER_CTX *ctx;
  uint8_t dummy_pt[1];
  uint8_t expected_tag[PLUNG_TAG_LEN]; /* the ctrl call takes a non-const pointer */
  const uint8_t *inp = ct;
  uint8_t *outp = pt;
  int len = 0;
  int fin = 0;
  int rc = PLUNG_ERR_AUTH; /* default: any surprise fails as auth failure */

  if (key == NULL || nonce == NULL || tag == NULL || (ct == NULL && ct_len > 0U) ||
      (aad == NULL && aad_len > 0U)) {
    return PLUNG_ERR_ARG;
  }
  if (check_int_len(ct_len) != PLUNG_OK || check_int_len(aad_len) != PLUNG_OK) {
    return PLUNG_ERR_RANGE;
  }
  if (ct_len == 0U) {
    inp = (const uint8_t *)"";
    outp = dummy_pt;
  } else if (pt == NULL) {
    return PLUNG_ERR_ARG;
  }
  ctx = EVP_CIPHER_CTX_new();
  if (ctx == NULL) {
    return PLUNG_ERR_NOMEM;
  }
  do {
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, nonce) != 1) {
      rc = PLUNG_ERR_STATE;
      break;
    }
    if (aad_len > 0U && EVP_DecryptUpdate(ctx, NULL, &len, aad, (int)aad_len) != 1) {
      rc = PLUNG_ERR_STATE;
      break;
    }
    if (ct_len > 0U && EVP_DecryptUpdate(ctx, outp, &len, inp, (int)ct_len) != 1) {
      rc = PLUNG_ERR_STATE;
      break;
    }
    /* Set the expected tag BEFORE Final: Final performs the constant-time
     * comparison and fails on any mismatch (tamper or wrong key). On
     * failure `outp` holds unauthenticated bytes that the CALLER MUST
     * DISCARD — the facade decrypts into scratch memory for exactly this
     * reason (invariant I1). */
    memcpy(expected_tag, tag, sizeof(expected_tag));
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, PLUNG_TAG_LEN, expected_tag) != 1) {
      rc = PLUNG_ERR_STATE;
      break;
    }
    if (EVP_DecryptFinal_ex(ctx, outp + len, &fin) != 1) {
      rc = PLUNG_ERR_AUTH;
      break;
    }
    rc = PLUNG_OK;
  } while (0);
  EVP_CIPHER_CTX_free(ctx);
  if (ct_len == 0U) {
    memset(dummy_pt, 0, sizeof(dummy_pt));
  }
  return rc;
}

int plung_backend_hkdf_sha256(const uint8_t *ikm, size_t ikm_len, const uint8_t *salt,
                              size_t salt_len, const uint8_t *info, size_t info_len, uint8_t *out,
                              size_t out_len) {
  EVP_PKEY_CTX *ctx;
  static const uint8_t empty[1] = {0U};
  size_t derived = out_len;
  int rc = PLUNG_ERR_STATE;

  if (ikm == NULL || ikm_len == 0U || out == NULL || out_len == 0U) {
    return PLUNG_ERR_ARG;
  }
  if (check_int_len(ikm_len) != PLUNG_OK || check_int_len(salt_len) != PLUNG_OK ||
      check_int_len(info_len) != PLUNG_OK) {
    return PLUNG_ERR_RANGE;
  }
  ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
  if (ctx == NULL) {
    return PLUNG_ERR_NOMEM;
  }
  do {
    if (EVP_PKEY_derive_init(ctx) <= 0) {
      break;
    }
    if (EVP_PKEY_CTX_set_hkdf_md(ctx, EVP_sha256()) <= 0) {
      break;
    }
    if (EVP_PKEY_CTX_set1_hkdf_salt(ctx, (salt != NULL) ? salt : empty, (int)salt_len) <= 0) {
      break;
    }
    if (EVP_PKEY_CTX_set1_hkdf_key(ctx, ikm, (int)ikm_len) <= 0) {
      break;
    }
    if (info_len > 0U && EVP_PKEY_CTX_add1_hkdf_info(ctx, info, (int)info_len) <= 0) {
      break;
    }
    if (EVP_PKEY_derive(ctx, out, &derived) <= 0 || derived != out_len) {
      break;
    }
    rc = PLUNG_OK;
  } while (0);
  EVP_PKEY_CTX_free(ctx);
  return rc;
}

static int openssl_random_bytes(uint8_t *out, size_t len) {
  if (out == NULL || len == 0U) {
    return PLUNG_ERR_ARG;
  }
  if (check_int_len(len) != PLUNG_OK) {
    return PLUNG_ERR_RANGE;
  }
  return RAND_bytes(out, (int)len) == 1 ? PLUNG_OK : PLUNG_ERR_IO;
}

static int openssl_hkdf(const uint8_t *ikm, size_t ikm_len, const uint8_t *salt, size_t salt_len,
                        const uint8_t *info, size_t info_len, uint8_t *out, size_t out_len) {
  return plung_backend_hkdf_sha256(ikm, ikm_len, salt, salt_len, info, info_len, out, out_len);
}

int plung_backend_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *msg,
                              size_t msg_len, uint8_t out[32]) {
  static const uint8_t empty[1] = {0U};
  unsigned int out_len = 0U;

  if (key == NULL || key_len == 0U || out == NULL) {
    return PLUNG_ERR_ARG;
  }
  if (check_int_len(key_len) != PLUNG_OK || check_int_len(msg_len) != PLUNG_OK) {
    return PLUNG_ERR_RANGE;
  }
  if (HMAC(EVP_sha256(), key, (int)key_len, (msg != NULL) ? msg : empty, msg_len, out, &out_len) ==
      NULL) {
    return PLUNG_ERR_STATE;
  }
  return (out_len == 32U) ? PLUNG_OK : PLUNG_ERR_STATE;
}

static size_t openssl_nonce_len(uint8_t algo) {
  return cipher_for(algo) != NULL ? PLUNG_NONCE_LEN : 0U;
}

static size_t openssl_tag_len(uint8_t algo) {
  return cipher_for(algo) != NULL ? PLUNG_TAG_LEN : 0U;
}

/*
 * AEAD seal over a caller-chosen or fresh random nonce.
 * nonce_in != NULL -> fixed nonce (KATs only; production callers pass NULL
 * so every seal draws a fresh 96-bit value from the CSPRNG — the GCM
 * nonce-reuse catastrophe is impossible by construction).
 */
static int openssl_seal(const plung_crypto_key_t *key, uint8_t algo, const uint8_t *nonce_in,
                        size_t nonce_in_len, const uint8_t *aad, size_t aad_len, const uint8_t *pt,
                        size_t pt_len, uint8_t *nonce_out, size_t nonce_out_cap,
                        size_t *nonce_out_len, uint8_t *ct, size_t ct_cap, size_t *ct_len,
                        uint8_t *tag, size_t tag_cap, size_t *tag_len) {
  const EVP_CIPHER *cipher = cipher_for(algo);
  int rc;

  if (key == NULL || nonce_out == NULL || nonce_out_len == NULL || ct_len == NULL || tag == NULL ||
      tag_len == NULL) {
    return PLUNG_ERR_ARG;
  }
  if (cipher == NULL) {
    return PLUNG_ERR_UNSUPPORTED;
  }
  if (nonce_out_cap < PLUNG_NONCE_LEN || tag_cap < PLUNG_TAG_LEN || ct_cap < pt_len) {
    return PLUNG_ERR_RANGE;
  }
  if (nonce_in != NULL) {
    if (nonce_in_len != PLUNG_NONCE_LEN) {
      return PLUNG_ERR_ARG;
    }
    memcpy(nonce_out, nonce_in, PLUNG_NONCE_LEN);
  } else if (openssl_random_bytes(nonce_out, PLUNG_NONCE_LEN) != PLUNG_OK) {
    return PLUNG_ERR_IO;
  }
  if (algo == PLUNG_ALGO_AES_256_GCM) {
    rc = plung_backend_aes_gcm_seal(key->bytes, nonce_out, aad, aad_len, tag, pt, pt_len, ct);
  } else {
    /* ChaCha20-Poly1305 — same structural properties (security.md §4.2). */
    EVP_CIPHER_CTX *ctx;
    uint8_t dummy_ct[1];
    uint8_t *outp = ct;
    int len = 0;
    int fin = 0;

    rc = PLUNG_ERR_STATE;
    if (check_int_len(pt_len) != PLUNG_OK || check_int_len(aad_len) != PLUNG_OK) {
      return PLUNG_ERR_RANGE;
    }
    if (pt_len == 0U) {
      outp = dummy_ct;
    } else if (ct == NULL) {
      return PLUNG_ERR_ARG;
    }
    ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL) {
      return PLUNG_ERR_NOMEM;
    }
    do {
      if (EVP_EncryptInit_ex(ctx, cipher, NULL, key->bytes, nonce_out) != 1) {
        break;
      }
      if (aad_len > 0U && EVP_EncryptUpdate(ctx, NULL, &len, aad, (int)aad_len) != 1) {
        break;
      }
      if (pt_len > 0U &&
          (EVP_EncryptUpdate(ctx, outp, &len, pt, (int)pt_len) != 1 || (size_t)len != pt_len)) {
        break;
      }
      if (EVP_EncryptFinal_ex(ctx, outp + len, &fin) != 1 || fin != 0) {
        break;
      }
      if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, PLUNG_TAG_LEN, tag) != 1) {
        break;
      }
      rc = PLUNG_OK;
    } while (0);
    EVP_CIPHER_CTX_free(ctx);
    if (pt_len == 0U) {
      memset(dummy_ct, 0, sizeof(dummy_ct));
    }
  }
  if (rc != PLUNG_OK) {
    return rc;
  }
  *nonce_out_len = PLUNG_NONCE_LEN;
  *ct_len = pt_len;
  *tag_len = PLUNG_TAG_LEN;
  return PLUNG_OK;
}

static int openssl_open(const plung_crypto_key_t *key, uint8_t algo, const uint8_t *nonce,
                        size_t nonce_len, const uint8_t *aad, size_t aad_len, const uint8_t *ct,
                        size_t ct_len, const uint8_t *tag, size_t tag_len, uint8_t *pt,
                        size_t pt_cap, size_t *pt_len) {
  const EVP_CIPHER *cipher = cipher_for(algo);
  int rc;

  if (key == NULL || nonce == NULL || tag == NULL || pt_len == NULL) {
    return PLUNG_ERR_ARG;
  }
  if (cipher == NULL) {
    return PLUNG_ERR_UNSUPPORTED;
  }
  if (nonce_len != PLUNG_NONCE_LEN || tag_len != PLUNG_TAG_LEN) {
    return PLUNG_ERR_FORMAT;
  }
  if (pt_cap < ct_len) {
    return PLUNG_ERR_RANGE;
  }
  if (algo == PLUNG_ALGO_AES_256_GCM) {
    rc = plung_backend_aes_gcm_open(key->bytes, nonce, aad, aad_len, ct, ct_len, tag, pt);
  } else {
    EVP_CIPHER_CTX *ctx;
    uint8_t dummy_pt[1];
    uint8_t expected_tag[PLUNG_TAG_LEN]; /* the ctrl call takes a non-const pointer */
    const uint8_t *inp = ct;
    uint8_t *outp = pt;
    int len = 0;
    int fin = 0;

    if (check_int_len(ct_len) != PLUNG_OK || check_int_len(aad_len) != PLUNG_OK) {
      return PLUNG_ERR_RANGE;
    }
    if (ct_len == 0U) {
      inp = (const uint8_t *)"";
      outp = dummy_pt;
    } else if (pt == NULL) {
      return PLUNG_ERR_ARG;
    }
    ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL) {
      return PLUNG_ERR_NOMEM;
    }
    do {
      if (EVP_DecryptInit_ex(ctx, cipher, NULL, key->bytes, nonce) != 1) {
        rc = PLUNG_ERR_STATE;
        break;
      }
      if (aad_len > 0U && EVP_DecryptUpdate(ctx, NULL, &len, aad, (int)aad_len) != 1) {
        rc = PLUNG_ERR_STATE;
        break;
      }
      if (ct_len > 0U && EVP_DecryptUpdate(ctx, outp, &len, inp, (int)ct_len) != 1) {
        rc = PLUNG_ERR_STATE;
        break;
      }
      memcpy(expected_tag, tag, sizeof(expected_tag));
      if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, PLUNG_TAG_LEN, expected_tag) != 1) {
        rc = PLUNG_ERR_STATE;
        break;
      }
      if (EVP_DecryptFinal_ex(ctx, outp + len, &fin) != 1) {
        rc = PLUNG_ERR_AUTH; /* tamper / wrong key — constant-time compare */
        break;
      }
      rc = PLUNG_OK;
    } while (0);
    EVP_CIPHER_CTX_free(ctx);
    if (ct_len == 0U) {
      memset(dummy_pt, 0, sizeof(dummy_pt));
    }
  }
  if (rc != PLUNG_OK) {
    return rc;
  }
  *pt_len = ct_len;
  return PLUNG_OK;
}

static const plung_crypto_backend_t g_openssl_backend = {
    "openssl-evp",
    PLUNG_CAP_AES_GCM | PLUNG_CAP_CHACHA | PLUNG_CAP_RNG | PLUNG_CAP_HKDF | PLUNG_CAP_HMAC,
    NULL, /* init: OpenSSL 3 auto-initializes on first use */
    NULL, /* fini: process-lifetime library; keys are not held here */
    openssl_nonce_len,
    openssl_tag_len,
    openssl_seal,
    openssl_open,
    openssl_random_bytes,
    openssl_hkdf,
    plung_backend_hmac_sha256,
};

int plung_crypto_register_default_backends(void) {
  int rc = plung_crypto_register_backend(&g_openssl_backend);

  if (rc != PLUNG_OK) {
    return rc;
  }
  return plung_det_backend_register();
}
