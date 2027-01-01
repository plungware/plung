/*
 * What plung_crypto_register_default_backends() gives in this build: with
 * OpenSSL a backend for everything, without it nothing at all, and then all
 * crypto has to be refused.
 */
#include <plung/plung_crypto.h>
#include <plung/plung_status.h>

#include "plung_test.h"

#ifndef PLUNG_TEST_WITH_OPENSSL
#include <plung/plung_bytes.h>
#include <plung/plung_keyring.h>

#include <string.h>
#endif

#include <stddef.h>
#include <stdint.h>

static const uint32_t caps[] = {PLUNG_CAP_AES_GCM, PLUNG_CAP_CHACHA, PLUNG_CAP_DET,   PLUNG_CAP_RNG,
                                PLUNG_CAP_HKDF,    PLUNG_CAP_HMAC,   PLUNG_CAP_SHA256};

#ifdef PLUNG_TEST_WITH_OPENSSL

static void test_default_backends(void) {
  size_t i;

  PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_register_default_backends());
  PT_CHECK_EQ_INT(2, plung_crypto_backend_count());
  for (i = 0U; i < sizeof(caps) / sizeof(caps[0]); i++) {
    PT_CHECK(plung_crypto_backend_with(caps[i]) != NULL);
  }
  PT_CHECK_EQ_INT(PLUNG_ERR_RANGE, plung_crypto_register_default_backends()); /* twice */
  PT_CHECK_EQ_INT(2, plung_crypto_backend_count());
  plung_crypto_fini();
}

#else

static void test_default_backends(void) {
  static const uint8_t zero[64] = {0};
  static const uint8_t secret[PLUNG_KEY_LEN] = {1};
  static plung_keyring_t ring;
  uint8_t out[64];
  plung_buf_t blob = plung_buf(out, sizeof(out));
  plung_crypto_key_t key = {{1}};
  plung_aad_t aad;
  uint8_t algo;
  size_t i;

  PT_CHECK_EQ_INT(PLUNG_ERR_UNSUPPORTED, plung_crypto_register_default_backends());
  PT_CHECK_EQ_INT(0, plung_crypto_backend_count());
  for (i = 0U; i < sizeof(caps) / sizeof(caps[0]); i++) {
    PT_CHECK(plung_crypto_backend_with(caps[i]) == NULL);
  }
  PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_aad("t", "c", &aad));
  memset(out, 0, sizeof(out));
  plung_crypto_set_det_enabled(1);
  for (algo = PLUNG_ALGO_AES_256_GCM; algo <= PLUNG_ALGO_AES_256_SIV; algo++) {
    PT_CHECK_EQ_INT(PLUNG_ERR_NO_BACKEND,
                    plung_crypto_seal(algo, &key, 7U, &aad, plung_bytes("secret", 6U), &blob));
    PT_CHECK_EQ_INT(0, blob.len);
    PT_CHECK(memcmp(out, zero, sizeof(out)) == 0);
  }
  memset(out, 0xEE, sizeof(out));
  PT_CHECK_EQ_INT(PLUNG_ERR_NO_BACKEND, plung_crypto_random_bytes(out, sizeof(out)));
  PT_CHECK(memcmp(out, zero, sizeof(out)) == 0);
  memset(&ring, 0xEE, sizeof(ring));
  PT_CHECK_EQ_INT(PLUNG_ERR_NO_BACKEND, plung_keyring_init(&ring, secret));
  PT_CHECK(memcmp(ring.kek.bytes, zero, sizeof(ring.kek.bytes)) == 0);
  PT_CHECK_EQ_INT(PLUNG_ERR_NO_BACKEND, plung_policy_auth_key(secret, &key));
  PT_CHECK(memcmp(key.bytes, zero, sizeof(key.bytes)) == 0);
}

#endif

int main(void) {
  PT_RUN(test_default_backends);
  return pt_report();
}
