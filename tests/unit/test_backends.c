/*
 * Backend registration: a build without OpenSSL must refuse all crypto, a
 * build with it must seal and open. Known-answer vectors arrive with Phase 2;
 * this only proves which backend the build really contains.
 */
#include <plung/plung_crypto.h>
#include <plung/plung_status.h>

#include "plung_test.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define MSG_LEN 16U
#define BLOB_LEN (PLUNG_CT_BLOB_MIN + MSG_LEN)

static const uint8_t aad[] = {'t', '.', 'c'};
static const uint8_t message[MSG_LEN] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};

#ifdef PLUNG_TEST_WITH_OPENSSL

static void check_round_trip(uint8_t algo) {
  const plung_crypto_key_t key = {{0x42}};
  uint8_t blob[BLOB_LEN];
  uint8_t plain[MSG_LEN] = {0};
  size_t blob_len = 0;
  size_t plain_len = 0;
  plung_ct_header_t header;

  PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_seal(algo, &key, 7U, aad, sizeof(aad), message, MSG_LEN,
                                              blob, sizeof(blob), &blob_len));
  PT_CHECK_EQ_INT(BLOB_LEN, blob_len);
  PT_CHECK(memcmp(blob + PLUNG_CT_HEADER_LEN, message, MSG_LEN) != 0);
  PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_open(&key, blob, sizeof(blob), aad, sizeof(aad), plain,
                                              sizeof(plain), &plain_len, &header));
  PT_CHECK_EQ_INT(MSG_LEN, plain_len);
  PT_CHECK(memcmp(plain, message, MSG_LEN) == 0);
  PT_CHECK_EQ_INT(algo, header.algo);

  blob[BLOB_LEN - 1U] ^= 1U;
  PT_CHECK_EQ_INT(PLUNG_ERR_AUTH, plung_crypto_open(&key, blob, sizeof(blob), aad, sizeof(aad),
                                                    plain, sizeof(plain), &plain_len, &header));
}

static void test_default_backends(void) {
  PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_register_default_backends());
  PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_init());
  check_round_trip(PLUNG_ALGO_AES_256_GCM);
  check_round_trip(PLUNG_ALGO_CHACHA20_POLY1305);
  plung_crypto_fini();
}

#else

static void test_default_backends(void) {
  const plung_crypto_key_t key = {{0x42}};
  uint8_t blob[BLOB_LEN] = {0};
  uint8_t zero[BLOB_LEN] = {0};
  size_t blob_len = 0;

  PT_CHECK_EQ_INT(PLUNG_ERR_UNSUPPORTED, plung_crypto_register_default_backends());
  PT_CHECK_EQ_INT(0, plung_crypto_backend_count());
  PT_CHECK_EQ_INT(PLUNG_ERR_NO_BACKEND,
                  plung_crypto_seal(PLUNG_ALGO_AES_256_GCM, &key, 7U, aad, sizeof(aad), message,
                                    MSG_LEN, blob, sizeof(blob), &blob_len));
  PT_CHECK(memcmp(blob, zero, sizeof(blob)) == 0);
}

#endif

int main(void) {
  PT_RUN(test_default_backends);
  return pt_report();
}
