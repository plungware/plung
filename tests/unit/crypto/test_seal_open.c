/*
 * Sealing and opening with the real backends, for each of the three
 * algorithms: round trips, a flip of every bit of a blob, truncation at every
 * length, wrong key, key id and column, and random nonces that never repeat.
 */
#include <plung/plung_bytes.h>
#include <plung/plung_crypto.h>
#include <plung/plung_status.h>

#include "plung_test.h"

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define KEY_ID 0x1122334455667788ULL
#define MSG_LEN 37U
#define BLOB_LEN (PLUNG_CT_BLOB_MIN + MSG_LEN)
#define UNTOUCHED 0xEEU

static const uint8_t algos[] = {PLUNG_ALGO_AES_256_GCM, PLUNG_ALGO_CHACHA20_POLY1305,
                                PLUNG_ALGO_AES_256_SIV};

static plung_crypto_key_t key;
static uint8_t message[MSG_LEN];

static void make_aad(const char *column, plung_aad_t *aad) {
  PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_aad("patients", column, aad));
}

static void seal_message(uint8_t algo, uint8_t blob[BLOB_LEN]) {
  plung_buf_t out = plung_buf(blob, BLOB_LEN);
  plung_aad_t aad;

  make_aad("name", &aad);
  PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_seal(algo, &key, KEY_ID, &aad,
                                              plung_bytes(message, sizeof(message)), &out));
  PT_CHECK_EQ_INT(BLOB_LEN, out.len);
}

/* Opens and expects `expected`. A failure must not write to the output, not
 * even plaintext that turned out to be forged. */
static void check_open(int expected, const plung_crypto_key_t *open_key, const plung_aad_t *aad,
                       plung_bytes_t blob) {
  uint8_t plain[MSG_LEN + 64U];
  plung_buf_t out = plung_buf(plain, sizeof(plain));
  plung_ct_header_t header;
  size_t touched = 0U;
  size_t i;

  memset(plain, (int)UNTOUCHED, sizeof(plain));
  memset(&header, (int)UNTOUCHED, sizeof(header));
  PT_CHECK_EQ_INT(expected, plung_crypto_open(open_key, KEY_ID, aad, blob, &out, &header));
  if (expected == PLUNG_OK) {
    PT_CHECK_EQ_INT(MSG_LEN, out.len);
    PT_CHECK(memcmp(plain, message, MSG_LEN) == 0);
    return;
  }
  for (i = 0U; i < sizeof(plain); i++) {
    touched += (plain[i] != UNTOUCHED) ? 1U : 0U;
  }
  PT_CHECK_EQ_INT(0, touched);
  PT_CHECK_EQ_INT(0, out.len);
  PT_CHECK_EQ_INT(UNTOUCHED, header.version);
}

/* What the change of one byte has to give, by the field it is in. */
static int expected_error(size_t offset, uint8_t value) {
  if (offset < 5U) { /* magic, version */
    return PLUNG_ERR_FORMAT;
  }
  if (offset == 13U && (value < 1U || value > 3U)) {
    return PLUNG_ERR_UNSUPPORTED;
  }
  return PLUNG_ERR_AUTH; /* key_id, another known algo, nonce, ciphertext, tag */
}

static void check_tampering(uint8_t algo) {
  uint8_t blob[BLOB_LEN];
  uint8_t longer[BLOB_LEN + 1U] = {0};
  plung_crypto_key_t wrong_key = key;
  plung_aad_t aad;
  plung_aad_t other;
  size_t i;

  make_aad("name", &aad);
  seal_message(algo, blob);
  check_open(PLUNG_OK, &key, &aad, plung_bytes(blob, BLOB_LEN));

  for (i = 0U; i < (size_t)8U * BLOB_LEN; i++) { /* every bit */
    blob[i / 8U] ^= (uint8_t)(1U << (i % 8U));
    check_open(expected_error(i / 8U, blob[i / 8U]), &key, &aad, plung_bytes(blob, BLOB_LEN));
    blob[i / 8U] ^= (uint8_t)(1U << (i % 8U));
  }
  for (i = 0U; i < BLOB_LEN; i++) { /* every shorter length */
    check_open((i < PLUNG_CT_BLOB_MIN) ? PLUNG_ERR_FORMAT : PLUNG_ERR_AUTH, &key, &aad,
               plung_bytes(blob, i));
  }
  memcpy(longer, blob, BLOB_LEN);
  check_open(PLUNG_ERR_AUTH, &key, &aad, plung_bytes(longer, sizeof(longer)));

  make_aad("nam", &other);
  check_open(PLUNG_ERR_AUTH, &key, &other, plung_bytes(blob, BLOB_LEN));
  PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_aad("patient", "name", &other));
  check_open(PLUNG_ERR_AUTH, &key, &other, plung_bytes(blob, BLOB_LEN));
  for (i = 0U; i < sizeof(wrong_key.bytes); i++) {
    wrong_key.bytes[i] ^= 1U;
    check_open(PLUNG_ERR_AUTH, &wrong_key, &aad, plung_bytes(blob, BLOB_LEN));
    wrong_key.bytes[i] ^= 1U;
  }
  check_open(PLUNG_OK, &key, &aad, plung_bytes(blob, BLOB_LEN));
}

static void test_tampering(void) {
  size_t i;

  for (i = 0U; i < sizeof(algos); i++) {
    check_tampering(algos[i]);
  }
}

/* An algo byte that names another known algorithm must not select it. */
static void test_algorithms_do_not_mix(void) {
  uint8_t blob[BLOB_LEN];
  plung_aad_t aad;
  size_t i;
  size_t j;

  make_aad("name", &aad);
  for (i = 0U; i < sizeof(algos); i++) {
    for (j = 0U; j < sizeof(algos); j++) {
      seal_message(algos[i], blob);
      blob[13] = algos[j];
      check_open((i == j) ? PLUNG_OK : PLUNG_ERR_AUTH, &key, &aad, plung_bytes(blob, BLOB_LEN));
    }
  }
}

static void test_sizes(void) {
  static const size_t sizes[] = {0U, 1U, 15U, 16U, 17U, 31U, 32U, 33U, 4096U, (size_t)1U << 20U};
  size_t largest = sizes[sizeof(sizes) / sizeof(sizes[0]) - 1U];
  uint8_t *pt = (uint8_t *)malloc(largest);
  uint8_t *blob = (uint8_t *)malloc(largest + PLUNG_CT_BLOB_MIN);
  uint8_t *back = (uint8_t *)malloc(largest);
  plung_aad_t aad;
  size_t i;
  size_t j;

  PT_CHECK(pt != NULL && blob != NULL && back != NULL);
  if (pt != NULL && blob != NULL && back != NULL) {
    make_aad("name", &aad);
    for (i = 0U; i < largest; i++) {
      pt[i] = (uint8_t)(i * 7U + (i >> 8U));
    }
    for (i = 0U; i < sizeof(algos); i++) {
      for (j = 0U; j < sizeof(sizes) / sizeof(sizes[0]); j++) {
        plung_buf_t out = plung_buf(blob, sizes[j] + PLUNG_CT_BLOB_MIN);
        plung_buf_t opened = plung_buf(back, sizes[j]);

        PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_seal(algos[i], &key, KEY_ID, &aad,
                                                    plung_bytes(pt, sizes[j]), &out));
        PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_open(&key, KEY_ID, &aad, plung_bytes(blob, out.len),
                                                    &opened, NULL));
        PT_CHECK_EQ_INT(sizes[j], opened.len);
        PT_CHECK(memcmp(back, pt, sizes[j]) == 0);
        /* Of 16 bytes or more, some are certain to change. */
        PT_CHECK(sizes[j] < 16U || memcmp(blob + PLUNG_CT_HEADER_LEN, pt, sizes[j]) != 0);
      }
    }
  }
  free(pt);
  free(blob);
  free(back);
}

#define SEALS 10000U

static int compare_nonces(const void *a, const void *b) { return memcmp(a, b, PLUNG_NONCE_LEN); }

static void check_nonces_are_unique(uint8_t algo) {
  static uint8_t nonces[SEALS][PLUNG_NONCE_LEN];
  uint8_t blob[BLOB_LEN];
  size_t repeated = 0U;
  size_t i;

  for (i = 0U; i < SEALS; i++) {
    plung_ct_header_t header = {0};

    seal_message(algo, blob);
    PT_CHECK_EQ_INT(PLUNG_OK, plung_ct_header_parse(plung_bytes(blob, BLOB_LEN), &header));
    memcpy(nonces[i], header.nonce, PLUNG_NONCE_LEN);
  }
  qsort(nonces, SEALS, PLUNG_NONCE_LEN, compare_nonces);
  for (i = 1U; i < SEALS; i++) {
    repeated += (memcmp(nonces[i - 1U], nonces[i], PLUNG_NONCE_LEN) == 0) ? 1U : 0U;
  }
  PT_CHECK_EQ_INT(0, repeated);
  /* A counter would pass so far; sorted random values spread over the range. */
  PT_CHECK(nonces[0][0] < 16U && nonces[SEALS - 1U][0] > 239U);
}

static void test_nonces_are_unique(void) {
  check_nonces_are_unique(PLUNG_ALGO_AES_256_GCM);
  check_nonces_are_unique(PLUNG_ALGO_CHACHA20_POLY1305);
}

/* A nonce chosen by the caller is for known-answer tests; SIV takes none. */
static void test_fixed_nonce(void) {
  const plung_crypto_backend_t *det = plung_crypto_backend_for(PLUNG_ALGO_AES_256_SIV);
  uint8_t ct[MSG_LEN] = {0};
  plung_aead_t aead = {0};

  aead.algo = PLUNG_ALGO_AES_256_SIV;
  aead.fixed_nonce = 1U;
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, det->seal(&key, &aead, plung_bytes(message, sizeof(message)), ct));
}

static void test_random_bytes(void) {
  uint8_t a[64] = {0};
  uint8_t b[64] = {0};

  PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_random_bytes(a, sizeof(a)));
  PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_random_bytes(b, sizeof(b)));
  PT_CHECK(memcmp(a, b, sizeof(a)) != 0);
  PT_CHECK(memcmp(a, a + 32, 32U) != 0);
}

int main(void) {
  size_t i;

  for (i = 0U; i < sizeof(message); i++) {
    message[i] = (uint8_t)(0x40U + i);
  }
  PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_register_default_backends());
  PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_random_bytes(key.bytes, sizeof(key.bytes)));
  plung_crypto_set_det_enabled(1);
  PT_RUN(test_tampering);
  PT_RUN(test_algorithms_do_not_mix);
  PT_RUN(test_sizes);
  PT_RUN(test_nonces_are_unique);
  PT_RUN(test_fixed_nonce);
  PT_RUN(test_random_bytes);
  plung_crypto_fini();
  return pt_report();
}
