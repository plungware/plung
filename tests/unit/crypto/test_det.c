/*
 * Deterministic mode, AES-256-SIV with a key derived from the DEK: vectors of
 * an independent implementation (make_golden_vectors.py), determinism, and what
 * must differ. Published vectors of the cipher itself are in test_kat.c. That
 * NULL is never encrypted is tested in keyring/test_keyring.c.
 */
#include <plung/plung_bytes.h>
#include <plung/plung_crypto.h>
#include <plung/plung_status.h>

#include "plung_test.h"
#include "test_hex.h"
#include "test_support.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef struct det_vector {
  const char *dek; /* hex */
  uint64_t key_id;
  const char *table;
  const char *column;
  const char *pt;   /* hex */
  const char *blob; /* hex */
} det_vector_t;

#include "det_vectors.inc"

#define VECTORS (sizeof(det_vectors) / sizeof(det_vectors[0]))
#define DATA_MAX 512U
#define NONCE_AT 14U

/* Passing in every process proves that nothing depends on the process. */
static void test_vectors(void) {
  size_t i;

  for (i = 0U; i < VECTORS; i++) {
    const det_vector_t *vector = &det_vectors[i];
    uint8_t mem[3][DATA_MAX];
    uint8_t again[DATA_MAX];
    plung_buf_t sealed = plung_buf(mem[0], DATA_MAX);
    plung_buf_t opened = plung_buf(again, sizeof(again));
    plung_bytes_t pt = pt_unhex(vector->pt, plung_buf(mem[1], DATA_MAX));
    plung_bytes_t blob = pt_unhex(vector->blob, plung_buf(mem[2], DATA_MAX));
    plung_crypto_key_t dek;
    plung_aad_t aad;
    int round;

    PT_CHECK_EQ_INT(PLUNG_KEY_LEN,
                    pt_unhex(vector->dek, plung_buf(dek.bytes, sizeof(dek.bytes))).len);
    PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_aad(vector->table, vector->column, &aad));
    for (round = 0; round < 2; round++) {
      memset(mem[0], 0, DATA_MAX);
      PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_seal(PLUNG_ALGO_AES_256_SIV, &dek, vector->key_id,
                                                  &aad, pt, &sealed));
      PT_CHECK_EQ_INT(blob.len, sealed.len);
      PT_CHECK(memcmp(sealed.ptr, blob.ptr, blob.len) == 0);
    }
    PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_open(&dek, vector->key_id, &aad, blob, &opened, NULL));
    PT_CHECK_EQ_INT(pt.len, opened.len);
    PT_CHECK(memcmp(again, pt.ptr, pt.len) == 0);
  }
}

static const plung_crypto_key_t fixed_dek = {{9, 8, 7}};

typedef struct cell {
  const char *column;
  const char *text;
} cell_t;

/* Returns the length of the blob. */
static size_t seal_cell(cell_t cell, uint8_t out[DATA_MAX]) {
  plung_buf_t sealed = plung_buf(out, DATA_MAX);
  plung_aad_t aad;

  PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_aad("users", cell.column, &aad));
  PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_seal(PLUNG_ALGO_AES_256_SIV, &fixed_dek, 1U, &aad,
                                              plung_bytes(cell.text, strlen(cell.text)), &sealed));
  PT_CHECK_EQ_INT(PLUNG_CT_BLOB_MIN + strlen(cell.text), sealed.len);
  return sealed.len;
}

/* Every header must have a zero nonce, and only that one opens. */
static void test_nonce_field_is_zero(void) {
  static const uint8_t zero[PLUNG_NONCE_LEN] = {0};
  uint8_t blob[DATA_MAX];
  uint8_t plain[DATA_MAX];
  plung_buf_t opened = plung_buf(plain, sizeof(plain));
  plung_aad_t aad;
  size_t len = seal_cell((cell_t){"email", "alice"}, blob);
  size_t i;

  PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_aad("users", "email", &aad));
  PT_CHECK(memcmp(blob + NONCE_AT, zero, sizeof(zero)) == 0);
  for (i = 0U; i < PLUNG_NONCE_LEN; i++) {
    blob[NONCE_AT + i] = 0x80U;
    memset(plain, 0xEE, sizeof(plain));
    PT_CHECK_EQ_INT(PLUNG_ERR_AUTH,
                    plung_crypto_open(&fixed_dek, 1U, &aad, plung_bytes(blob, len), &opened, NULL));
    PT_CHECK_EQ_INT(0, opened.len);
    PT_CHECK_EQ_INT(0xEE, plain[0]);
    blob[NONCE_AT + i] = 0U;
  }
  PT_CHECK_EQ_INT(PLUNG_OK,
                  plung_crypto_open(&fixed_dek, 1U, &aad, plung_bytes(blob, len), &opened, NULL));
}

static size_t equal_bytes(const uint8_t *a, const uint8_t *b, size_t len) {
  size_t count = 0U;
  size_t i;

  for (i = 0U; i < len; i++) {
    count += (a[i] == b[i]) ? 1U : 0U;
  }
  return count;
}

static void test_distinct_plaintexts_differ(void) {
  static const char *const texts[] = {"", "a", "b", "aa", "alice", "alicf", "Alice"};
  static uint8_t blobs[sizeof(texts) / sizeof(texts[0])][DATA_MAX];
  size_t lens[sizeof(texts) / sizeof(texts[0])];
  size_t i;
  size_t j;

  for (i = 0U; i < sizeof(texts) / sizeof(texts[0]); i++) {
    lens[i] = seal_cell((cell_t){"email", texts[i]}, blobs[i]);
    for (j = 0U; j < i; j++) {
      PT_CHECK(equal_bytes(blobs[i] + lens[i] - PLUNG_TAG_LEN, blobs[j] + lens[j] - PLUNG_TAG_LEN,
                           PLUNG_TAG_LEN) < 4U);
    }
  }
}

/* One value under one DEK, as two columns that share it would have it: no part
 * of the blobs may show that the values are equal. */
static void test_columns_are_unrelated(void) {
  static const char text[] = "the same sixty-four bytes in both of the columns, nothing else..";
  uint8_t email[DATA_MAX];
  uint8_t backup[DATA_MAX];
  size_t len = seal_cell((cell_t){"email", text}, email);

  PT_CHECK_EQ_INT(64, sizeof(text) - 1U);
  PT_CHECK_EQ_INT(len, seal_cell((cell_t){"backup_email", text}, backup));
  /* By chance, 64 bytes agree in 0.25 places on average. */
  PT_CHECK(equal_bytes(email + PLUNG_CT_HEADER_LEN, backup + PLUNG_CT_HEADER_LEN, 64U) < 6U);
  PT_CHECK(equal_bytes(email + len - PLUNG_TAG_LEN, backup + len - PLUNG_TAG_LEN, PLUNG_TAG_LEN) <
           4U);
}

static void test_other_column_does_not_open(void) {
  uint8_t blob[DATA_MAX];
  uint8_t plain[DATA_MAX];
  plung_buf_t opened = plung_buf(plain, sizeof(plain));
  plung_aad_t aad;
  size_t len = seal_cell((cell_t){"email", "alice"}, blob);

  PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_aad("users", "phone", &aad));
  PT_CHECK_EQ_INT(PLUNG_ERR_AUTH,
                  plung_crypto_open(&fixed_dek, 1U, &aad, plung_bytes(blob, len), &opened, NULL));
  PT_CHECK_EQ_INT(0, opened.len);
}

static uint8_t alice[DATA_MAX];
static size_t alice_len;

static void seal_alice(void *arg) {
  (void)arg;
  alice_len = seal_cell((cell_t){"email", "alice"}, alice);
}

static void open_alice(void *arg) {
  static uint8_t plain[DATA_MAX];
  plung_buf_t opened = plung_buf(plain, sizeof(plain));

  PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_open(&fixed_dek, 1U, (const plung_aad_t *)arg,
                                              plung_bytes(alice, alice_len), &opened, NULL));
}

/* No part of the derived key may stay in a dead stack frame. */
static void test_nothing_left_on_stack(void) {
  static uint8_t siv_key[64];
  plung_hkdf_t hkdf;
  plung_aad_t aad;
  size_t i;

  hkdf.ikm = plung_bytes(fixed_dek.bytes, sizeof(fixed_dek.bytes));
  hkdf.salt = plung_bytes(NULL, 0U);
  hkdf.info = plung_bytes("plung.det.siv", 13U);
  PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_hkdf_sha256(&hkdf, siv_key, sizeof(siv_key)));
  PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_aad("users", "email", &aad));
  PT_CHECK_EQ_INT(1, pt_stack_scan_works());

  pt_call_deep(seal_alice, NULL);
  for (i = 0U; i < sizeof(siv_key); i += 16U) {
    PT_CHECK_EQ_INT(0, pt_stack_contains(siv_key + i, 16U));
  }
  pt_call_deep(open_alice, &aad);
  for (i = 0U; i < sizeof(siv_key); i += 16U) {
    PT_CHECK_EQ_INT(0, pt_stack_contains(siv_key + i, 16U));
  }
}

int main(void) {
  PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_register_default_backends());
  plung_crypto_set_det_enabled(1);
  PT_RUN(test_vectors);
  PT_RUN(test_nonce_field_is_zero);
  PT_RUN(test_distinct_plaintexts_differ);
  PT_RUN(test_columns_are_unrelated);
  PT_RUN(test_other_column_does_not_open);
  PT_RUN(test_nothing_left_on_stack);
  plung_crypto_fini();
  return pt_report();
}
