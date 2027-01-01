/*
 * No key stays on the stack after sealing and opening. OpenSSL has other code for
 * short inputs than for long ones, and some of it keeps the key in its stack frame.
 */
#include <plung/plung_bytes.h>
#include <plung/plung_crypto.h>
#include <plung/plung_status.h>

#include "plung_test.h"
#include "test_support.h"

#include <stddef.h>
#include <stdint.h>

#define KEY_ID 7U
#define TEXT_MAX 300U

typedef struct value {
  uint8_t algo;
  size_t text_len;
  size_t blob_len;
  uint8_t text[TEXT_MAX];
  uint8_t blob[PLUNG_CT_BLOB_MIN + TEXT_MAX];
} value_t;

/* Static, so that the search does not find the key itself. */
static plung_crypto_key_t key;
static plung_aad_t aad;
static value_t value;

static void seal_value(void *arg) {
  value_t *v = (value_t *)arg;
  plung_buf_t out = plung_buf(v->blob, sizeof(v->blob));

  PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_seal(v->algo, &key, KEY_ID, &aad,
                                              plung_bytes(v->text, v->text_len), &out));
  v->blob_len = out.len;
}

static void open_value(void *arg) {
  value_t *v = (value_t *)arg;
  plung_buf_t out = plung_buf(v->text, sizeof(v->text));

  PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_open(&key, KEY_ID, &aad, plung_bytes(v->blob, v->blob_len),
                                              &out, NULL));
}

/* Each half alone, because a copy may be incomplete. */
static void check_no_key(void) {
  PT_CHECK_EQ_INT(0, pt_stack_contains(key.bytes, 16U));
  PT_CHECK_EQ_INT(0, pt_stack_contains(key.bytes + 16, 16U));
}

static void test_no_key_left_on_stack(void) {
  static const uint8_t algos[] = {PLUNG_ALGO_AES_256_GCM, PLUNG_ALGO_CHACHA20_POLY1305,
                                  PLUNG_ALGO_AES_256_SIV};
  static const size_t lengths[] = {1U, 64U, 65U, TEXT_MAX};
  size_t i;
  size_t j;

  PT_CHECK_EQ_INT(1, pt_stack_scan_works());
  for (i = 0U; i < sizeof(algos); i++) {
    for (j = 0U; j < sizeof(lengths) / sizeof(lengths[0]); j++) {
      value.algo = algos[i];
      value.text_len = lengths[j];
      pt_call_deep(seal_value, &value);
      check_no_key();
      pt_call_deep(open_value, &value);
      check_no_key();
    }
  }
}

int main(void) {
  PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_register_default_backends());
  PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_random_bytes(key.bytes, sizeof(key.bytes)));
  PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_aad("people", "ssn", &aad));
  plung_crypto_set_det_enabled(1);
  PT_RUN(test_no_key_left_on_stack);
  plung_crypto_fini();
  return pt_report();
}
