/*
 * The facade with fake backends: registry, capability checks, argument
 * checks, and what is left in the caller's buffers when a backend fails.
 * Needs no real crypto, so it also runs in a build without OpenSSL.
 */
#include <plung/plung_bytes.h>
#include <plung/plung_crypto.h>
#include <plung/plung_status.h>

#include "plung_test.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define MSG_LEN 5U
#define BLOB_LEN (PLUNG_CT_BLOB_MIN + MSG_LEN)

static const uint8_t message[MSG_LEN] = {'h', 'e', 'l', 'l', 'o'};
static const plung_crypto_key_t key = {{1, 2, 3}};

/* ---- the fake ---- */

static int fake_result; /* returned by every function of the fake */
static int init_calls;
static int fini_calls;
static int backend_calls;

static int fake_init(void) {
  init_calls++;
  return fake_result;
}

static void fake_fini(void) { fini_calls++; }

/* "Encrypts" by copying. It fills everything even when it fails, which a real
 * backend must not do, so the tests see whether the facade cleans up. */
static int fake_seal(const plung_crypto_key_t *seal_key, plung_aead_t *aead, plung_bytes_t pt,
                     uint8_t *ct) {
  (void)seal_key;
  backend_calls++;
  if (pt.len > 0U) {
    memcpy(ct, pt.ptr, pt.len);
  }
  memset(aead->nonce, 0x22, sizeof(aead->nonce));
  memset(aead->tag, 0x33, sizeof(aead->tag));
  return fake_result;
}

static int fake_open(const plung_crypto_key_t *open_key, const plung_aead_t *aead, plung_bytes_t ct,
                     uint8_t *pt) {
  (void)open_key;
  (void)aead;
  backend_calls++;
  if (ct.len > 0U) {
    memcpy(pt, ct.ptr, ct.len);
  }
  return fake_result;
}

static int fake_random(uint8_t *out, size_t len) {
  backend_calls++;
  memset(out, 0x44, len);
  return fake_result;
}

static int fake_hkdf(const plung_hkdf_t *hkdf, uint8_t *out, size_t out_len) {
  (void)hkdf;
  backend_calls++;
  memset(out, 0x55, out_len);
  return fake_result;
}

static int fake_hmac(const uint8_t *mac_key, size_t key_len, plung_bytes_t msg,
                     uint8_t out[PLUNG_HMAC_LEN]) {
  (void)mac_key;
  (void)key_len;
  (void)msg;
  backend_calls++;
  memset(out, 0x66, PLUNG_HMAC_LEN);
  return fake_result;
}

static int fake_sha256(plung_bytes_t msg, uint8_t out[PLUNG_SHA256_LEN]) {
  (void)msg;
  backend_calls++;
  memset(out, 0x77, PLUNG_SHA256_LEN);
  return fake_result;
}

static plung_crypto_backend_t fake(const char *name, uint32_t caps) {
  plung_crypto_backend_t backend;

  backend.name = name;
  backend.caps = caps;
  backend.init = fake_init;
  backend.fini = fake_fini;
  backend.seal = fake_seal;
  backend.open = fake_open;
  backend.random_bytes = fake_random;
  backend.hkdf_sha256 = fake_hkdf;
  backend.hmac_sha256 = fake_hmac;
  backend.sha256 = fake_sha256;
  return backend;
}

#define ALL_CAPS                                                                                   \
  (PLUNG_CAP_AES_GCM | PLUNG_CAP_CHACHA | PLUNG_CAP_DET | PLUNG_CAP_RNG | PLUNG_CAP_HKDF |         \
   PLUNG_CAP_HMAC | PLUNG_CAP_SHA256)

/* An empty registry with one fake that can do everything. */
static void start(int result) {
  plung_crypto_backend_t backend = fake("fake", ALL_CAPS);

  plung_crypto_fini();
  plung_crypto_set_det_enabled(0);
  fake_result = PLUNG_OK;
  PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_register_backend(&backend));
  fake_result = result;
  init_calls = 0;
  fini_calls = 0;
  backend_calls = 0;
}

static int is_all(uint8_t value, plung_bytes_t bytes) {
  size_t i;

  for (i = 0U; i < bytes.len; i++) {
    if (bytes.ptr[i] != value) {
      return 0;
    }
  }
  return 1;
}

static void make_aad(plung_aad_t *aad) {
  PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_aad("t", "c", aad));
}

/* ---- tests ---- */

static void test_registry(void) {
  static const char *const names[PLUNG_CRYPTO_BACKEND_MAX] = {"0", "1", "2", "3",
                                                              "4", "5", "6", "7"};
  static const uint8_t algos[3] = {PLUNG_ALGO_AES_256_GCM, PLUNG_ALGO_CHACHA20_POLY1305,
                                   PLUNG_ALGO_AES_256_SIV};
  plung_crypto_backend_t backend;
  size_t i;

  fake_result = PLUNG_OK;
  PT_CHECK_EQ_INT(0, plung_crypto_backend_count());
  for (i = 0U; i < PLUNG_CRYPTO_BACKEND_MAX; i++) {
    /* Backend i has capability i only; the last two have none that is known. */
    backend = fake(names[i], 1U << i);
    PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_register_backend(&backend));
    PT_CHECK_EQ_INT(i + 1U, plung_crypto_backend_count());
  }
  backend = fake("one too many", PLUNG_CAP_AES_GCM);
  PT_CHECK_EQ_INT(PLUNG_ERR_RANGE, plung_crypto_register_backend(&backend));
  PT_CHECK_EQ_INT(PLUNG_CRYPTO_BACKEND_MAX, init_calls);

  for (i = 0U; i < 6U; i++) {
    const plung_crypto_backend_t *found = plung_crypto_backend_with(1U << i);
    PT_CHECK(found != NULL && strcmp(found->name, names[i]) == 0);
  }
  for (i = 0U; i < 3U; i++) {
    const plung_crypto_backend_t *found = plung_crypto_backend_for(algos[i]);
    PT_CHECK(found != NULL && strcmp(found->name, names[i]) == 0);
  }
  PT_CHECK(plung_crypto_backend_with(PLUNG_CAP_RNG | PLUNG_CAP_HKDF) == NULL);
  PT_CHECK(plung_crypto_backend_with(0U) == NULL);
  PT_CHECK(plung_crypto_backend_for(0U) == NULL);
  PT_CHECK(plung_crypto_backend_for(4U) == NULL);

  plung_crypto_fini();
  PT_CHECK_EQ_INT(PLUNG_CRYPTO_BACKEND_MAX, fini_calls);
  PT_CHECK_EQ_INT(0, plung_crypto_backend_count());
  PT_CHECK(plung_crypto_backend_for(PLUNG_ALGO_AES_256_GCM) == NULL);
  plung_crypto_fini();
  PT_CHECK_EQ_INT(PLUNG_CRYPTO_BACKEND_MAX, fini_calls);
}

static void check_not_registered(int expected, const plung_crypto_backend_t *backend) {
  size_t before = plung_crypto_backend_count();

  PT_CHECK_EQ_INT(expected, plung_crypto_register_backend(backend));
  PT_CHECK_EQ_INT(before, plung_crypto_backend_count());
}

static void test_registry_refuses(void) {
  plung_crypto_backend_t backend;

  start(PLUNG_OK);
  check_not_registered(PLUNG_ERR_ARG, NULL);
  backend = fake(NULL, PLUNG_CAP_RNG);
  check_not_registered(PLUNG_ERR_ARG, &backend);
  backend = fake("", PLUNG_CAP_RNG);
  check_not_registered(PLUNG_ERR_ARG, &backend);
  backend = fake("no caps", 0U);
  check_not_registered(PLUNG_ERR_ARG, &backend);
  backend = fake("fake", PLUNG_CAP_RNG); /* taken */
  check_not_registered(PLUNG_ERR_RANGE, &backend);

  /* Promises without a function behind them. */
  backend = fake("x", PLUNG_CAP_AES_GCM);
  backend.seal = NULL;
  check_not_registered(PLUNG_ERR_ARG, &backend);
  backend = fake("x", PLUNG_CAP_CHACHA);
  backend.open = NULL;
  check_not_registered(PLUNG_ERR_ARG, &backend);
  backend = fake("x", PLUNG_CAP_DET);
  backend.open = NULL;
  check_not_registered(PLUNG_ERR_ARG, &backend);
  backend = fake("x", PLUNG_CAP_RNG);
  backend.random_bytes = NULL;
  check_not_registered(PLUNG_ERR_ARG, &backend);
  backend = fake("x", PLUNG_CAP_HKDF);
  backend.hkdf_sha256 = NULL;
  check_not_registered(PLUNG_ERR_ARG, &backend);
  backend = fake("x", PLUNG_CAP_HMAC);
  backend.hmac_sha256 = NULL;
  check_not_registered(PLUNG_ERR_ARG, &backend);
  backend = fake("x", PLUNG_CAP_SHA256);
  backend.sha256 = NULL;
  check_not_registered(PLUNG_ERR_ARG, &backend);
  PT_CHECK_EQ_INT(0, init_calls);

  fake_result = PLUNG_ERR_IO; /* the init hook fails */
  backend = fake("x", PLUNG_CAP_HMAC);
  check_not_registered(PLUNG_ERR_IO, &backend);
  PT_CHECK_EQ_INT(1, init_calls);

  /* Members nobody promised may be missing. */
  fake_result = PLUNG_OK;
  memset(&backend, 0, sizeof(backend));
  backend.name = "x";
  backend.caps = PLUNG_CAP_RNG;
  backend.random_bytes = fake_random;
  PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_register_backend(&backend));
  plung_crypto_fini();
}

static void test_seal_layout(void) {
  uint8_t blob[BLOB_LEN + 1U];
  uint8_t plain[MSG_LEN] = {0};
  plung_buf_t out = plung_buf(blob, sizeof(blob));
  plung_buf_t opened = plung_buf(plain, sizeof(plain));
  plung_ct_header_t header;
  plung_aad_t aad;

  start(PLUNG_OK);
  make_aad(&aad);
  memset(blob, 0xEE, sizeof(blob));
  PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_seal(PLUNG_ALGO_AES_256_GCM, &key, 9U, &aad,
                                              plung_bytes(message, MSG_LEN), &out));
  PT_CHECK_EQ_INT(BLOB_LEN, out.len);
  PT_CHECK_EQ_INT(PLUNG_OK, plung_ct_header_parse(plung_bytes(blob, out.len), &header));
  PT_CHECK_EQ_INT(9, header.key_id);
  PT_CHECK_EQ_INT(PLUNG_ALGO_AES_256_GCM, header.algo);
  PT_CHECK(is_all(0x22U, plung_bytes(header.nonce, sizeof(header.nonce))));
  PT_CHECK(memcmp(blob + PLUNG_CT_HEADER_LEN, message, MSG_LEN) == 0);
  PT_CHECK(is_all(0x33U, plung_bytes(blob + PLUNG_CT_HEADER_LEN + MSG_LEN, PLUNG_TAG_LEN)));
  PT_CHECK_EQ_INT(0xEE, blob[BLOB_LEN]);

  memset(&header, 0, sizeof(header));
  PT_CHECK_EQ_INT(PLUNG_OK,
                  plung_crypto_open(&key, 9U, &aad, plung_bytes(blob, out.len), &opened, &header));
  PT_CHECK_EQ_INT(MSG_LEN, opened.len);
  PT_CHECK(memcmp(plain, message, MSG_LEN) == 0);
  PT_CHECK_EQ_INT(9, header.key_id);
}

/* Whatever a failing backend wrote must not reach the caller. */
static void test_failures_leave_nothing(void) {
  uint8_t blob[BLOB_LEN];
  uint8_t plain[MSG_LEN];
  uint8_t small[PLUNG_HMAC_LEN];
  plung_buf_t out = plung_buf(blob, sizeof(blob));
  plung_buf_t opened = plung_buf(plain, sizeof(plain));
  plung_ct_header_t header;
  plung_hkdf_t hkdf;
  plung_aad_t aad;

  start(PLUNG_OK);
  make_aad(&aad);
  PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_seal(PLUNG_ALGO_AES_256_GCM, &key, 9U, &aad,
                                              plung_bytes(message, MSG_LEN), &out));
  fake_result = PLUNG_ERR_AUTH;
  memset(plain, 0xEE, sizeof(plain));
  memset(&header, 0xEE, sizeof(header));
  opened.len = 99U;
  PT_CHECK_EQ_INT(PLUNG_ERR_AUTH, plung_crypto_open(&key, 9U, &aad, plung_bytes(blob, sizeof(blob)),
                                                    &opened, &header));
  PT_CHECK_EQ_INT(0, opened.len);
  PT_CHECK(is_all(0xEEU, plung_bytes(plain, sizeof(plain))));
  PT_CHECK_EQ_INT(0xEE, header.algo);

  fake_result = PLUNG_ERR_IO;
  out.len = 99U;
  PT_CHECK_EQ_INT(PLUNG_ERR_IO, plung_crypto_seal(PLUNG_ALGO_AES_256_GCM, &key, 9U, &aad,
                                                  plung_bytes(message, MSG_LEN), &out));
  PT_CHECK_EQ_INT(0, out.len);
  PT_CHECK(is_all(0U, plung_bytes(blob, sizeof(blob))));

  hkdf.ikm = plung_bytes(message, MSG_LEN);
  hkdf.salt = plung_bytes(NULL, 0U);
  hkdf.info = plung_bytes(NULL, 0U);
  PT_CHECK_EQ_INT(PLUNG_ERR_IO, plung_crypto_random_bytes(small, sizeof(small)));
  PT_CHECK(is_all(0U, plung_bytes(small, sizeof(small))));
  PT_CHECK_EQ_INT(PLUNG_ERR_IO, plung_crypto_hkdf_sha256(&hkdf, small, sizeof(small)));
  PT_CHECK(is_all(0U, plung_bytes(small, sizeof(small))));
  PT_CHECK_EQ_INT(PLUNG_ERR_IO, plung_crypto_hmac_sha256(message, MSG_LEN, hkdf.ikm, small));
  PT_CHECK(is_all(0U, plung_bytes(small, sizeof(small))));
  PT_CHECK_EQ_INT(PLUNG_ERR_IO, plung_crypto_sha256(hkdf.ikm, small));
  PT_CHECK(is_all(0U, plung_bytes(small, sizeof(small))));
}

static void test_seal_and_open_refuse(void) {
  const plung_bytes_t msg = plung_bytes(message, MSG_LEN);
  const plung_bytes_t null_with_len = plung_bytes(NULL, 1U);
  uint8_t blob[BLOB_LEN] = {0};
  uint8_t plain[MSG_LEN];
  plung_buf_t out = plung_buf(blob, sizeof(blob));
  plung_buf_t opened = plung_buf(plain, sizeof(plain));
  plung_buf_t none = plung_buf(NULL, sizeof(blob));
  plung_bytes_t sealed;
  plung_aad_t aad;
  plung_aad_t bad_aad;

  start(PLUNG_OK);
  make_aad(&aad);
  bad_aad = aad;
#define SEAL(algo, k, a, pt, o) plung_crypto_seal((algo), (k), 1U, (a), (pt), (o))
#define OPEN(k, a, b, o) plung_crypto_open((k), 1U, (a), (b), (o), NULL)
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, SEAL(PLUNG_ALGO_AES_256_GCM, NULL, &aad, msg, &out));
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, SEAL(PLUNG_ALGO_AES_256_GCM, &key, NULL, msg, &out));
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, SEAL(PLUNG_ALGO_AES_256_GCM, &key, &aad, null_with_len, &out));
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, SEAL(PLUNG_ALGO_AES_256_GCM, &key, &aad, msg, NULL));
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, SEAL(PLUNG_ALGO_AES_256_GCM, &key, &aad, msg, &none));
  bad_aad.len = 0U;
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, SEAL(PLUNG_ALGO_AES_256_GCM, &key, &bad_aad, msg, &out));
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, OPEN(&key, &bad_aad, plung_bytes(blob, sizeof(blob)), &opened));
  bad_aad.len = PLUNG_AAD_MAX + 1U;
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, SEAL(PLUNG_ALGO_AES_256_GCM, &key, &bad_aad, msg, &out));
  PT_CHECK_EQ_INT(PLUNG_ERR_NO_BACKEND, SEAL(0U, &key, &aad, msg, &out));
  PT_CHECK_EQ_INT(PLUNG_ERR_NO_BACKEND, SEAL(4U, &key, &aad, msg, &out));
  out.cap = BLOB_LEN - 1U;
  PT_CHECK_EQ_INT(PLUNG_ERR_RANGE, SEAL(PLUNG_ALGO_AES_256_GCM, &key, &aad, msg, &out));
  PT_CHECK_EQ_INT(PLUNG_ERR_RANGE,
                  SEAL(PLUNG_ALGO_AES_256_GCM, &key, &aad, plung_bytes(message, SIZE_MAX), &out));
  PT_CHECK_EQ_INT(0, backend_calls);
  PT_CHECK(is_all(0U, plung_bytes(blob, sizeof(blob))));

  out.cap = BLOB_LEN;
  PT_CHECK_EQ_INT(PLUNG_OK, SEAL(PLUNG_ALGO_AES_256_GCM, &key, &aad, msg, &out));
  sealed = plung_bytes(blob, out.len);
  backend_calls = 0;
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, OPEN(NULL, &aad, sealed, &opened));
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, OPEN(&key, NULL, sealed, &opened));
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, OPEN(&key, &aad, plung_bytes(NULL, BLOB_LEN), &opened));
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, OPEN(&key, &aad, sealed, NULL));
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, OPEN(&key, &aad, sealed, &none));
  PT_CHECK_EQ_INT(PLUNG_ERR_FORMAT, OPEN(&key, &aad, plung_bytes(NULL, 0U), &opened));
  opened.cap = MSG_LEN - 1U;
  PT_CHECK_EQ_INT(PLUNG_ERR_RANGE, OPEN(&key, &aad, sealed, &opened));
  PT_CHECK_EQ_INT(PLUNG_ERR_AUTH, plung_crypto_open(&key, 2U, &aad, sealed, &opened, NULL));
#undef SEAL
#undef OPEN
  PT_CHECK_EQ_INT(0, backend_calls);
}

static void test_empty_plaintext(void) {
  uint8_t blob[PLUNG_CT_BLOB_MIN];
  plung_buf_t out = plung_buf(blob, sizeof(blob));
  plung_buf_t opened = plung_buf(NULL, 0U);
  plung_aad_t aad;

  start(PLUNG_OK);
  make_aad(&aad);
  PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_seal(PLUNG_ALGO_AES_256_GCM, &key, 9U, &aad,
                                              plung_bytes(NULL, 0U), &out));
  PT_CHECK_EQ_INT(PLUNG_CT_BLOB_MIN, out.len);
  opened.len = 1U;
  PT_CHECK_EQ_INT(PLUNG_OK,
                  plung_crypto_open(&key, 9U, &aad, plung_bytes(blob, out.len), &opened, NULL));
  PT_CHECK_EQ_INT(0, opened.len);
}

/* Invariant I4: neither direction works until somebody turns it on. */
static void test_det_gate(void) {
  uint8_t blob[BLOB_LEN] = {0};
  uint8_t plain[MSG_LEN];
  plung_buf_t out = plung_buf(blob, sizeof(blob));
  plung_buf_t opened = plung_buf(plain, sizeof(plain));
  plung_aad_t aad;
  plung_bytes_t msg = plung_bytes(message, MSG_LEN);

  start(PLUNG_OK);
  make_aad(&aad);
  PT_CHECK_EQ_INT(0, plung_crypto_det_enabled());
  PT_CHECK_EQ_INT(PLUNG_ERR_DISABLED,
                  plung_crypto_seal(PLUNG_ALGO_AES_256_SIV, &key, 9U, &aad, msg, &out));
  PT_CHECK_EQ_INT(0, backend_calls);
  PT_CHECK(is_all(0U, plung_bytes(blob, sizeof(blob))));

  plung_crypto_set_det_enabled(-5);
  PT_CHECK_EQ_INT(1, plung_crypto_det_enabled());
  PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_seal(PLUNG_ALGO_AES_256_SIV, &key, 9U, &aad, msg, &out));
  PT_CHECK_EQ_INT(
      PLUNG_OK, plung_crypto_open(&key, 9U, &aad, plung_bytes(blob, sizeof(blob)), &opened, NULL));
  plung_crypto_set_det_enabled(0);
  PT_CHECK_EQ_INT(0, plung_crypto_det_enabled());
  PT_CHECK_EQ_INT(
      PLUNG_ERR_DISABLED,
      plung_crypto_open(&key, 9U, &aad, plung_bytes(blob, sizeof(blob)), &opened, NULL));
  PT_CHECK_EQ_INT(0, opened.len);
  PT_CHECK_EQ_INT(2, backend_calls);
}

static void test_primitives(void) {
  static uint8_t large[PLUNG_HKDF_MAX + 1U];
  uint8_t mac[PLUNG_HMAC_LEN];
  plung_hkdf_t hkdf;
  plung_bytes_t none = plung_bytes(NULL, 0U);
  plung_bytes_t bad = plung_bytes(NULL, 1U);

  start(PLUNG_OK);
  hkdf.ikm = plung_bytes(message, MSG_LEN);
  hkdf.salt = none;
  hkdf.info = none;
  PT_CHECK_EQ_INT(PLUNG_ERR_RANGE, plung_crypto_hkdf_sha256(&hkdf, large, sizeof(large)));
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_crypto_hkdf_sha256(NULL, large, 1U));
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_crypto_hkdf_sha256(&hkdf, NULL, 1U));
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_crypto_hkdf_sha256(&hkdf, large, 0U));
  hkdf.ikm = none;
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_crypto_hkdf_sha256(&hkdf, large, 1U));
  hkdf.ikm = plung_bytes(message, 0U);
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_crypto_hkdf_sha256(&hkdf, large, 1U));
  hkdf.ikm = plung_bytes(message, MSG_LEN);
  hkdf.salt = bad;
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_crypto_hkdf_sha256(&hkdf, large, 1U));
  hkdf.salt = none;
  hkdf.info = bad;
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_crypto_hkdf_sha256(&hkdf, large, 1U));
  hkdf.info = none;

  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_crypto_random_bytes(NULL, 1U));
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_crypto_random_bytes(large, 0U));
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_crypto_hmac_sha256(message, MSG_LEN, none, NULL));
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_crypto_hmac_sha256(NULL, 1U, none, mac));
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_crypto_hmac_sha256(message, 0U, none, mac));
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_crypto_hmac_sha256(message, MSG_LEN, bad, mac));
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_crypto_sha256(none, NULL));
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_crypto_sha256(bad, mac));
  PT_CHECK_EQ_INT(0, backend_calls);

  PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_hkdf_sha256(&hkdf, large, PLUNG_HKDF_MAX));
  PT_CHECK(is_all(0x55U, plung_bytes(large, PLUNG_HKDF_MAX)));
  PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_random_bytes(large, 7U));
  PT_CHECK(is_all(0x44U, plung_bytes(large, 7U)));
  PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_hmac_sha256(message, MSG_LEN, none, mac));
  PT_CHECK(is_all(0x66U, plung_bytes(mac, sizeof(mac))));
  PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_sha256(none, mac));
  PT_CHECK(is_all(0x77U, plung_bytes(mac, sizeof(mac))));
}

int main(void) {
  PT_RUN(test_registry);
  PT_RUN(test_registry_refuses);
  PT_RUN(test_seal_layout);
  PT_RUN(test_failures_leave_nothing);
  PT_RUN(test_seal_and_open_refuse);
  PT_RUN(test_empty_plaintext);
  PT_RUN(test_det_gate);
  PT_RUN(test_primitives);
  plung_crypto_fini();
  return pt_report();
}
