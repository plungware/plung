/*
 * Envelope keyring with the real backends: vectors of an independent
 * implementation (crypto/make_golden_vectors.py), many DEKs, rotation, NULL,
 * export and import, and tampering with all of it.
 */
#include <plung/plung_bytes.h>
#include <plung/plung_crypto.h>
#include <plung/plung_keyring.h>
#include <plung/plung_mem.h>
#include <plung/plung_serialize.h>
#include <plung/plung_status.h>

#include "plung_test.h"
#include "test_hex.h"
#include "test_support.h"

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "golden_keyring.inc"

#define GOLDEN_ID_3 0x0102030405060708ULL
#define EXPORT_MAX PLUNG_KEYRING_EXPORT_LEN(PLUNG_KEYRING_MAX_DEKS)
#define EXPORT_TRAILER (PLUNG_NONCE_LEN + PLUNG_TAG_LEN)
#define VALUE_MAX 128U

/* Static, so that the stack scan below does not find them. */
static uint8_t master_key[PLUNG_KEY_LEN];
static plung_aad_t name_aad; /* patients.name */
static plung_keyring_t ring;
static uint8_t exported[EXPORT_MAX];

static int is_all_zero(const void *data, size_t len) {
  const uint8_t *bytes = (const uint8_t *)data;
  size_t i;

  for (i = 0U; i < len; i++) {
    if (bytes[i] != 0U) {
      return 0;
    }
  }
  return 1;
}

static int same_ring(const plung_keyring_t *a, const plung_keyring_t *b) {
  uint32_t i;

  if (a->dek_count != b->dek_count || a->generation != b->generation ||
      a->primary_key_id != b->primary_key_id ||
      memcmp(a->kek.bytes, b->kek.bytes, sizeof(a->kek.bytes)) != 0) {
    return 0;
  }
  for (i = 0U; i < a->dek_count; i++) {
    const plung_dek_t *x = &a->deks[i];
    const plung_dek_t *y = &b->deks[i];

    if (x->key_id != y->key_id || x->version != y->version || x->algo != y->algo ||
        x->status != y->status ||
        memcmp(x->wrap_nonce, y->wrap_nonce, sizeof(x->wrap_nonce)) != 0 ||
        memcmp(x->wrapped, y->wrapped, sizeof(x->wrapped)) != 0) {
      return 0;
    }
  }
  return 1;
}

static plung_value_t text_value(const char *text) {
  plung_value_t value;

  memset(&value, 0, sizeof(value));
  value.tag = PLUNG_TAG_STRING;
  value.as.blob.ptr = (const uint8_t *)text;
  value.as.blob.len = (uint32_t)strlen(text);
  return value;
}

/* Adds an AES-256-GCM DEK of version 1. */
static int add_dek(plung_keyring_t *kr, uint64_t key_id) {
  plung_dek_spec_t spec;

  spec.key_id = key_id;
  spec.version = 1U;
  spec.algo = 0U;
  return plung_keyring_add_dek(kr, &spec);
}

static void new_ring(plung_keyring_t *kr) {
  PT_CHECK_EQ_INT(PLUNG_OK, plung_keyring_init(kr, master_key));
}

/* Seal a text in patients.name; returns the length of the blob. */
static size_t seal_text(const plung_keyring_t *kr, const char *text, uint8_t blob[VALUE_MAX]) {
  plung_buf_t out = plung_buf(blob, VALUE_MAX);
  plung_value_t value = text_value(text);

  PT_CHECK_EQ_INT(PLUNG_OK, plung_keyring_seal(kr, 0U, &name_aad, &value, &out));
  PT_CHECK_EQ_INT(PLUNG_SEALED_LEN(5U + strlen(text)), out.len);
  return out.len;
}

static void check_opens(const plung_keyring_t *kr, plung_bytes_t blob, const char *text,
                        uint64_t key_id) {
  uint8_t mem[VALUE_MAX];
  plung_buf_t plain = plung_buf(mem, sizeof(mem));
  plung_ct_header_t header = {0};
  plung_value_t value;

  PT_CHECK_EQ_INT(PLUNG_OK, plung_keyring_open(kr, &name_aad, blob, &plain, &value, &header));
  PT_CHECK_EQ_INT(PLUNG_TAG_STRING, value.tag);
  PT_CHECK_EQ_INT(strlen(text), value.as.blob.len);
  PT_CHECK(value.as.blob.ptr != NULL && memcmp(value.as.blob.ptr, text, strlen(text)) == 0);
  PT_CHECK(header.key_id == key_id);
}

static void check_does_not_open(int expected, const plung_keyring_t *kr, const plung_aad_t *aad,
                                plung_bytes_t blob) {
  uint8_t mem[VALUE_MAX] = {0};
  plung_buf_t plain = plung_buf(mem, sizeof(mem));
  plung_ct_header_t header = {0};
  plung_value_t value;

  memset(&value, 0xEE, sizeof(value));
  plain.len = 99U;
  PT_CHECK_EQ_INT(expected, plung_keyring_open(kr, aad, blob, &plain, &value, &header));
  PT_CHECK_EQ_INT(0, plain.len);
  PT_CHECK(is_all_zero(mem, sizeof(mem)));
  PT_CHECK_EQ_INT(0, value.tag);
  PT_CHECK(value.as.blob.ptr == NULL);
  PT_CHECK_EQ_INT(0, header.version);
}

/* ---- keys and golden vectors ---- */

static void test_golden(void) {
  static const uint64_t ids[3] = {1U, 2U, GOLDEN_ID_3};
  const char *const deks[3] = {golden_dek_1, golden_dek_2, golden_dek_3};
  uint8_t expected[PLUNG_KEY_LEN];
  uint8_t golden[EXPORT_MAX];
  uint8_t master[PLUNG_KEY_LEN];
  uint8_t blob[VALUE_MAX];
  plung_buf_t out = plung_buf(exported, sizeof(exported));
  plung_bytes_t input = pt_unhex(golden_export, plung_buf(golden, sizeof(golden)));
  plung_crypto_key_t key;
  size_t i;

  (void)pt_unhex(golden_master_key, plung_buf(master, sizeof(master)));
  (void)pt_unhex(golden_policy_auth_key, plung_buf(expected, sizeof(expected)));
  PT_CHECK_EQ_INT(PLUNG_OK, plung_policy_auth_key(master, &key));
  PT_CHECK(memcmp(key.bytes, expected, sizeof(expected)) == 0);

  PT_CHECK_EQ_INT(PLUNG_OK, plung_keyring_import(&ring, master, input));
  (void)pt_unhex(golden_kek, plung_buf(expected, sizeof(expected)));
  PT_CHECK(memcmp(ring.kek.bytes, expected, sizeof(expected)) == 0);
  PT_CHECK_EQ_INT(3, ring.dek_count);
  PT_CHECK_EQ_INT(5, ring.generation);
  PT_CHECK(ring.primary_key_id == GOLDEN_ID_3);
  PT_CHECK_EQ_INT(2, plung_keyring_active_count(&ring));
  PT_CHECK_EQ_INT(PLUNG_DEK_DECRYPT_ONLY, ring.deks[0].status);
  PT_CHECK_EQ_INT(PLUNG_ALGO_CHACHA20_POLY1305, ring.deks[1].algo);
  PT_CHECK_EQ_INT(7, ring.deks[1].version);
  PT_CHECK_EQ_INT(0xA0B0C0D0U, ring.deks[2].version);
  for (i = 0U; i < 3U; i++) {
    (void)pt_unhex(deks[i], plung_buf(expected, sizeof(expected)));
    PT_CHECK_EQ_INT(PLUNG_OK, plung_keyring_lookup(&ring, ids[i], &key));
    PT_CHECK(memcmp(key.bytes, expected, sizeof(expected)) == 0);
  }
  check_opens(&ring, pt_unhex(golden_value, plung_buf(blob, sizeof(blob))), "J\xC3\xB3zsef", 1U);

  /* Exported again, all but the fresh nonce and tag at the end is the same. */
  PT_CHECK_EQ_INT(PLUNG_OK, plung_keyring_export(&ring, &out));
  PT_CHECK_EQ_INT(input.len, out.len);
  PT_CHECK(memcmp(exported, golden, input.len - EXPORT_TRAILER) == 0);
  PT_CHECK(memcmp(exported + input.len - EXPORT_TRAILER, golden + input.len - EXPORT_TRAILER,
                  PLUNG_NONCE_LEN) != 0);
}

static void test_init_and_destroy(void) {
  plung_crypto_key_t policy;

  new_ring(&ring);
  PT_CHECK_EQ_INT(0, ring.dek_count);
  PT_CHECK_EQ_INT(0, plung_keyring_active_count(&ring));
  PT_CHECK(ring.primary_key_id == 0U);
  PT_CHECK_EQ_INT(PLUNG_OK, plung_policy_auth_key(master_key, &policy));
  PT_CHECK(memcmp(policy.bytes, ring.kek.bytes, sizeof(policy.bytes)) != 0);
  PT_CHECK(memcmp(master_key, ring.kek.bytes, sizeof(master_key)) != 0);
  PT_CHECK_EQ_INT(PLUNG_OK, add_dek(&ring, 1U));
  plung_keyring_destroy(&ring);
  PT_CHECK(is_all_zero(&ring, sizeof(ring)));
  plung_keyring_destroy(NULL);

  memset(&ring, 0xEE, sizeof(ring));
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_keyring_init(&ring, NULL));
  PT_CHECK(is_all_zero(&ring, sizeof(ring)));
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_keyring_init(NULL, master_key));
  memset(&policy, 0xEE, sizeof(policy));
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_policy_auth_key(NULL, &policy));
  PT_CHECK(is_all_zero(&policy, sizeof(policy)));
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_policy_auth_key(master_key, NULL));
  PT_CHECK_EQ_INT(0, plung_keyring_active_count(NULL));
}

/* ---- rotation ---- */

/* A full ring: every DEK is active, different, and was primary once. */
static void test_many_deks(void) {
  static uint8_t blobs[PLUNG_KEYRING_MAX_DEKS][VALUE_MAX];
  static plung_crypto_key_t keys[PLUNG_KEYRING_MAX_DEKS];
  size_t len = 0U;
  uint32_t i;
  uint32_t j;

  PT_CHECK(PLUNG_KEYRING_MAX_DEKS >= 8U);
  new_ring(&ring);
  for (i = 0U; i < PLUNG_KEYRING_MAX_DEKS; i++) {
    plung_dek_spec_t spec;

    spec.key_id = (uint64_t)1000U + i;
    spec.version = i;
    spec.algo = (i % 2U == 0U) ? PLUNG_ALGO_AES_256_GCM : PLUNG_ALGO_CHACHA20_POLY1305;
    PT_CHECK_EQ_INT(PLUNG_OK, plung_keyring_add_dek(&ring, &spec));
    PT_CHECK_EQ_INT(i + 1U, plung_keyring_active_count(&ring));
    PT_CHECK_EQ_INT(PLUNG_OK, plung_keyring_set_primary(&ring, spec.key_id));
    len = seal_text(&ring, "Ada", blobs[i]);
    PT_CHECK_EQ_INT(spec.algo, blobs[i][13]);
  }
  PT_CHECK_EQ_INT(PLUNG_ERR_RANGE, add_dek(&ring, 1U));
  for (i = 0U; i < PLUNG_KEYRING_MAX_DEKS; i++) {
    check_opens(&ring, plung_bytes(blobs[i], len), "Ada", (uint64_t)1000U + i);
    PT_CHECK_EQ_INT(PLUNG_OK, plung_keyring_lookup(&ring, (uint64_t)1000U + i, &keys[i]));
    for (j = 0U; j < i; j++) {
      PT_CHECK(memcmp(keys[i].bytes, keys[j].bytes, sizeof(keys[i].bytes)) != 0);
    }
  }
}

static void test_rotation(void) {
  uint8_t old_blob[VALUE_MAX];
  uint8_t new_blob[VALUE_MAX];
  plung_value_t value = text_value("x");
  plung_buf_t out = plung_buf(new_blob, sizeof(new_blob));
  plung_crypto_key_t key;
  size_t len;

  new_ring(&ring);
  PT_CHECK_EQ_INT(PLUNG_ERR_NOT_FOUND, plung_keyring_seal(&ring, 0U, &name_aad, &value, &out));
  PT_CHECK_EQ_INT(PLUNG_OK, add_dek(&ring, 1U)); /* the first one becomes primary */
  PT_CHECK_EQ_INT(1, ring.primary_key_id);
  len = seal_text(&ring, "old", old_blob);

  PT_CHECK_EQ_INT(PLUNG_OK, add_dek(&ring, 2U));
  PT_CHECK_EQ_INT(1, ring.primary_key_id); /* adding alone changes nothing */
  PT_CHECK_EQ_INT(PLUNG_OK, plung_keyring_set_primary(&ring, 2U));
  (void)seal_text(&ring, "new", new_blob);
  check_opens(&ring, plung_bytes(old_blob, len), "old", 1U);
  check_opens(&ring, plung_bytes(new_blob, len), "new", 2U);

  PT_CHECK_EQ_INT(PLUNG_OK, plung_keyring_retire_dek(&ring, 1U));
  PT_CHECK_EQ_INT(PLUNG_OK, plung_keyring_retire_dek(&ring, 1U));
  PT_CHECK_EQ_INT(1, plung_keyring_active_count(&ring));
  check_opens(&ring, plung_bytes(old_blob, len), "old", 1U);
  PT_CHECK_EQ_INT(PLUNG_ERR_STATE, plung_keyring_set_primary(&ring, 1U));
  PT_CHECK_EQ_INT(2, ring.primary_key_id);

  PT_CHECK_EQ_INT(PLUNG_OK, plung_keyring_retire_dek(&ring, 2U)); /* the primary one */
  PT_CHECK_EQ_INT(PLUNG_ERR_STATE, plung_keyring_seal(&ring, 0U, &name_aad, &value, &out));
  PT_CHECK_EQ_INT(0, out.len);
  check_opens(&ring, plung_bytes(new_blob, len), "new", 2U);

  PT_CHECK_EQ_INT(PLUNG_ERR_NOT_FOUND, plung_keyring_set_primary(&ring, 3U));
  PT_CHECK_EQ_INT(PLUNG_ERR_NOT_FOUND, plung_keyring_retire_dek(&ring, 3U));
  memset(&key, 0xEE, sizeof(key));
  PT_CHECK_EQ_INT(PLUNG_ERR_NOT_FOUND, plung_keyring_lookup(&ring, 3U, &key));
  PT_CHECK(is_all_zero(&key, sizeof(key)));
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_keyring_set_primary(NULL, 1U));
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_keyring_retire_dek(NULL, 1U));
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_keyring_lookup(NULL, 1U, &key));
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_keyring_lookup(&ring, 1U, NULL));
}

/* A removed DEK opens nothing any more, and the others are as before. */
static void test_remove(void) {
  static plung_keyring_t before;
  uint8_t blob[VALUE_MAX];
  plung_crypto_key_t key;
  uint32_t generation;
  size_t len;

  new_ring(&ring);
  PT_CHECK_EQ_INT(PLUNG_OK, add_dek(&ring, 1U));
  PT_CHECK_EQ_INT(PLUNG_OK, add_dek(&ring, 2U));
  PT_CHECK_EQ_INT(PLUNG_OK, add_dek(&ring, 3U));
  PT_CHECK_EQ_INT(PLUNG_OK, plung_keyring_set_primary(&ring, 2U));
  len = seal_text(&ring, "two", blob);
  before = ring;

  PT_CHECK_EQ_INT(PLUNG_ERR_NOT_FOUND, plung_keyring_remove_dek(&ring, 4U));
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_keyring_remove_dek(NULL, 1U));
  PT_CHECK(same_ring(&ring, &before));

  PT_CHECK_EQ_INT(PLUNG_OK, plung_keyring_remove_dek(&ring, 1U));
  PT_CHECK_EQ_INT(2, ring.dek_count);
  PT_CHECK_EQ_INT(2, ring.primary_key_id);
  PT_CHECK_EQ_INT(2, ring.deks[0].key_id);
  PT_CHECK_EQ_INT(3, ring.deks[1].key_id);
  PT_CHECK(memcmp(ring.deks[1].wrapped, before.deks[2].wrapped, sizeof(before.deks[2].wrapped)) ==
           0);
  PT_CHECK(is_all_zero(&ring.deks[2], sizeof(ring.deks[2]))); /* also the wrapped key is gone */
  PT_CHECK_EQ_INT(PLUNG_ERR_NOT_FOUND, plung_keyring_lookup(&ring, 1U, &key));
  check_opens(&ring, plung_bytes(blob, len), "two", 2U);

  /* Without the primary one another active DEK takes over, or a retired one. */
  generation = ring.generation;
  PT_CHECK_EQ_INT(PLUNG_OK, plung_keyring_remove_dek(&ring, 2U));
  PT_CHECK_EQ_INT(3, ring.primary_key_id);
  PT_CHECK(ring.generation != generation);
  PT_CHECK_EQ_INT(PLUNG_ERR_NOT_FOUND, plung_keyring_lookup(&ring, 2U, &key));
  PT_CHECK_EQ_INT(PLUNG_OK, plung_keyring_remove_dek(&ring, 3U));
  PT_CHECK_EQ_INT(0, ring.dek_count);
  PT_CHECK_EQ_INT(0, ring.primary_key_id);
  PT_CHECK_EQ_INT(PLUNG_OK, add_dek(&ring, 4U));
  PT_CHECK_EQ_INT(4, ring.primary_key_id);
}

static void test_add_refuses(void) {
  static plung_keyring_t before;

  new_ring(&ring);
  PT_CHECK_EQ_INT(PLUNG_OK, add_dek(&ring, 7U));
  before = ring;
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, add_dek(&ring, 0U));
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, add_dek(&ring, 7U));
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_keyring_add_dek(&ring, &(plung_dek_spec_t){8U, 1U, 4U}));
  PT_CHECK_EQ_INT(
      PLUNG_ERR_DISABLED,
      plung_keyring_add_dek(&ring, &(plung_dek_spec_t){8U, 1U, PLUNG_ALGO_AES_256_SIV}));
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_keyring_add_dek(&ring, NULL));
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, add_dek(NULL, 8U));
  PT_CHECK(same_ring(&ring, &before));
}

/* A wrapped DEK is bound to the KEK and to its key_id and version. */
static void test_wrapped_dek_tampering(void) {
  uint8_t *entry = (uint8_t *)&ring.deks[0];
  plung_crypto_key_t key;
  size_t i;

  new_ring(&ring);
  PT_CHECK_EQ_INT(PLUNG_OK, add_dek(&ring, 1U));
  PT_CHECK_EQ_INT(PLUNG_OK, add_dek(&ring, 2U));
  for (i = 0U; i < (size_t)8U * (PLUNG_NONCE_LEN + PLUNG_KEY_LEN + PLUNG_TAG_LEN); i++) {
    size_t offset = offsetof(plung_dek_t, wrap_nonce) + i / 8U;

    entry[offset] ^= (uint8_t)(1U << (i % 8U));
    memset(&key, 0xEE, sizeof(key));
    PT_CHECK_EQ_INT(PLUNG_ERR_AUTH, plung_keyring_lookup(&ring, 1U, &key));
    PT_CHECK(is_all_zero(&key, sizeof(key)));
    entry[offset] ^= (uint8_t)(1U << (i % 8U));
  }
  ring.deks[0].version ^= 1U;
  PT_CHECK_EQ_INT(PLUNG_ERR_AUTH, plung_keyring_lookup(&ring, 1U, &key));
  ring.deks[0].version ^= 1U;
  ring.deks[0].key_id = 3U;
  PT_CHECK_EQ_INT(PLUNG_ERR_AUTH, plung_keyring_lookup(&ring, 3U, &key));
  ring.deks[0].key_id = 1U;
  ring.kek.bytes[0] ^= 1U;
  PT_CHECK_EQ_INT(PLUNG_ERR_AUTH, plung_keyring_lookup(&ring, 1U, &key));
  ring.kek.bytes[0] ^= 1U;
  PT_CHECK_EQ_INT(PLUNG_OK, plung_keyring_lookup(&ring, 1U, &key));
}

/* ---- values ---- */

/* Invariant I6, for every algorithm: no header, nothing written at all. */
static void test_null_is_not_encrypted(void) {
  static const uint8_t algos[] = {0U, PLUNG_ALGO_AES_256_GCM, PLUNG_ALGO_CHACHA20_POLY1305,
                                  PLUNG_ALGO_AES_256_SIV};
  uint8_t blob[VALUE_MAX] = {0};
  plung_buf_t out = plung_buf(blob, sizeof(blob));
  plung_value_t null_value;
  size_t i;

  memset(&null_value, 0, sizeof(null_value));
  new_ring(&ring);
  PT_CHECK_EQ_INT(PLUNG_OK, add_dek(&ring, 1U));
  plung_crypto_set_det_enabled(1);
  for (i = 0U; i < sizeof(algos); i++) {
    out.len = 99U;
    PT_CHECK_EQ_INT(PLUNG_OK, plung_keyring_seal(&ring, algos[i], &name_aad, &null_value, &out));
    PT_CHECK_EQ_INT(0, out.len);
    PT_CHECK(is_all_zero(blob, sizeof(blob)));
  }
  plung_crypto_set_det_enabled(0);
}

static void test_det_policy(void) {
  uint8_t first[VALUE_MAX];
  uint8_t second[VALUE_MAX];
  plung_buf_t out = plung_buf(first, sizeof(first));
  plung_buf_t again = plung_buf(second, sizeof(second));
  plung_value_t value = text_value("same");

  new_ring(&ring);
  PT_CHECK_EQ_INT(PLUNG_OK, add_dek(&ring, 1U));
  PT_CHECK_EQ_INT(PLUNG_ERR_DISABLED,
                  plung_keyring_seal(&ring, PLUNG_ALGO_AES_256_SIV, &name_aad, &value, &out));
  PT_CHECK_EQ_INT(0, out.len);

  plung_crypto_set_det_enabled(1);
  PT_CHECK_EQ_INT(
      PLUNG_OK, plung_keyring_add_dek(&ring, &(plung_dek_spec_t){2U, 1U, PLUNG_ALGO_AES_256_SIV}));
  PT_CHECK_EQ_INT(PLUNG_OK, plung_keyring_set_primary(&ring, 2U));
  PT_CHECK_EQ_INT(PLUNG_OK, plung_keyring_seal(&ring, 0U, &name_aad, &value, &out));
  PT_CHECK_EQ_INT(PLUNG_OK, plung_keyring_seal(&ring, 0U, &name_aad, &value, &again));
  PT_CHECK_EQ_INT(PLUNG_ALGO_AES_256_SIV, first[13]);
  PT_CHECK(out.len == again.len && memcmp(first, second, out.len) == 0);
  check_opens(&ring, plung_bytes(first, out.len), "same", 2U);
  plung_crypto_set_det_enabled(0);
  check_does_not_open(PLUNG_ERR_DISABLED, &ring, &name_aad, plung_bytes(first, out.len));
}

/* The exact type comes back (invariant I7). */
static void test_types(void) {
  uint8_t blob[VALUE_MAX];
  uint8_t mem[VALUE_MAX];
  plung_value_t in;
  plung_value_t back;
  unsigned int tag;

  new_ring(&ring);
  PT_CHECK_EQ_INT(PLUNG_OK, add_dek(&ring, 1U));
  for (tag = 1U; tag < PLUNG_TAG_COUNT; tag++) {
    plung_buf_t out = plung_buf(blob, sizeof(blob));
    plung_buf_t plain = plung_buf(mem, sizeof(mem));
    uint8_t encoded[2][VALUE_MAX];
    plung_buf_t before = plung_buf(encoded[0], VALUE_MAX);
    plung_buf_t after = plung_buf(encoded[1], VALUE_MAX);

    memset(&in, 0, sizeof(in)); /* zero, false, the epoch or an empty string */
    in.tag = (uint8_t)tag;
    PT_CHECK_EQ_INT(PLUNG_OK, plung_keyring_seal(&ring, 0U, &name_aad, &in, &out));
    PT_CHECK_EQ_INT(PLUNG_OK, plung_keyring_open(&ring, &name_aad, plung_bytes(blob, out.len),
                                                 &plain, &back, NULL));
    PT_CHECK_EQ_INT(tag, back.tag);
    PT_CHECK_EQ_INT(PLUNG_OK, plung_serialize_value(&in, &before));
    PT_CHECK_EQ_INT(PLUNG_OK, plung_serialize_value(&back, &after));
    PT_CHECK(before.len == after.len && memcmp(encoded[0], encoded[1], before.len) == 0);
  }
}

static void test_open_refuses(void) {
  uint8_t blob[VALUE_MAX];
  plung_aad_t other;
  size_t len;
  size_t i;

  new_ring(&ring);
  PT_CHECK_EQ_INT(PLUNG_OK, add_dek(&ring, 2U));
  PT_CHECK_EQ_INT(PLUNG_OK, add_dek(&ring, 3U));
  len = seal_text(&ring, "Ada", blob);
  for (i = 0U; i < 8U * len; i++) {
    int expected = PLUNG_ERR_AUTH;

    blob[i / 8U] ^= (uint8_t)(1U << (i % 8U));
    if (i / 8U < 5U) {
      expected = PLUNG_ERR_FORMAT;
    } else if (i / 8U < 13U) { /* key_id 2 becomes 3, which exists, or an unknown one */
      expected = (blob[12] == 3U) ? PLUNG_ERR_AUTH : PLUNG_ERR_NOT_FOUND;
    } else if (i / 8U == 13U) {
      expected = (blob[13] == 3U) ? PLUNG_ERR_DISABLED : PLUNG_ERR_UNSUPPORTED;
    }
    check_does_not_open(expected, &ring, &name_aad, plung_bytes(blob, len));
    blob[i / 8U] ^= (uint8_t)(1U << (i % 8U));
  }
  for (i = 0U; i < len; i++) {
    check_does_not_open((i == 0U) ? PLUNG_ERR_FORMAT
                                  : ((i < PLUNG_CT_BLOB_MIN) ? PLUNG_ERR_FORMAT : PLUNG_ERR_AUTH),
                        &ring, &name_aad, plung_bytes(blob, i));
  }
  PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_aad("patients", "phone", &other));
  check_does_not_open(PLUNG_ERR_AUTH, &ring, &other, plung_bytes(blob, len));
  check_does_not_open(PLUNG_ERR_ARG, &ring, NULL, plung_bytes(blob, len));
  check_does_not_open(PLUNG_ERR_ARG, NULL, &name_aad, plung_bytes(blob, len));
  check_opens(&ring, plung_bytes(blob, len), "Ada", 2U);
}

/* Authentic, but not the encoding of exactly one value. */
static void test_open_refuses_content(void) {
  static const uint8_t contents[][4] = {
      {0x00},                /* NULL is never encrypted */
      {0x05, 0x01, 0x00},    /* something after the value */
      {0x05, 0x02},          /* no such bool */
      {0x09, 0x00},          /* no such type */
      {0x03, 0x00, 0x00, 0}, /* cut off */
  };
  static const size_t lens[] = {1U, 3U, 2U, 2U, 4U};
  uint8_t blob[VALUE_MAX];
  plung_crypto_key_t dek;
  size_t i;

  new_ring(&ring);
  PT_CHECK_EQ_INT(PLUNG_OK, add_dek(&ring, 1U));
  PT_CHECK_EQ_INT(PLUNG_OK, plung_keyring_lookup(&ring, 1U, &dek));
  for (i = 0U; i < sizeof(lens) / sizeof(lens[0]); i++) {
    plung_buf_t out = plung_buf(blob, sizeof(blob));

    PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_seal(PLUNG_ALGO_AES_256_GCM, &dek, 1U, &name_aad,
                                                plung_bytes(contents[i], lens[i]), &out));
    check_does_not_open(PLUNG_ERR_FORMAT, &ring, &name_aad, plung_bytes(blob, out.len));
  }
}

static void test_value_buffers(void) {
  uint8_t blob[VALUE_MAX];
  uint8_t mem[VALUE_MAX];
  plung_value_t value = text_value("Ada");
  plung_value_t back;
  plung_buf_t out = plung_buf(blob, PLUNG_SEALED_LEN(8U) - 1U);
  plung_buf_t plain = plung_buf(mem, 7U);

  new_ring(&ring);
  PT_CHECK_EQ_INT(PLUNG_OK, add_dek(&ring, 1U));
  PT_CHECK_EQ_INT(PLUNG_ERR_RANGE, plung_keyring_seal(&ring, 0U, &name_aad, &value, &out));
  PT_CHECK_EQ_INT(0, out.len);
  out.cap++;
  PT_CHECK_EQ_INT(PLUNG_OK, plung_keyring_seal(&ring, 0U, &name_aad, &value, &out));
  PT_CHECK_EQ_INT(PLUNG_ERR_RANGE, plung_keyring_open(&ring, &name_aad, plung_bytes(blob, out.len),
                                                      &plain, &back, NULL));
  plain.cap++;
  PT_CHECK_EQ_INT(PLUNG_OK, plung_keyring_open(&ring, &name_aad, plung_bytes(blob, out.len), &plain,
                                               &back, NULL));
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_keyring_open(&ring, &name_aad, plung_bytes(blob, out.len),
                                                    NULL, &back, NULL));
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_keyring_open(&ring, &name_aad, plung_bytes(blob, out.len),
                                                    &plain, NULL, NULL));
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_keyring_seal(&ring, 0U, &name_aad, &value, NULL));
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_keyring_seal(NULL, 0U, &name_aad, &value, &out));
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_keyring_seal(&ring, 0U, NULL, &value, &out));
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_keyring_seal(&ring, 0U, &name_aad, NULL, &out));
  PT_CHECK_EQ_INT(PLUNG_ERR_NO_BACKEND, plung_keyring_seal(&ring, 9U, &name_aad, &value, &out));
  value.tag = PLUNG_TAG_COUNT;
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_keyring_seal(&ring, 0U, &name_aad, &value, &out));
}

/* ---- export and import ---- */

static size_t export_ring(const plung_keyring_t *kr) {
  plung_buf_t out = plung_buf(exported, sizeof(exported));

  PT_CHECK_EQ_INT(PLUNG_OK, plung_keyring_export(kr, &out));
  PT_CHECK_EQ_INT(PLUNG_KEYRING_EXPORT_LEN(kr->dek_count), out.len);
  return out.len;
}

/* Ten DEKs, one of them retired, and the fourth is primary. */
static void make_ring_of_ten(void) {
  uint64_t id;

  new_ring(&ring);
  for (id = 1U; id <= 10U; id++) {
    PT_CHECK_EQ_INT(PLUNG_OK, add_dek(&ring, id));
  }
  PT_CHECK_EQ_INT(PLUNG_OK, plung_keyring_set_primary(&ring, 4U));
  PT_CHECK_EQ_INT(PLUNG_OK, plung_keyring_retire_dek(&ring, 1U));
}

static void test_export_round_trip(void) {
  static plung_keyring_t copy;
  uint8_t blob[VALUE_MAX];
  size_t blob_len;
  size_t len;

  make_ring_of_ten();
  blob_len = seal_text(&ring, "Ada", blob);
  len = export_ring(&ring);
  PT_CHECK_EQ_INT(PLUNG_OK, plung_keyring_import(&copy, master_key, plung_bytes(exported, len)));
  PT_CHECK(same_ring(&copy, &ring));
  check_opens(&copy, plung_bytes(blob, blob_len), "Ada", 4U);

  new_ring(&ring); /* empty */
  len = export_ring(&ring);
  PT_CHECK_EQ_INT(PLUNG_OK, plung_keyring_import(&copy, master_key, plung_bytes(exported, len)));
  PT_CHECK_EQ_INT(0, copy.dek_count);
}

static void test_export_refuses(void) {
  plung_buf_t out;

  make_ring_of_ten();
  out = plung_buf(exported, PLUNG_KEYRING_EXPORT_LEN(10U) - 1U);
  PT_CHECK_EQ_INT(PLUNG_ERR_RANGE, plung_keyring_export(&ring, &out));
  PT_CHECK_EQ_INT(0, out.len);
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_keyring_export(&ring, NULL));
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_keyring_export(NULL, &out));
  out = plung_buf(NULL, sizeof(exported));
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_keyring_export(&ring, &out));
}

static void check_no_import(int expected, const uint8_t *key, plung_bytes_t data) {
  static plung_keyring_t copy;

  memset(&copy, 0xEE, sizeof(copy));
  PT_CHECK_EQ_INT(expected, plung_keyring_import(&copy, key, data));
  PT_CHECK(is_all_zero(&copy, sizeof(copy)));
}

static void test_import_tampering(void) {
  static uint8_t wrong_key[PLUNG_KEY_LEN];
  size_t len;
  size_t i;

  make_ring_of_ten();
  len = export_ring(&ring);
  for (i = 0U; i < 8U * len; i++) {
    int expected = PLUNG_ERR_AUTH;

    if (i / 8U == 4U) { /* version */
      expected = PLUNG_ERR_UNSUPPORTED;
    } else if (i / 8U < 7U) { /* magic, count */
      expected = PLUNG_ERR_FORMAT;
    }
    exported[i / 8U] ^= (uint8_t)(1U << (i % 8U));
    check_no_import(expected, master_key, plung_bytes(exported, len));
    exported[i / 8U] ^= (uint8_t)(1U << (i % 8U));
  }
  for (i = 0U; i < len; i++) {
    check_no_import(PLUNG_ERR_FORMAT, master_key, plung_bytes(exported, i));
  }
  check_no_import(PLUNG_ERR_FORMAT, master_key, plung_bytes(exported, len + 1U));
  check_no_import(PLUNG_ERR_FORMAT, master_key, plung_bytes(NULL, len));
  check_no_import(PLUNG_ERR_ARG, NULL, plung_bytes(exported, len));
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG,
                  plung_keyring_import(NULL, master_key, plung_bytes(exported, len)));
  memcpy(wrong_key, master_key, sizeof(wrong_key));
  wrong_key[31] ^= 1U;
  check_no_import(PLUNG_ERR_AUTH, wrong_key, plung_bytes(exported, len));
}

/* Seal a changed export again, as a buggy writer with the right KEK would. */
static void reseal(size_t len) {
  uint8_t none[1] = {0U};
  plung_aead_t aead;

  memset(&aead, 0, sizeof(aead));
  aead.algo = PLUNG_ALGO_AES_256_GCM;
  aead.aad = plung_bytes(exported, len - EXPORT_TRAILER);
  PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_backend_for(PLUNG_ALGO_AES_256_GCM)
                                ->seal(&ring.kek, &aead, plung_bytes(NULL, 0U), none));
  memcpy(exported + len - EXPORT_TRAILER, aead.nonce, sizeof(aead.nonce));
  memcpy(exported + len - PLUNG_TAG_LEN, aead.tag, sizeof(aead.tag));
}

/* An export of any other format version, as a newer plung with the same master
 * key would seal it. */
static void test_import_refuses_other_versions(void) {
  unsigned int version;
  size_t len;

  make_ring_of_ten();
  len = export_ring(&ring);
  PT_CHECK_EQ_INT(1, exported[4]);
  for (version = 0U; version < 256U; version++) {
    if (version != 1U) {
      exported[4] = (uint8_t)version;
      reseal(len);
      check_no_import(PLUNG_ERR_UNSUPPORTED, master_key, plung_bytes(exported, len));
    }
  }
}

/* Rings that no plung build writes are refused although they are authentic. */
static void test_import_refuses_nonsense(void) {
  static uint8_t good[EXPORT_MAX];
  const size_t entry = 19U; /* the first one */
  size_t len;

  make_ring_of_ten();
  len = export_ring(&ring);
  memcpy(good, exported, len);

  memcpy(exported + entry, exported + entry + 74U, 74U); /* the same DEK twice */
  reseal(len);
  check_no_import(PLUNG_ERR_FORMAT, master_key, plung_bytes(exported, len));
  memcpy(exported, good, len);
  exported[entry + 7U] = 0U; /* key_id 0 */
  reseal(len);
  check_no_import(PLUNG_ERR_FORMAT, master_key, plung_bytes(exported, len));
  memcpy(exported, good, len);
  exported[entry + 12U] = 4U; /* algorithm */
  reseal(len);
  check_no_import(PLUNG_ERR_FORMAT, master_key, plung_bytes(exported, len));
  memcpy(exported, good, len);
  exported[entry + 13U] = 2U; /* status */
  reseal(len);
  check_no_import(PLUNG_ERR_FORMAT, master_key, plung_bytes(exported, len));
  memcpy(exported, good, len);
  exported[14] = 99U; /* primary key_id that is not in the ring */
  reseal(len);
  check_no_import(PLUNG_ERR_FORMAT, master_key, plung_bytes(exported, len));
  memcpy(exported, good, len);
  exported[entry + 26U] ^= 1U; /* a wrapped DEK that does not unwrap */
  reseal(len);
  check_no_import(PLUNG_ERR_AUTH, master_key, plung_bytes(exported, len));

  new_ring(&ring);
  len = export_ring(&ring);
  exported[14] = 1U; /* a primary DEK in an empty ring */
  reseal(len);
  check_no_import(PLUNG_ERR_FORMAT, master_key, plung_bytes(exported, len));
}

/* ---- threads ---- */

#define WORKERS 3U
#define ROUNDS 300U

typedef struct worker {
  const _Atomic(plung_keyring_t *) *current;
  unsigned int failures;
} worker_t;

/* Seals with whatever ring is current and opens with a later one. */
static void seal_and_open(void *arg) {
  worker_t *self = (worker_t *)arg;
  unsigned int i;

  for (i = 0U; i < ROUNDS; i++) {
    uint8_t blob[VALUE_MAX];
    uint8_t mem[VALUE_MAX];
    plung_buf_t out = plung_buf(blob, sizeof(blob));
    plung_buf_t plain = plung_buf(mem, sizeof(mem));
    plung_value_t value = text_value("Ada");
    plung_value_t back;

    if (plung_keyring_seal(atomic_load(self->current), 0U, &name_aad, &value, &out) != PLUNG_OK ||
        plung_keyring_open(atomic_load(self->current), &name_aad, plung_bytes(blob, out.len),
                           &plain, &back, NULL) != PLUNG_OK ||
        back.as.blob.len != 3U || memcmp(back.as.blob.ptr, "Ada", 3U) != 0) {
      self->failures++;
    }
  }
}

/* Workers keep sealing and opening while the primary DEK changes, and with it
 * the algorithm. */
static void test_use_from_threads(void) {
  static plung_keyring_t rings[2];
  static worker_t workers[WORKERS];
  _Atomic(plung_keyring_t *) current;
  pt_thread_t *threads[WORKERS];
  size_t i;

  new_ring(&rings[0]);
  PT_CHECK_EQ_INT(PLUNG_OK, add_dek(&rings[0], 1U));
  plung_crypto_set_det_enabled(1);
  PT_CHECK_EQ_INT(PLUNG_OK, plung_keyring_add_dek(
                                &rings[0], &(plung_dek_spec_t){2U, 1U, PLUNG_ALGO_AES_256_SIV}));
  rings[1] = rings[0];
  PT_CHECK_EQ_INT(PLUNG_OK, plung_keyring_set_primary(&rings[1], 2U));
  atomic_init(&current, &rings[0]);
  for (i = 0U; i < WORKERS; i++) {
    workers[i].current = &current;
    workers[i].failures = 0U;
    threads[i] = pt_thread_start(seal_and_open, &workers[i]);
    PT_CHECK(threads[i] != NULL);
  }
  for (i = 0U; i < 1000U; i++) {
    atomic_store(&current, &rings[(i + 1U) % 2U]);
  }
  for (i = 0U; i < WORKERS; i++) {
    pt_thread_join(threads[i]);
    PT_CHECK_EQ_INT(0, workers[i].failures);
  }
  plung_crypto_set_det_enabled(0);
}

/* ---- leftovers ---- */

static void check_not_on_stack(const uint8_t key[PLUNG_KEY_LEN]) {
  PT_CHECK_EQ_INT(0, pt_stack_contains(key, 16U));
  PT_CHECK_EQ_INT(0, pt_stack_contains(key + 16, 16U));
}

static uint8_t left_blob[VALUE_MAX];
static size_t left_len;
static plung_crypto_key_t left_dek;
static plung_crypto_key_t left_policy;

static void do_init(void *arg) {
  (void)arg;
  new_ring(&ring);
}

static void do_add(void *arg) {
  (void)arg;
  PT_CHECK_EQ_INT(PLUNG_OK, add_dek(&ring, 1U));
}

static void do_lookup(void *arg) {
  (void)arg;
  PT_CHECK_EQ_INT(PLUNG_OK, plung_keyring_lookup(&ring, 1U, &left_dek));
}

static void do_seal(void *arg) {
  (void)arg;
  left_len = seal_text(&ring, "Ada", left_blob);
}

static void do_open(void *arg) {
  (void)arg;
  check_opens(&ring, plung_bytes(left_blob, left_len), "Ada", 1U);
}

static void do_import(void *arg) {
  PT_CHECK_EQ_INT(PLUNG_OK, plung_keyring_import((plung_keyring_t *)arg, master_key,
                                                 plung_bytes(exported, left_len)));
}

static void do_policy(void *arg) {
  (void)arg;
  PT_CHECK_EQ_INT(PLUNG_OK, plung_policy_auth_key(master_key, &left_policy));
}

/* No key may stay behind in dead stack frames. */
static void test_no_keys_left_on_stack(void) {
  static plung_keyring_t copy;

  PT_CHECK_EQ_INT(1, pt_stack_scan_works());
  pt_call_deep(do_init, NULL);
  check_not_on_stack(master_key);
  check_not_on_stack(ring.kek.bytes);
  pt_call_deep(do_add, NULL);
  /* Only now learn which key the call before has made. The scan still sees
   * what that call left where this shallower one has not written. */
  do_lookup(NULL);
  check_not_on_stack(left_dek.bytes);
  pt_call_deep(do_lookup, NULL);
  check_not_on_stack(left_dek.bytes);
  pt_call_deep(do_seal, NULL);
  check_not_on_stack(left_dek.bytes);
  pt_call_deep(do_open, NULL);
  check_not_on_stack(left_dek.bytes);
  left_len = export_ring(&ring);
  pt_call_deep(do_import, &copy);
  check_not_on_stack(left_dek.bytes);
  check_not_on_stack(ring.kek.bytes);
  pt_call_deep(do_policy, NULL);
  check_not_on_stack(left_policy.bytes);
  check_not_on_stack(master_key);
}

/* A backend that notes where the plaintext was and passes everything on. */
static plung_crypto_backend_t real;
static const char long_text[] =
    "a plaintext that is long enough to outlast the bookkeeping of the allocator in freed memory";
static uintptr_t plain_at;
static size_t plain_len;

static int spy_seal(const plung_crypto_key_t *key, plung_aead_t *aead, plung_bytes_t pt,
                    uint8_t *ct) {
  plain_at = (uintptr_t)pt.ptr;
  plain_len = pt.len;
  return real.seal(key, aead, pt, ct);
}

static int spy_open(const plung_crypto_key_t *key, const plung_aead_t *aead, plung_bytes_t ct,
                    uint8_t *pt) {
  plain_at = (uintptr_t)pt;
  plain_len = ct.len;
  return real.open(key, aead, ct, pt);
}

/* The heap buffers that held a plaintext are wiped before they are freed. */
static void test_no_plaintext_left_on_heap(void) {
  const plung_bytes_t part = plung_bytes(long_text + 40, 32U);
  static uint8_t blob[2U * VALUE_MAX];
  static uint8_t mem[2U * VALUE_MAX];
  plung_buf_t out = plung_buf(blob, sizeof(blob));
  plung_buf_t plain = plung_buf(mem, sizeof(mem));
  plung_value_t value = text_value(long_text);
  plung_value_t back;
  plung_crypto_backend_t spy;

  real = *plung_crypto_backend_for(PLUNG_ALGO_AES_256_GCM);
  spy = real;
  spy.name = "spy";
  spy.seal = spy_seal;
  spy.open = spy_open;
  plung_crypto_fini();
  PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_register_backend(&spy));
  new_ring(&ring);
  PT_CHECK_EQ_INT(PLUNG_OK, add_dek(&ring, 1U));

  PT_CHECK_EQ_INT(PLUNG_OK, plung_keyring_seal(&ring, 0U, &name_aad, &value, &out));
  PT_CHECK(plain_len > sizeof(long_text));
  PT_CHECK(pt_memory_contains(plain_at, part, plain_len) != 1);
  PT_CHECK_EQ_INT(PLUNG_OK, plung_keyring_open(&ring, &name_aad, plung_bytes(blob, out.len), &plain,
                                               &back, NULL));
  PT_CHECK(plain_len > sizeof(long_text));
  PT_CHECK(pt_memory_contains(plain_at, part, plain_len) != 1);
  /* The caller's copy is there, and the search finds it. */
  PT_CHECK_EQ_INT(1, pt_memory_contains((uintptr_t)mem, part, plain.len));
}

int main(void) {
  PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_register_default_backends());
  PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_random_bytes(master_key, sizeof(master_key)));
  PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_aad("patients", "name", &name_aad));
  PT_RUN(test_golden);
  PT_RUN(test_init_and_destroy);
  PT_RUN(test_many_deks);
  PT_RUN(test_rotation);
  PT_RUN(test_remove);
  PT_RUN(test_add_refuses);
  PT_RUN(test_wrapped_dek_tampering);
  PT_RUN(test_null_is_not_encrypted);
  PT_RUN(test_det_policy);
  PT_RUN(test_types);
  PT_RUN(test_open_refuses);
  PT_RUN(test_open_refuses_content);
  PT_RUN(test_value_buffers);
  PT_RUN(test_export_round_trip);
  PT_RUN(test_export_refuses);
  PT_RUN(test_import_tampering);
  PT_RUN(test_import_refuses_other_versions);
  PT_RUN(test_import_refuses_nonsense);
  PT_RUN(test_use_from_threads);
  PT_RUN(test_no_keys_left_on_stack);
  PT_RUN(test_no_plaintext_left_on_heap); /* last: it replaces the backends */
  plung_keyring_destroy(&ring);
  plung_memzero(master_key, sizeof(master_key));
  plung_crypto_fini();
  return pt_report();
}
