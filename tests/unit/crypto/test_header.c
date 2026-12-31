/* Ciphertext header codec and associated data. Needs no crypto backend. */
#include <plung/plung_bytes.h>
#include <plung/plung_crypto.h>
#include <plung/plung_status.h>

#include "plung_test.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* A complete blob with an empty ciphertext and a tag of zeros. */
static const uint8_t golden[PLUNG_CT_BLOB_MIN] = {
    'P',  'L',  'N',  'G',                                         /* magic */
    1,                                                             /* version */
    0xF1, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,                /* key_id */
    2,                                                             /* algo */
    10,   11,   12,   13,   14,   15,   16,   17,   18, 19, 20, 21 /* nonce */
};

static void golden_header(plung_ct_header_t *out) {
  size_t i;

  out->version = PLUNG_CT_VERSION;
  out->key_id = 0xF102030405060708ULL;
  out->algo = PLUNG_ALGO_CHACHA20_POLY1305;
  for (i = 0U; i < sizeof(out->nonce); i++) {
    out->nonce[i] = (uint8_t)(10U + i);
  }
}

static void test_header_golden(void) {
  plung_ct_header_t header;
  plung_ct_header_t parsed;
  uint8_t out[PLUNG_CT_HEADER_LEN];

  golden_header(&header);
  PT_CHECK_EQ_INT(PLUNG_OK, plung_ct_header_serialize(&header, out));
  PT_CHECK(memcmp(out, golden, sizeof(out)) == 0);

  PT_CHECK_EQ_INT(PLUNG_OK, plung_ct_header_parse(plung_bytes(golden, sizeof(golden)), &parsed));
  PT_CHECK_EQ_INT(PLUNG_CT_VERSION, parsed.version);
  PT_CHECK(parsed.key_id == header.key_id);
  PT_CHECK_EQ_INT(PLUNG_ALGO_CHACHA20_POLY1305, parsed.algo);
  PT_CHECK(memcmp(parsed.nonce, header.nonce, sizeof(parsed.nonce)) == 0);
}

static int parse(const uint8_t *data, size_t len) {
  plung_ct_header_t parsed;
  return plung_ct_header_parse(plung_bytes(data, len), &parsed);
}

static void test_header_refuses(void) {
  plung_ct_header_t header;
  uint8_t blob[sizeof(golden)];
  uint8_t out[PLUNG_CT_HEADER_LEN];
  unsigned int value;
  size_t i;

  for (i = 0U; i < sizeof(golden); i++) {
    PT_CHECK_EQ_INT(PLUNG_ERR_FORMAT, parse(golden, i)); /* truncated */
  }
  memcpy(blob, golden, sizeof(blob));
  for (i = 0U; i < (size_t)8U * PLUNG_CT_MAGIC_LEN; i++) {
    blob[i / 8U] ^= (uint8_t)(1U << (i % 8U));
    PT_CHECK_EQ_INT(PLUNG_ERR_FORMAT, parse(blob, sizeof(blob)));
    blob[i / 8U] ^= (uint8_t)(1U << (i % 8U));
  }
  for (value = 0U; value < 256U; value++) {
    int known = value >= 1U && value <= 3U;

    blob[4] = (uint8_t)value;
    PT_CHECK_EQ_INT((value == 1U) ? PLUNG_OK : PLUNG_ERR_FORMAT, parse(blob, sizeof(blob)));
    blob[4] = 1U;
    blob[13] = (uint8_t)value;
    PT_CHECK_EQ_INT(known ? PLUNG_OK : PLUNG_ERR_UNSUPPORTED, parse(blob, sizeof(blob)));
    blob[13] = 2U;

    golden_header(&header);
    header.version = (uint8_t)value;
    PT_CHECK_EQ_INT((value == 1U) ? PLUNG_OK : PLUNG_ERR_ARG,
                    plung_ct_header_serialize(&header, out));
    golden_header(&header);
    header.algo = (uint8_t)value;
    PT_CHECK_EQ_INT(known ? PLUNG_OK : PLUNG_ERR_ARG, plung_ct_header_serialize(&header, out));
  }
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_ct_header_serialize(NULL, out));
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_ct_header_serialize(&header, NULL));
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_ct_header_parse(plung_bytes(golden, sizeof(golden)), NULL));
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_ct_header_parse(plung_bytes(NULL, 64U), &header));
}

/* Expects the pair of names to be refused and nothing usable to be left. */
static void check_no_aad(int expected, const char *table, const char *column) {
  static const plung_aad_t zero = {{0}, 0U};
  plung_aad_t aad;

  memset(&aad, 0xEE, sizeof(aad));
  PT_CHECK_EQ_INT(expected, plung_crypto_aad(table, column, &aad));
  PT_CHECK_EQ_INT(0, aad.len);
  PT_CHECK(memcmp(aad.bytes, zero.bytes, sizeof(aad.bytes)) == 0);
}

static void test_aad(void) {
  static const char *const bad[] = {
      "",    "a.b", ".",   "Users", "Z",    "A",    "zeilE", "a\"b",         "a'b",
      "`a`", "[a]", "a\n", "a\x1F", "\x7F", "\xFF", "a\xC3", "\xED\xA0\x80",
  };
  char longest[PLUNG_NAME_MAX + 2U];
  plung_aad_t aad;
  size_t i;

  PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_aad("users", "e_mail 2", &aad));
  PT_CHECK_EQ_INT(14, aad.len);
  PT_CHECK(memcmp(aad.bytes, "users.e_mail 2", 14U) == 0);
  PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_aad("stra\xC3\x9F"
                                             "e",
                                             "\xE5\x90\x8D", &aad));
  PT_CHECK_EQ_INT(11, aad.len);

  for (i = 0U; i < sizeof(bad) / sizeof(bad[0]); i++) {
    check_no_aad(PLUNG_ERR_ARG, bad[i], "c");
    check_no_aad(PLUNG_ERR_ARG, "t", bad[i]);
  }
  check_no_aad(PLUNG_ERR_ARG, NULL, "c");
  check_no_aad(PLUNG_ERR_ARG, "t", NULL);
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_crypto_aad("t", "c", NULL));

  memset(longest, 'x', sizeof(longest));
  longest[PLUNG_NAME_MAX + 1U] = '\0';
  check_no_aad(PLUNG_ERR_RANGE, longest, "c");
  check_no_aad(PLUNG_ERR_RANGE, "t", longest);
  longest[PLUNG_NAME_MAX] = '\0';
  PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_aad(longest, longest, &aad));
  PT_CHECK_EQ_INT(PLUNG_AAD_MAX, aad.len);
}

int main(void) {
  PT_RUN(test_header_golden);
  PT_RUN(test_header_refuses);
  PT_RUN(test_aad);
  return pt_report();
}
