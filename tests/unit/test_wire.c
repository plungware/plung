/* Byte order, version negotiation, UTF-8 and tagged-value validation. */
#include <plung/plung_serialize.h>
#include <plung/plung_wire.h>

#include "plung_test.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

static void test_big_endian(void) {
  static const uint8_t bytes[8] = {0x81, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0xF8};
  uint8_t out[8];

  PT_CHECK(plung_wire_get_u16(bytes) == 0x8102U);
  PT_CHECK(plung_wire_get_u32(bytes) == 0x81020304U);
  PT_CHECK(plung_wire_get_u64(bytes) == 0x81020304050607F8ULL);
  plung_wire_put_u16(out, 0x8102U);
  PT_CHECK(memcmp(out, bytes, 2U) == 0);
  plung_wire_put_u32(out, 0x81020304U);
  PT_CHECK(memcmp(out, bytes, 4U) == 0);
  plung_wire_put_u64(out, 0x81020304050607F8ULL);
  PT_CHECK(memcmp(out, bytes, 8U) == 0);
}

typedef struct negotiation {
  uint16_t client_min;
  uint16_t client_max;
  uint16_t daemon_min;
  uint16_t daemon_max;
  uint16_t chosen; /* 0 = no common version */
} negotiation_t;

static void test_version_matrix(void) {
  static const negotiation_t matrix[] = {
      {0x0100U, 0x0102U, 0x0100U, 0x0105U, 0x0102U}, /* roadmap exit criterion 4 */
      {0x0200U, 0x0201U, 0x0100U, 0x0105U, 0U},      /* roadmap exit criterion 4 */
      {0x0100U, 0x0105U, 0x0100U, 0x0102U, 0x0102U}, /* daemon is the older side */
      {0x0100U, 0x0100U, 0x0100U, 0x0100U, 0x0100U}, {0x0103U, 0x0105U, 0x0100U, 0x0103U, 0x0103U},
      {0x0104U, 0x0105U, 0x0100U, 0x0103U, 0U},      {0x0100U, 0x0101U, 0x0102U, 0x0103U, 0U},
      {0x0100U, 0x0300U, 0x0102U, 0x0104U, 0x0104U}, {0x0000U, 0xFFFFU, 0x0100U, 0x0100U, 0x0100U},
      {0x0102U, 0x0101U, 0x0100U, 0x0105U, 0U}, /* inverted client range */
      {0x0100U, 0x0105U, 0x0105U, 0x0100U, 0U}, /* inverted daemon range */
  };
  size_t i;

  for (i = 0U; i < sizeof(matrix) / sizeof(matrix[0]); i++) {
    const negotiation_t *row = &matrix[i];
    uint16_t chosen = 0U;
    int rc = plung_version_negotiate(row->client_min, row->client_max, row->daemon_min,
                                     row->daemon_max, &chosen);
    PT_CHECK_EQ_INT((row->chosen == 0U) ? -1 : 0, rc);
    PT_CHECK_EQ_INT(row->chosen, chosen);
  }
  PT_CHECK_EQ_INT(-1, plung_version_negotiate(0x0100U, 0x0100U, 0x0100U, 0x0100U, NULL));
  PT_CHECK_EQ_INT(0x0102, PLUNG_VER(1, 2));
  PT_CHECK_EQ_INT(1, PLUNG_VER_MAJOR(0x0102U));
  PT_CHECK_EQ_INT(2, PLUNG_VER_MINOR(0x0102U));
}

static int utf8(const char *text) { return plung_utf8_valid((const uint8_t *)text, strlen(text)); }

static void test_utf8(void) {
  static const char *const valid[] = {
      "",
      "plain",
      "\xC2\x80",         /* U+0080 */
      "\xDF\xBF",         /* U+07FF */
      "\xE0\xA0\x80",     /* U+0800 */
      "\xED\x9F\xBF",     /* U+D7FF, just below the surrogates */
      "\xEE\x80\x80",     /* U+E000, just above them */
      "\xF0\x90\x80\x80", /* U+10000 */
      "\xF4\x8F\xBF\xBF", /* U+10FFFF */
  };
  static const char *const invalid[] = {
      "\x80",             /* lone continuation */
      "\xC0\x80",         /* overlong NUL */
      "\xC1\xBF",         /* overlong */
      "\xE0\x9F\xBF",     /* overlong */
      "\xF0\x8F\xBF\xBF", /* overlong */
      "\xED\xA0\x80",     /* U+D800 */
      "\xED\xBF\xBF",     /* U+DFFF */
      "\xF4\x90\x80\x80", /* above U+10FFFF */
      "\xF5\x80\x80\x80",
      "\xFF",
      "\xC2",               /* truncated */
      "\xE1\x80",           /* truncated */
      "\xF1\x80\x80",       /* truncated */
      "\xC2x",              /* bad continuation */
      "\xE1\x80x",          /* bad third byte */
      "\xF1\x80\x80x",      /* bad fourth byte */
      "ok\xE1\x80\x80\xBF", /* error after valid text */
  };
  size_t i;

  for (i = 0U; i < sizeof(valid) / sizeof(valid[0]); i++) {
    PT_CHECK_EQ_INT(1, utf8(valid[i]));
  }
  for (i = 0U; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
    PT_CHECK_EQ_INT(0, utf8(invalid[i]));
  }
  PT_CHECK_EQ_INT(1, plung_utf8_valid(NULL, 0U));
  PT_CHECK_EQ_INT(0, plung_utf8_valid(NULL, 1U));
}

static void test_value_decode(void) {
  static const uint8_t text[] = {0x03, 0, 0, 0, 2, 0xC3, 0xA9, 0x99};
  static const uint8_t bad_text[] = {0x03, 0, 0, 0, 1, 0xFF};
  static const uint8_t raw[] = {0x04, 0, 0, 0, 1, 0xFF};
  static const uint8_t huge[] = {0x03, 0xFF, 0xFF, 0xFF, 0xFF, 'a'};
  plung_value_t value;
  size_t used = 99U;
  size_t len;

  for (len = 0U; len < 7U; len++) { /* every truncation */
    PT_CHECK_EQ_INT(-1, plung_wire_value_decode(text, len, &value, &used));
  }
  PT_CHECK_EQ_INT(-1, plung_wire_value_decode(bad_text, sizeof(bad_text), &value, &used));
  PT_CHECK_EQ_INT(-1, plung_wire_value_decode(huge, sizeof(huge), &value, &used));
  PT_CHECK_EQ_INT(-1, plung_wire_value_decode(NULL, 1U, &value, &used));
  PT_CHECK_EQ_INT(99, used);
  PT_CHECK_EQ_INT(0, plung_wire_value_decode(text, sizeof(text), &value, &used));
  PT_CHECK_EQ_INT(7, used); /* the trailing byte belongs to the next value */
  PT_CHECK_EQ_INT(PLUNG_TAG_STRING, value.tag);
  PT_CHECK_EQ_INT(2, value.as.blob.len);
  PT_CHECK(value.as.blob.ptr == text + 5);
  /* Bytes are opaque: the same content is fine under that tag. */
  PT_CHECK_EQ_INT(0, plung_wire_value_decode(raw, sizeof(raw), &value, &used));
}

int main(void) {
  PT_RUN(test_big_endian);
  PT_RUN(test_version_matrix);
  PT_RUN(test_utf8);
  PT_RUN(test_value_decode);
  return pt_report();
}
