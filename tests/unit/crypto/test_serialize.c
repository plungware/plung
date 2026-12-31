/* Canonical encoding of the nine value types: golden bytes written from
 * wire-spec section 5, in both directions, and everything that is refused. */
#include <plung/plung_bytes.h>
#include <plung/plung_serialize.h>
#include <plung/plung_status.h>

#include "plung_test.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define BUF_LEN 64U

static double from_bits(uint64_t bits) {
  double value;

  memcpy(&value, &bits, sizeof(value));
  return value;
}

/* The body as the bits the encoding is made of, so that a NaN can be compared
 * and unused parts of the union do not matter. */
static uint64_t body_bits(const plung_value_t *v) {
  uint64_t bits = 0U;

  switch (v->tag) {
  case PLUNG_TAG_INT64:
  case PLUNG_TAG_DATETIME:
    return (uint64_t)v->as.i64;
  case PLUNG_TAG_FLOAT64:
    memcpy(&bits, &v->as.f64, sizeof(bits));
    return bits;
  case PLUNG_TAG_BOOL:
    return v->as.boolean;
  case PLUNG_TAG_DECIMAL:
    return (uint64_t)v->as.decimal.unscaled;
  case PLUNG_TAG_DATE:
    return (uint64_t)(int64_t)v->as.date_days;
  default:
    return 0U;
  }
}

static int same_value(const plung_value_t *a, const plung_value_t *b) {
  if (a->tag != b->tag || body_bits(a) != body_bits(b)) {
    return 0;
  }
  if (a->tag == PLUNG_TAG_DECIMAL) {
    return a->as.decimal.scale == b->as.decimal.scale;
  }
  if (a->tag == PLUNG_TAG_STRING || a->tag == PLUNG_TAG_BYTES) {
    return a->as.blob.len == b->as.blob.len &&
           (a->as.blob.len == 0U || memcmp(a->as.blob.ptr, b->as.blob.ptr, a->as.blob.len) == 0);
  }
  return 1;
}

/* Encode and compare, decode and compare, and refuse every shorter input. */
static void check_golden(const plung_value_t *value, plung_bytes_t golden) {
  uint8_t mem[BUF_LEN];
  uint8_t longer[BUF_LEN];
  plung_buf_t out = plung_buf(mem, sizeof(mem));
  plung_value_t back;
  size_t size = 0U;
  size_t used = 0U;
  size_t len;

  PT_CHECK_EQ_INT(PLUNG_OK, plung_serialized_size(value, &size));
  PT_CHECK_EQ_INT(golden.len, size);
  PT_CHECK_EQ_INT(PLUNG_OK, plung_serialize_value(value, &out));
  PT_CHECK_EQ_INT(golden.len, out.len);
  PT_CHECK(memcmp(mem, golden.ptr, golden.len) == 0);

  PT_CHECK_EQ_INT(PLUNG_OK, plung_deserialize_value(golden, &back, &used));
  PT_CHECK_EQ_INT(golden.len, used);
  PT_CHECK(same_value(value, &back));

  /* What follows the value belongs to the caller. */
  memset(longer, 0xEE, sizeof(longer));
  memcpy(longer, golden.ptr, golden.len);
  PT_CHECK_EQ_INT(PLUNG_OK,
                  plung_deserialize_value(plung_bytes(longer, golden.len + 3U), &back, &used));
  PT_CHECK_EQ_INT(golden.len, used);

  for (len = 0U; len < golden.len; len++) {
    PT_CHECK_EQ_INT(PLUNG_ERR_FORMAT,
                    plung_deserialize_value(plung_bytes(golden.ptr, len), &back, &used));
    PT_CHECK_EQ_INT(0, back.tag);
    memset(mem, 0xEE, sizeof(mem));
    out = plung_buf(mem, len);
    PT_CHECK_EQ_INT(PLUNG_ERR_RANGE, plung_serialize_value(value, &out));
    PT_CHECK_EQ_INT(0, out.len);
    PT_CHECK_EQ_INT(0xEE, mem[0]);
  }
}

#define GOLDEN(value, ...)                                                                         \
  do {                                                                                             \
    static const uint8_t bytes[] = {__VA_ARGS__};                                                  \
    check_golden((value), plung_bytes(bytes, sizeof(bytes)));                                      \
  } while (0)

static void test_integers(void) {
  plung_value_t v = {0};

  v.tag = PLUNG_TAG_NULL;
  GOLDEN(&v, 0x00);

  v.tag = PLUNG_TAG_INT64;
  v.as.i64 = 0;
  GOLDEN(&v, 0x01, 0, 0, 0, 0, 0, 0, 0, 0);
  v.as.i64 = 0x0102030405060708;
  GOLDEN(&v, 0x01, 1, 2, 3, 4, 5, 6, 7, 8);
  v.as.i64 = -1;
  GOLDEN(&v, 0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF);
  v.as.i64 = INT64_MAX;
  GOLDEN(&v, 0x01, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF);
  v.as.i64 = INT64_MIN;
  GOLDEN(&v, 0x01, 0x80, 0, 0, 0, 0, 0, 0, 0);

  v.tag = PLUNG_TAG_BOOL;
  v.as.boolean = 0U;
  GOLDEN(&v, 0x05, 0);
  v.as.boolean = 1U;
  GOLDEN(&v, 0x05, 1);
}

static void test_time(void) {
  plung_value_t v = {0};

  v.tag = PLUNG_TAG_DATETIME;
  v.as.i64 = 0;
  GOLDEN(&v, 0x06, 0, 0, 0, 0, 0, 0, 0, 0);
  v.as.i64 = -1; /* one microsecond before the epoch */
  GOLDEN(&v, 0x06, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF);
  v.as.i64 = INT64_MAX;
  GOLDEN(&v, 0x06, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF);
  v.as.i64 = INT64_MIN;
  GOLDEN(&v, 0x06, 0x80, 0, 0, 0, 0, 0, 0, 0);
  v.as.i64 = 1000000000000000; /* 2001-09-09T01:46:40Z */
  GOLDEN(&v, 0x06, 0x00, 0x03, 0x8D, 0x7E, 0xA4, 0xC6, 0x80, 0x00);

  v.tag = PLUNG_TAG_DATE;
  v.as.date_days = 0;
  GOLDEN(&v, 0x08, 0, 0, 0, 0);
  v.as.date_days = -1;
  GOLDEN(&v, 0x08, 0xFF, 0xFF, 0xFF, 0xFF);
  v.as.date_days = INT32_MAX;
  GOLDEN(&v, 0x08, 0x7F, 0xFF, 0xFF, 0xFF);
  v.as.date_days = INT32_MIN;
  GOLDEN(&v, 0x08, 0x80, 0, 0, 0);
}

static void test_decimal(void) {
  plung_value_t v = {0};

  v.tag = PLUNG_TAG_DECIMAL;
  v.as.decimal.unscaled = 12345;
  v.as.decimal.scale = 0U;
  GOLDEN(&v, 0x07, 0, 0, 0, 0, 0, 0, 0x30, 0x39, 0);
  v.as.decimal.scale = 2U; /* 123.45 */
  GOLDEN(&v, 0x07, 0, 0, 0, 0, 0, 0, 0x30, 0x39, 2);
  v.as.decimal.unscaled = INT64_MAX;
  v.as.decimal.scale = 18U;
  GOLDEN(&v, 0x07, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 18);
  v.as.decimal.unscaled = INT64_MIN;
  GOLDEN(&v, 0x07, 0x80, 0, 0, 0, 0, 0, 0, 0, 18);
}

static void test_float(void) {
  plung_value_t v = {0};

  v.tag = PLUNG_TAG_FLOAT64;
  v.as.f64 = 1.5;
  GOLDEN(&v, 0x02, 0x3F, 0xF8, 0, 0, 0, 0, 0, 0);
  v.as.f64 = 0.0;
  GOLDEN(&v, 0x02, 0, 0, 0, 0, 0, 0, 0, 0);
  v.as.f64 = -0.0;
  GOLDEN(&v, 0x02, 0x80, 0, 0, 0, 0, 0, 0, 0);
  v.as.f64 = from_bits(0x7FF0000000000000ULL); /* infinity */
  GOLDEN(&v, 0x02, 0x7F, 0xF0, 0, 0, 0, 0, 0, 0);
  v.as.f64 = from_bits(0xFFF0000000000000ULL);
  GOLDEN(&v, 0x02, 0xFF, 0xF0, 0, 0, 0, 0, 0, 0);
  v.as.f64 = from_bits(0x7FF8000000000001ULL); /* quiet NaN with a payload */
  GOLDEN(&v, 0x02, 0x7F, 0xF8, 0, 0, 0, 0, 0, 1);
  v.as.f64 = from_bits(0x0000000000000001ULL); /* smallest subnormal */
  GOLDEN(&v, 0x02, 0, 0, 0, 0, 0, 0, 0, 1);
}

static void test_blobs(void) {
  static const uint8_t text[] = {'J', 0xC3, 0xB3, 0x00, 'z'};
  static const uint8_t raw[] = {0xFF, 0x00, 0x80};
  plung_value_t v = {0};

  v.tag = PLUNG_TAG_STRING;
  GOLDEN(&v, 0x03, 0, 0, 0, 0);
  v.as.blob.ptr = text;
  v.as.blob.len = sizeof(text);
  GOLDEN(&v, 0x03, 0, 0, 0, 5, 'J', 0xC3, 0xB3, 0x00, 'z');
  v.tag = PLUNG_TAG_BYTES;
  v.as.blob.len = 0U;
  GOLDEN(&v, 0x04, 0, 0, 0, 0);
  v.as.blob.ptr = raw;
  v.as.blob.len = sizeof(raw);
  GOLDEN(&v, 0x04, 0, 0, 0, 3, 0xFF, 0x00, 0x80);
}

static void check_cannot_encode(const plung_value_t *v) {
  uint8_t mem[BUF_LEN];
  plung_buf_t out = plung_buf(mem, sizeof(mem));
  size_t size = 0U;

  out.len = 9U;
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_serialized_size(v, &size));
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_serialize_value(v, &out));
  PT_CHECK_EQ_INT(0, out.len);
}

static void test_encode_refuses(void) {
  static const uint8_t not_utf8[] = {'a', 0xC3};
  plung_value_t v = {0};
  plung_buf_t none = plung_buf(NULL, 8U);
  size_t size = 0U;
  unsigned int tag;

  for (tag = PLUNG_TAG_COUNT; tag < 256U; tag++) {
    v.tag = (uint8_t)tag;
    check_cannot_encode(&v);
  }
  v.tag = PLUNG_TAG_BOOL;
  v.as.boolean = 2U;
  check_cannot_encode(&v);
  v.tag = PLUNG_TAG_DECIMAL;
  v.as.decimal.unscaled = 1;
  v.as.decimal.scale = 19U;
  check_cannot_encode(&v);
  v.tag = PLUNG_TAG_STRING;
  v.as.blob.ptr = NULL;
  v.as.blob.len = 1U;
  check_cannot_encode(&v);
  v.as.blob.ptr = not_utf8;
  v.as.blob.len = 2U;
  check_cannot_encode(&v);
  v.tag = PLUNG_TAG_BYTES;
  v.as.blob.ptr = NULL;
  check_cannot_encode(&v);
  check_cannot_encode(NULL);

  v.tag = PLUNG_TAG_NULL;
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_serialize_value(&v, NULL));
  PT_CHECK_EQ_INT(PLUNG_ERR_RANGE, plung_serialize_value(&v, &none));
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_serialized_size(&v, NULL));
  PT_CHECK_EQ_INT(PLUNG_OK, plung_serialized_size(&v, &size));
}

static void check_cannot_decode(plung_bytes_t in) {
  plung_value_t v;
  size_t used = 0U;

  memset(&v, 0xEE, sizeof(v));
  PT_CHECK_EQ_INT(PLUNG_ERR_FORMAT, plung_deserialize_value(in, &v, &used));
  PT_CHECK_EQ_INT(0, v.tag);
  PT_CHECK(v.as.blob.ptr == NULL);
}

static void test_decode_refuses(void) {
  static const uint8_t bad_bool[] = {0x05, 2};
  static const uint8_t bad_scale[] = {0x07, 0, 0, 0, 0, 0, 0, 0, 1, 19};
  static const uint8_t bad_text[] = {0x03, 0, 0, 0, 2, 'a', 0xC3};
  static const uint8_t too_long[] = {0x04, 0xFF, 0xFF, 0xFF, 0xFF, 1, 2, 3};
  uint8_t unknown[BUF_LEN] = {0};
  plung_value_t v;
  size_t used = 0U;
  unsigned int tag;

  for (tag = PLUNG_TAG_COUNT; tag < 256U; tag++) {
    unknown[0] = (uint8_t)tag;
    check_cannot_decode(plung_bytes(unknown, sizeof(unknown)));
  }
  check_cannot_decode(plung_bytes(bad_bool, sizeof(bad_bool)));
  check_cannot_decode(plung_bytes(bad_scale, sizeof(bad_scale)));
  check_cannot_decode(plung_bytes(bad_text, sizeof(bad_text)));
  check_cannot_decode(plung_bytes(too_long, sizeof(too_long)));
  check_cannot_decode(plung_bytes(NULL, 0U));

  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_deserialize_value(plung_bytes(NULL, 1U), &v, &used));
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_deserialize_value(plung_bytes(bad_bool, 1U), NULL, &used));
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_deserialize_value(plung_bytes(bad_bool, 1U), &v, NULL));
}

int main(void) {
  PT_RUN(test_integers);
  PT_RUN(test_time);
  PT_RUN(test_decimal);
  PT_RUN(test_float);
  PT_RUN(test_blobs);
  PT_RUN(test_encode_refuses);
  PT_RUN(test_decode_refuses);
  return pt_report();
}
