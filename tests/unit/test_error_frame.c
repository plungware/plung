/* Error-frame payload: golden bytes, strict decoding, message formatting. */
#include <plung/plung_err.h>
#include <plung/plung_wire.h>

#include "plung_test.h"

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* code | flags | msg_len | "ab" | stmt_id, written out by hand from
 * wire-spec §9 and §9.1. */
static const uint8_t golden[10][11] = {
    {0x00, 0x01, 0x01, 0x00, 0x02, 'a', 'b', 0xFF, 0xFF, 0xFF, 0xFF},
    {0x00, 0x02, 0x01, 0x00, 0x02, 'a', 'b', 0xFF, 0xFF, 0xFF, 0xFF},
    {0x00, 0x03, 0x01, 0x00, 0x02, 'a', 'b', 0xFF, 0xFF, 0xFF, 0xFF},
    {0x00, 0x04, 0x01, 0x00, 0x02, 'a', 'b', 0xFF, 0xFF, 0xFF, 0xFF},
    {0x00, 0x05, 0x02, 0x00, 0x02, 'a', 'b', 0xFF, 0xFF, 0xFF, 0xFF},
    {0x00, 0x06, 0x02, 0x00, 0x02, 'a', 'b', 0x01, 0x02, 0x03, 0x04},
    {0x00, 0x07, 0x00, 0x00, 0x02, 'a', 'b', 0x01, 0x02, 0x03, 0x04},
    {0x00, 0x08, 0x00, 0x00, 0x02, 'a', 'b', 0x01, 0x02, 0x03, 0x04},
    {0x00, 0x09, 0x00, 0x00, 0x02, 'a', 'b', 0x01, 0x02, 0x03, 0x04},
    {0x00, 0x0A, 0x00, 0x00, 0x02, 'a', 'b', 0x01, 0x02, 0x03, 0x04},
};

static plung_error_frame_t sample(uint16_t code) {
  plung_error_frame_t frame;

  frame.code = code;
  frame.flags = plung_err_default_flags((plung_err_code_t)code);
  frame.msg = "ab";
  frame.msg_len = 2U;
  frame.stmt_id = (code <= 5U) ? PLUNG_ERR_STMT_NONE : 0x01020304U;
  return frame;
}

static void test_golden_bytes(void) {
  uint16_t code;

  for (code = 1U; code <= 10U; code++) {
    plung_error_frame_t frame = sample(code);
    plung_error_frame_t back;
    uint8_t out[PLUNG_ERROR_PAYLOAD_MAX];
    size_t written = 0U;

    PT_CHECK_EQ_INT(0, plung_error_frame_encode(&frame, out, sizeof(out), &written));
    PT_CHECK_EQ_INT(sizeof(golden[0]), written);
    PT_CHECK(memcmp(out, golden[code - 1U], sizeof(golden[0])) == 0);
    /* The two flag bits by themselves. */
    PT_CHECK_EQ_INT(code <= 4U, (out[2] & 0x01U) != 0U);
    PT_CHECK_EQ_INT(code == 5U || code == 6U, (out[2] & 0x02U) != 0U);

    PT_CHECK_EQ_INT(0, plung_error_frame_decode(golden[code - 1U], sizeof(golden[0]), &back));
    PT_CHECK_EQ_INT(frame.code, back.code);
    PT_CHECK_EQ_INT(frame.flags, back.flags);
    PT_CHECK_EQ_INT(2, back.msg_len);
    PT_CHECK(memcmp(back.msg, "ab", 2U) == 0);
    PT_CHECK_EQ_INT(frame.stmt_id, back.stmt_id);
  }
}

static void test_encode_rejects(void) {
  char longest[PLUNG_ERROR_MSG_MAX + 1U];
  uint8_t out[PLUNG_ERROR_PAYLOAD_MAX];
  size_t written = 77U;
  plung_error_frame_t frame = sample(1U);

  frame.code = 0U;
  PT_CHECK_EQ_INT(-1, plung_error_frame_encode(&frame, out, sizeof(out), &written));
  frame.code = 13U;
  PT_CHECK_EQ_INT(-1, plung_error_frame_encode(&frame, out, sizeof(out), &written));
  frame = sample(1U);
  frame.flags = 0x04U; /* reserved bit */
  PT_CHECK_EQ_INT(-1, plung_error_frame_encode(&frame, out, sizeof(out), &written));
  frame = sample(1U);
  frame.msg = "\xC3("; /* not UTF-8 */
  PT_CHECK_EQ_INT(-1, plung_error_frame_encode(&frame, out, sizeof(out), &written));
  frame = sample(1U);
  frame.msg = NULL;
  PT_CHECK_EQ_INT(-1, plung_error_frame_encode(&frame, out, sizeof(out), &written));
  frame = sample(1U);
  PT_CHECK_EQ_INT(-1, plung_error_frame_encode(&frame, out, 10U, &written)); /* one short */
  PT_CHECK_EQ_INT(-1, plung_error_frame_encode(NULL, out, sizeof(out), &written));
  PT_CHECK_EQ_INT(-1, plung_error_frame_encode(&frame, NULL, sizeof(out), &written));

  memset(longest, 'x', sizeof(longest));
  frame.msg = longest;
  frame.msg_len = PLUNG_ERROR_MSG_MAX + 1U;
  PT_CHECK_EQ_INT(-1, plung_error_frame_encode(&frame, out, sizeof(out), &written));
  PT_CHECK_EQ_INT(77, written); /* untouched by every failure */
  frame.msg_len = PLUNG_ERROR_MSG_MAX;
  PT_CHECK_EQ_INT(0, plung_error_frame_encode(&frame, out, sizeof(out), &written));
  PT_CHECK_EQ_INT(PLUNG_ERROR_PAYLOAD_MAX, written);
}

static void test_decode_rejects(void) {
  uint8_t bytes[12];
  plung_error_frame_t frame;
  size_t len;

  for (len = 0U; len < sizeof(golden[0]); len++) { /* every truncation */
    PT_CHECK_EQ_INT(-1, plung_error_frame_decode(golden[0], len, &frame));
  }
  memcpy(bytes, golden[0], sizeof(golden[0]));
  bytes[11] = 0U; /* trailing byte */
  PT_CHECK_EQ_INT(-1, plung_error_frame_decode(bytes, sizeof(bytes), &frame));
  bytes[4] = 0xFFU; /* message longer than the payload */
  PT_CHECK_EQ_INT(-1, plung_error_frame_decode(bytes, 11U, &frame));
  bytes[4] = 2U;
  bytes[2] = 0x80U; /* reserved flag */
  PT_CHECK_EQ_INT(-1, plung_error_frame_decode(bytes, 11U, &frame));
  bytes[2] = 1U;
  bytes[1] = 0x0DU; /* unknown code */
  PT_CHECK_EQ_INT(-1, plung_error_frame_decode(bytes, 11U, &frame));
  bytes[1] = 1U;
  bytes[5] = 0xFFU; /* not UTF-8 */
  PT_CHECK_EQ_INT(-1, plung_error_frame_decode(bytes, 11U, &frame));
}

static int format(char *dst, size_t cap, const char *fmt, ...) {
  va_list args;
  int rc;

  va_start(args, fmt);
  rc = plung_error_format(dst, cap, fmt, args);
  va_end(args);
  return rc;
}

static void test_messages_cannot_carry_strings(void) {
  char out[32];
  /* Variables, so the compiler does not reject the bad formats first. */
  static const char *const refused[] = {"%s", "%c", "%p", "%n", "%5u", "%lu", "%", "a\nb", "\x80"};
  size_t i;

  PT_CHECK_EQ_INT(12, format(out, sizeof(out), "%u %d %x 100%%", 7U, -1, 255U));
  PT_CHECK_STR_EQ("7 -1 ff 100%", out);
  for (i = 0U; i < sizeof(refused) / sizeof(refused[0]); i++) {
    memset(out, 'z', sizeof(out));
    PT_CHECK_EQ_INT(-1, format(out, sizeof(out), refused[i], "secret"));
    PT_CHECK_STR_EQ("", out);
  }
  PT_CHECK_EQ_INT(-1, format(out, sizeof(out), NULL));
  PT_CHECK_EQ_INT(-1, format(out, 0U, "x"));
  PT_CHECK_EQ_INT(3, format(out, 4U, "abc"));
  PT_CHECK_EQ_INT(-1, format(out, 3U, "abc")); /* never truncated */
  PT_CHECK_STR_EQ("", out);
}

int main(void) {
  PT_RUN(test_golden_bytes);
  PT_RUN(test_encode_rejects);
  PT_RUN(test_decode_rejects);
  PT_RUN(test_messages_cannot_carry_strings);
  return pt_report();
}
