/* Frame encoder and incremental reader (wire-spec §2). */
#include <plung/plung_alloc.h>
#include <plung/plung_wire.h>

#include "plung_test.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* HELLO [1.0, 1.0], an empty CLOSE, and an EXEC with three payload bytes. */
static const uint8_t stream[] = {0, 0, 0, 6, 1, 0x01, 1, 0, 1, 0, /**/
                                 0, 0, 0, 2, 1, 0x09,             /**/
                                 0, 0, 0, 5, 1, 0x06, 9, 8, 7};

/* Pull frames out of the reader and compare them with the stream above.
 * *next is the index of the frame expected next. */
static void drain(plung_frame_reader_t *reader, int *next) {
  plung_frame_view_t frame;
  plung_frame_err_t err;

  while (plung_frame_reader_next(reader, &frame, &err) == 1) {
    PT_CHECK_EQ_INT(PLUNG_FRAME_VERSION, frame.version);
    if (*next == 0) {
      PT_CHECK_EQ_INT(PLUNG_MSG_HELLO, frame.type);
      PT_CHECK_EQ_INT(4, frame.payload_len);
      PT_CHECK(memcmp(frame.payload, stream + 6, 4U) == 0);
    } else if (*next == 1) {
      PT_CHECK_EQ_INT(PLUNG_MSG_CLOSE, frame.type);
      PT_CHECK_EQ_INT(0, frame.payload_len);
    } else {
      PT_CHECK_EQ_INT(2, *next);
      PT_CHECK_EQ_INT(PLUNG_MSG_EXEC, frame.type);
      PT_CHECK_EQ_INT(3, frame.payload_len);
      PT_CHECK(memcmp(frame.payload, stream + 22, 3U) == 0);
    }
    (*next)++;
  }
  PT_CHECK_EQ_INT(PLUNG_FRAME_ERR_NONE, err);
}

/* Feed the stream in pieces cut at `first` and `second`. */
static void check_cuts(size_t first, size_t second) {
  plung_frame_reader_t reader;
  int next = 0;

  plung_frame_reader_init(&reader);
  PT_CHECK_EQ_INT(0, plung_frame_reader_feed(&reader, stream, first));
  drain(&reader, &next);
  PT_CHECK_EQ_INT(0, plung_frame_reader_feed(&reader, stream + first, second - first));
  drain(&reader, &next);
  PT_CHECK_EQ_INT(0, plung_frame_reader_feed(&reader, stream + second, sizeof(stream) - second));
  drain(&reader, &next);
  PT_CHECK_EQ_INT(3, next);
  PT_CHECK(reader.off == reader.end);
  plung_frame_reader_free(&reader);
}

static void test_every_split(void) {
  size_t first;
  size_t second;

  for (first = 0U; first <= sizeof(stream); first++) {
    for (second = first; second <= sizeof(stream); second++) {
      check_cuts(first, second);
    }
  }
}

static void test_byte_by_byte(void) {
  plung_frame_reader_t reader;
  int next = 0;
  size_t i;

  plung_frame_reader_init(&reader);
  for (i = 0U; i < sizeof(stream); i++) {
    PT_CHECK_EQ_INT(0, plung_frame_reader_feed(&reader, stream + i, 1U));
    drain(&reader, &next);
  }
  PT_CHECK_EQ_INT(3, next);
  plung_frame_reader_free(&reader);
}

/* Feed only a header and expect a verdict from it. */
static void check_head(size_t len, const uint8_t head[6], plung_frame_err_t want) {
  plung_frame_reader_t reader;
  plung_frame_view_t frame;
  plung_frame_head_t out;
  plung_frame_err_t err = PLUNG_FRAME_ERR_NONE;
  int again;

  plung_frame_reader_init(&reader);
  PT_CHECK_EQ_INT(0, plung_frame_reader_feed(&reader, head, len));
  PT_CHECK_EQ_INT(-1, plung_frame_reader_peek(&reader, &out, &err));
  PT_CHECK_EQ_INT(want, err);
  for (again = 0; again < 2; again++) { /* the error sticks */
    err = PLUNG_FRAME_ERR_NONE;
    PT_CHECK_EQ_INT(-1, plung_frame_reader_next(&reader, &frame, &err));
    PT_CHECK_EQ_INT(want, err);
  }
  PT_CHECK(reader.cap <= 4096U); /* the declared length allocated nothing */
  plung_frame_reader_free(&reader);
}

static void test_rejections(void) {
  static const uint8_t cap_plus_one[6] = {0x00, 0x10, 0x00, 0x01, 1, 0x06};
  static const uint8_t biggest[6] = {0xFF, 0xFF, 0xFF, 0xFF, 1, 0x06};
  static const uint8_t zero[6] = {0, 0, 0, 0, 1, 0x06};
  static const uint8_t one[6] = {0, 0, 0, 1, 1, 0x06};
  uint8_t head[6] = {0, 0, 0, 2, 1, 0x06};
  unsigned int value;

  check_head(4U, cap_plus_one, PLUNG_FRAME_ERR_TOO_LARGE); /* the prefix is enough */
  check_head(6U, cap_plus_one, PLUNG_FRAME_ERR_TOO_LARGE);
  check_head(6U, biggest, PLUNG_FRAME_ERR_TOO_LARGE);
  check_head(6U, zero, PLUNG_FRAME_ERR_MALFORMED);
  check_head(6U, one, PLUNG_FRAME_ERR_MALFORMED);
  for (value = 0U; value <= 0xFFU; value++) {
    head[4] = (uint8_t)value;
    head[5] = 0x06U;
    if (value != PLUNG_FRAME_VERSION) {
      check_head(6U, head, PLUNG_FRAME_ERR_BAD_VERSION);
    }
    head[4] = PLUNG_FRAME_VERSION;
    head[5] = (uint8_t)value;
    if (value < 0x01U || value > 0x0AU) {
      check_head(6U, head, PLUNG_FRAME_ERR_BAD_TYPE);
    }
  }
}

/* A frame of exactly the 1 MiB cap goes through, one byte more cannot even be
 * encoded (and test_rejections shows the reader refusing it). */
static void test_largest_frame(void) {
  size_t cap = (size_t)PLUNG_FRAME_MAX_WIRE + 16U;
  uint8_t *payload = (uint8_t *)plung_calloc(1U, cap);
  uint8_t *wire = (uint8_t *)plung_calloc(1U, cap);
  plung_frame_reader_t reader;
  plung_frame_view_t frame = {0};
  plung_frame_err_t err = PLUNG_FRAME_ERR_NONE;
  size_t written = 0U;
  size_t at;
  int got = 0;

  PT_CHECK(payload != NULL && wire != NULL);
  if (payload != NULL && wire != NULL) {
    for (at = 0U; at < cap; at++) {
      payload[at] = (uint8_t)(at * 31U);
    }
    PT_CHECK_EQ_INT(-1, plung_frame_encode((uint8_t)PLUNG_MSG_EXEC, payload,
                                           (size_t)PLUNG_MAX_PAYLOAD + 1U, wire, cap, &written));
    PT_CHECK_EQ_INT(0, written);
    PT_CHECK_EQ_INT(0, plung_frame_encode((uint8_t)PLUNG_MSG_EXEC, payload,
                                          (size_t)PLUNG_MAX_PAYLOAD, wire, cap, &written));
    PT_CHECK_EQ_INT(PLUNG_FRAME_MAX_WIRE, written);
    PT_CHECK(memcmp(wire, "\x00\x10\x00\x00\x01\x06", 6U) == 0);

    plung_frame_reader_init(&reader);
    for (at = 0U; at < written; at += (size_t)PLUNG_READER_CHUNK) {
      size_t len = written - at;
      if (len > (size_t)PLUNG_READER_CHUNK) {
        len = (size_t)PLUNG_READER_CHUNK;
      }
      PT_CHECK_EQ_INT(0, got);
      PT_CHECK_EQ_INT(0, plung_frame_reader_feed(&reader, wire + at, len));
      PT_CHECK(reader.cap <= (size_t)PLUNG_READER_HARD_CAP);
      got = plung_frame_reader_next(&reader, &frame, &err);
    }
    PT_CHECK_EQ_INT(1, got);
    if (got == 1) {
      PT_CHECK_EQ_INT(PLUNG_MAX_PAYLOAD, frame.payload_len);
      PT_CHECK(memcmp(frame.payload, payload, frame.payload_len) == 0);
    }
    plung_frame_reader_free(&reader);
  }
  plung_free(payload);
  plung_free(wire);
}

static void test_encode_arguments(void) {
  static const uint8_t want[] = {0, 0, 0, 4, 1, 0x07, 'h', 'i'};
  uint8_t out[8] = {0};
  size_t written = 55U;

  PT_CHECK_EQ_INT(-1, plung_frame_encode(7U, (const uint8_t *)"hi", 2U, out, 7U, &written));
  PT_CHECK_EQ_INT(-1, plung_frame_encode(7U, NULL, 2U, out, sizeof(out), &written));
  PT_CHECK_EQ_INT(-1, plung_frame_encode(7U, NULL, 0U, NULL, 8U, &written));
  PT_CHECK_EQ_INT(-1, plung_frame_encode(7U, out, SIZE_MAX, out, sizeof(out), &written));
  PT_CHECK_EQ_INT(55, written);
  PT_CHECK_EQ_INT(0, plung_frame_encode(7U, (const uint8_t *)"hi", 2U, out, sizeof(out), &written));
  PT_CHECK_EQ_INT(sizeof(want), written);
  PT_CHECK(memcmp(out, want, sizeof(want)) == 0);
}

/* The bound holds even for a caller that never takes frames out, and the
 * failed feed changes nothing. */
static void test_reader_is_bounded(void) {
  uint8_t *chunk = (uint8_t *)plung_calloc(1U, (size_t)PLUNG_READER_CHUNK);
  plung_frame_reader_t reader;
  size_t total = 0U;

  PT_CHECK(chunk != NULL);
  if (chunk == NULL) {
    return;
  }
  plung_frame_reader_init(&reader);
  while (plung_frame_reader_feed(&reader, chunk, (size_t)PLUNG_READER_CHUNK) == 0) {
    total += (size_t)PLUNG_READER_CHUNK;
    PT_CHECK(total <= (size_t)PLUNG_READER_HARD_CAP);
    if (total > (size_t)PLUNG_READER_HARD_CAP) {
      break;
    }
  }
  PT_CHECK_EQ_INT(total, reader.end - reader.off);
  PT_CHECK(reader.cap <= (size_t)PLUNG_READER_HARD_CAP);
  PT_CHECK_EQ_INT(-1, plung_frame_reader_feed(&reader, NULL, 1U));
  PT_CHECK_EQ_INT(-1, plung_frame_reader_feed(&reader, chunk, SIZE_MAX));
  plung_frame_reader_free(&reader);
  plung_frame_reader_free(&reader); /* harmless twice */
  plung_free(chunk);
}

/* Regression: growing the buffer after a frame had been consumed copied from
 * the wrong offset and read past the end. */
static void test_grow_after_consume(void) {
  static uint8_t big[9000];
  plung_frame_reader_t reader;
  plung_frame_view_t frame;
  plung_frame_err_t err = PLUNG_FRAME_ERR_NONE;
  uint8_t wire[9006];
  size_t written = 0U;

  memset(big, 0x5A, sizeof(big));
  PT_CHECK_EQ_INT(0, plung_frame_encode(6U, big, sizeof(big), wire, sizeof(wire), &written));
  plung_frame_reader_init(&reader);
  PT_CHECK_EQ_INT(0, plung_frame_reader_feed(&reader, stream, sizeof(stream)));
  PT_CHECK_EQ_INT(0, plung_frame_reader_feed(&reader, wire, 4000U));
  PT_CHECK_EQ_INT(1, plung_frame_reader_next(&reader, &frame, &err));
  PT_CHECK_EQ_INT(1, plung_frame_reader_next(&reader, &frame, &err));
  PT_CHECK_EQ_INT(1, plung_frame_reader_next(&reader, &frame, &err));
  PT_CHECK_EQ_INT(0, plung_frame_reader_next(&reader, &frame, &err));
  PT_CHECK_EQ_INT(0, plung_frame_reader_feed(&reader, wire + 4000U, written - 4000U));
  PT_CHECK_EQ_INT(1, plung_frame_reader_next(&reader, &frame, &err));
  PT_CHECK_EQ_INT(sizeof(big), frame.payload_len);
  PT_CHECK(memcmp(frame.payload, big, sizeof(big)) == 0);
  plung_frame_reader_free(&reader);
}

static void test_trim_erases_consumed_bytes(void) {
  plung_frame_reader_t reader;
  plung_frame_view_t frame;
  plung_frame_err_t err = PLUNG_FRAME_ERR_NONE;
  size_t i;
  int clean = 1;

  plung_frame_reader_init(&reader);
  plung_frame_reader_trim(&reader);                                  /* nothing allocated yet */
  PT_CHECK_EQ_INT(0, plung_frame_reader_feed(&reader, stream, 12U)); /* HELLO + 2 bytes */
  PT_CHECK_EQ_INT(1, plung_frame_reader_next(&reader, &frame, &err));
  plung_frame_reader_trim(&reader);
  PT_CHECK_EQ_INT(0, reader.off);
  PT_CHECK_EQ_INT(2, reader.end);
  for (i = reader.end; i < 12U; i++) {
    clean = clean && reader.buf[i] == 0U;
  }
  PT_CHECK(clean);
  PT_CHECK_EQ_INT(0, plung_frame_reader_feed(&reader, stream + 12, 4U));
  PT_CHECK_EQ_INT(1, plung_frame_reader_next(&reader, &frame, &err));
  PT_CHECK_EQ_INT(PLUNG_MSG_CLOSE, frame.type);
  plung_frame_reader_trim(&reader); /* empty: releases the buffer */
  PT_CHECK(reader.buf == NULL && reader.cap == 0U);
}

int main(void) {
  PT_RUN(test_every_split);
  PT_RUN(test_byte_by_byte);
  PT_RUN(test_rejections);
  PT_RUN(test_largest_frame);
  PT_RUN(test_encode_arguments);
  PT_RUN(test_reader_is_bounded);
  PT_RUN(test_grow_after_consume);
  PT_RUN(test_trim_erases_consumed_bytes);
  return pt_report();
}
