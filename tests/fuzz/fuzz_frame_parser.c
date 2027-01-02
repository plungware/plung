/*
 * Fuzz target for the frame parser and the connection state machine on top
 * of it (roadmap phase 1, release gate 4 and 6).
 *
 * Input: byte 0 chooses how the stream is cut into reads, the rest is what a
 * client sends. Checked besides memory safety:
 *   - the frames found do not depend on how the stream is cut;
 *   - no payload exceeds the cap and the buffer stays inside its bound;
 *   - everything the daemon answers is a well-formed frame, and each error
 *     message is one of the fixed texts below, so input bytes cannot be in it.
 * The same bytes are also read as the payloads of CONTROL and CONTROL_ANSWER.
 * There is one way to encode an answer, so what was read gives the same bytes.
 *
 * Built with libFuzzer by the `fuzz` preset. Every other build links
 * fuzz_replay_main.c instead and replays the committed corpus.
 */
#include <plung/plung_auth.h>
#include <plung/plung_bytes.h>
#include <plung/plung_conn.h>
#include <plung/plung_control.h>
#include <plung/plung_status.h>
#include <plung/plung_wire.h>

#include "fuzz_target.h"

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* 32 x 'T': also in the dictionary, so the fuzzer can log in. */
#define TOKEN_BYTE 0x54

/* Every message plung_conn.c can send. A new one has to be added here, which
 * is the moment to check that it is safe for operators to see. */
static const char *const known_messages[] = {
    "frame exceeds the 1 MiB limit",
    "unsupported frame version",
    "expected HELLO",
    "expected AUTH",
    "authentication failed",
    "protocol violation",
    "no common protocol version",
    "too many failed authentication attempts",
    "statement execution unavailable",
};

#define REQUIRE(cond)                                                                              \
  do {                                                                                             \
    if (!(cond)) {                                                                                 \
      abort();                                                                                     \
    }                                                                                              \
  } while (0)

typedef struct stream {
  const uint8_t *data;
  size_t size;
} stream_t;

/* Sizes of successive reads, 1 byte up to one reader chunk. */
typedef struct cutter {
  uint32_t state;
} cutter_t;

static size_t next_cut(cutter_t *cutter, size_t left) {
  size_t len;

  if (cutter->state == 0U) { /* as large as possible */
    len = (size_t)PLUNG_READER_CHUNK;
  } else {
    cutter->state = cutter->state * 1103515245U + 12345U;
    len = 1U + (cutter->state >> 16) % 61U;
  }
  return (len < left) ? len : left;
}

static uint64_t mix(uint64_t hash, const uint8_t *data, size_t len) {
  size_t i;
  for (i = 0U; i < len; i++) {
    hash = (hash ^ data[i]) * 1099511628211ULL;
  }
  return hash;
}

/* Hash of all frames in the stream, and of the error that ended it. */
static uint64_t parse(const stream_t *in, uint32_t seed) {
  plung_frame_reader_t reader;
  plung_frame_view_t frame;
  plung_frame_err_t err = PLUNG_FRAME_ERR_NONE;
  cutter_t cutter = {seed};
  uint64_t hash = 14695981039346656037ULL;
  size_t at = 0U;
  int rc = 0;

  plung_frame_reader_init(&reader);
  while (at < in->size && rc >= 0) {
    size_t len = next_cut(&cutter, in->size - at);

    REQUIRE(plung_frame_reader_feed(&reader, in->data + at, len) == 0);
    at += len;
    REQUIRE(reader.cap <= (size_t)PLUNG_READER_HARD_CAP);
    while ((rc = plung_frame_reader_next(&reader, &frame, &err)) == 1) {
      uint8_t head[PLUNG_FRAME_OVERHEAD];

      REQUIRE(frame.payload_len <= (size_t)PLUNG_MAX_PAYLOAD);
      plung_frame_put_head(frame.type, head, frame.payload_len);
      hash = mix(hash, head, sizeof(head));
      hash = mix(hash, frame.payload, frame.payload_len);
    }
    plung_frame_reader_trim(&reader);
  }
  plung_frame_reader_free(&reader);
  return hash + (uint64_t)err;
}

static void check_error_frame(const plung_frame_view_t *frame) {
  plung_error_frame_t error;
  size_t i;

  REQUIRE(plung_error_frame_decode(frame->payload, frame->payload_len, &error) == 0);
  for (i = 0U; i < sizeof(known_messages) / sizeof(known_messages[0]); i++) {
    if (strlen(known_messages[i]) == error.msg_len &&
        memcmp(known_messages[i], error.msg, error.msg_len) == 0) {
      return;
    }
  }
  abort(); /* a message that is not a fixed text */
}

static void check_output(plung_conn_t *conn, plung_frame_reader_t *replies) {
  plung_frame_view_t frame;
  plung_frame_err_t err = PLUNG_FRAME_ERR_NONE;
  const uint8_t *span = NULL;
  size_t len;
  int rc;

  while ((len = plung_conn_output(conn, &span)) > 0U) {
    if (len > (size_t)PLUNG_READER_CHUNK) {
      len = (size_t)PLUNG_READER_CHUNK;
    }
    REQUIRE(plung_frame_reader_feed(replies, span, len) == 0);
    plung_conn_output_sent(conn, len);
    while ((rc = plung_frame_reader_next(replies, &frame, &err)) == 1) {
      if (frame.type == (uint8_t)PLUNG_MSG_ERR) {
        check_error_frame(&frame);
      }
    }
    REQUIRE(rc == 0);
  }
  REQUIRE(replies->off == replies->end); /* no half frame */
}

static void converse(const stream_t *in, cutter_t cutter, int logged_in) {
  static const uint8_t hello[] = {0, 0, 0, 6, 1, 1, 1, 0, 1, 1};
  static const plung_rate_limits_t limits = {.max_failures = 2, .backoff_ms = 1000};
  plung_auth_t auth;
  plung_rate_limiter_t limiter;
  plung_conn_shared_t shared;
  plung_frame_reader_t replies;
  plung_conn_t *conn;
  size_t at = 0U;

  memset(auth.token, TOKEN_BYTE, sizeof(auth.token));
  plung_rate_limiter_init(&limiter, &limits);
  memset(&shared, 0, sizeof(shared));
  shared.auth = &auth;
  shared.limiter = &limiter;
  shared.proto_min = PLUNG_PROTO_MIN;
  shared.proto_max = PLUNG_PROTO_MAX;
  conn = plung_conn_create(&shared, 1U);
  if (conn == NULL) {
    return; /* out of memory */
  }
  plung_frame_reader_init(&replies);
  if (logged_in) {
    uint8_t login[PLUNG_FRAME_OVERHEAD + PLUNG_TOKEN_BYTES];

    plung_frame_put_head((uint8_t)PLUNG_MSG_AUTH, login, PLUNG_TOKEN_BYTES);
    memcpy(login + PLUNG_FRAME_OVERHEAD, auth.token, PLUNG_TOKEN_BYTES);
    REQUIRE(plung_conn_feed(conn, hello, sizeof(hello)) == 0);
    REQUIRE(plung_conn_feed(conn, login, sizeof(login)) == 0);
    REQUIRE(plung_conn_process(conn, 0U) == 2U);
    REQUIRE(plung_conn_state(conn) == PLUNG_CONN_READY);
    check_output(conn, &replies);
  }
  while (at < in->size && plung_conn_wants_input(conn)) {
    size_t len = next_cut(&cutter, in->size - at);

    REQUIRE(plung_conn_feed(conn, in->data + at, len) == 0);
    (void)plung_conn_process(conn, at);
    check_output(conn, &replies);
    at += len;
  }
  plung_frame_reader_free(&replies);
  plung_conn_destroy(conn);
}

static void read_request(plung_bytes_t payload) {
  plung_control_request_t request;
  plung_bytes_t proof;

  if (plung_control_request_decode(payload, &request, &proof) == PLUNG_OK) {
    REQUIRE(payload.len <= PLUNG_CONTROL_REQUEST_MAX);
    REQUIRE(memchr(request.column, '\0', sizeof(request.column)) != NULL);
    REQUIRE(proof.len ==
            ((request.op == (uint8_t)PLUNG_CONTROL_STATUS) ? 0U : PLUNG_CONTROL_PROOF_LEN));
  }
}

static void read_answer(plung_bytes_t payload) {
  plung_control_answer_t answer;
  plung_control_column_t *columns;
  plung_control_failed_t *failed;
  plung_buf_t out;
  size_t i;

  if (plung_control_answer_decode(payload, &answer) != PLUNG_OK) {
    return;
  }
  out.cap = PLUNG_CONTROL_ANSWER_MAX(answer.column_count, answer.failed_count);
  out.len = 0U;
  out.ptr = (uint8_t *)malloc(out.cap);
  columns = (plung_control_column_t *)calloc(answer.column_count + 1U, sizeof(*columns));
  failed = (plung_control_failed_t *)calloc(answer.failed_count + 1U, sizeof(*failed));
  if (out.ptr != NULL && columns != NULL && failed != NULL) {
    for (i = 0U; i < answer.column_count; i++) {
      REQUIRE(plung_control_next_column(&answer.columns, &columns[i]));
    }
    for (i = 0U; i < answer.failed_count; i++) {
      REQUIRE(plung_control_next_failed(&answer.failed, &failed[i]));
      REQUIRE(failed[i].column < answer.column_count);
    }
    REQUIRE(answer.columns.len == 0U && answer.failed.len == 0U);
    REQUIRE(plung_control_answer_encode(&answer, columns, failed, &out) == PLUNG_OK);
    REQUIRE(out.len == payload.len && memcmp(out.ptr, payload.ptr, out.len) == 0);
  }
  free(out.ptr);
  free(columns);
  free(failed);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  stream_t in;
  cutter_t cutter;

  if (size == 0U) {
    return 0;
  }
  cutter.state = data[0];
  in.data = data + 1;
  in.size = size - 1U;
  REQUIRE(parse(&in, cutter.state) == parse(&in, 0U));
  converse(&in, cutter, 0);
  converse(&in, cutter, 1);
  read_request(plung_bytes(in.data, in.size));
  read_answer(plung_bytes(in.data, in.size));
  return 0;
}
