/* Connection state machine, driven without a socket (wire-spec §1.1, §3,
 * §9, §11). Expected output is compared byte for byte. */
#include <plung/plung_alloc.h>
#include <plung/plung_auth.h>
#include <plung/plung_conn.h>
#include <plung/plung_err.h>
#include <plung/plung_event.h>
#include <plung/plung_wire.h>

#include "plung_test.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define CONN_ID 0x0A0B0C0DU
#define OUT_CAP 65536U

static plung_auth_t auth;
static plung_rate_table_t counters;
static plung_conn_shared_t shared;

/* Everything the daemon wrote so far. */
static uint8_t out[OUT_CAP];
static size_t out_len;

static int echo(void *user, plung_conn_t *conn, const plung_frame_view_t *frame) {
  int *calls = (int *)user;
  (*calls)++;
  return plung_conn_send_frame(conn, frame->type, frame->payload, frame->payload_len);
}

static int echo_calls;

/* Number of each reported event. */
static int events[PLUNG_EVENT_ROTATE_REENCRYPT + 1];

static void on_event(void *user, const plung_event_t *event) {
  ((int *)user)[event->kind]++;
  PT_CHECK_EQ_INT(CONN_ID, event->conn_id);
  PT_CHECK_EQ_INT(PLUNG_ERR_STMT_NONE, event->stmt_id);
}

static void check_events(int ok, int failed, int limited) {
  PT_CHECK_EQ_INT(ok, events[PLUNG_EVENT_AUTH_OK]);
  PT_CHECK_EQ_INT(failed, events[PLUNG_EVENT_AUTH_FAIL]);
  PT_CHECK_EQ_INT(limited, events[PLUNG_EVENT_RATE_LIMITED]);
}

static plung_conn_t *start(void) {
  const plung_rate_limits_t limits = {.max_failures = 3, .backoff_ms = 100};
  size_t i;

  for (i = 0U; i < PLUNG_TOKEN_BYTES; i++) {
    auth.token[i] = (uint8_t)(0xA0U + i);
  }
  plung_rate_table_init(&counters, &limits);
  memset(&shared, 0, sizeof(shared));
  shared.auth = &auth;
  shared.limits = &counters;
  shared.proto_min = PLUNG_VER(1, 0);
  shared.proto_max = PLUNG_VER(1, 5);
  shared.ready_handler = echo;
  shared.ready_user = &echo_calls;
  shared.event = on_event;
  shared.event_user = events;
  memset(events, 0, sizeof(events));
  echo_calls = 0;
  out_len = 0U;
  return plung_conn_create(&shared, CONN_ID);
}

static void collect(plung_conn_t *conn) {
  const uint8_t *span = NULL;
  size_t len;

  while ((len = plung_conn_output(conn, &span)) > 0U) {
    PT_CHECK(len <= OUT_CAP - out_len);
    if (len > OUT_CAP - out_len) {
      return;
    }
    memcpy(out + out_len, span, len);
    out_len += len;
    plung_conn_output_sent(conn, len);
  }
}

static void feed_at(plung_conn_t *conn, uint64_t now_ms, const uint8_t *data, size_t len) {
  PT_CHECK_EQ_INT(0, plung_conn_feed(conn, data, len));
  (void)plung_conn_process(conn, now_ms);
  collect(conn);
}

static void feed_frame(plung_conn_t *conn, uint8_t type, const void *payload, size_t len) {
  uint8_t wire[128];
  size_t written = 0U;

  PT_CHECK_EQ_INT(
      0, plung_frame_encode(type, (const uint8_t *)payload, len, wire, sizeof(wire), &written));
  feed_at(conn, 0U, wire, written);
}

static void hello(plung_conn_t *conn, uint16_t min, uint16_t max) {
  uint8_t payload[4];

  plung_wire_put_u16(payload, min);
  plung_wire_put_u16(payload + 2, max);
  feed_frame(conn, (uint8_t)PLUNG_MSG_HELLO, payload, sizeof(payload));
}

static plung_conn_t *start_ready_with(uint16_t version) {
  plung_conn_t *conn = start();

  hello(conn, PLUNG_VER(1, 0), version);
  feed_frame(conn, (uint8_t)PLUNG_MSG_AUTH, auth.token, PLUNG_TOKEN_BYTES);
  PT_CHECK_EQ_INT(PLUNG_CONN_READY, plung_conn_state(conn));
  out_len = 0U;
  return conn;
}

static plung_conn_t *start_ready(void) { return start_ready_with(PLUNG_VER(1, 2)); }

/* The whole output is exactly one ERR frame with this content. */
static void check_error(plung_err_code_t code, uint8_t flags, uint32_t stmt_id) {
  plung_error_frame_t error;

  PT_CHECK(out_len > PLUNG_FRAME_OVERHEAD);
  PT_CHECK_EQ_INT(out_len - 4U, plung_wire_get_u32(out));
  PT_CHECK_EQ_INT(1, out[4]);
  PT_CHECK_EQ_INT(PLUNG_MSG_ERR, out[5]);
  PT_CHECK_EQ_INT(0, plung_error_frame_decode(out + PLUNG_FRAME_OVERHEAD,
                                              out_len - PLUNG_FRAME_OVERHEAD, &error));
  PT_CHECK_EQ_INT(code, error.code);
  PT_CHECK_EQ_INT(flags, error.flags);
  PT_CHECK_EQ_INT(stmt_id, error.stmt_id);
}

/* A fatal error: one ERR frame, then nothing more is accepted. */
static void check_fatal(plung_conn_t *conn, plung_err_code_t code) {
  static const uint8_t byte = 0U;

  check_error(code, PLUNG_ERR_FLAG_FATAL_CONN, PLUNG_ERR_STMT_NONE);
  PT_CHECK_EQ_INT(PLUNG_CONN_CLOSING, plung_conn_state(conn));
  PT_CHECK_EQ_INT(0, plung_conn_wants_input(conn));
  PT_CHECK_EQ_INT(-1, plung_conn_feed(conn, &byte, 1U));
  PT_CHECK_EQ_INT(0, plung_conn_process(conn, 0U));
  PT_CHECK_EQ_INT(-1, plung_conn_send_frame(conn, (uint8_t)PLUNG_MSG_DONE, NULL, 0U));
}

static void test_handshake_bytes(void) {
  static const uint8_t hello_reply[] = {0, 0, 0, 6, 1, 0x01, 1, 0, 1, 5};
  /* server_version 1.2 = highest common, then the connection id */
  static const uint8_t auth_ok[] = {0, 0, 0, 8, 1, 0x03, 1, 2, 0x0A, 0x0B, 0x0C, 0x0D};
  plung_conn_t *conn = start();

  PT_CHECK_EQ_INT(PLUNG_CONN_WAIT_HELLO, plung_conn_state(conn));
  PT_CHECK_EQ_INT(0, plung_conn_version(conn));
  PT_CHECK(plung_conn_id(conn) == CONN_ID);
  hello(conn, PLUNG_VER(1, 0), PLUNG_VER(1, 2));
  PT_CHECK_EQ_INT(sizeof(hello_reply), out_len);
  PT_CHECK(memcmp(out, hello_reply, sizeof(hello_reply)) == 0);
  PT_CHECK_EQ_INT(PLUNG_CONN_WAIT_AUTH, plung_conn_state(conn));
  PT_CHECK_EQ_INT(PLUNG_VER(1, 2), plung_conn_version(conn));

  out_len = 0U;
  feed_frame(conn, (uint8_t)PLUNG_MSG_AUTH, auth.token, PLUNG_TOKEN_BYTES);
  PT_CHECK_EQ_INT(sizeof(auth_ok), out_len);
  PT_CHECK(memcmp(out, auth_ok, sizeof(auth_ok)) == 0);
  PT_CHECK_EQ_INT(PLUNG_CONN_READY, plung_conn_state(conn));
  plung_conn_destroy(conn);
}

static void test_no_common_version(void) {
  plung_conn_t *conn = start();

  hello(conn, PLUNG_VER(2, 0), PLUNG_VER(2, 1));
  check_fatal(conn, PLUNG_ERR_VERSION_MISMATCH);
  plung_conn_destroy(conn);

  conn = start();
  hello(conn, PLUNG_VER(1, 2), PLUNG_VER(1, 1)); /* inverted range */
  check_fatal(conn, PLUNG_ERR_VERSION_MISMATCH);
  plung_conn_destroy(conn);
}

/* Before READY, only HELLO and then AUTH with their fixed sizes are legal, and
 * six bytes are enough to refuse anything else. */
static void test_handshake_order(void) {
  uint8_t head[PLUNG_FRAME_OVERHEAD];
  unsigned int type;

  for (type = 0U; type <= 0xFFU; type++) {
    plung_conn_t *conn = start();

    plung_frame_put_head((uint8_t)type, head, (type == PLUNG_MSG_HELLO) ? 5U : 4U);
    feed_at(conn, 0U, head, sizeof(head));
    check_fatal(conn, PLUNG_ERR_VERSION_MISMATCH);
    plung_conn_destroy(conn);

    conn = start();
    hello(conn, PLUNG_VER(1, 0), PLUNG_VER(1, 0));
    out_len = 0U;
    plung_frame_put_head((uint8_t)type, head, (type == PLUNG_MSG_AUTH) ? 31U : 32U);
    feed_at(conn, 0U, head, sizeof(head));
    check_fatal(conn, PLUNG_ERR_AUTH_FAILED);
    PT_CHECK_EQ_INT((type == PLUNG_MSG_AUTH) ? 1 : 0, counters.users[0].limiter.failures);
    plung_conn_destroy(conn);
  }
}

/* Frame-level violations get the same answer in every state. */
static void test_bad_headers_in_every_state(void) {
  static const uint8_t too_large[] = {0x00, 0x10, 0x00, 0x01};
  static const uint8_t bad_version[] = {0, 0, 0, 2, 2, 0x01};
  static const uint8_t malformed[] = {0, 0, 0, 1};
  static const plung_err_code_t malformed_code[3] = {PLUNG_ERR_VERSION_MISMATCH,
                                                     PLUNG_ERR_AUTH_FAILED, PLUNG_ERR_INTERNAL};
  int state;

  for (state = 0; state < 3; state++) {
    int which;

    for (which = 0; which < 3; which++) {
      plung_conn_t *conn = (state == 2) ? start_ready() : start();

      if (state == 1) {
        hello(conn, PLUNG_VER(1, 0), PLUNG_VER(1, 0));
        out_len = 0U;
      }
      if (which == 0) {
        feed_at(conn, 0U, too_large, sizeof(too_large));
        check_fatal(conn, PLUNG_ERR_FRAME_TOO_LARGE);
      } else if (which == 1) {
        feed_at(conn, 0U, bad_version, sizeof(bad_version));
        check_fatal(conn, PLUNG_ERR_VERSION_MISMATCH);
      } else {
        feed_at(conn, 0U, malformed, sizeof(malformed));
        check_fatal(conn, malformed_code[state]);
      }
      plung_conn_destroy(conn);
    }
  }
}

static void test_ready_violations(void) {
  static const uint8_t none[4] = {0xFF, 0xFF, 0xFF, 0xFF};
  static const uint8_t statement[4] = {0, 0, 0, 9};
  unsigned int type;

  for (type = 0U; type <= 0xFFU; type++) {
    plung_conn_t *conn;

    if (type == PLUNG_MSG_PREPARE || type == PLUNG_MSG_EXEC || type == PLUNG_MSG_CLOSE) {
      continue;
    }
    /* CONTROL came with version 1.1. */
    conn = start_ready_with((type == PLUNG_MSG_CONTROL) ? PLUNG_VER(1, 0) : PLUNG_VER(1, 2));
    feed_frame(conn, (uint8_t)type, statement, sizeof(statement));
    check_fatal(conn, PLUNG_ERR_INTERNAL);
    PT_CHECK_EQ_INT(0, echo_calls);
    plung_conn_destroy(conn);
  }
  {
    plung_conn_t *conn = start_ready_with(PLUNG_VER(1, 1));

    feed_frame(conn, (uint8_t)PLUNG_MSG_CONTROL, statement, 1U);
    PT_CHECK_EQ_INT(PLUNG_CONN_READY, plung_conn_state(conn));
    PT_CHECK_EQ_INT(1, echo_calls);
    plung_conn_destroy(conn);
  }
  { /* CLOSE: statement-scoped goes to the handler, no statement = hang up */
    plung_conn_t *conn = start_ready();

    feed_frame(conn, (uint8_t)PLUNG_MSG_CLOSE, statement, sizeof(statement));
    PT_CHECK_EQ_INT(1, echo_calls);
    PT_CHECK_EQ_INT(PLUNG_CONN_READY, plung_conn_state(conn));
    out_len = 0U;
    feed_frame(conn, (uint8_t)PLUNG_MSG_CLOSE, none, sizeof(none));
    PT_CHECK_EQ_INT(0, out_len);
    PT_CHECK_EQ_INT(PLUNG_CONN_CLOSING, plung_conn_state(conn));
    plung_conn_destroy(conn);

    conn = start_ready();
    feed_frame(conn, (uint8_t)PLUNG_MSG_CLOSE, statement, 3U);
    check_fatal(conn, PLUNG_ERR_INTERNAL);
    plung_conn_destroy(conn);
  }
}

/* Without a statement engine every statement fails by itself, naming the
 * statement, and the connection stays usable. */
static void test_default_handler(void) {
  static const uint8_t statement[5] = {0, 0, 0, 9, 0};
  plung_conn_t *conn = start_ready();

  shared.ready_handler = NULL;
  feed_frame(conn, (uint8_t)PLUNG_MSG_EXEC, statement, sizeof(statement));
  check_error(PLUNG_ERR_INTERNAL, 0U, 9U);
  out_len = 0U;
  feed_frame(conn, (uint8_t)PLUNG_MSG_PREPARE, statement, sizeof(statement));
  check_error(PLUNG_ERR_INTERNAL, 0U, PLUNG_ERR_STMT_NONE);
  out_len = 0U;
  feed_frame(conn, (uint8_t)PLUNG_MSG_CLOSE, statement, 4U);
  PT_CHECK_EQ_INT(0, out_len);
  PT_CHECK_EQ_INT(PLUNG_CONN_READY, plung_conn_state(conn));
  plung_conn_destroy(conn);
}

/* One attempt on a fresh connection; returns the resulting state. */
static plung_conn_state_t attempt(uint64_t now_ms, const uint8_t token[PLUNG_TOKEN_BYTES]) {
  plung_conn_t *conn = plung_conn_create(&shared, CONN_ID);
  uint8_t wire[PLUNG_FRAME_OVERHEAD + PLUNG_TOKEN_BYTES];
  size_t written = 0U;
  plung_conn_state_t state;

  hello(conn, PLUNG_VER(1, 0), PLUNG_VER(1, 0));
  out_len = 0U;
  (void)plung_frame_encode((uint8_t)PLUNG_MSG_AUTH, token, PLUNG_TOKEN_BYTES, wire, sizeof(wire),
                           &written);
  feed_at(conn, now_ms, wire, written);
  state = plung_conn_state(conn);
  plung_conn_destroy(conn);
  return state;
}

static void test_no_single_bit_mutation_authenticates(void) {
  uint8_t token[PLUNG_TOKEN_BYTES];
  uint64_t now_ms = 0U;
  size_t bit;

  plung_conn_destroy(start());
  memcpy(token, auth.token, sizeof(token));
  for (bit = 0U; bit < sizeof(token) * 8U; bit++) {
    now_ms += 1000U; /* past any block, so the token really is compared */
    token[bit / 8U] ^= (uint8_t)(1U << (bit % 8U));
    PT_CHECK_EQ_INT(PLUNG_CONN_CLOSING, attempt(now_ms, token));
    check_error(PLUNG_ERR_AUTH_FAILED, PLUNG_ERR_FLAG_FATAL_CONN, PLUNG_ERR_STMT_NONE);
    token[bit / 8U] ^= (uint8_t)(1U << (bit % 8U));
  }
  PT_CHECK_EQ_INT(PLUNG_CONN_READY, attempt(now_ms + 1000U, token));
}

static void test_rate_limit(void) {
  static const uint8_t wrong[PLUNG_TOKEN_BYTES] = {0U};
  uint8_t wire[PLUNG_FRAME_OVERHEAD + PLUNG_TOKEN_BYTES];
  size_t written = 0U;
  plung_conn_t *conn;
  int i;

  plung_conn_destroy(start());
  for (i = 0; i < 3; i++) {
    PT_CHECK_EQ_INT(PLUNG_CONN_CLOSING, attempt(1000U, wrong));
    check_error(PLUNG_ERR_AUTH_FAILED, PLUNG_ERR_FLAG_FATAL_CONN, PLUNG_ERR_STMT_NONE);
  }
  /* Blocked: even the right token is refused, but the connection survives. */
  conn = plung_conn_create(&shared, CONN_ID);
  hello(conn, PLUNG_VER(1, 0), PLUNG_VER(1, 0));
  (void)plung_frame_encode((uint8_t)PLUNG_MSG_AUTH, auth.token, PLUNG_TOKEN_BYTES, wire,
                           sizeof(wire), &written);
  for (i = 0; i < 5; i++) {
    out_len = 0U;
    feed_at(conn, 1099U, wire, written);
    check_error(PLUNG_ERR_RATE_LIMITED, PLUNG_ERR_FLAG_RETRYABLE, PLUNG_ERR_STMT_NONE);
    PT_CHECK_EQ_INT(PLUNG_CONN_WAIT_AUTH, plung_conn_state(conn));
  }
  check_events(0, 3, 1);               /* refusals are not reported one by one */
  feed_at(conn, 1100U, wire, written); /* the backoff is over: same connection */
  PT_CHECK_EQ_INT(PLUNG_CONN_READY, plung_conn_state(conn));
  check_events(1, 3, 1);
  plung_conn_destroy(conn);
}

/* Failures only add up until the next success. */
static void test_success_resets_the_failure_count(void) {
  static const uint8_t wrong[PLUNG_TOKEN_BYTES] = {0U};
  int round;

  plung_conn_destroy(start());
  for (round = 0; round < 4; round++) {
    PT_CHECK_EQ_INT(PLUNG_CONN_CLOSING, attempt(1000U, wrong));
    PT_CHECK_EQ_INT(PLUNG_CONN_CLOSING, attempt(1000U, wrong));
    PT_CHECK_EQ_INT(PLUNG_CONN_READY, attempt(1000U, auth.token));
  }
}

/* A token of the wrong size is a guess like any other. */
static void test_wrong_size_counts_as_failure(void) {
  plung_conn_t *conn;
  int i;

  plung_conn_destroy(start());
  for (i = 0; i < 3; i++) {
    conn = plung_conn_create(&shared, CONN_ID);
    hello(conn, PLUNG_VER(1, 0), PLUNG_VER(1, 0));
    out_len = 0U;
    feed_frame(conn, (uint8_t)PLUNG_MSG_AUTH, auth.token, PLUNG_TOKEN_BYTES - 1U);
    check_fatal(conn, PLUNG_ERR_AUTH_FAILED);
    plung_conn_destroy(conn);
  }
  PT_CHECK_EQ_INT(PLUNG_CONN_WAIT_AUTH, attempt(0U, auth.token)); /* blocked */
  check_events(0, 3, 1);
}

/* A whole session in one byte string, cut at every position, always produces
 * the same output. */
static void test_session_split_everywhere(void) {
  static const uint8_t statement[] = {0, 0, 0, 1, 'q'};
  static const uint8_t range[4] = {1, 0, 1, 0};
  uint8_t session[128];
  uint8_t want[128];
  size_t want_len = 0U;
  size_t len = 0U;
  size_t part = 0U;
  size_t cut;

  plung_conn_destroy(start());
  (void)plung_frame_encode(0x01U, range, sizeof(range), session, sizeof(session), &part);
  len = part;
  (void)plung_frame_encode(0x02U, auth.token, PLUNG_TOKEN_BYTES, session + len,
                           sizeof(session) - len, &part);
  len += part;
  (void)plung_frame_encode(0x06U, statement, sizeof(statement), session + len,
                           sizeof(session) - len, &part);
  len += part;
  (void)plung_frame_encode(0x04U, statement, 0U, session + len, sizeof(session) - len, &part);
  len += part;

  for (cut = 0U; cut <= len; cut++) {
    plung_conn_t *conn = start();

    feed_at(conn, 0U, session, cut);
    feed_at(conn, 0U, session + cut, len - cut);
    PT_CHECK_EQ_INT(PLUNG_CONN_READY, plung_conn_state(conn));
    PT_CHECK_EQ_INT(2, echo_calls);
    if (cut == 0U) {
      PT_CHECK(out_len <= sizeof(want));
      want_len = (out_len <= sizeof(want)) ? out_len : sizeof(want);
      memcpy(want, out, want_len);
    }
    PT_CHECK_EQ_INT(want_len, out_len);
    PT_CHECK(memcmp(out, want, want_len) == 0);
    plung_conn_destroy(conn);
  }
  {
    plung_conn_t *conn = start();
    for (cut = 0U; cut < len; cut++) {
      feed_at(conn, 0U, session + cut, 1U);
    }
    PT_CHECK_EQ_INT(want_len, out_len);
    PT_CHECK(memcmp(out, want, want_len) == 0);
    plung_conn_destroy(conn);
  }
}

/* A peer that never reads: input stops being taken before the output bound
 * would be exceeded, and nothing is lost once it reads again. */
static void test_backpressure(void) {
  size_t frame_len = (size_t)PLUNG_READER_CHUNK;
  uint8_t *wire = (uint8_t *)plung_calloc(1U, frame_len);
  plung_conn_t *conn = start_ready();
  const uint8_t *span = NULL;
  size_t pending = 0U;
  size_t len;
  int fed = 0;

  PT_CHECK(wire != NULL);
  if (wire == NULL) {
    plung_conn_destroy(conn);
    return;
  }
  plung_frame_put_head((uint8_t)PLUNG_MSG_EXEC, wire, frame_len - PLUNG_FRAME_OVERHEAD);
  while (plung_conn_wants_input(conn) && fed < 1000) {
    PT_CHECK_EQ_INT(0, plung_conn_feed(conn, wire, frame_len));
    (void)plung_conn_process(conn, 0U);
    fed++;
  }
  PT_CHECK(fed > 1 && fed < 1000);
  PT_CHECK_EQ_INT(0, plung_conn_process(conn, 0U));
  while ((len = plung_conn_output(conn, &span)) > 0U) {
    pending += len;
    plung_conn_output_sent(conn, len);
    (void)plung_conn_process(conn, 0U);
  }
  PT_CHECK_EQ_INT((size_t)fed * frame_len, pending);
  PT_CHECK_EQ_INT(fed, echo_calls);
  PT_CHECK_EQ_INT(1, plung_conn_wants_input(conn));
  plung_free(wire);
  plung_conn_destroy(conn);
}

static int oversend(void *user, plung_conn_t *conn, const plung_frame_view_t *frame) {
  int *sent = (int *)user;

  (void)frame;
  while (plung_conn_send_frame(conn, (uint8_t)PLUNG_MSG_ROWS, auth.token, 32U) == 0) {
    (*sent)++;
  }
  return -1;
}

/* A handler that queues without limit runs into the bound; whole frames only
 * are kept, and its failure closes the connection after they are flushed. */
static void test_output_is_bounded(void) {
  plung_conn_t *conn = start_ready();
  const uint8_t *span = NULL;
  uint8_t head[PLUNG_FRAME_OVERHEAD];
  size_t pending = 0U;
  size_t len;
  int sent = 0;

  shared.ready_handler = oversend;
  shared.ready_user = &sent;
  plung_frame_put_head((uint8_t)PLUNG_MSG_EXEC, head, 0U);
  PT_CHECK_EQ_INT(0, plung_conn_feed(conn, head, sizeof(head)));
  PT_CHECK_EQ_INT(0, plung_conn_process(conn, 0U));
  PT_CHECK_EQ_INT(PLUNG_CONN_CLOSING, plung_conn_state(conn));
  while ((len = plung_conn_output(conn, &span)) > 0U) {
    pending += len;
    plung_conn_output_sent(conn, len);
  }
  PT_CHECK_EQ_INT((size_t)sent * 38U, pending);
  PT_CHECK(pending <= PLUNG_CONN_OUTPUT_MAX && pending > PLUNG_CONN_OUTPUT_MAX - 38U);
  plung_conn_destroy(conn);
}

static void test_error_send(void) {
  plung_conn_t *conn = start_ready();
  static const char *const with_string = "value %s"; /* not visible to the compiler's check */

  PT_CHECK_EQ_INT(0, plung_error_send(conn, PLUNG_ERR_DB_ERROR, 5U, "code %d", 14));
  collect(conn);
  check_error(PLUNG_ERR_DB_ERROR, PLUNG_ERR_FLAG_RETRYABLE, 5U);
  PT_CHECK(memcmp(out + PLUNG_FRAME_OVERHEAD + 5U, "code 14", 7U) == 0);

  out_len = 0U; /* a format that could copy data is replaced by the code's name */
  PT_CHECK_EQ_INT(0, plung_error_send(conn, PLUNG_ERR_DB_ERROR, 5U, with_string, "SECRET"));
  collect(conn);
  PT_CHECK_EQ_INT(PLUNG_FRAME_OVERHEAD + 9U + strlen("DB_ERROR"), out_len);
  PT_CHECK(memcmp(out + PLUNG_FRAME_OVERHEAD + 5U, "DB_ERROR", 8U) == 0);
  PT_CHECK_EQ_INT(PLUNG_CONN_READY, plung_conn_state(conn));

  out_len = 0U;
  PT_CHECK_EQ_INT(
      0, plung_error_send(conn, PLUNG_ERR_POLICY_TAMPERED, PLUNG_ERR_STMT_NONE, "policy refused"));
  collect(conn);
  check_fatal(conn, PLUNG_ERR_POLICY_TAMPERED);
  PT_CHECK_EQ_INT(-1, plung_error_send(NULL, PLUNG_ERR_INTERNAL, 0U, "x"));
  plung_conn_destroy(conn);
}

static void test_create_refuses_bad_setup(void) {
  plung_conn_destroy(start());
  PT_CHECK(plung_conn_create(NULL, 1U) == NULL);
  shared.auth = NULL;
  PT_CHECK(plung_conn_create(&shared, 1U) == NULL);
  shared.auth = &auth;
  shared.limits = NULL;
  PT_CHECK(plung_conn_create(&shared, 1U) == NULL);
  shared.limits = &counters;
  shared.proto_min = PLUNG_VER(1, 6); /* above proto_max */
  PT_CHECK(plung_conn_create(&shared, 1U) == NULL);
  shared.proto_max = PLUNG_VER(2, 0); /* frames can only say major 1 */
  PT_CHECK(plung_conn_create(&shared, 1U) == NULL);
  plung_conn_destroy(NULL);
}

int main(void) {
  PT_RUN(test_handshake_bytes);
  PT_RUN(test_no_common_version);
  PT_RUN(test_handshake_order);
  PT_RUN(test_bad_headers_in_every_state);
  PT_RUN(test_ready_violations);
  PT_RUN(test_default_handler);
  PT_RUN(test_no_single_bit_mutation_authenticates);
  PT_RUN(test_rate_limit);
  PT_RUN(test_success_resets_the_failure_count);
  PT_RUN(test_wrong_size_counts_as_failure);
  PT_RUN(test_session_split_everywhere);
  PT_RUN(test_backpressure);
  PT_RUN(test_output_is_bounded);
  PT_RUN(test_error_send);
  PT_RUN(test_create_refuses_bad_setup);
  return pt_report();
}
