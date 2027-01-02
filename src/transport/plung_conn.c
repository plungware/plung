/* Connection state machine — see include/plung/plung_conn.h. */
#include <plung/plung_alloc.h>
#include <plung/plung_auth.h>
#include <plung/plung_conn.h>
#include <plung/plung_control.h>
#include <plung/plung_err.h>
#include <plung/plung_event.h>
#include <plung/plung_ring.h>
#include <plung/plung_wire.h>

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Payload sizes fixed by wire-spec §12. */
#define HELLO_PAYLOAD_LEN 4U
#define AUTH_OK_PAYLOAD_LEN 6U
#define STMT_ID_LEN 4U

struct plung_conn {
  const plung_conn_shared_t *shared;
  uint32_t id;
  plung_conn_state_t state;
  uint16_t version;
  uint8_t busy;
  plung_peer_t peer;
  void *context;
  plung_frame_reader_t reader;
  plung_ring_t out;
};

/* ------------------------------------------------------------------ */
/* Output                                                              */
/* ------------------------------------------------------------------ */

int plung_conn_send_frame(plung_conn_t *conn, uint8_t type, const uint8_t *payload,
                          size_t payload_len) {
  uint8_t head[PLUNG_FRAME_OVERHEAD];

  if (conn == NULL || conn->state == PLUNG_CONN_CLOSING || (payload == NULL && payload_len != 0U) ||
      payload_len > (size_t)PLUNG_MAX_PAYLOAD) {
    return -1;
  }
  /* Reserve for the whole frame first: a frame is queued entirely or not at
   * all, so the stream can never be left with half a frame in it. */
  if (plung_ring_reserve(&conn->out, sizeof(head) + payload_len) != 0) {
    return -1;
  }
  plung_frame_put_head(type, head, payload_len);
  if (plung_ring_write(&conn->out, head, sizeof(head)) != 0) {
    return -1;
  }
  return plung_ring_write(&conn->out, payload, payload_len);
}

static int queue_error(plung_conn_t *conn, const plung_error_frame_t *frame) {
  uint8_t payload[PLUNG_ERROR_PAYLOAD_MAX];
  size_t len = 0U;
  int rc = -1;

  if (plung_error_frame_encode(frame, payload, sizeof(payload), &len) == 0) {
    rc = plung_conn_send_frame(conn, (uint8_t)PLUNG_MSG_ERR, payload, len);
  }
  if ((frame->flags & PLUNG_ERR_FLAG_FATAL_CONN) != 0U) {
    conn->state = PLUNG_CONN_CLOSING; /* closes even if the frame did not fit */
  }
  return rc;
}

int plung_error_send(plung_conn_t *conn, plung_err_code_t code, uint32_t stmt_id,
                     const char *msg_fmt, ...) {
  char msg[PLUNG_ERROR_MSG_MAX + 1U];
  const char *text;
  plung_error_frame_t frame;
  va_list args;
  int len;

  if (conn == NULL) {
    return -1;
  }
  va_start(args, msg_fmt);
  len = plung_error_format(msg, sizeof(msg), msg_fmt, args);
  va_end(args);

  text = (len >= 0) ? msg : plung_err_name(code);
  frame = (plung_error_frame_t){.code = (uint16_t)code,
                                .flags = plung_err_default_flags(code),
                                .msg_len = (uint16_t)strlen(text), /* <= PLUNG_ERROR_MSG_MAX */
                                .msg = text,
                                .stmt_id = stmt_id};
  return queue_error(conn, &frame);
}

/* Reject a connection-level violation: send `code` with FATAL_CONN and stop
 * processing input. msg is a string literal. */
static void reject_conn(plung_conn_t *conn, plung_err_code_t code, const char *msg) {
  plung_error_frame_t frame;

  frame.code = (uint16_t)code;
  frame.flags = (uint8_t)(plung_err_default_flags(code) | PLUNG_ERR_FLAG_FATAL_CONN);
  frame.msg = msg;
  frame.msg_len = (uint16_t)strlen(msg);
  frame.stmt_id = PLUNG_ERR_STMT_NONE;
  (void)queue_error(conn, &frame);
  conn->state = PLUNG_CONN_CLOSING;
}

/* ------------------------------------------------------------------ */
/* Events                                                              */
/* ------------------------------------------------------------------ */

static void report(const plung_conn_t *conn, plung_event_kind_t kind) {
  plung_event_t event;

  if (conn->shared->event != NULL) {
    memset(&event, 0, sizeof(event));
    event.kind = kind;
    event.conn_id = conn->id;
    event.stmt_id = PLUNG_ERR_STMT_NONE;
    conn->shared->event(conn->shared->event_user, &event);
  }
}

/* Count a failed attempt. RATE_LIMITED is reported when the block begins and
 * not for each refusal, so nobody can fill a log without the token. */
static void count_failure(const plung_conn_t *conn, uint64_t now_ms) {
  plung_rate_table_fail(conn->shared->limits, &conn->peer, now_ms);
  report(conn, PLUNG_EVENT_AUTH_FAIL);
  if (!plung_rate_table_check(conn->shared->limits, &conn->peer, now_ms)) {
    report(conn, PLUNG_EVENT_RATE_LIMITED);
  }
}

/* ------------------------------------------------------------------ */
/* Input: header checks                                                */
/* ------------------------------------------------------------------ */

static void reject_frame(plung_conn_t *conn, plung_frame_err_t err) {
  if (err == PLUNG_FRAME_ERR_TOO_LARGE) {
    reject_conn(conn, PLUNG_ERR_FRAME_TOO_LARGE, "frame exceeds the 1 MiB limit");
  } else if (err == PLUNG_FRAME_ERR_BAD_VERSION) {
    reject_conn(conn, PLUNG_ERR_VERSION_MISMATCH, "unsupported frame version");
  } else if (conn->state == PLUNG_CONN_WAIT_HELLO) {
    reject_conn(conn, PLUNG_ERR_VERSION_MISMATCH, "expected HELLO");
  } else if (conn->state == PLUNG_CONN_WAIT_AUTH) {
    reject_conn(conn, PLUNG_ERR_AUTH_FAILED, "expected AUTH");
  } else {
    /* No code of its own in wire-spec §9.1, and the stream cannot be
     * trusted any further. */
    reject_conn(conn, PLUNG_ERR_INTERNAL, "protocol violation");
  }
}

/* Before READY only one frame type with one fixed size is legal, so anything
 * else is refused from its header. Returns 0 to go on, -1 if rejected. */
static int check_handshake_head(plung_conn_t *conn, const plung_frame_head_t *head,
                                uint64_t now_ms) {
  if (conn->state == PLUNG_CONN_WAIT_HELLO) {
    if (head->type != (uint8_t)PLUNG_MSG_HELLO || head->frame_len != HELLO_PAYLOAD_LEN + 2U) {
      reject_conn(conn, PLUNG_ERR_VERSION_MISMATCH, "expected HELLO");
      return -1;
    }
  } else if (conn->state == PLUNG_CONN_WAIT_AUTH) {
    if (head->type != (uint8_t)PLUNG_MSG_AUTH) {
      reject_conn(conn, PLUNG_ERR_AUTH_FAILED, "expected AUTH");
      return -1;
    }
    if (head->frame_len != PLUNG_TOKEN_BYTES + 2U) {
      /* A wrong-size token is a failed attempt like any other. */
      count_failure(conn, now_ms);
      reject_conn(conn, PLUNG_ERR_AUTH_FAILED, "authentication failed");
      return -1;
    }
  }
  return 0;
}

/* ------------------------------------------------------------------ */
/* Input: message handling                                             */
/* ------------------------------------------------------------------ */

static void on_hello(plung_conn_t *conn, const plung_frame_view_t *frame) {
  const plung_conn_shared_t *shared = conn->shared;
  uint8_t reply[HELLO_PAYLOAD_LEN];
  uint16_t client_min = plung_wire_get_u16(frame->payload);
  uint16_t client_max = plung_wire_get_u16(frame->payload + 2);
  uint16_t chosen = 0U;

  if (plung_version_negotiate(client_min, client_max, shared->proto_min, shared->proto_max,
                              &chosen) != 0) {
    reject_conn(conn, PLUNG_ERR_VERSION_MISMATCH, "no common protocol version");
    return;
  }
  plung_wire_put_u16(reply, shared->proto_min);
  plung_wire_put_u16(reply + 2, shared->proto_max);
  if (plung_conn_send_frame(conn, (uint8_t)PLUNG_MSG_HELLO, reply, sizeof(reply)) != 0) {
    conn->state = PLUNG_CONN_CLOSING;
    return;
  }
  conn->version = chosen;
  conn->state = PLUNG_CONN_WAIT_AUTH;
}

static void on_auth(plung_conn_t *conn, const plung_frame_view_t *frame, uint64_t now_ms) {
  const plung_conn_shared_t *shared = conn->shared;
  uint8_t reply[AUTH_OK_PAYLOAD_LEN];

  if (!plung_rate_table_check(shared->limits, &conn->peer, now_ms)) {
    /* RETRYABLE: the connection stays open for a retry after the backoff.
     * The token is not even compared, so a blocked guess learns nothing. */
    if (plung_error_send(conn, PLUNG_ERR_RATE_LIMITED, PLUNG_ERR_STMT_NONE,
                         "too many failed authentication attempts") != 0) {
      conn->state = PLUNG_CONN_CLOSING;
    }
    return;
  }
  if (!plung_auth_verify(shared->auth, frame->payload, frame->payload_len)) {
    count_failure(conn, now_ms);
    reject_conn(conn, PLUNG_ERR_AUTH_FAILED, "authentication failed");
    return;
  }
  plung_rate_table_reset(shared->limits, &conn->peer);
  plung_wire_put_u16(reply, conn->version);
  plung_wire_put_u32(reply + 2, conn->id);
  if (plung_conn_send_frame(conn, (uint8_t)PLUNG_MSG_AUTH_OK, reply, sizeof(reply)) != 0) {
    conn->state = PLUNG_CONN_CLOSING;
    return;
  }
  conn->state = PLUNG_CONN_READY;
  report(conn, PLUNG_EVENT_AUTH_OK);
}

/* Without a handler, every statement fails explicitly. CLOSE of an unknown handle is a no-op. */
static int refuse_statement(plung_conn_t *conn, const plung_frame_view_t *frame) {
  uint32_t stmt_id = PLUNG_ERR_STMT_NONE;

  if (frame->type == (uint8_t)PLUNG_MSG_CLOSE) {
    return 0;
  }
  if (frame->type == (uint8_t)PLUNG_MSG_EXEC && frame->payload_len >= STMT_ID_LEN) {
    stmt_id = plung_wire_get_u32(frame->payload);
  }
  return plung_error_send(conn, PLUNG_ERR_INTERNAL, stmt_id, "statement execution unavailable");
}

static void on_ready_frame(plung_conn_t *conn, const plung_frame_view_t *frame) {
  const plung_conn_shared_t *shared = conn->shared;
  int rc;

  switch (frame->type) {
  case PLUNG_MSG_PREPARE:
  case PLUNG_MSG_EXEC:
    break;
  case PLUNG_MSG_CONTROL:
    if (conn->version < PLUNG_CONTROL_VERSION) {
      reject_conn(conn, PLUNG_ERR_INTERNAL, "protocol violation");
      return;
    }
    break;
  case PLUNG_MSG_CLOSE:
    if (frame->payload_len != STMT_ID_LEN) {
      reject_conn(conn, PLUNG_ERR_INTERNAL, "protocol violation");
      return;
    }
    if (plung_wire_get_u32(frame->payload) == PLUNG_ERR_STMT_NONE) {
      conn->state = PLUNG_CONN_CLOSING; /* no statement named: close the connection */
      return;
    }
    break;
  default: /* a repeated handshake or a server-to-client type */
    reject_conn(conn, PLUNG_ERR_INTERNAL, "protocol violation");
    return;
  }
  rc = (shared->ready_handler != NULL) ? shared->ready_handler(shared->ready_user, conn, frame)
                                       : refuse_statement(conn, frame);
  if (rc != 0) {
    conn->state = PLUNG_CONN_CLOSING;
  }
}

size_t plung_conn_process(plung_conn_t *conn, uint64_t now_ms) {
  size_t handled = 0U;

  if (conn == NULL) {
    return 0U;
  }
  while (plung_conn_wants_input(conn)) {
    plung_conn_state_t before = conn->state;
    plung_frame_err_t err = PLUNG_FRAME_ERR_NONE;
    plung_frame_head_t head;
    plung_frame_view_t frame;
    int rc = plung_frame_reader_peek(&conn->reader, &head, &err);

    if (rc < 0) {
      reject_frame(conn, err);
      break;
    }
    if (rc == 0 || check_handshake_head(conn, &head, now_ms) != 0 ||
        plung_frame_reader_next(&conn->reader, &frame, &err) != 1) {
      break;
    }
    if (before == PLUNG_CONN_WAIT_HELLO) {
      on_hello(conn, &frame);
    } else if (before == PLUNG_CONN_WAIT_AUTH) {
      on_auth(conn, &frame, now_ms);
      plung_frame_reader_trim(&conn->reader); /* erase the presented token */
    } else {
      on_ready_frame(conn, &frame);
    }
    if (conn->state != PLUNG_CONN_CLOSING) {
      handled++;
    }
  }
  if (conn->state == PLUNG_CONN_CLOSING) {
    plung_frame_reader_free(&conn->reader);
  } else if (conn->reader.off == conn->reader.end) {
    plung_frame_reader_trim(&conn->reader); /* no request stays in memory */
  }
  return handled;
}

/* ------------------------------------------------------------------ */
/* Lifecycle and accessors                                             */
/* ------------------------------------------------------------------ */

plung_conn_t *plung_conn_create(const plung_conn_shared_t *shared, uint32_t conn_id) {
  plung_conn_t *conn;

  if (shared == NULL || shared->auth == NULL || shared->limits == NULL ||
      shared->proto_min > shared->proto_max ||
      PLUNG_VER_MAJOR(shared->proto_min) != PLUNG_FRAME_VERSION ||
      PLUNG_VER_MAJOR(shared->proto_max) != PLUNG_FRAME_VERSION) {
    return NULL;
  }
  conn = (plung_conn_t *)plung_calloc(1U, sizeof(*conn));
  if (conn == NULL) {
    return NULL;
  }
  conn->shared = shared;
  conn->id = conn_id;
  conn->state = PLUNG_CONN_WAIT_HELLO;
  plung_frame_reader_init(&conn->reader);
  plung_ring_init(&conn->out, (size_t)PLUNG_CONN_OUTPUT_MAX);
  return conn;
}

void plung_conn_set_peer(plung_conn_t *conn, const plung_peer_t *peer) { conn->peer = *peer; }

void plung_conn_destroy(plung_conn_t *conn) {
  if (conn == NULL) {
    return;
  }
  if (conn->context != NULL && conn->shared->closed_handler != NULL) {
    conn->shared->closed_handler(conn->shared->ready_user, conn);
  }
  plung_frame_reader_free(&conn->reader);
  plung_ring_free(&conn->out);
  plung_free(conn);
}

int plung_conn_feed(plung_conn_t *conn, const uint8_t *data, size_t len) {
  if (conn == NULL || conn->state == PLUNG_CONN_CLOSING || len > (size_t)PLUNG_READER_CHUNK) {
    return -1;
  }
  return plung_frame_reader_feed(&conn->reader, data, len);
}

int plung_conn_has_room(const plung_conn_t *conn) {
  return conn != NULL && conn->state != PLUNG_CONN_CLOSING &&
         plung_ring_free_space(&conn->out) >= (size_t)PLUNG_FRAME_MAX_WIRE;
}

int plung_conn_wants_input(const plung_conn_t *conn) {
  return plung_conn_has_room(conn) && !conn->busy;
}

void plung_conn_set_busy(plung_conn_t *conn, int busy) { conn->busy = (busy != 0) ? 1U : 0U; }

int plung_conn_is_busy(const plung_conn_t *conn) { return conn->busy != 0U; }

void plung_conn_close(plung_conn_t *conn) { conn->state = PLUNG_CONN_CLOSING; }

void plung_conn_set_context(plung_conn_t *conn, void *context) { conn->context = context; }

void *plung_conn_context(const plung_conn_t *conn) { return conn->context; }

size_t plung_conn_output(const plung_conn_t *conn, const uint8_t **span) {
  return (conn != NULL) ? plung_ring_peek(&conn->out, span) : 0U;
}

void plung_conn_output_sent(plung_conn_t *conn, size_t len) {
  if (conn != NULL) {
    plung_ring_consume(&conn->out, len);
  }
}

uint32_t plung_conn_id(const plung_conn_t *conn) { return (conn != NULL) ? conn->id : 0U; }

plung_conn_state_t plung_conn_state(const plung_conn_t *conn) {
  return (conn != NULL) ? conn->state : PLUNG_CONN_CLOSING;
}

uint16_t plung_conn_version(const plung_conn_t *conn) {
  return (conn != NULL) ? conn->version : 0U;
}
