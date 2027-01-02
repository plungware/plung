/* One login to a running daemon, see ctl.h, with the handshake every client starts
 * with (docs/v1/wire-spec.md §3), and then at most one request. */
#include <plung/plung_alloc.h>
#include <plung/plung_auth.h>
#include <plung/plung_bytes.h>
#include <plung/plung_control.h>
#include <plung/plung_err.h>
#include <plung/plung_io.h>
#include <plung/plung_mem.h>
#include <plung/plung_status.h>
#include <plung/plung_wire.h>

#include "ctl.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* For all of it. */
#define TIME_LIMIT_MS 5000U
/* The same with a request, which has to wait for a thread of the daemon. */
#define REQUEST_LIMIT_MS 35000U
#define RANGE_LEN 4U
#define AUTH_OK_LEN 6U

_Static_assert(PLUNG_CONTROL_REQUEST_MAX >= PLUNG_TOKEN_BYTES, "room for every message");

typedef struct probe {
  plung_sock_t sock;
  plung_frame_reader_t reader;
  uint64_t give_up_ms;
  uint16_t version; /* of the session */
} probe_t;

static int wait_for(const probe_t *probe, uint16_t events) {
  plung_pollfd_t fd = {probe->sock, events, 0U};
  const uint64_t now = plung_now_ms();

  return (now < probe->give_up_ms && plung_poll(&fd, 1U, (int)(probe->give_up_ms - now)) > 0) ? 0
                                                                                              : -1;
}

static int send_all(const probe_t *probe, const uint8_t *data, size_t len) {
  while (len > 0U) {
    size_t sent = 0U;
    const int rc = plung_socket_write(probe->sock, data, len, &sent);

    if (rc == PLUNG_IO_OK) {
      data += sent;
      len -= sent;
    } else if (rc != PLUNG_IO_WOULDBLOCK || wait_for(probe, PLUNG_POLLOUT) != 0) {
      return -1;
    }
  }
  return 0;
}

static int send_frame(const probe_t *probe, plung_msg_type_t type, const uint8_t *payload,
                      size_t len) {
  uint8_t frame[PLUNG_FRAME_OVERHEAD + PLUNG_CONTROL_REQUEST_MAX];
  size_t frame_len = 0U;
  int rc = plung_frame_encode((uint8_t)type, payload, len, frame, sizeof(frame), &frame_len);

  if (rc == 0) {
    rc = send_all(probe, frame, frame_len);
  }
  plung_memzero(frame, sizeof(frame));
  return rc;
}

/* Returns 0 with the next frame, or -1. */
static int receive(probe_t *probe, plung_frame_view_t *out) {
  uint8_t chunk[512];

  for (;;) {
    plung_frame_err_t err = PLUNG_FRAME_ERR_NONE;
    size_t got = 0U;
    int rc = plung_frame_reader_next(&probe->reader, out, &err);

    if (rc != 0) {
      return (rc > 0) ? 0 : -1;
    }
    rc = plung_socket_read(probe->sock, chunk, sizeof(chunk), &got);
    if (rc == PLUNG_IO_OK) {
      if (plung_frame_reader_feed(&probe->reader, chunk, got) != 0) {
        return -1;
      }
    } else if (rc != PLUNG_IO_WOULDBLOCK || wait_for(probe, PLUNG_POLLIN) != 0) {
      return -1;
    }
  }
}

static ctl_probe_t judge(const plung_frame_view_t *frame) {
  plung_error_frame_t error;

  if (frame->type == (uint8_t)PLUNG_MSG_AUTH_OK) {
    return CTL_PROBE_OK;
  }
  if (frame->type != (uint8_t)PLUNG_MSG_ERR ||
      plung_error_frame_decode(frame->payload, frame->payload_len, &error) != 0) {
    return CTL_PROBE_STRANGE;
  }
  switch (error.code) {
  case PLUNG_ERR_RATE_LIMITED:
    return CTL_PROBE_RATE_LIMITED;
  case PLUNG_ERR_AUTH_FAILED:
    return CTL_PROBE_REFUSED;
  default:
    return CTL_PROBE_STRANGE;
  }
}

static ctl_probe_t log_in(probe_t *probe, const uint8_t *token) {
  uint8_t range[RANGE_LEN];
  plung_frame_view_t frame;

  plung_wire_put_u16(range, PLUNG_PROTO_MIN);
  plung_wire_put_u16(range + 2U, PLUNG_PROTO_MAX);
  if (send_frame(probe, PLUNG_MSG_HELLO, range, sizeof(range)) != 0 ||
      receive(probe, &frame) != 0) {
    return CTL_PROBE_STRANGE;
  }
  if (frame.type != (uint8_t)PLUNG_MSG_HELLO) {
    return (frame.type == (uint8_t)PLUNG_MSG_ERR) ? judge(&frame) : CTL_PROBE_STRANGE;
  }
  if (send_frame(probe, PLUNG_MSG_AUTH, token, PLUNG_TOKEN_BYTES) != 0 ||
      receive(probe, &frame) != 0) {
    return CTL_PROBE_STRANGE;
  }
  if (frame.type == (uint8_t)PLUNG_MSG_AUTH_OK && frame.payload_len == AUTH_OK_LEN) {
    probe->version = plung_wire_get_u16(frame.payload);
  }
  return judge(&frame);
}

/* ------------------------------------------------------------------ */
/* Requests                                                            */
/* ------------------------------------------------------------------ */

/* Send one request and keep a copy of the answer. */
static ctl_probe_t exchange(probe_t *probe, const plung_bytes_t *request, plung_buf_t *payload,
                            plung_control_answer_t *answer) {
  plung_frame_view_t frame;

  if (send_frame(probe, PLUNG_MSG_CONTROL, request->ptr, request->len) != 0 ||
      receive(probe, &frame) != 0 || frame.type != (uint8_t)PLUNG_MSG_CONTROL_ANSWER ||
      frame.payload_len == 0U) {
    return CTL_PROBE_STRANGE;
  }
  plung_free(payload->ptr);
  *payload = plung_buf(plung_malloc(frame.payload_len), frame.payload_len);
  if (payload->ptr == NULL) {
    return CTL_PROBE_STRANGE;
  }
  memcpy(payload->ptr, frame.payload, frame.payload_len);
  payload->len = frame.payload_len;
  return (plung_control_answer_decode(plung_bytes(payload->ptr, payload->len), answer) == PLUNG_OK)
             ? CTL_PROBE_OK
             : CTL_PROBE_STRANGE;
}

/* A request that changes something needs a challenge, which comes with the
 * answer to one that does not. */
static ctl_probe_t ask(probe_t *probe, const ctl_question_t *question, plung_buf_t *payload,
                       plung_control_answer_t *answer) {
  static const uint8_t status = (uint8_t)PLUNG_CONTROL_STATUS;
  const plung_bytes_t first = plung_bytes(&status, 1U);
  uint8_t bytes[PLUNG_CONTROL_REQUEST_MAX];
  plung_buf_t out = plung_buf(bytes, sizeof(bytes));
  plung_bytes_t second;
  ctl_probe_t result;

  if (probe->version < PLUNG_CONTROL_VERSION) {
    return CTL_PROBE_OLD;
  }
  result = exchange(probe, &first, payload, answer);
  if (result != CTL_PROBE_OK || question->auth_key == NULL) {
    return result;
  }
  if (plung_control_request_encode(question->request, question->auth_key, answer->challenge,
                                   &out) != PLUNG_OK) {
    return CTL_PROBE_STRANGE;
  }
  second = plung_bytes(out.ptr, out.len);
  return exchange(probe, &second, payload, answer);
}

static ctl_probe_t connect_and_ask(const ctl_options_t *options, const ctl_question_t *question,
                                   plung_buf_t *payload, plung_control_answer_t *answer) {
  ctl_probe_t result = CTL_PROBE_ABSENT;
  probe_t probe;

  if (plung_io_init() != 0) {
    return CTL_PROBE_ABSENT;
  }
  probe.sock = PLUNG_INVALID_SOCK;
  probe.give_up_ms =
      plung_now_ms() + ((question->request != NULL) ? REQUEST_LIMIT_MS : TIME_LIMIT_MS);
  probe.version = 0U;
  plung_frame_reader_init(&probe.reader);
  if (plung_socket_connect_loopback(options->family, &probe.sock, options->port) == 0) {
    result = log_in(&probe, question->token);
  }
  if (result == CTL_PROBE_OK && question->request != NULL) {
    result = ask(&probe, question, payload, answer);
  }
  plung_socket_close(probe.sock);
  plung_frame_reader_free(&probe.reader);
  plung_io_cleanup();
  return result;
}

ctl_probe_t ctl_ask_daemon(const ctl_options_t *options, const ctl_question_t *question,
                           plung_buf_t *payload, plung_control_answer_t *answer) {
  *payload = plung_buf(NULL, 0U);
  return connect_and_ask(options, question, payload, answer);
}

ctl_probe_t ctl_probe_daemon(const ctl_options_t *options, const uint8_t *token) {
  const ctl_question_t question = {NULL, NULL, token};
  return connect_and_ask(options, &question, NULL, NULL);
}
