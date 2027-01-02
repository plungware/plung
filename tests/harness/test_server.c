/* See test_server.h. */
#include "test_server.h"

#include <plung/plung_auditor.h>
#include <plung/plung_auth.h>
#include <plung/plung_bytes.h>
#include <plung/plung_control.h>
#include <plung/plung_crypto.h>
#include <plung/plung_db.h>
#include <plung/plung_engine.h>
#include <plung/plung_event.h>
#include <plung/plung_io.h>
#include <plung/plung_keyring.h>
#include <plung/plung_policy.h>
#include <plung/plung_reactor.h>
#include <plung/plung_serialize.h>
#include <plung/plung_status.h>
#include <plung/plung_store.h>
#include <plung/plung_stream.h>
#include <plung/plung_thread.h>
#include <plung/plung_wire.h>

#include "test_db.h"
#include "test_support.h"

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* No test waits for this one. Under valgrind a client that does not read may be
 * silent for longer than the daemon's own default. */
#define IDLE_MS 600000

static const uint8_t token[PLUNG_TOKEN_BYTES] = {7U, 1U, 2U, 3U};

/* ---- gate ---- */

int pt_gate_init(pt_gate_t *gate) {
  memset(gate, 0, sizeof(*gate));
  if (plung_mutex_init(&gate->mutex) != PLUNG_OK) {
    return -1;
  }
  if (plung_cond_init(&gate->changed) != PLUNG_OK) {
    plung_mutex_destroy(&gate->mutex);
    return -1;
  }
  return 0;
}

void pt_gate_destroy(pt_gate_t *gate) {
  plung_cond_destroy(&gate->changed);
  plung_mutex_destroy(&gate->mutex);
}

static void on_point(void *user, plung_engine_point_t point) {
  pt_gate_t *gate = (pt_gate_t *)user;

  plung_mutex_lock(&gate->mutex);
  if (gate->armed && point == gate->point) {
    if (gate->skip > 0) {
      gate->skip--;
    } else {
      gate->arrived = 1;
      plung_cond_broadcast(&gate->changed);
      while (gate->arrived) {
        plung_cond_wait(&gate->changed, &gate->mutex);
      }
    }
  }
  plung_mutex_unlock(&gate->mutex);
}

void pt_gate_arm(pt_gate_t *gate, plung_engine_point_t point) {
  plung_mutex_lock(&gate->mutex);
  gate->point = point;
  gate->armed = 1;
  plung_mutex_unlock(&gate->mutex);
}

void pt_gate_skip(pt_gate_t *gate, int times) {
  plung_mutex_lock(&gate->mutex);
  gate->skip = times;
  plung_mutex_unlock(&gate->mutex);
}

void pt_gate_wait(pt_gate_t *gate) {
  const uint64_t limit = plung_now_ms() + PT_WAIT_LIMIT_MS;
  int arrived;

  plung_mutex_lock(&gate->mutex);
  while (!gate->arrived && plung_now_ms() < limit) {
    plung_cond_wait_ms(&gate->changed, &gate->mutex, 1000U);
  }
  arrived = gate->arrived;
  plung_mutex_unlock(&gate->mutex);
  if (!arrived) {
    pt_give_up();
  }
}

void pt_gate_open(pt_gate_t *gate, int again) {
  plung_mutex_lock(&gate->mutex);
  gate->armed = again;
  gate->arrived = 0;
  plung_cond_broadcast(&gate->changed);
  plung_mutex_unlock(&gate->mutex);
}

/* ---- server ---- */

static void on_wake(void *user) { plung_wakeup_signal((const plung_wakeup_t *)user); }

static void on_log(void *user, const char *text) {
  (void)text;
  atomic_fetch_add((atomic_uint *)user, 1U);
}

static void on_event(void *user, const plung_event_t *event) {
  pt_server_t *server = (pt_server_t *)user;

  plung_mutex_lock(&server->mutex);
  server->event_counts[event->kind]++;
  server->events[event->kind] = *event;
  plung_mutex_unlock(&server->mutex);
  plung_auditor_report(server->auditor, event);
}

unsigned int pt_server_events(pt_server_t *server, plung_event_kind_t kind, plung_event_t *newest) {
  unsigned int count;

  plung_mutex_lock(&server->mutex);
  count = server->event_counts[kind];
  *newest = server->events[kind];
  plung_mutex_unlock(&server->mutex);
  return count;
}

static void serve(void *arg) {
  pt_server_t *server = (pt_server_t *)arg;
  server->fatal = plung_reactor_run(server->reactor) != 0;
}

static int start_auditor(pt_server_t *server, const char *path) {
  plung_auditor_opts_t opts;

  memset(&opts, 0, sizeof(opts));
  opts.path = path;
  opts.log = on_log;
  opts.log_user = &server->logged;
  return plung_auditor_create(&opts, &server->auditor);
}

static int start_engine(pt_server_t *server, const char *path, const plung_engine_limits_t *limits,
                        uint32_t workers) {
  plung_engine_opts_t opts;
  plung_crypto_key_t auth_key;
  int rc = plung_policy_auth_key(pt_master_key, &auth_key);

  memset(&opts, 0, sizeof(opts));
  if (rc == PLUNG_OK) {
    rc = plung_store_open(path, pt_master_key, plung_schema_current(), &opts.policy);
  }
  if (rc == PLUNG_OK) {
    rc = start_auditor(server, path);
  }
  if (rc != PLUNG_OK) {
    plung_policy_destroy(opts.policy);
    return rc;
  }
  opts.auditor = server->auditor;
  opts.path = path;
  opts.auth_key = &auth_key;
  opts.workers = workers;
  if (limits != NULL) {
    opts.limits = *limits;
  }
  opts.wake = on_wake;
  opts.wake_user = &server->wakeup;
  opts.log = on_log;
  opts.log_user = &server->logged;
  opts.event = on_event;
  opts.event_user = server;
  if (server->gate != NULL) {
    opts.test_point = on_point;
    opts.test_user = server->gate;
  }
  rc = plung_engine_create(&opts, &server->engine);
  if (rc != PLUNG_OK) {
    plung_policy_destroy(opts.policy);
  }
  return rc;
}

static int start_reactor(pt_server_t *server) {
  plung_listener_t *listener = pt_listen(&server->wakeup);
  plung_reactor_opts_t opts;
  plung_auth_t auth;

  if (listener == NULL) {
    return PLUNG_ERR_IO;
  }
  memset(&opts, 0, sizeof(opts));
  opts.listeners = &listener;
  opts.listener_count = 1U;
  memcpy(auth.token, token, sizeof(token));
  opts.auth = &auth;
  opts.idle_timeout_ms = IDLE_MS;
  opts.ready_handler = plung_engine_submit;
  opts.ready_pull = plung_engine_pull;
  opts.closed_handler = plung_engine_closed;
  opts.ready_user = server->engine;
  opts.wakeup = &server->wakeup;
  opts.event = on_event;
  opts.event_user = server;
  server->reactor = plung_reactor_create(&opts);
  if (server->reactor == NULL) {
    return PLUNG_ERR_IO;
  }
  server->address = *plung_reactor_address(server->reactor, 0U);
  server->thread = pt_thread_start(serve, server);
  return (server->thread != NULL) ? PLUNG_OK : PLUNG_ERR_NOMEM;
}

static int start_all(pt_server_t *server, const char *path, const plung_engine_limits_t *limits,
                     uint32_t workers) {
  int rc;

  atomic_init(&server->logged, 0U);
  if (plung_mutex_init(&server->mutex) != PLUNG_OK) {
    return PLUNG_ERR_NOMEM;
  }
  if (plung_wakeup_open(&server->wakeup) != 0) {
    plung_mutex_destroy(&server->mutex);
    return PLUNG_ERR_IO;
  }
  rc = start_engine(server, path, limits, workers);
  if (rc == PLUNG_OK) {
    rc = start_reactor(server);
  }
  if (rc != PLUNG_OK) {
    pt_server_stop(server);
  }
  return rc;
}

int pt_server_start(pt_server_t *server, const char *path, const plung_engine_limits_t *limits,
                    uint32_t workers) {
  memset(server, 0, sizeof(*server));
  return start_all(server, path, limits, workers);
}

int pt_server_start_gated(pt_server_t *server, const char *path,
                          const plung_engine_limits_t *limits, uint32_t workers, pt_gate_t *gate) {
  memset(server, 0, sizeof(*server));
  server->gate = gate;
  return start_all(server, path, limits, workers);
}

void pt_server_stop(pt_server_t *server) {
  if (server->thread != NULL) {
    plung_reactor_request_stop(server->reactor);
    pt_thread_join(server->thread);
  }
  plung_reactor_destroy(server->reactor);
  plung_engine_destroy(server->engine);
  plung_auditor_destroy(server->auditor);
  plung_wakeup_close(&server->wakeup);
  plung_mutex_destroy(&server->mutex);
  server->thread = NULL;
  server->reactor = NULL;
  server->engine = NULL;
  server->auditor = NULL;
}

int pt_server_connect(const pt_server_t *server, pt_client_t *client) {
  return (pt_client_connect(client, &server->address, NULL, NULL) == 0)
             ? pt_client_login(client, token)
             : -1;
}

int pt_server_connect_newest(const pt_server_t *server, pt_client_t *client) {
  return (pt_client_connect(client, &server->address, NULL, NULL) == 0)
             ? pt_client_login_up_to(client, token, PLUNG_PROTO_MAX)
             : -1;
}

/* ---- client ---- */

static void take_first_value(const plung_frame_view_t *frame, pt_result_t *result) {
  plung_value_t value;
  size_t used = 0U;

  if (plung_deserialize_value(plung_bytes(frame->payload + 2, frame->payload_len - 2U), &value,
                              &used) != PLUNG_OK) {
    return;
  }
  if (value.tag == PLUNG_TAG_INT64) {
    result->number = value.as.i64;
  } else if (value.tag == PLUNG_TAG_STRING && value.as.blob.len < sizeof(result->text)) {
    memcpy(result->text, value.as.blob.ptr, value.as.blob.len);
    result->text[value.as.blob.len] = '\0';
  }
}

static void take_rows(const plung_frame_view_t *frame, pt_result_t *result) {
  uint16_t count = plung_wire_get_u16(frame->payload);

  if (result->frames == 0U && count > 0U) {
    take_first_value(frame, result);
  }
  if (result->frames < PT_FRAMES_MAX) {
    result->frame_rows[result->frames] = count;
    result->frame_bytes[result->frames] = frame->payload_len + PLUNG_FRAME_OVERHEAD;
  }
  result->frames++;
  result->rows += count;
}

static void take_prepared(const plung_frame_view_t *frame, pt_result_t *result) {
  plung_bytes_t rest = plung_bytes(frame->payload + 8, frame->payload_len - 8U);
  size_t len = 0U;
  uint16_t i;

  result->stmt_id = plung_wire_get_u32(frame->payload);
  result->params = plung_wire_get_u16(frame->payload + 4);
  result->columns = plung_wire_get_u16(frame->payload + 6);
  for (i = 0U; i < result->columns; i++) {
    plung_value_t name;
    size_t used = 0U;

    if (plung_deserialize_value(rest, &name, &used) != PLUNG_OK || name.tag != PLUNG_TAG_STRING) {
      result->error = -1;
      return;
    }
    if (name.as.blob.len + 2U <= sizeof(result->names) - len) {
      memcpy(result->names + len, name.as.blob.ptr, name.as.blob.len);
      len += name.as.blob.len;
      result->names[len++] = ',';
    }
    rest.ptr += used;
    rest.len -= used;
  }
  if (rest.len != 0U) {
    result->error = -1;
  }
}

static void take_error(const plung_frame_view_t *frame, pt_result_t *result) {
  plung_error_frame_t error;

  if (plung_error_frame_decode(frame->payload, frame->payload_len, &error) != 0) {
    return;
  }
  result->error = (int)error.code;
  result->flags = error.flags;
  result->stmt_id = error.stmt_id;
  memcpy(result->text, error.msg, error.msg_len);
  result->text[error.msg_len] = '\0';
}

void pt_receive(pt_client_t *client, pt_result_t *result) {
  plung_frame_view_t frame;

  memset(result, 0, sizeof(*result));
  for (;;) {
    if (pt_client_recv(client, &frame) != 1) {
      result->error = -1;
      return;
    }
    if (frame.type == (uint8_t)PLUNG_MSG_ROWS && frame.payload_len >= 2U) {
      take_rows(&frame, result);
      continue;
    }
    if (frame.type == (uint8_t)PLUNG_MSG_DONE && frame.payload_len == 8U) {
      result->row_count = plung_wire_get_u64(frame.payload);
    } else if (frame.type == (uint8_t)PLUNG_MSG_PREPARED && frame.payload_len >= 8U) {
      take_prepared(&frame, result);
    } else {
      result->error = -1;
      if (frame.type == (uint8_t)PLUNG_MSG_ERR) {
        take_error(&frame, result);
      }
    }
    return;
  }
}

static pt_message_t *new_message(void) {
  pt_message_t *message = (pt_message_t *)malloc(sizeof(*message));

  if (message == NULL) {
    abort();
  }
  message->len = 0U;
  return message;
}

uint32_t pt_prepare(pt_client_t *client, const char *sql, const char *map, pt_result_t *result) {
  pt_message_t *message = new_message();
  int sent;

  pt_make_prepare(message, sql, map);
  sent = pt_client_send_frame(client, (uint8_t)PLUNG_MSG_PREPARE, message->bytes, message->len);
  free(message);
  if (sent != 0) {
    memset(result, 0, sizeof(*result));
    result->error = -1;
    return 0U;
  }
  pt_receive(client, result);
  return (result->error == 0) ? result->stmt_id : 0U;
}

static pt_message_t *exec_message(uint32_t id, const plung_value_t *params, size_t count) {
  pt_message_t *message = new_message();
  size_t i;

  pt_add_u32(message, id);
  for (i = 0U; i < count; i++) {
    pt_add_value(message, params[i]);
  }
  return message;
}

size_t pt_make_exec(uint32_t id, const plung_value_t *params, size_t count, uint8_t *frame,
                    size_t size) {
  pt_message_t *message = exec_message(id, params, count);
  const size_t len = PLUNG_FRAME_OVERHEAD + message->len;

  if (len <= size) {
    plung_frame_put_head((uint8_t)PLUNG_MSG_EXEC, frame, message->len);
    memcpy(frame + PLUNG_FRAME_OVERHEAD, message->bytes, message->len);
  }
  free(message);
  return (len <= size) ? len : 0U;
}

int pt_send_exec(pt_client_t *client, uint32_t id, const plung_value_t *params, size_t count) {
  pt_message_t *message = exec_message(id, params, count);
  int rc;

  rc = pt_client_send_frame(client, (uint8_t)PLUNG_MSG_EXEC, message->bytes, message->len);
  free(message);
  return rc;
}

void pt_exec(pt_client_t *client, uint32_t id, const plung_value_t *params, size_t count,
             pt_result_t *result) {
  if (pt_send_exec(client, id, params, count) != 0) {
    memset(result, 0, sizeof(*result));
    result->error = -1;
    return;
  }
  pt_receive(client, result);
}

int pt_query(pt_client_t *client, const char *sql, const char *map, const plung_value_t *params,
             size_t count, pt_result_t *result) {
  uint32_t id = pt_prepare(client, sql, map, result);

  if (id != 0U) {
    uint8_t payload[4];

    pt_exec(client, id, params, count, result);
    plung_wire_put_u32(payload, id);
    if (result->error >= 0) {
      (void)pt_client_send_frame(client, (uint8_t)PLUNG_MSG_CLOSE, payload, sizeof(payload));
    }
  }
  return result->error;
}

int pt_run(pt_client_t *client, const char *sql, pt_result_t *result) {
  return pt_query(client, sql, "", NULL, 0U, result);
}

/* ---- re-encryption ---- */

int pt_control_send(pt_client_t *client, plung_bytes_t payload, pt_job_t *job) {
  plung_frame_view_t frame;
  size_t i;

  memset(job, 0, sizeof(*job));
  if (pt_client_send_frame(client, (uint8_t)PLUNG_MSG_CONTROL, payload.ptr, payload.len) != 0 ||
      pt_client_recv(client, &frame) != 1 || frame.type != (uint8_t)PLUNG_MSG_CONTROL_ANSWER ||
      plung_control_answer_decode(plung_bytes(frame.payload, frame.payload_len), &job->answer) !=
          PLUNG_OK ||
      job->answer.column_count > PT_JOB_COLUMNS ||
      job->answer.failed_count > PLUNG_CONTROL_FAILED_MAX) {
    return -1;
  }
  for (i = 0U; i < job->answer.column_count; i++) {
    (void)plung_control_next_column(&job->answer.columns, &job->columns[i]);
  }
  for (i = 0U; i < job->answer.failed_count; i++) {
    (void)plung_control_next_failed(&job->answer.failed, &job->failed[i]);
  }
  return 0;
}

int pt_job_status(pt_client_t *client, pt_job_t *job) {
  static const uint8_t status = (uint8_t)PLUNG_CONTROL_STATUS;
  return pt_control_send(client, plung_bytes(&status, 1U), job);
}

int pt_control(pt_client_t *client, const plung_control_request_t *request, pt_job_t *job) {
  uint8_t bytes[PLUNG_CONTROL_REQUEST_MAX];
  plung_buf_t out = plung_buf(bytes, sizeof(bytes));
  plung_crypto_key_t key;

  if (plung_policy_auth_key(pt_master_key, &key) != PLUNG_OK || pt_job_status(client, job) != 0 ||
      plung_control_request_encode(request, &key, job->answer.challenge, &out) != PLUNG_OK ||
      pt_control_send(client, plung_bytes(out.ptr, out.len), job) != 0) {
    return -1;
  }
  return job->answer.result;
}

int pt_job_wait(pt_client_t *client, pt_job_t *job) {
  const uint64_t limit = plung_now_ms() + 5U * (uint64_t)PT_WAIT_LIMIT_MS;

  do {
    if (pt_job_status(client, job) != 0) {
      return -1;
    }
  } while (job->answer.state == (uint8_t)PLUNG_JOB_RUNNING && plung_now_ms() < limit);
  return (job->answer.state != (uint8_t)PLUNG_JOB_RUNNING) ? 0 : -1;
}
