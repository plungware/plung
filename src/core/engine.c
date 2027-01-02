/* Queues, threads and the reactor's side of the engine, see
 * include/plung/plung_engine.h. */
#include <plung/plung_alloc.h>
#include <plung/plung_auditor.h>
#include <plung/plung_change.h>
#include <plung/plung_conn.h>
#include <plung/plung_crypto.h>
#include <plung/plung_db.h>
#include <plung/plung_engine.h>
#include <plung/plung_err.h>
#include <plung/plung_event.h>
#include <plung/plung_io.h>
#include <plung/plung_mem.h>
#include <plung/plung_policy.h>
#include <plung/plung_registry.h>
#include <plung/plung_statement.h>
#include <plung/plung_status.h>
#include <plung/plung_thread.h>
#include <plung/plung_wire.h>

#include "engine_impl.h"
#include "reencrypt.h"

#include <sqlite3.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* How often a thread that waits for a slow client looks whether others need
 * it, and how often the writer tries again to empty the WAL. */
#define RETRY_MS 100U
/* A batch of audit events comes between statements at most this often. */
#define AUDIT_PERIOD_MS 100U
/* Wait after the audit log could not be written. */
#define AUDIT_RETRY_MS 1000U

/* ------------------------------------------------------------------ */
/* Queues (under the mutex)                                            */
/* ------------------------------------------------------------------ */

static void push(session_queue_t *queue, session_t *session) {
  session->next = NULL;
  if (queue->tail == NULL) {
    queue->head = session;
  } else {
    queue->tail->next = session;
  }
  queue->tail = session;
}

static session_t *pop(session_queue_t *queue) {
  session_t *session = queue->head;

  if (session != NULL) {
    queue->head = session->next;
    if (queue->head == NULL) {
      queue->tail = NULL;
    }
    session->next = NULL;
  }
  return session;
}

void engine_reach(const plung_engine_t *engine, plung_engine_point_t point) {
  if (engine->test_point != NULL) {
    engine->test_point(engine->test_user, point);
  }
}

static void wake(const plung_engine_t *engine) {
  if (engine->wake != NULL) {
    engine->wake(engine->wake_user);
  }
}

/* ------------------------------------------------------------------ */
/* Output                                                              */
/* ------------------------------------------------------------------ */

typedef enum room {
  ROOM_YES = 0,
  ROOM_GONE, /* the client left, or the engine stops */
  ROOM_TOO_SLOW
} room_t;

static int outbox_is_full(const session_t *session) {
  return session->out.count >= OUTBOX_FRAMES || session->out.bytes >= OUTBOX_BYTES;
}

/* Wait for a place in the outbox. The writer waits as long as the transaction
 * may last, a worker as long as nobody else needs it. */
static room_t wait_for_room(runner_t *runner) {
  plung_engine_t *engine = runner->engine;
  session_t *session = runner->session;
  uint64_t began = plung_now_ms();
  room_t room = ROOM_YES;

  while (room == ROOM_YES && outbox_is_full(session)) {
    uint64_t now = plung_now_ms();

    if (atomic_load(&session->closed) || atomic_load(&engine->stopping)) {
      room = ROOM_GONE;
    } else if (is_writer(runner)
                   ? now >= session->txn_began + engine->limits.txn_total_ms
                   : (engine->reads.head != NULL &&
                      runner->waited + (now - began) >= engine->limits.slow_client_ms)) {
      room = ROOM_TOO_SLOW;
    } else {
      plung_cond_wait_ms(&engine->space, &engine->mutex, RETRY_MS);
    }
  }
  runner->waited += plung_now_ms() - began;
  return room;
}

int engine_emit(runner_t *runner, frame_t *frame, plung_fault_t *fault) {
  plung_engine_t *engine = runner->engine;
  room_t room;

  plung_mutex_lock(&engine->mutex);
  room = wait_for_room(runner);
  if (room == ROOM_YES) {
    frame_append(&runner->session->out, frame);
  }
  plung_mutex_unlock(&engine->mutex);
  if (room == ROOM_YES) {
    wake(engine);
    return PLUNG_OK;
  }
  frame_destroy(frame);
  fault->code = PLUNG_ERR_INTERNAL;
  fault->text = (room == ROOM_GONE) ? "connection closed" : "the client takes its rows too slowly";
  fault->detail = 0;
  fault->fatal = 0;
  fault->event.kind = PLUNG_EVENT_NONE;
  return PLUNG_ERR_BUSY;
}

/* Hand over the end of the answer. The session may be gone afterwards. */
static void finish_request(plung_engine_t *engine, session_t *session, frame_list_t *reply,
                           int close_after) {
  int orphan;

  session_drop_request(session);
  plung_mutex_lock(&engine->mutex);
  frame_list_move(&session->out, reply);
  session->close_after = close_after;
  session->working = 0;
  session->txn_idle_since = plung_now_ms();
  orphan = atomic_load(&session->closed) && engine->lease != session;
  plung_mutex_unlock(&engine->mutex);
  if (orphan) {
    session_destroy(session);
  } else {
    wake(engine);
  }
}

/* ------------------------------------------------------------------ */
/* Threads                                                             */
/* ------------------------------------------------------------------ */

static void serve(runner_t *runner, session_t *session) {
  plung_engine_t *engine = runner->engine;
  frame_list_t reply = {NULL, NULL, 0U, 0U};
  int close_after = 0;

  runner->session = session;
  if (!atomic_load(&session->closed)) {
    close_after = run_request(runner, &reply);
  }
  runner->session = NULL;
  if (is_writer(runner)) {
    plung_mutex_lock(&engine->mutex);
    engine->lease = (session->txn == TXN_ACTIVE) ? session : NULL;
    plung_mutex_unlock(&engine->mutex);
  }
  finish_request(engine, session, &reply, close_after);
}

/* A request that waited too long for its turn. */
static void refuse_overdue(runner_t *runner, session_t *session) {
  plung_fault_t fault = {.code = PLUNG_ERR_DB_ERROR, .text = "busy, try again later"};
  frame_list_t reply = {NULL, NULL, 0U, 0U};
  int close_after;

  runner->session = session;
  close_after = run_refuse(runner, &fault, &reply);
  runner->session = NULL;
  finish_request(runner->engine, session, &reply, close_after);
}

static int is_overdue(const plung_engine_t *engine, uint64_t queued_at, uint64_t now) {
  return now >= queued_at + engine->limits.queue_ms;
}

static void worker_main(void *arg) {
  runner_t *runner = (runner_t *)arg;
  plung_engine_t *engine = runner->engine;

  plung_mutex_lock(&engine->mutex);
  while (!atomic_load(&engine->stopping)) {
    session_t *session;

    if (reencrypt_claim_scan(engine, engine->reads.head != NULL)) {
      plung_mutex_unlock(&engine->mutex);
      reencrypt_scan(runner);
      plung_mutex_lock(&engine->mutex);
      continue;
    }
    session = pop(&engine->reads);
    if (session == NULL) {
      plung_cond_wait_ms(&engine->read_ready, &engine->mutex, reencrypt_wait_ms(engine, STEP_SCAN));
      continue;
    }
    plung_mutex_unlock(&engine->mutex);
    if (is_overdue(engine, session->queued_at, plung_now_ms())) {
      refuse_overdue(runner, session);
    } else {
      serve(runner, session);
    }
    plung_mutex_lock(&engine->mutex);
  }
  plung_mutex_unlock(&engine->mutex);
}

/* What the writer does next. */
typedef struct task {
  enum {
    TASK_WAIT = 0,
    TASK_SERVE,
    TASK_REFUSE,
    TASK_ABANDON,
    TASK_CHANGE,
    TASK_AUDIT,
    TASK_REENCRYPT
  } kind;
  session_t *session;
  change_request_t *change;
  uint64_t wait_ms;
} task_t;

static void wait_until(task_t *task, uint64_t when, uint64_t now) {
  uint64_t left = (when > now) ? when - now : 0U;

  if (task->wait_ms > left) {
    task->wait_ms = left;
  }
}

/* The client with the open transaction comes first, and nobody else may start
 * anything. */
static int choose_for_lease(const plung_engine_t *engine, task_t *task, uint64_t now) {
  session_t *lease = engine->lease;
  uint64_t end = lease->txn_began + engine->limits.txn_total_ms;
  uint64_t idle_end = lease->txn_idle_since + engine->limits.txn_idle_ms;

  task->session = lease;
  if (lease->working) {
    task->kind = TASK_SERVE;
    return 1;
  }
  end = (idle_end < end) ? idle_end : end;
  if (atomic_load(&lease->closed) || now >= end) {
    task->kind = TASK_ABANDON;
    return 1;
  }
  wait_until(task, end, now);
  return 0;
}

/* Audit events are written as soon as nothing else waits, and from time to time
 * if something always does. A transaction of a client has the write lock, so
 * they have to wait for its end. */
static int is_audit_due(const plung_engine_t *engine, task_t *task, uint64_t now) {
  int idle = engine->changes == NULL && engine->writes.head == NULL;
  uint64_t due = idle ? engine->audit_idle_due : engine->audit_due;

  if (engine->auditor == NULL || engine->lease != NULL || !plung_auditor_pending(engine->auditor)) {
    return 0;
  }
  if (now >= due) {
    return 1;
  }
  wait_until(task, due, now);
  return 0;
}

static task_t choose_task(plung_engine_t *engine) {
  uint64_t now = plung_now_ms();
  task_t task = {TASK_WAIT, NULL, NULL, UINT32_MAX};

  if (engine->writes.head != NULL && is_overdue(engine, engine->writes.head->queued_at, now)) {
    task.kind = TASK_REFUSE;
    task.session = pop(&engine->writes);
    return task;
  }
  if (is_audit_due(engine, &task, now)) {
    task.kind = TASK_AUDIT;
    return task;
  }
  if (engine->lease != NULL) {
    if (choose_for_lease(engine, &task, now)) {
      return task;
    }
  } else if (engine->changes != NULL) {
    task.kind = TASK_CHANGE;
    task.change = engine->changes;
    engine->changes = task.change->next;
    return task;
  } else if (reencrypt_claim_write(engine, engine->writes.head != NULL)) {
    task.kind = TASK_REENCRYPT;
    return task;
  } else if (engine->writes.head != NULL) {
    task.kind = TASK_SERVE;
    task.session = pop(&engine->writes);
    return task;
  } else {
    uint32_t left = reencrypt_wait_ms(engine, STEP_WRITE);
    task.wait_ms = (left < task.wait_ms) ? left : task.wait_ms;
  }
  if (engine->writes.head != NULL) {
    wait_until(&task, engine->writes.head->queued_at + engine->limits.queue_ms, now);
  }
  return task;
}

static void abandon(runner_t *runner, session_t *session) {
  plung_engine_t *engine = runner->engine;
  int orphan;

  engine_reach(engine, PLUNG_POINT_EXPIRED);
  run_abandon(runner);
  plung_mutex_lock(&engine->mutex);
  session->txn = TXN_LOST;
  engine->lease = NULL;
  if (session->working) { /* a request came meanwhile, and no queue has it */
    push(&engine->reads, session);
    plung_cond_signal(&engine->read_ready);
  }
  orphan = atomic_load(&session->closed) && !session->working;
  plung_mutex_unlock(&engine->mutex);
  if (orphan) {
    session_destroy(session);
  }
}

static void write_audit(plung_engine_t *engine) {
  int rc = plung_auditor_drain(engine->auditor);
  uint64_t now = plung_now_ms();

  engine->audit_due = now + ((rc == PLUNG_OK) ? AUDIT_PERIOD_MS : AUDIT_RETRY_MS);
  engine->audit_idle_due = (rc == PLUNG_OK) ? now : engine->audit_due;
}

static void finish_change(plung_engine_t *engine, change_request_t *request, int rc) {
  plung_mutex_lock(&engine->mutex);
  request->rc = rc;
  request->done = 1;
  plung_cond_broadcast(&engine->changed);
  plung_mutex_unlock(&engine->mutex);
}

/* Called without the mutex. */
static void run_task(runner_t *runner, const task_t *task) {
  switch (task->kind) {
  case TASK_SERVE:
    serve(runner, task->session);
    break;
  case TASK_REFUSE:
    refuse_overdue(runner, task->session);
    break;
  case TASK_ABANDON:
    abandon(runner, task->session);
    break;
  case TASK_CHANGE:
    finish_change(runner->engine, task->change, run_change(runner, task->change->change));
    break;
  case TASK_AUDIT:
    write_audit(runner->engine);
    break;
  case TASK_REENCRYPT:
    reencrypt_write(runner);
    break;
  default:
    break;
  }
}

static int is_untidy(const plung_engine_t *engine) {
  return (engine->checkpoint_due && engine->lease == NULL) ||
         atomic_load(&engine->registry.retired_count) > 0U;
}

/* Housekeeping while there is nothing else to do; without the mutex, because
 * it may take a while. */
static void tidy_up(runner_t *runner) {
  plung_engine_t *engine = runner->engine;

  if (engine->checkpoint_due && engine->lease == NULL && run_checkpoint(runner)) {
    engine->checkpoint_due = 0;
  }
  (void)plung_registry_reclaim(&engine->registry);
}

static void writer_main(void *arg) {
  runner_t *runner = (runner_t *)arg;
  plung_engine_t *engine = runner->engine;
  int tried = 0;

  plung_mutex_lock(&engine->mutex);
  while (!atomic_load(&engine->stopping)) {
    task_t task = choose_task(engine);

    if (task.kind == TASK_WAIT && (tried || !is_untidy(engine))) {
      if (is_untidy(engine) && task.wait_ms > RETRY_MS) {
        task.wait_ms = RETRY_MS;
      }
      plung_cond_wait_ms(&engine->write_ready, &engine->mutex, (uint32_t)task.wait_ms);
      tried = 0;
      continue;
    }
    plung_mutex_unlock(&engine->mutex);
    if (task.kind == TASK_WAIT) {
      tidy_up(runner);
      tried = 1;
    } else {
      run_task(runner, &task);
    }
    plung_mutex_lock(&engine->mutex);
  }
  plung_mutex_unlock(&engine->mutex);
  run_abandon(runner);
}

/* ------------------------------------------------------------------ */
/* The reactor's side                                                  */
/* ------------------------------------------------------------------ */

static int take_request(session_t *session, const plung_frame_view_t *frame) {
  if (frame->payload_len > 0U) {
    session->payload = (uint8_t *)plung_malloc(frame->payload_len);
    if (session->payload == NULL) {
      return -1;
    }
    memcpy(session->payload, frame->payload, frame->payload_len);
  }
  session->payload_len = frame->payload_len;
  session->type = frame->type;
  return 0;
}

/* Whether only the writer can do it. Everything it has to refuse as well goes
 * to a worker, which is free sooner. */
static int needs_writer(session_t *session) {
  const handle_t *handle;

  if (session->txn == TXN_LOST || session->type != (uint8_t)PLUNG_MSG_EXEC ||
      session->payload_len < sizeof(uint32_t)) {
    return 0;
  }
  handle = session_find_handle(session, plung_wire_get_u32(session->payload));
  return handle != NULL && (handle->kind == PLUNG_STMT_WRITE || handle->kind == PLUNG_STMT_BEGIN);
}

static void enqueue(plung_engine_t *engine, session_t *session) {
  plung_mutex_lock(&engine->mutex);
  session->working = 1;
  session->queued_at = plung_now_ms();
  if (engine->lease == session) {
    plung_cond_signal(&engine->write_ready); /* the writer looks at it by itself */
  } else if (needs_writer(session)) {
    push(&engine->writes, session);
    plung_cond_signal(&engine->write_ready);
  } else {
    push(&engine->reads, session);
    plung_cond_signal(&engine->read_ready);
  }
  plung_mutex_unlock(&engine->mutex);
}

int plung_engine_submit(void *user, plung_conn_t *conn, const plung_frame_view_t *frame) {
  plung_engine_t *engine = (plung_engine_t *)user;
  session_t *session = (session_t *)plung_conn_context(conn);

  if (session == NULL) {
    session = session_create(plung_conn_id(conn));
    if (session == NULL) {
      return -1;
    }
    plung_conn_set_context(conn, session);
  }
  if (frame->type == (uint8_t)PLUNG_MSG_CLOSE) {
    session_drop_handle(session, plung_wire_get_u32(frame->payload));
    return 0;
  }
  if (take_request(session, frame) != 0) {
    return -1;
  }
  plung_conn_set_busy(conn, 1);
  enqueue(engine, session);
  return 0;
}

int plung_engine_pull(void *user, plung_conn_t *conn) {
  plung_engine_t *engine = (plung_engine_t *)user;
  session_t *session = (session_t *)plung_conn_context(conn);
  int moved = 0;

  while (plung_conn_has_room(conn)) {
    frame_t *frame;
    int finished;
    int close_after;
    int rc;

    plung_mutex_lock(&engine->mutex);
    frame = frame_take(&session->out);
    finished = frame == NULL && !session->working;
    close_after = session->close_after;
    if (frame != NULL && session->working) {
      plung_cond_broadcast(&engine->space);
    }
    plung_mutex_unlock(&engine->mutex);
    if (frame == NULL) {
      if (finished) {
        plung_conn_set_busy(conn, 0);
      }
      return (finished && close_after) ? -1 : moved;
    }
    rc = plung_conn_send_frame(conn, frame->type, frame->payload, frame->len);
    frame_destroy(frame);
    if (rc != 0) {
      return -1;
    }
    moved++;
  }
  return moved;
}

void plung_engine_closed(void *user, plung_conn_t *conn) {
  plung_engine_t *engine = (plung_engine_t *)user;
  session_t *session = (session_t *)plung_conn_context(conn);
  int unused;

  plung_conn_set_context(conn, NULL);
  plung_mutex_lock(&engine->mutex);
  atomic_store(&session->closed, 1);
  unused = !session->working && engine->lease != session;
  if (engine->lease == session) {
    plung_cond_signal(&engine->write_ready);
  }
  plung_cond_broadcast(&engine->space);
  plung_mutex_unlock(&engine->mutex);
  if (unused) {
    session_destroy(session);
  } /* else the thread that works on it does that */
}

/* ------------------------------------------------------------------ */
/* Policy changes                                                      */
/* ------------------------------------------------------------------ */

/* Take back a request that is still waiting. */
static int withdraw(plung_engine_t *engine, const change_request_t *request) {
  change_request_t **at = &engine->changes;

  while (*at != NULL && *at != request) {
    at = &(*at)->next;
  }
  if (*at == NULL) {
    return 0;
  }
  *at = request->next;
  return 1;
}

int plung_engine_change_policy(plung_engine_t *engine, const plung_policy_change_t *change) {
  change_request_t request = {change, NULL, 0U, 0, PLUNG_ERR_BUSY};
  change_request_t **at = &engine->changes;

  plung_mutex_lock(&engine->mutex);
  while (*at != NULL) {
    at = &(*at)->next;
  }
  *at = &request;
  request.queued_at = plung_now_ms();
  plung_cond_signal(&engine->write_ready);
  while (!request.done) {
    if ((atomic_load(&engine->stopping) || is_overdue(engine, request.queued_at, plung_now_ms())) &&
        withdraw(engine, &request)) {
      break;
    }
    plung_cond_wait_ms(&engine->changed, &engine->mutex, RETRY_MS);
  }
  plung_mutex_unlock(&engine->mutex);
  return request.rc;
}

/* ------------------------------------------------------------------ */
/* Lifecycle                                                           */
/* ------------------------------------------------------------------ */

static uint32_t choose_worker_count(uint32_t wanted) {
  uint32_t count = (wanted != 0U) ? wanted : plung_cpu_count();

  if (wanted == 0U && count < PLUNG_ENGINE_MIN_WORKERS) {
    count = PLUNG_ENGINE_MIN_WORKERS;
  }
  return (count > PLUNG_ENGINE_MAX_WORKERS) ? PLUNG_ENGINE_MAX_WORKERS : count;
}

static uint32_t or_default(uint32_t value, uint32_t fallback) {
  return (value != 0U) ? value : fallback;
}

static void set_limits(plung_engine_limits_t *limits) {
  limits->statement_ms = or_default(limits->statement_ms, 30000U);
  limits->txn_idle_ms = or_default(limits->txn_idle_ms, 5000U);
  limits->txn_total_ms = or_default(limits->txn_total_ms, 30000U);
  limits->queue_ms = or_default(limits->queue_ms, 30000U);
  limits->slow_client_ms = or_default(limits->slow_client_ms, 30000U);
}

/* Returns PLUNG_OK or undoes everything. */
static int create_locks(plung_engine_t *engine) {
  plung_cond_t *const conds[] = {&engine->read_ready, &engine->write_ready, &engine->space,
                                 &engine->changed};
  size_t made = 0U;
  int rc = plung_mutex_init(&engine->mutex);

  if (rc != PLUNG_OK) {
    return rc;
  }
  while (made < sizeof(conds) / sizeof(conds[0])) {
    rc = plung_cond_init(conds[made]);
    if (rc != PLUNG_OK) {
      while (made > 0U) {
        made--;
        plung_cond_destroy(conds[made]);
      }
      plung_mutex_destroy(&engine->mutex);
      return rc;
    }
    made++;
  }
  return PLUNG_OK;
}

static int open_runner(plung_engine_t *engine, uint32_t index, const char *path) {
  runner_t *runner = &engine->runners[index];
  int rc;

  runner->engine = engine;
  runner->index = index;
  runner->rows = (uint8_t *)plung_malloc(ROWS_PAYLOAD_MAX);
  if (runner->rows == NULL) {
    return PLUNG_ERR_NOMEM;
  }
  rc =
      plung_dbconn_open(path, is_writer(runner) ? PLUNG_DB_WRITER : PLUNG_DB_READER, &runner->conn);
  return (rc == PLUNG_OK) ? run_open(runner) : rc;
}

static void close_runner(runner_t *runner) {
  if (runner->conn != NULL) {
    run_close(runner);
    plung_dbconn_close(runner->conn);
  }
  plung_free(runner->rows);
}

/* Events come from any thread. The mutex keeps the writer from missing the
 * signal between looking at the queue and waiting. */
static void on_audit_event(void *user) {
  plung_engine_t *engine = (plung_engine_t *)user;

  plung_mutex_lock(&engine->mutex);
  plung_cond_signal(&engine->write_ready);
  plung_mutex_unlock(&engine->mutex);
}

/* Stop the threads and free everything but the policy. */
static void tear_down(plung_engine_t *engine) {
  session_t *session;
  uint32_t i;

  plung_mutex_lock(&engine->mutex);
  atomic_store(&engine->stopping, 1);
  plung_cond_broadcast(&engine->read_ready);
  plung_cond_broadcast(&engine->write_ready);
  plung_cond_broadcast(&engine->space);
  plung_cond_broadcast(&engine->changed);
  plung_mutex_unlock(&engine->mutex);
  for (i = 0U; i <= engine->worker_count; i++) {
    if (engine->runners[i].started) {
      plung_thread_join(&engine->runners[i].thread);
    }
  }
  reencrypt_destroy(engine);
  if (engine->auditor != NULL) {
    plung_auditor_set_wake(engine->auditor, NULL, NULL); /* the rest is written by its destroy */
  }
  /* The writer last: closing the last connection empties the WAL. */
  for (i = 0U; i <= engine->worker_count; i++) {
    close_runner(&engine->runners[i]);
  }
  while ((session = pop(&engine->reads)) != NULL || (session = pop(&engine->writes)) != NULL) {
    session_destroy(session);
  }
  session_destroy(engine->lease);
  plung_cond_destroy(&engine->read_ready);
  plung_cond_destroy(&engine->write_ready);
  plung_cond_destroy(&engine->space);
  plung_cond_destroy(&engine->changed);
  plung_mutex_destroy(&engine->mutex);
  plung_secret_free(engine->auth_key, sizeof(*engine->auth_key));
  plung_free(engine->path);
}

static int start_threads(plung_engine_t *engine) {
  uint32_t i;

  for (i = 0U; i <= engine->worker_count; i++) {
    runner_t *runner = &engine->runners[i];
    int rc =
        plung_thread_start(&runner->thread, is_writer(runner) ? writer_main : worker_main, runner);

    if (rc != PLUNG_OK) {
      return rc;
    }
    runner->started = 1;
  }
  return PLUNG_OK;
}

static char *copy_text(const char *text) {
  const size_t size = strlen(text) + 1U;
  char *copy = (char *)plung_malloc(size);

  if (copy != NULL) {
    memcpy(copy, text, size);
  }
  return copy;
}

int plung_engine_create(const plung_engine_opts_t *opts, plung_engine_t **out) {
  plung_engine_t *engine = (plung_engine_t *)plung_calloc(1U, sizeof(*engine));
  uint32_t i;
  int rc;

  *out = NULL;
  if (engine == NULL) {
    return PLUNG_ERR_NOMEM;
  }
  engine->auth_key = (plung_crypto_key_t *)plung_secret_alloc(sizeof(*engine->auth_key));
  rc = (engine->auth_key != NULL) ? create_locks(engine) : PLUNG_ERR_NOMEM;
  if (rc != PLUNG_OK) {
    plung_secret_free(engine->auth_key, sizeof(*engine->auth_key));
    plung_free(engine);
    return rc;
  }
  atomic_init(&engine->stopping, 0);
  atomic_init(&engine->policy_epoch, 0U);
  *engine->auth_key = *opts->auth_key;
  engine->limits = opts->limits;
  set_limits(&engine->limits);
  engine->wake = opts->wake;
  engine->wake_user = opts->wake_user;
  engine->log = opts->log;
  engine->log_user = opts->log_user;
  engine->event = opts->event;
  engine->event_user = opts->event_user;
  engine->auditor = opts->auditor;
  engine->test_point = opts->test_point;
  engine->test_user = opts->test_user;
  engine->path = copy_text(opts->path);
  rc = (engine->path != NULL) ? PLUNG_OK : PLUNG_ERR_NOMEM;
  engine->checkpoint_due = 1; /* a crash may have come before the one of a policy change */
  engine->worker_count = choose_worker_count(opts->workers);
  (void)sqlite3_hard_heap_limit64(PLUNG_ENGINE_DB_MEMORY); /* for the whole process */
  plung_registry_init(&engine->registry, opts->policy);
  run_enable_det(engine, opts->policy->entries, opts->policy->count);
  for (i = 0U; rc == PLUNG_OK && i <= engine->worker_count; i++) {
    rc = open_runner(engine, i, opts->path);
  }
  if (rc == PLUNG_OK) {
    rc = run_check_policy(&engine->runners[engine->worker_count], opts->policy->version);
  }
  if (rc == PLUNG_OK) {
    if (engine->auditor != NULL) {
      plung_auditor_set_wake(engine->auditor, on_audit_event, engine);
    }
    rc = start_threads(engine);
  }
  if (rc != PLUNG_OK) {
    tear_down(engine);
    plung_free(engine); /* the policy stays with the caller */
    return rc;
  }
  run_report(engine, PLUNG_EVENT_POLICY_LOADED);
  *out = engine;
  return PLUNG_OK;
}

void plung_engine_destroy(plung_engine_t *engine) {
  if (engine != NULL) {
    tear_down(engine);
    plung_registry_destroy(&engine->registry);
    plung_free(engine);
  }
}
