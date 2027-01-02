/*
 * Executes one request on the thread of a runner, see engine_impl.h.
 *
 * Every statement runs in a transaction whose first act is to compare the
 * policy version in the database with the snapshot in use, so a statement
 * never meets data that belongs to another policy.
 */
#include <plung/plung_alloc.h>
#include <plung/plung_bytes.h>
#include <plung/plung_change.h>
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

#include <stdarg.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define STMT_ID_LEN 4U
#define ROW_COUNT_LEN 2U
#define DONE_LEN 8U

static int fail(plung_fault_t *fault, plung_err_code_t code, const char *text) {
  fault->code = code;
  fault->text = text;
  fault->detail = 0;
  fault->fatal = 0;
  fault->event.kind = PLUNG_EVENT_NONE;
  return PLUNG_ERR_STATE;
}

/* ------------------------------------------------------------------ */
/* Replies                                                             */
/* ------------------------------------------------------------------ */

static size_t format_text(char *dst, size_t cap, const char *format, ...) {
  va_list args;
  int len;

  va_start(args, format);
  len = plung_error_format(dst, cap, format, args);
  va_end(args);
  return (len > 0) ? (size_t)len : 0U;
}

/* Append a frame; without memory for it the connection cannot go on. */
static int add_reply(frame_list_t *reply, plung_msg_type_t type, plung_bytes_t payload) {
  frame_t *frame = frame_create((uint8_t)type, payload);

  if (frame == NULL) {
    return 1;
  }
  frame_append(reply, frame);
  return 0;
}

static uint32_t request_stmt_id(const session_t *session) {
  return (session->type == (uint8_t)PLUNG_MSG_EXEC && session->payload_len >= STMT_ID_LEN)
             ? plung_wire_get_u32(session->payload)
             : PLUNG_ERR_STMT_NONE;
}

void run_report(const plung_engine_t *engine, plung_event_kind_t kind) {
  plung_event_t event;

  if (engine->event != NULL) {
    memset(&event, 0, sizeof(event));
    event.kind = kind;
    event.stmt_id = PLUNG_ERR_STMT_NONE;
    engine->event(engine->event_user, &event);
  }
}

/* Report the event of a fault, if there is one. */
static void report_fault(const runner_t *runner, plung_fault_t *fault) {
  const plung_engine_t *engine = runner->engine;

  if (engine->event != NULL && fault->event.kind != PLUNG_EVENT_NONE) {
    fault->event.conn_id = runner->session->conn_id;
    fault->event.stmt_id = request_stmt_id(runner->session);
    engine->event(engine->event_user, &fault->event);
  }
}

int run_refuse(const runner_t *runner, const plung_fault_t *fault, frame_list_t *reply) {
  char text[PLUNG_ERROR_MSG_MAX + 1U];
  uint8_t payload[PLUNG_ERROR_PAYLOAD_MAX];
  plung_error_frame_t error;
  size_t len = 0U;

  error.code = (uint16_t)fault->code;
  error.flags = plung_err_default_flags(fault->code);
  if (fault->fatal) {
    error.flags |= PLUNG_ERR_FLAG_FATAL_CONN;
  }
  error.msg = text;
  error.msg_len = (uint16_t)format_text(text, sizeof(text), fault->text, fault->detail);
  error.stmt_id = request_stmt_id(runner->session);
  if (plung_error_frame_encode(&error, payload, sizeof(payload), &len) != 0) {
    return 1;
  }
  return add_reply(reply, PLUNG_MSG_ERR, plung_bytes(payload, len)) ||
         (error.flags & PLUNG_ERR_FLAG_FATAL_CONN) != 0U;
}

static int reply_done(frame_list_t *reply, uint64_t row_count) {
  uint8_t payload[DONE_LEN];

  plung_wire_put_u64(payload, row_count);
  return add_reply(reply, PLUNG_MSG_DONE, plung_bytes(payload, sizeof(payload)));
}

/* ------------------------------------------------------------------ */
/* Time limits                                                         */
/* ------------------------------------------------------------------ */

/* The end of the client's transaction, or never. */
static uint64_t txn_deadline(const runner_t *runner) {
  const session_t *session = runner->session;

  return (session != NULL && session->txn == TXN_ACTIVE)
             ? session->txn_began + runner->engine->limits.txn_total_ms
             : UINT64_MAX;
}

/* SQLite asks this regularly while a statement of a client runs. */
static int should_stop(void *user) {
  runner_t *runner = (runner_t *)user;
  uint64_t now;

  if (atomic_load(&runner->engine->stopping)) {
    return 1;
  }
  if (runner->session == NULL) {
    return 0;
  }
  now = plung_now_ms();
  return atomic_load(&runner->session->closed) ||
         now - runner->step_began + runner->step_spent >= runner->engine->limits.statement_ms ||
         now >= txn_deadline(runner);
}

static plung_step_t step(runner_t *runner, plung_stmt_t *stmt, plung_fault_t *fault) {
  plung_step_t result;

  runner->step_began = plung_now_ms();
  result = plung_stmt_step(stmt, fault);
  runner->step_spent += plung_now_ms() - runner->step_began;
  return result;
}

/* ------------------------------------------------------------------ */
/* Transactions                                                        */
/* ------------------------------------------------------------------ */

int run_open(runner_t *runner) {
  sqlite3 *db = plung_dbconn_db(runner->conn);
  const char *begin = is_writer(runner) ? "BEGIN IMMEDIATE" : "BEGIN";
  int rc = sqlite3_prepare_v3(db, begin, -1, SQLITE_PREPARE_PERSISTENT, &runner->begin, NULL);

  if (rc == SQLITE_OK) {
    rc = sqlite3_prepare_v3(db,
                            "SELECT value FROM plunged_meta WHERE name = "
                            "'" PLUNG_META_POLICY_VERSION "'",
                            -1, SQLITE_PREPARE_PERSISTENT, &runner->version, NULL);
  }
  if (rc == SQLITE_OK) {
    rc = sqlite3_prepare_v3(db, "COMMIT", -1, SQLITE_PREPARE_PERSISTENT, &runner->commit, NULL);
  }
  plung_dbconn_set_watch(runner->conn, should_stop, runner);
  return plung_db_status(rc);
}

void run_close(runner_t *runner) {
  (void)sqlite3_finalize(runner->begin);
  (void)sqlite3_finalize(runner->version);
  (void)sqlite3_finalize(runner->commit);
}

static int run_once(sqlite3_stmt *stmt) {
  (void)sqlite3_step(stmt);
  return sqlite3_reset(stmt); /* repeats the error of the step */
}

static void rollback(const runner_t *runner) {
  sqlite3 *db = plung_dbconn_db(runner->conn);

  if (!sqlite3_get_autocommit(db)) {
    (void)plung_db_run(db, "ROLLBACK");
  }
}

static int has_version(const runner_t *runner, uint64_t expected, int *same) {
  int rc = sqlite3_step(runner->version);

  *same = rc == SQLITE_ROW && sqlite3_column_type(runner->version, 0) == SQLITE_INTEGER &&
          (uint64_t)sqlite3_column_int64(runner->version, 0) == expected;
  rc = sqlite3_reset(runner->version);
  return rc;
}

int run_check_policy(const runner_t *writer, uint64_t version) {
  int same = 0;
  int rc = plung_db_status(has_version(writer, version, &same));

  return (rc == PLUNG_OK && !same) ? PLUNG_ERR_STATE : rc;
}

/* Give the snapshot back; wakes the writer if it waits to free old ones. */
static void release(const runner_t *runner) {
  if (plung_registry_release(&runner->engine->registry, runner->index)) {
    plung_mutex_lock(&runner->engine->mutex);
    plung_cond_signal(&runner->engine->write_ready);
    plung_mutex_unlock(&runner->engine->mutex);
  }
}

/* Wait until no policy change is between its commit and its publication.
 * Returns 0 if there was none since `epoch` was read. */
static int wait_for_change(plung_engine_t *engine, unsigned int epoch) {
  unsigned int now;

  plung_mutex_lock(&engine->mutex);
  while (((now = atomic_load(&engine->policy_epoch)) & 1U) != 0U &&
         !atomic_load(&engine->stopping)) {
    plung_cond_wait(&engine->changed, &engine->mutex);
  }
  plung_mutex_unlock(&engine->mutex);
  return now != epoch;
}

/* Open a transaction together with the policy that belongs to it. */
static int begin(runner_t *runner, const plung_policy_t **policy, plung_fault_t *fault) {
  plung_engine_t *engine = runner->engine;
  int same = 0;

  for (;;) {
    unsigned int epoch = atomic_load(&engine->policy_epoch);
    int rc;

    *policy = plung_registry_acquire(&engine->registry, runner->index);
    rc = run_once(runner->begin);
    if (rc == SQLITE_OK) {
      rc = has_version(runner, (*policy)->version, &same);
    }
    if (rc == SQLITE_OK && same) {
      return PLUNG_OK;
    }
    rollback(runner);
    if (rc != SQLITE_OK) {
      return plung_fault_sqlite(fault, rc);
    }
    if (atomic_load(&engine->stopping)) {
      return fail(fault, PLUNG_ERR_DB_ERROR, "shutting down");
    }
    /* Let go of the snapshot before waiting. */
    release(runner);
    *policy = NULL;
    if (!wait_for_change(engine, epoch)) {
      rc = fail(fault, PLUNG_ERR_POLICY_TAMPERED, "the stored policy was changed");
      memset(&fault->event, 0, sizeof(fault->event));
      fault->event.kind = PLUNG_EVENT_POLICY_TAMPERED;
      return rc;
    }
  }
}

/* Commit, or roll back if that fails. */
static int commit(const runner_t *runner, plung_fault_t *fault) {
  int rc = run_once(runner->commit);

  if (rc != SQLITE_OK) {
    rc = plung_fault_sqlite(fault, rc);
    rollback(runner);
    return rc;
  }
  return PLUNG_OK;
}

int run_begin(runner_t *runner, const plung_policy_t **policy, plung_fault_t *fault) {
  return begin(runner, policy, fault);
}

void run_release(const runner_t *runner) { release(runner); }

void run_end(const runner_t *runner, const plung_policy_t *policy) {
  rollback(runner);
  if (policy != NULL) {
    release(runner);
  }
}

/* ------------------------------------------------------------------ */
/* Rows                                                                */
/* ------------------------------------------------------------------ */

/* Send or keep a ROWS frame with this payload. */
static int send_rows(runner_t *runner, plung_bytes_t payload, plung_fault_t *fault) {
  frame_t *frame = frame_create((uint8_t)PLUNG_MSG_ROWS, payload);

  if (frame == NULL) {
    return fail(fault, PLUNG_ERR_INTERNAL, "out of memory");
  }
  if (!runner->hold) {
    return engine_emit(runner, frame, fault);
  }
  frame_append(&runner->held, frame);
  return (runner->held.bytes <= HELD_BYTES_MAX)
             ? PLUNG_OK
             : fail(fault, PLUNG_ERR_INTERNAL, "the write returns too many rows");
}

static int flush_rows(runner_t *runner, plung_fault_t *fault) {
  int rc;

  if (runner->rows_count == 0U) {
    return PLUNG_OK;
  }
  plung_wire_put_u16(runner->rows, runner->rows_count);
  rc = send_rows(runner, plung_bytes(runner->rows, runner->rows_len), fault);
  plung_memzero(runner->rows, runner->rows_len);
  runner->rows_len = ROW_COUNT_LEN;
  runner->rows_count = 0U;
  return rc;
}

/* A row above the chunk limit has a frame for itself, up to the largest frame
 * there is. */
static int add_large_row(runner_t *runner, plung_stmt_t *stmt, const plung_policy_t *policy,
                         plung_fault_t *fault) {
  plung_buf_t out = plung_buf(plung_malloc(PLUNG_MAX_PAYLOAD), PLUNG_MAX_PAYLOAD);
  int rc;

  if (out.ptr == NULL) {
    return fail(fault, PLUNG_ERR_INTERNAL, "out of memory");
  }
  plung_wire_put_u16(out.ptr, 1U);
  out.len = ROW_COUNT_LEN;
  rc = plung_stmt_row(stmt, policy, &out, fault);
  if (rc == PLUNG_OK) {
    rc = send_rows(runner, plung_bytes(out.ptr, out.len), fault);
  } else if (rc == PLUNG_ERR_RANGE) {
    rc = fail(fault, PLUNG_ERR_INTERNAL, "a row is larger than 1 MiB");
  }
  plung_memzero(out.ptr, out.len);
  plung_free(out.ptr);
  return rc;
}

static int add_row(runner_t *runner, plung_stmt_t *stmt, const plung_policy_t *policy,
                   plung_fault_t *fault) {
  int rc = PLUNG_ERR_RANGE;
  int attempt;

  for (attempt = 0; rc == PLUNG_ERR_RANGE && attempt < 2; attempt++) {
    plung_buf_t out;

    if (attempt > 0) {
      if (runner->rows_count == 0U) {
        break;
      }
      rc = flush_rows(runner, fault); /* full: begin the next frame */
      if (rc != PLUNG_OK) {
        return rc;
      }
    }
    out.ptr = runner->rows;
    out.cap = ROWS_PAYLOAD_MAX;
    out.len = runner->rows_len;
    rc = plung_stmt_row(stmt, policy, &out, fault);
    runner->rows_len = out.len;
  }
  if (rc == PLUNG_ERR_RANGE) {
    return add_large_row(runner, stmt, policy, fault);
  }
  if (rc != PLUNG_OK) {
    return rc;
  }
  runner->rows_count++;
  return (runner->rows_count == PLUNG_ROWS_MAX_ROWS) ? flush_rows(runner, fault) : PLUNG_OK;
}

/* ------------------------------------------------------------------ */
/* Statements                                                          */
/* ------------------------------------------------------------------ */

typedef struct execution {
  const plung_policy_t *policy;
  plung_request_t request;
  plung_bytes_t description; /* what the client was told about the statement */
  plung_bytes_t params;
  uint64_t row_count; /* rows returned, else rows changed */
} execution_t;

static int fetch_rows(runner_t *runner, plung_stmt_t *stmt, execution_t *run, plung_step_t first,
                      plung_fault_t *fault) {
  plung_step_t at = first;
  int rc = PLUNG_OK;

  while (at == PLUNG_STEP_ROW) {
    if (plung_stmt_column_count(stmt) > 0U) {
      rc = add_row(runner, stmt, run->policy, fault);
      if (rc != PLUNG_OK) {
        return rc;
      }
      run->row_count++;
    }
    at = step(runner, stmt, fault);
  }
  if (at != PLUNG_STEP_DONE) {
    return PLUNG_ERR_STATE; /* the step has set the fault */
  }
  return flush_rows(runner, fault);
}

static void drop_description(plung_buf_t *description) {
  if (description->ptr != NULL) {
    plung_memzero(description->ptr, description->len);
    plung_free(description->ptr);
  }
  *description = plung_buf(NULL, 0U);
}

/* The schema may have changed since PREPARE, and with it what `*` stands for.
 * The client would take the values for those of other columns. */
static int check_columns(const plung_stmt_t *stmt, plung_bytes_t told, plung_fault_t *fault) {
  plung_buf_t now;
  int same;
  int rc = plung_stmt_describe(stmt, &now, fault);

  if (rc != PLUNG_OK) {
    return rc;
  }
  same = now.len == told.len && memcmp(now.ptr, told.ptr, now.len) == 0;
  drop_description(&now);
  return same ? PLUNG_OK
              : fail(fault, PLUNG_ERR_INTERNAL, "the columns have changed, prepare it again");
}

/* Run a statement inside the open transaction. The one that the connection kept
 * may be from before a change of the schema. Then it is compiled again, once. */
static int execute(runner_t *runner, execution_t *run, plung_fault_t *fault) {
  sqlite3 *db = plung_dbconn_db(runner->conn);
  sqlite3_int64 changes = sqlite3_total_changes64(db);
  plung_step_t first = PLUNG_STEP_STALE;
  int attempt;
  int rc = PLUNG_ERR_STATE;

  runner->step_spent = 0U;
  runner->waited = 0U;
  runner->rows_len = ROW_COUNT_LEN;
  runner->rows_count = 0U;
  for (attempt = 0; first == PLUNG_STEP_STALE && attempt < 2; attempt++) {
    plung_stmt_t *stmt = NULL;

    rc = (attempt == 0)
             ? plung_stmt_get(runner->conn, run->policy, &run->request, &stmt, fault)
             : plung_stmt_compile(runner->conn, run->policy, &run->request, &stmt, fault);
    if (rc != PLUNG_OK) {
      return rc;
    }
    rc = check_columns(stmt, run->description, fault);
    if (rc == PLUNG_ERR_STATE && attempt == 0) {
      plung_stmt_done(stmt);
      continue;
    }
    if (rc == PLUNG_OK) {
      rc = plung_stmt_bind(stmt, run->policy, run->params, fault);
    }
    if (rc != PLUNG_OK) {
      plung_stmt_done(stmt);
      return rc;
    }
    first = step(runner, stmt, fault);
    rc =
        (first == PLUNG_STEP_STALE) ? PLUNG_ERR_STATE : fetch_rows(runner, stmt, run, first, fault);
    if (rc == PLUNG_OK && plung_stmt_column_count(stmt) == 0U &&
        sqlite3_total_changes64(db) != changes) {
      run->row_count = (uint64_t)sqlite3_changes64(db);
    }
    plung_stmt_done(stmt);
  }
  plung_memzero(runner->rows, runner->rows_len);
  return rc;
}

static int prepare(const runner_t *runner, const plung_policy_t *policy, frame_list_t *reply,
                   plung_fault_t *fault) {
  session_t *session = runner->session;
  plung_buf_t description;
  plung_request_t request;
  frame_t *frame;
  plung_stmt_t *stmt = NULL;
  plung_stmt_class_t kind;
  int rc;

  if (plung_request_parse(plung_bytes(session->payload, session->payload_len), &request) !=
      PLUNG_OK) {
    (void)fail(fault, PLUNG_ERR_INTERNAL, "malformed PREPARE");
    fault->fatal = 1;
    return PLUNG_ERR_FORMAT;
  }
  /* Not one that was kept: the client is told the columns. */
  rc = plung_stmt_compile(runner->conn, policy, &request, &stmt, fault);
  if (rc != PLUNG_OK) {
    return rc;
  }
  kind = plung_stmt_class(stmt);
  rc = plung_stmt_describe(stmt, &description, fault);
  plung_stmt_done(stmt);
  if (rc != PLUNG_OK) {
    return rc;
  }
  frame = frame_create((uint8_t)PLUNG_MSG_PREPARED, plung_bytes(description.ptr, description.len));
  if (frame == NULL) {
    drop_description(&description);
    return fail(fault, PLUNG_ERR_INTERNAL, "out of memory");
  }
  plung_wire_put_u32(frame->payload, session_add_handle(session, kind, &description));
  frame_append(reply, frame);
  return PLUNG_OK;
}

/* ------------------------------------------------------------------ */
/* Requests                                                            */
/* ------------------------------------------------------------------ */

/* Everything that needs no write access. */
static int serve_read(runner_t *runner, execution_t *run, frame_list_t *reply,
                      plung_fault_t *fault) {
  int rc = begin(runner, &run->policy, fault);

  if (rc == PLUNG_OK) {
    rc = (runner->session->type == (uint8_t)PLUNG_MSG_PREPARE)
             ? prepare(runner, run->policy, reply, fault)
             : execute(runner, run, fault);
    rollback(runner);
  }
  if (run->policy != NULL) {
    release(runner);
  }
  return rc;
}

/* A write of its own transaction. */
static int serve_write(runner_t *runner, execution_t *run, plung_fault_t *fault) {
  int rc = begin(runner, &run->policy, fault);

  if (rc == PLUNG_OK) {
    rc = plung_dbconn_check_writes(runner->conn, run->policy);
    if (rc != PLUNG_OK) {
      (void)fail(fault, PLUNG_ERR_DB_ERROR, "cannot read the schema");
    }
  }
  if (rc == PLUNG_OK) {
    runner->hold = 1;
    rc = execute(runner, run, fault);
    runner->hold = 0;
  }
  if (rc == PLUNG_OK) {
    rc = commit(runner, fault);
  }
  rollback(runner);
  (void)plung_dbconn_check_writes(runner->conn, NULL);
  if (run->policy != NULL) {
    release(runner);
  }
  return rc;
}

static int start_txn(runner_t *runner, plung_fault_t *fault) {
  session_t *session = runner->session;
  const plung_policy_t *policy = NULL;
  int rc = begin(runner, &policy, fault);

  if (policy != NULL) {
    release(runner);
  }
  if (rc == PLUNG_OK) {
    session->txn = TXN_ACTIVE;
    session->txn_began = plung_now_ms();
  }
  return rc;
}

/* Something may have ended the transaction: COMMIT, an error that makes SQLite
 * roll back, or a refused row. */
static void update_txn(runner_t *runner, plung_stmt_class_t kind, int rc) {
  session_t *session = runner->session;

  if (plung_dbconn_write_refused(runner->conn)) {
    rollback(runner);
  }
  if (session->txn == TXN_ACTIVE && sqlite3_get_autocommit(plung_dbconn_db(runner->conn))) {
    int expected = rc == PLUNG_OK && (kind == PLUNG_STMT_COMMIT || kind == PLUNG_STMT_ROLLBACK);
    session->txn = expected ? TXN_NONE : TXN_LOST;
  }
}

/* A statement of the client that has a transaction open. No policy change can
 * come between, because this client has the writer. */
static int serve_in_txn(runner_t *runner, plung_stmt_class_t kind, execution_t *run,
                        frame_list_t *reply, plung_fault_t *fault) {
  sqlite3 *db = plung_dbconn_db(runner->conn);
  int rc;

  run->policy = plung_registry_acquire(&runner->engine->registry, runner->index);
  rc = plung_dbconn_check_writes(runner->conn, run->policy);
  if (rc != PLUNG_OK) {
    (void)fail(fault, PLUNG_ERR_DB_ERROR, "cannot read the schema");
  } else if (runner->session->type == (uint8_t)PLUNG_MSG_PREPARE) {
    rc = prepare(runner, run->policy, reply, fault);
  } else if (kind == PLUNG_STMT_BEGIN) {
    rc = fail(fault, PLUNG_ERR_INTERNAL, "a transaction is open already");
  } else if (kind == PLUNG_STMT_COMMIT) {
    rc = run_once(runner->commit);
    if (rc != SQLITE_OK) {
      rc = plung_fault_sqlite(fault, rc); /* the client may repair it and try again */
    }
  } else if (kind == PLUNG_STMT_ROLLBACK) {
    rc = plung_db_run(db, "ROLLBACK");
    if (rc != PLUNG_OK) {
      (void)fail(fault, PLUNG_ERR_DB_ERROR, "rollback failed");
    }
  } else {
    rc = execute(runner, run, fault);
  }
  update_txn(runner, kind, rc);
  (void)plung_dbconn_check_writes(runner->conn, NULL);
  release(runner);
  return rc;
}

/* The transaction was rolled back for the client, which has to know that
 * before anything else happens. */
static int serve_after_loss(session_t *session, plung_stmt_class_t kind, plung_fault_t *fault) {
  if (kind == PLUNG_STMT_ROLLBACK || kind == PLUNG_STMT_COMMIT) {
    session->txn = TXN_NONE;
  }
  return (kind == PLUNG_STMT_ROLLBACK)
             ? PLUNG_OK
             : fail(fault, PLUNG_ERR_TXN_ROLLED_BACK, "the transaction was rolled back");
}

static int is_txn_control(plung_stmt_class_t kind) {
  return kind != PLUNG_STMT_READ && kind != PLUNG_STMT_WRITE;
}

static int serve_exec(runner_t *runner, plung_stmt_class_t kind, execution_t *run,
                      frame_list_t *reply, plung_fault_t *fault) {
  session_t *session = runner->session;

  if (is_txn_control(kind) && run->params.len != 0U) {
    return fail(fault, PLUNG_ERR_INTERNAL, "wrong number of parameters");
  }
  if (session->txn == TXN_LOST) {
    return serve_after_loss(session, kind, fault);
  }
  if (session->txn == TXN_ACTIVE) {
    return serve_in_txn(runner, kind, run, reply, fault);
  }
  switch (kind) {
  case PLUNG_STMT_READ:
    return serve_read(runner, run, reply, fault);
  case PLUNG_STMT_WRITE:
    return serve_write(runner, run, fault);
  case PLUNG_STMT_BEGIN:
    return start_txn(runner, fault);
  default:
    return fail(fault, PLUNG_ERR_INTERNAL, "no transaction is open");
  }
}

/* A request of plungctl. It has nothing to do with a transaction. */
static int serve_control(runner_t *runner, frame_list_t *reply, plung_fault_t *fault) {
  const session_t *session = runner->session;
  plung_buf_t answer = plung_buf(NULL, 0U);
  int rc = reencrypt_control(runner, plung_bytes(session->payload, session->payload_len), &answer);

  if (rc == PLUNG_ERR_FORMAT) {
    (void)fail(fault, PLUNG_ERR_INTERNAL, "malformed CONTROL");
    fault->fatal = 1;
    return rc;
  }
  if (rc == PLUNG_OK &&
      add_reply(reply, PLUNG_MSG_CONTROL_ANSWER, plung_bytes(answer.ptr, answer.len)) != 0) {
    rc = PLUNG_ERR_NOMEM;
  }
  plung_free(answer.ptr);
  return (rc == PLUNG_OK) ? rc : fail(fault, PLUNG_ERR_INTERNAL, "out of memory");
}

static int serve(runner_t *runner, execution_t *run, frame_list_t *reply, plung_fault_t *fault) {
  session_t *session = runner->session;
  const handle_t *handle;

  if (session->type == (uint8_t)PLUNG_MSG_CONTROL) {
    return serve_control(runner, reply, fault);
  }
  if (session->type == (uint8_t)PLUNG_MSG_PREPARE) {
    return (session->txn == TXN_ACTIVE) ? serve_in_txn(runner, PLUNG_STMT_READ, run, reply, fault)
                                        : serve_read(runner, run, reply, fault);
  }
  if (session->payload_len < STMT_ID_LEN) {
    (void)fail(fault, PLUNG_ERR_INTERNAL, "malformed EXEC");
    fault->fatal = 1;
    return PLUNG_ERR_FORMAT;
  }
  handle = session_find_handle(session, plung_wire_get_u32(session->payload));
  if (handle == NULL) {
    return fail(fault, PLUNG_ERR_INTERNAL, "unknown statement, prepare it again");
  }
  if (plung_request_parse(plung_bytes(handle->request, handle->request_len), &run->request) !=
      PLUNG_OK) {
    return fail(fault, PLUNG_ERR_INTERNAL, "malformed PREPARE");
  }
  run->description = plung_bytes(handle->description, handle->description_len);
  run->params =
      plung_bytes(session->payload + STMT_ID_LEN, session->payload_len - (size_t)STMT_ID_LEN);
  return serve_exec(runner, handle->kind, run, reply, fault);
}

int run_request(runner_t *runner, frame_list_t *reply) {
  execution_t run;
  plung_fault_t fault;
  int is_exec = runner->session->type == (uint8_t)PLUNG_MSG_EXEC;
  int rc;

  memset(&run, 0, sizeof(run));
  (void)fail(&fault, PLUNG_ERR_INTERNAL, "internal error");
  rc = serve(runner, &run, reply, &fault);
  if (rc != PLUNG_OK) {
    frame_list_clear(&runner->held);
    report_fault(runner, &fault);
    return run_refuse(runner, &fault, reply);
  }
  frame_list_move(reply, &runner->held);
  return is_exec ? reply_done(reply, run.row_count) : 0;
}

void run_abandon(runner_t *runner) { rollback(runner); }

/* ------------------------------------------------------------------ */
/* Policy changes                                                      */
/* ------------------------------------------------------------------ */

void run_enable_det(const plung_engine_t *engine, const plung_policy_entry_t *entries,
                    size_t count) {
  size_t i;

  for (i = 0U; i < count && !plung_crypto_det_enabled(); i++) {
    if (entries[i].mode == (uint8_t)PLUNG_MODE_DETERMINISTIC) {
      plung_crypto_set_det_enabled(1);
      if (engine->log != NULL) {
        engine->log(engine->log_user, "deterministic encryption is in use, which is experimental: "
                                      "equal values can be recognized in the database");
      }
    }
  }
}

/* Commit the new policy and publish it. Readers that notice the difference
 * meanwhile wait for the epoch to become even again. */
static int install(runner_t *runner, plung_policy_t *next) {
  plung_engine_t *engine = runner->engine;
  int rc;

  (void)atomic_fetch_add(&engine->policy_epoch, 1U);
  rc = plung_db_status(run_once(runner->commit));
  if (rc == PLUNG_OK) {
    plung_registry_publish(&engine->registry, next);
  } else {
    rollback(runner);
    plung_policy_destroy(next);
  }
  plung_mutex_lock(&engine->mutex);
  (void)atomic_fetch_add(&engine->policy_epoch, 1U);
  plung_cond_broadcast(&engine->changed);
  plung_mutex_unlock(&engine->mutex);
  return rc;
}

int run_change(runner_t *runner, const plung_policy_change_t *change) {
  plung_engine_t *engine = runner->engine;
  const plung_policy_t *policy = NULL;
  plung_policy_t *next = NULL;
  plung_fault_t fault;
  int rc = begin(runner, &policy, &fault);

  if (rc == PLUNG_OK) {
    run_enable_det(engine, change->entries, change->count);
    rc = plung_policy_change_apply(runner->conn, engine->auth_key, policy, change, &next);
  } else if (fault.code == PLUNG_ERR_POLICY_TAMPERED) {
    rc = PLUNG_ERR_TAMPERED;
    run_report(engine, PLUNG_EVENT_POLICY_TAMPERED);
  }
  if (policy != NULL) {
    (void)plung_registry_release(&engine->registry, runner->index);
  }
  if (rc == PLUNG_OK) {
    rc = install(runner, next);
    if (rc == PLUNG_OK) {
      run_report(engine, PLUNG_EVENT_POLICY_LOADED);
    }
  }
  rollback(runner);
  engine->checkpoint_due = engine->checkpoint_due || rc == PLUNG_OK;
  return rc;
}

int run_checkpoint(runner_t *runner) {
  sqlite3 *db = plung_dbconn_db(runner->conn);
  int rc;

  (void)sqlite3_busy_timeout(db, 0);
  rc = sqlite3_wal_checkpoint_v2(db, "main", SQLITE_CHECKPOINT_TRUNCATE, NULL, NULL);
  (void)sqlite3_busy_timeout(db, PLUNG_DB_BUSY_MS);
  return (rc & 0xFF) != SQLITE_BUSY;
}
