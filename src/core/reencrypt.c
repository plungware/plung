/* The job that gives stored values the current key, see reencrypt.h. */
#include "reencrypt.h"

#include <plung/plung_alloc.h>
#include <plung/plung_bytes.h>
#include <plung/plung_change.h>
#include <plung/plung_control.h>
#include <plung/plung_crypto.h>
#include <plung/plung_db.h>
#include <plung/plung_engine.h>
#include <plung/plung_err.h>
#include <plung/plung_event.h>
#include <plung/plung_io.h>
#include <plung/plung_keyring.h>
#include <plung/plung_mem.h>
#include <plung/plung_policy.h>
#include <plung/plung_registry.h>
#include <plung/plung_serialize.h>
#include <plung/plung_statement.h>
#include <plung/plung_status.h>
#include <plung/plung_thread.h>

#include "engine_impl.h"

#include <sqlite3.h>

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* A worker leaves the step to others that long while clients wait. */
#define SCAN_PATIENCE_MS 50U
/* Writes of clients that may go first while a batch waits. */
#define WRITES_FIRST 8U
/* How long and how far one step reads, if there is little to do. */
#define SCAN_MS 50U
#define SCAN_ROWS 4096U
/* With a limit of speed: batches in a second. */
#define BATCHES_PER_SECOND 4U
/* Frames of the WAL at which SQLite usually copies them into the database, and
 * the number that may be left because a reader needs them. */
#define WAL_CHECKPOINT 1000
#define WAL_LIMIT 16384
#define WAL_RETRY_MS 100U

/* ------------------------------------------------------------------ */
/* Steps                                                               */
/* ------------------------------------------------------------------ */

int reencrypt_claim_scan(plung_engine_t *engine, int busy) {
  reencrypt_t *job = &engine->job;
  const uint64_t now = plung_now_ms();

  if (job->step != STEP_SCAN || now < job->not_before ||
      (busy && now < job->ready_since + SCAN_PATIENCE_MS)) {
    return 0;
  }
  job->step = STEP_TAKEN;
  return 1;
}

int reencrypt_claim_write(plung_engine_t *engine, int busy) {
  reencrypt_t *job = &engine->job;

  if (job->step != STEP_WRITE || plung_now_ms() < job->not_before) {
    return 0;
  }
  if (busy && job->overtaken < WRITES_FIRST) {
    job->overtaken++;
    return 0;
  }
  job->step = STEP_TAKEN;
  return 1;
}

uint32_t reencrypt_wait_ms(const plung_engine_t *engine, job_step_t step) {
  const reencrypt_t *job = &engine->job;
  const uint64_t now = plung_now_ms();
  uint64_t left;

  if (job->step != step) {
    return UINT32_MAX;
  }
  left = (job->not_before > now) ? job->not_before - now : 0U;
  return (left < UINT32_MAX) ? (uint32_t)left : UINT32_MAX;
}

/* The next step, and when it may be taken. */
typedef struct turn {
  job_step_t step;
  uint64_t not_before;
} turn_t;

/* Let somebody take the next step. */
static void hand_over(plung_engine_t *engine, turn_t turn) {
  reencrypt_t *job = &engine->job;

  plung_mutex_lock(&engine->mutex);
  job->step = job->stop ? STEP_WRITE : turn.step; /* the writer ends it */
  job->not_before = job->stop ? 0U : turn.not_before;
  job->ready_since = plung_now_ms();
  job->overtaken = 0U;
  if (job->step == STEP_WRITE) {
    plung_cond_signal(&engine->write_ready);
  } else {
    plung_cond_broadcast(&engine->read_ready); /* any of them may get another task first */
  }
  plung_mutex_unlock(&engine->mutex);
}

/* ------------------------------------------------------------------ */
/* Memory                                                              */
/* ------------------------------------------------------------------ */

static void clear_key(row_key_t *key) {
  size_t i;

  for (i = 0U; i < REENCRYPT_KEY_MAX; i++) {
    sqlite3_value_free(key->part[i]);
    key->part[i] = NULL;
  }
}

static void clear_batch(job_batch_t *batch) {
  size_t i;

  for (i = 0U; i < batch->count; i++) {
    clear_key(&batch->rows[i].key);
    plung_free(batch->rows[i].before.ptr);
    plung_free(batch->rows[i].after.ptr);
  }
  clear_key(&batch->last);
  sqlite3_free(batch->update);
  memset(batch, 0, sizeof(*batch));
}

static void close_db(reencrypt_t *job) {
  plung_db_close(job->db);
  job->db = NULL;
  job->wal_waiting = 0;
}

/* Everything a running job needs. What STATUS tells stays. */
static void release_job(reencrypt_t *job) {
  if (job->batch != NULL) {
    clear_batch(job->batch);
    plung_free(job->batch);
    job->batch = NULL;
  }
  clear_key(&job->cursor);
  plung_free(job->targets);
  job->targets = NULL;
  close_db(job);
}

/* ------------------------------------------------------------------ */
/* Events                                                              */
/* ------------------------------------------------------------------ */

static void send_event(const plung_engine_t *engine, const plung_event_t *event) {
  if (engine->event != NULL) {
    engine->event(engine->event_user, event);
  }
}

static plung_event_t rule_event(plung_event_kind_t kind, const plung_policy_entry_t *rule) {
  plung_event_t event;

  memset(&event, 0, sizeof(event));
  event.kind = kind;
  event.stmt_id = PLUNG_ERR_STMT_NONE;
  event.algo = rule->algo;
  (void)snprintf(event.column, sizeof(event.column), "%s.%s", rule->table, rule->column);
  return event;
}

/* Tell how the work on the current column is. Without the mutex. */
static void report_phase(plung_engine_t *engine, plung_event_phase_t phase) {
  const reencrypt_t *job = &engine->job;
  plung_event_t event = rule_event(PLUNG_EVENT_ROTATE_REENCRYPT, &job->targets[job->current].rule);

  plung_mutex_lock(&engine->mutex);
  event.key_id = job->report.columns[job->current].key_id;
  event.count = job->report.columns[job->current].values;
  plung_mutex_unlock(&engine->mutex);
  event.phase = (uint8_t)phase;
  send_event(engine, &event);
}

/* ------------------------------------------------------------------ */
/* Progress                                                            */
/* ------------------------------------------------------------------ */

static int is_deterministic(const reencrypt_t *job) {
  return job->targets[job->current].rule.mode == (uint8_t)PLUNG_MODE_DETERMINISTIC;
}

static void begin_column(plung_engine_t *engine) {
  reencrypt_t *job = &engine->job;
  job_target_t *target = &job->targets[job->current];

  if (target->begun) {
    return;
  }
  target->begun = 1;
  plung_mutex_lock(&engine->mutex);
  job->report.columns[job->current].state = (uint8_t)PLUNG_JOB_RUNNING;
  if (!is_deterministic(job)) {
    job->report.columns[job->current].key_id = target->rule.key_id;
  }
  plung_mutex_unlock(&engine->mutex);
  report_phase(engine, PLUNG_PHASE_STARTED);
}

/* Settle the current column. */
static void end_column(plung_engine_t *engine, plung_job_state_t state, plung_job_reason_t reason) {
  reencrypt_t *job = &engine->job;
  plung_control_column_t *column = &job->report.columns[job->current];

  plung_mutex_lock(&engine->mutex);
  column->state = (uint8_t)state;
  column->reason = (uint8_t)reason;
  plung_mutex_unlock(&engine->mutex);
  if (job->targets[job->current].begun) {
    report_phase(engine, (state == PLUNG_JOB_DONE)      ? PLUNG_PHASE_FINISHED
                         : (state == PLUNG_JOB_STOPPED) ? PLUNG_PHASE_STOPPED
                                                        : PLUNG_PHASE_FAILED);
  }
}

/* The end of the job. The events are out before anybody can see it. */
static void end_job(plung_engine_t *engine, plung_job_state_t state, plung_job_reason_t reason) {
  reencrypt_t *job = &engine->job;

  release_job(job);
  plung_mutex_lock(&engine->mutex);
  job->report.state = (uint8_t)state;
  job->report.reason = (uint8_t)reason;
  job->report.ended = plung_now_ms();
  job->step = STEP_NONE;
  plung_mutex_unlock(&engine->mutex);
  engine->checkpoint_due = 1; /* the replaced values are still in the WAL */
}

/* The job cannot or shall not go on. */
static void break_off(plung_engine_t *engine, plung_job_state_t state, plung_job_reason_t reason) {
  end_column(engine, state, reason);
  end_job(engine, state, reason);
}

static void next_column(plung_engine_t *engine) {
  reencrypt_t *job = &engine->job;
  uint8_t reason = (uint8_t)PLUNG_JOB_REASON_NONE;
  uint16_t i;

  clear_key(&job->cursor);
  job->has_cursor = 0;
  job->pass = 1;
  job->pass_changed = 0;
  job->failed_before = job->report.failed_count;
  job->current++;
  if (job->current < job->report.count) {
    hand_over(engine, (turn_t){is_deterministic(job) ? STEP_WRITE : STEP_SCAN, job->not_before});
    return;
  }
  for (i = 0U; i < job->report.count && reason == (uint8_t)PLUNG_JOB_REASON_NONE; i++) {
    reason = job->report.columns[i].reason;
  }
  end_job(engine, (reason == (uint8_t)PLUNG_JOB_REASON_NONE) ? PLUNG_JOB_DONE : PLUNG_JOB_FAILED,
          (plung_job_reason_t)reason);
}

/* ------------------------------------------------------------------ */
/* Scan: what identifies a row                                         */
/* ------------------------------------------------------------------ */

/* The names of the columns that identify a row of the table. */
typedef struct row_shape {
  char *names[REENCRYPT_KEY_MAX];
  size_t count;
  int has_rowid;
} row_shape_t;

static void clear_shape(row_shape_t *shape) {
  size_t i;

  for (i = 0U; i < shape->count; i++) {
    sqlite3_free(shape->names[i]);
  }
  shape->count = 0U;
}

static int collect_names(sqlite3 *db, const char *sql, row_shape_t *shape, const char *table) {
  sqlite3_stmt *stmt = NULL;
  int step = sqlite3_prepare_v2(db, sql, -1, &stmt, NULL);
  int rc = PLUNG_OK;

  if (step == SQLITE_OK) {
    step = sqlite3_bind_text(stmt, 1, table, -1, SQLITE_STATIC);
  }
  if (step == SQLITE_OK) {
    step = sqlite3_step(stmt);
  }
  while (rc == PLUNG_OK && step == SQLITE_ROW) {
    char *name = NULL;

    if (shape->count == REENCRYPT_KEY_MAX) {
      rc = PLUNG_ERR_UNSUPPORTED;
    } else {
      name = sqlite3_mprintf("%s", (const char *)sqlite3_column_text(stmt, 0));
      rc = (name != NULL) ? PLUNG_OK : PLUNG_ERR_NOMEM;
    }
    if (rc == PLUNG_OK) {
      shape->names[shape->count] = name;
      shape->count++;
      step = sqlite3_step(stmt);
    }
  }
  (void)sqlite3_finalize(stmt);
  return (rc == PLUNG_OK) ? plung_db_status(step) : rc;
}

/* A rowid has three names, and a column may have taken some of them. If all are
 * taken, an INTEGER PRIMARY KEY is the rowid; any other key has an index. */
static int find_shape(sqlite3 *db, const char *table, row_shape_t *shape) {
  int rc = collect_names(db,
                         "SELECT p.name FROM pragma_table_list(?1) AS t, pragma_table_info(t.name) "
                         "AS p WHERE t.schema = 'main' AND t.wr AND p.pk > 0 ORDER BY p.pk",
                         shape, table);

  if (rc == PLUNG_OK && shape->count == 0U) {
    shape->has_rowid = 1;
    rc = collect_names(db,
                       "SELECT n.column1 FROM (VALUES ('rowid'), ('_rowid_'), ('oid')) AS n "
                       "WHERE NOT EXISTS (SELECT 1 FROM pragma_table_xinfo(?1) AS c "
                       "WHERE lower(c.name) = n.column1) "
                       "UNION ALL SELECT p.name FROM pragma_table_info(?1) AS p WHERE p.pk = 1 "
                       "AND NOT EXISTS (SELECT 1 FROM pragma_index_list(?1) AS i "
                       "WHERE i.origin = 'pk') LIMIT 1",
                       shape, table);
  }
  return (rc == PLUNG_OK && shape->count == 0U) ? PLUNG_ERR_UNSUPPORTED : rc;
}

/* SELECT k1, k2, value FROM t WHERE (k1, k2) > (?1, ?2) ORDER BY k1, k2 */
static char *make_select(const row_shape_t *shape, const plung_policy_entry_t *rule,
                         int has_cursor) {
  sqlite3_str *sql = sqlite3_str_new(NULL);
  size_t i;

  sqlite3_str_appendall(sql, "SELECT ");
  for (i = 0U; i < shape->count; i++) {
    sqlite3_str_appendf(sql, "\"%w\", ", shape->names[i]);
  }
  sqlite3_str_appendf(sql, "\"%w\" FROM main.\"%w\"", rule->column, rule->table);
  if (has_cursor) {
    for (i = 0U; i < shape->count; i++) {
      sqlite3_str_appendf(sql, "%s\"%w\"", (i == 0U) ? " WHERE (" : ", ", shape->names[i]);
    }
    for (i = 0U; i < shape->count; i++) {
      sqlite3_str_appendf(sql, "%s?%d", (i == 0U) ? ") > (" : ", ", (int)i + 1);
    }
    sqlite3_str_appendall(sql, ")");
  }
  for (i = 0U; i < shape->count; i++) {
    sqlite3_str_appendf(sql, "%s\"%w\"", (i == 0U) ? " ORDER BY " : ", ", shape->names[i]);
  }
  return sqlite3_str_finish(sql);
}

/* UPDATE t SET value = ?1 WHERE value = ?2 AND k1 = ?3 AND k2 = ?4 */
static char *make_update(const row_shape_t *shape, const plung_policy_entry_t *rule) {
  sqlite3_str *sql = sqlite3_str_new(NULL);
  size_t i;

  sqlite3_str_appendf(sql, "UPDATE main.\"%w\" SET \"%w\" = ?1 WHERE \"%w\" = ?2", rule->table,
                      rule->column, rule->column);
  for (i = 0U; i < shape->count; i++) {
    sqlite3_str_appendf(sql, " AND \"%w\" = ?%d", shape->names[i], (int)i + 3);
  }
  return sqlite3_str_finish(sql);
}

/* ------------------------------------------------------------------ */
/* Scan: values                                                        */
/* ------------------------------------------------------------------ */

typedef struct scan {
  plung_engine_t *engine;
  const plung_policy_t *policy;
  const plung_policy_entry_t *rule;
  plung_aad_t aad;
  row_shape_t shape;
  sqlite3_stmt *stmt;
} scan_t;

static int copy_key(const scan_t *scan, row_key_t *key) {
  size_t i;

  for (i = 0U; i < scan->shape.count; i++) {
    key->part[i] = sqlite3_value_dup(sqlite3_column_value(scan->stmt, (int)i));
    if (key->part[i] == NULL) {
      return PLUNG_ERR_NOMEM;
    }
  }
  return PLUNG_OK;
}

/* Note a value that cannot be decrypted. It is found again in every pass, but
 * reported once, and not without end: the events would push others out of the
 * log. */
static void note_failed(const scan_t *scan, plung_bytes_t blob) {
  reencrypt_t *job = &scan->engine->job;
  job_batch_t *batch = job->batch;
  plung_event_t event = rule_event(PLUNG_EVENT_DECRYPT_FAIL, scan->rule);
  plung_ct_header_t header;

  batch->failed++;
  if (scan->shape.has_rowid && batch->failed_listed < REENCRYPT_BATCH_ROWS) {
    batch->failed_rows[batch->failed_listed] = sqlite3_column_int64(scan->stmt, 0);
    batch->failed_listed++;
  }
  if (job->pass > 1 || job->reported == PLUNG_CONTROL_FAILED_MAX) {
    return;
  }
  job->reported++;
  event.algo = 0U;
  event.ct_len = blob.len;
  if (blob.ptr != NULL && plung_ct_header_parse(blob, &header) == PLUNG_OK) {
    event.algo = header.algo;
    event.key_id = header.key_id;
  }
  send_event(scan->engine, &event);
}

static int seal_again(const scan_t *scan, const plung_value_t *value, plung_buf_t *out) {
  size_t size = 0U;
  int rc = plung_serialized_size(value, &size);

  if (rc != PLUNG_OK) {
    return rc;
  }
  *out = plung_buf(plung_malloc(PLUNG_SEALED_LEN(size)), PLUNG_SEALED_LEN(size));
  return (out->ptr != NULL) ? plung_keyring_seal_with(scan->policy->keyring, scan->rule->key_id,
                                                      &scan->aad, value, out)
                            : PLUNG_ERR_NOMEM;
}

/* Put the value of the current row into the batch. */
static int take_value(const scan_t *scan, plung_bytes_t blob) {
  job_batch_t *batch = scan->engine->job.batch;
  job_row_t *row = &batch->rows[batch->count];
  plung_buf_t plain = plung_buf(plung_malloc(blob.len), blob.len);
  plung_value_t value;
  int rc;

  if (plain.ptr == NULL) {
    return PLUNG_ERR_NOMEM;
  }
  if (plung_keyring_open(scan->policy->keyring, &scan->aad, blob, &plain, &value, NULL) !=
      PLUNG_OK) {
    plung_free(plain.ptr);
    note_failed(scan, blob);
    return PLUNG_OK;
  }
  batch->count++; /* from here on clear_batch() frees what there is */
  rc = seal_again(scan, &value, &row->after);
  plung_memzero(plain.ptr, plain.cap);
  plung_free(plain.ptr);
  if (rc == PLUNG_OK) {
    row->before = plung_buf(plung_malloc(blob.len), blob.len);
    rc = (row->before.ptr != NULL) ? copy_key(scan, &row->key) : PLUNG_ERR_NOMEM;
  }
  if (rc == PLUNG_OK) {
    memcpy(row->before.ptr, blob.ptr, blob.len);
    row->before.len = blob.len;
    batch->bytes += blob.len;
  }
  return rc;
}

static int look_at_row(const scan_t *scan) {
  const int column = (int)scan->shape.count;
  const int type = sqlite3_column_type(scan->stmt, column);
  plung_ct_header_t header;
  plung_bytes_t blob;

  if (type == SQLITE_NULL) {
    return PLUNG_OK;
  }
  blob = plung_bytes(NULL, 0U);
  if (type == SQLITE_BLOB) {
    blob.ptr = (const uint8_t *)sqlite3_column_blob(scan->stmt, column);
    blob.len = (size_t)sqlite3_column_bytes(scan->stmt, column);
  }
  if (blob.ptr == NULL || plung_ct_header_parse(blob, &header) != PLUNG_OK) {
    note_failed(scan, plung_bytes(NULL, 0U));
    return PLUNG_OK;
  }
  return (header.key_id == scan->rule->key_id) ? PLUNG_OK : take_value(scan, blob);
}

static size_t batch_rows(const reencrypt_t *job) {
  size_t rows = job->rate / BATCHES_PER_SECOND;

  if (job->rate == 0U || rows > REENCRYPT_BATCH_ROWS) {
    return REENCRYPT_BATCH_ROWS;
  }
  return (rows > 0U) ? rows : 1U;
}

/* Read from the cursor on until the batch is full, the table ends, or it has
 * taken long enough. */
static int read_rows(const scan_t *scan) {
  job_batch_t *batch = scan->engine->job.batch;
  const size_t limit = batch_rows(&scan->engine->job);
  const uint64_t began = plung_now_ms();
  size_t seen = 0U;
  int rc = PLUNG_OK;
  int step = sqlite3_step(scan->stmt);

  while (step == SQLITE_ROW) {
    rc = look_at_row(scan);
    if (rc != PLUNG_OK) {
      return rc;
    }
    seen++;
    if (batch->count == limit || batch->bytes >= REENCRYPT_BATCH_BYTES || seen == SCAN_ROWS ||
        plung_now_ms() - began >= SCAN_MS) {
      batch->has_last = 1;
      return copy_key(scan, &batch->last);
    }
    step = sqlite3_step(scan->stmt);
  }
  batch->end = 1;
  return plung_db_status(step);
}

static int scan_table(scan_t *scan, sqlite3 *db) {
  reencrypt_t *job = &scan->engine->job;
  char *sql;
  size_t i;
  int rc = find_shape(db, scan->rule->table, &scan->shape);

  if (rc != PLUNG_OK) {
    return rc;
  }
  job->batch->update = make_update(&scan->shape, scan->rule);
  sql = make_select(&scan->shape, scan->rule, job->has_cursor);
  rc = (job->batch->update != NULL && sql != NULL)
           ? plung_db_status(sqlite3_prepare_v2(db, sql, -1, &scan->stmt, NULL))
           : PLUNG_ERR_NOMEM;
  sqlite3_free(sql);
  for (i = 0U; rc == PLUNG_OK && job->has_cursor && i < scan->shape.count; i++) {
    /* A missing part means that the table was made again meanwhile. It is bound
     * as NULL, which finds nothing, and the next pass starts from the top. */
    rc = (job->cursor.part[i] != NULL)
             ? plung_db_status(sqlite3_bind_value(scan->stmt, (int)i + 1, job->cursor.part[i]))
             : PLUNG_OK;
    job->pass_changed = job->pass_changed || job->cursor.part[i] == NULL;
  }
  return (rc == PLUNG_OK) ? read_rows(scan) : rc;
}

static plung_job_reason_t scan_reason(int rc) {
  switch (rc) {
  case PLUNG_OK:
    return PLUNG_JOB_REASON_NONE;
  case PLUNG_ERR_BUSY:
  case PLUNG_ERR_IO:
  case PLUNG_ERR_DB:
    return PLUNG_JOB_REASON_DATABASE;
  default:
    return PLUNG_JOB_REASON_INTERNAL;
  }
}

static int is_same_rule(const plung_policy_t *policy, const plung_policy_entry_t *rule) {
  const plung_policy_entry_t *now = plung_policy_find(policy, rule->table, rule->column);
  return now != NULL && now->mode == rule->mode && now->key_id == rule->key_id;
}

static plung_job_reason_t fill_batch(runner_t *runner) {
  plung_engine_t *engine = runner->engine;
  reencrypt_t *job = &engine->job;
  const plung_policy_t *policy = NULL;
  plung_job_reason_t reason = PLUNG_JOB_REASON_DATABASE;
  plung_fault_t fault;
  scan_t scan;

  memset(&scan, 0, sizeof(scan));
  scan.engine = engine;
  scan.rule = &job->targets[job->current].rule;
  if (run_begin(runner, &policy, &fault) == PLUNG_OK) {
    scan.policy = policy;
    job->batch->version = policy->version;
    if (!is_same_rule(policy, scan.rule)) {
      reason = PLUNG_JOB_REASON_POLICY;
    } else if (plung_crypto_aad(scan.rule->table, scan.rule->column, &scan.aad) != PLUNG_OK) {
      reason = PLUNG_JOB_REASON_INTERNAL;
    } else {
      reason = scan_reason(scan_table(&scan, plung_dbconn_db(runner->conn)));
    }
  } else if (fault.code == PLUNG_ERR_POLICY_TAMPERED) {
    reason = PLUNG_JOB_REASON_POLICY;
    run_report(engine, PLUNG_EVENT_POLICY_TAMPERED);
  }
  (void)sqlite3_finalize(scan.stmt);
  clear_shape(&scan.shape);
  run_end(runner, policy);
  return reason;
}

void reencrypt_scan(runner_t *runner) {
  plung_engine_t *engine = runner->engine;
  reencrypt_t *job = &engine->job;
  plung_job_reason_t reason;

  begin_column(engine);
  reason = fill_batch(runner);
  if (atomic_load(&engine->stopping)) {
    return; /* reencrypt_destroy() ends it */
  }
  job->batch->reason = (uint8_t)reason;
  if (reason == PLUNG_JOB_REASON_NONE && job->batch->count > 0U) {
    engine_reach(engine, PLUNG_POINT_SEALED);
  }
  hand_over(engine, (turn_t){STEP_WRITE, 0U});
}

/* ------------------------------------------------------------------ */
/* Write                                                               */
/* ------------------------------------------------------------------ */

/* Copy the WAL into the database as far as the readers allow, and note how much
 * of it is left. */
static void checkpoint(reencrypt_t *job) {
  int frames = 0;
  int copied = 0;

  if (sqlite3_wal_checkpoint_v2(job->db, "main", SQLITE_CHECKPOINT_PASSIVE, &frames, &copied) ==
          SQLITE_OK &&
      frames >= copied) {
    job->wal_waiting = frames - copied;
  }
}

/* Takes the place of SQLite's own hook, which does the same but does not tell
 * the result. */
static int on_wal(void *user, sqlite3 *db, const char *name, int frames) {
  (void)db;
  (void)name;
  if (frames >= WAL_CHECKPOINT) {
    checkpoint((reencrypt_t *)user);
  }
  return SQLITE_OK;
}

/* The values do not change for the application, so no trigger may fire. That
 * is a setting of a connection, and changing it on the writer's would make all
 * its statements be compiled again. Only one of the two is ever in a
 * transaction. */
static int open_db(plung_engine_t *engine) {
  reencrypt_t *job = &engine->job;
  int triggers = -1;
  int rc;

  if (job->db != NULL) {
    return PLUNG_OK;
  }
  rc = plung_db_open(engine->path, PLUNG_DB_WRITER, &job->db);
  if (rc == PLUNG_OK) {
    rc = plung_db_status(sqlite3_db_config(job->db, SQLITE_DBCONFIG_ENABLE_TRIGGER, 0, &triggers));
  }
  if (rc == PLUNG_OK && triggers != 0) {
    rc = PLUNG_ERR_DB;
  }
  if (rc == PLUNG_OK) {
    (void)sqlite3_wal_hook(job->db, on_wal, job);
  }
  return rc;
}

static int bind_row(sqlite3_stmt *stmt, const job_row_t *row) {
  int rc = sqlite3_bind_blob64(stmt, 1, row->after.ptr, row->after.len, SQLITE_STATIC);
  size_t i;

  if (rc == SQLITE_OK) {
    rc = sqlite3_bind_blob64(stmt, 2, row->before.ptr, row->before.len, SQLITE_STATIC);
  }
  for (i = 0U; rc == SQLITE_OK && i < REENCRYPT_KEY_MAX && row->key.part[i] != NULL; i++) {
    rc = sqlite3_bind_value(stmt, (int)i + 3, row->key.part[i]);
  }
  return rc;
}

/* What was written of a batch. */
typedef struct written {
  uint64_t values;
  uint64_t bytes;
} written_t;

static int update_rows(sqlite3 *db, const job_batch_t *batch, written_t *written) {
  sqlite3_stmt *stmt = NULL;
  size_t i;
  int rc = sqlite3_prepare_v2(db, batch->update, -1, &stmt, NULL);

  for (i = 0U; rc == SQLITE_OK && i < batch->count; i++) {
    rc = bind_row(stmt, &batch->rows[i]);
    if (rc == SQLITE_OK) {
      (void)sqlite3_step(stmt);
      rc = sqlite3_reset(stmt); /* repeats the error of the step */
    }
    /* No change: a client has written or deleted it since. */
    if (rc == SQLITE_OK && sqlite3_changes64(db) > 0) {
      written->values++;
      written->bytes += batch->rows[i].after.len;
    }
  }
  (void)sqlite3_finalize(stmt);
  return plung_db_status(rc);
}

/* Store the batch. Returns PLUNG_ERR_STATE if the policy is not the one it was
 * made with. */
static int store_batch(plung_engine_t *engine, written_t *written) {
  const reencrypt_t *job = &engine->job;
  uint64_t version = 0U;
  int rc = open_db(engine);

  if (rc == PLUNG_OK) {
    rc = plung_db_run(job->db, "BEGIN IMMEDIATE");
  }
  if (rc != PLUNG_OK) {
    return rc;
  }
  rc = plung_meta_get_int(job->db, PLUNG_META_POLICY_VERSION, &version);
  if (rc == PLUNG_OK && version != job->batch->version) {
    rc = PLUNG_ERR_STATE;
  }
  if (rc == PLUNG_OK) {
    rc = update_rows(job->db, job->batch, written);
  }
  if (rc == PLUNG_OK) {
    engine_reach(engine, PLUNG_POINT_UNCOMMITTED);
    rc = plung_db_run(job->db, "COMMIT");
  }
  if (!sqlite3_get_autocommit(job->db)) {
    (void)plung_db_run(job->db, "ROLLBACK");
  }
  if (rc == PLUNG_OK) {
    engine_reach(engine, PLUNG_POINT_COMMITTED);
  }
  return rc;
}

/* Add the batch to what STATUS tells. */
static void publish(plung_engine_t *engine, const written_t *written) {
  reencrypt_t *job = &engine->job;
  const job_batch_t *batch = job->batch;
  plung_control_column_t *column = &job->report.columns[job->current];
  size_t i;

  plung_mutex_lock(&engine->mutex);
  column->values += written->values;
  column->bytes += written->bytes;
  column->failed += batch->failed;
  for (i = 0U; i < batch->failed_listed && job->report.failed_count < PLUNG_CONTROL_FAILED_MAX;
       i++) {
    plung_control_failed_t *failed = &job->report.failed[job->report.failed_count];

    failed->column = job->current;
    failed->rowid = batch->failed_rows[i];
    job->report.failed_count++;
  }
  plung_mutex_unlock(&engine->mutex);
}

/* Another pass over the column. It finds the failed values again. */
static void start_over(plung_engine_t *engine) {
  reencrypt_t *job = &engine->job;

  clear_key(&job->cursor);
  job->has_cursor = 0;
  job->pass++;
  job->pass_changed = 0;
  plung_mutex_lock(&engine->mutex);
  job->report.columns[job->current].failed = 0U;
  job->report.failed_count = job->failed_before;
  plung_mutex_unlock(&engine->mutex);
}

/* When the next batch may begin, for the limit of speed. */
static uint64_t next_time(const reencrypt_t *job, size_t rows) {
  const uint64_t now = plung_now_ms();
  const uint64_t from = (job->not_before > now) ? job->not_before : now;

  return (job->rate == 0U) ? 0U : from + (uint64_t)rows * 1000U / job->rate;
}

/* The batch is stored. */
static void go_on(plung_engine_t *engine, const written_t *written) {
  reencrypt_t *job = &engine->job;
  job_batch_t *batch = job->batch;
  const uint64_t when = next_time(job, batch->count);
  const int end = batch->end;
  uint64_t failed;

  publish(engine, written);
  job->pass_changed = job->pass_changed || batch->count > 0U;
  if (batch->has_last) {
    clear_key(&job->cursor);
    job->cursor = batch->last;
    job->has_cursor = 1;
    memset(&batch->last, 0, sizeof(batch->last));
  }
  clear_batch(batch);
  if (end && !job->pass_changed) {
    failed = job->report.columns[job->current].failed;
    end_column(engine, (failed == 0U) ? PLUNG_JOB_DONE : PLUNG_JOB_FAILED,
               (failed == 0U) ? PLUNG_JOB_REASON_NONE : PLUNG_JOB_REASON_VALUES);
    next_column(engine);
    return;
  }
  if (end) {
    /* Something had an old key. Look again: a client may have written a value it
     * had encrypted before, and VACUUM may have given rows other numbers. */
    start_over(engine);
  }
  hand_over(engine, (turn_t){STEP_SCAN, when});
}

static void write_batch(plung_engine_t *engine) {
  reencrypt_t *job = &engine->job;
  written_t written = {0U, 0U};
  int rc = (job->batch->count > 0U) ? store_batch(engine, &written) : PLUNG_OK;

  if (rc == PLUNG_OK) {
    go_on(engine, &written);
  } else if (rc == PLUNG_ERR_STATE) {
    clear_batch(job->batch); /* read it again, with the policy there is now */
    hand_over(engine, (turn_t){STEP_SCAN, 0U});
  } else {
    break_off(engine, PLUNG_JOB_FAILED, PLUNG_JOB_REASON_DATABASE);
  }
}

/* ------------------------------------------------------------------ */
/* Deterministic columns                                               */
/* ------------------------------------------------------------------ */

static plung_job_reason_t change_reason(int rc) {
  switch (rc) {
  case PLUNG_OK:
    return PLUNG_JOB_REASON_NONE;
  case PLUNG_ERR_AUTH:
    return PLUNG_JOB_REASON_VALUES;
  case PLUNG_ERR_RANGE:
    return PLUNG_JOB_REASON_KEYS;
  case PLUNG_ERR_TAMPERED:
  case PLUNG_ERR_ARG:
  case PLUNG_ERR_NOT_FOUND:
    return PLUNG_JOB_REASON_POLICY;
  case PLUNG_ERR_BUSY:
  case PLUNG_ERR_IO:
  case PLUNG_ERR_DB:
  case PLUNG_ERR_STATE:
    return PLUNG_JOB_REASON_DATABASE;
  default:
    return PLUNG_JOB_REASON_INTERNAL;
  }
}

/* The rule in force. The writer is the only thread that changes it. */
static plung_policy_entry_t current_rule(runner_t *runner, const plung_policy_entry_t *rule) {
  plung_registry_t *registry = &runner->engine->registry;
  const plung_policy_t *policy = plung_registry_acquire(registry, runner->index);
  const plung_policy_entry_t *found = plung_policy_find(policy, rule->table, rule->column);
  plung_policy_entry_t now;

  memset(&now, 0, sizeof(now));
  if (found != NULL) {
    now = *found;
  }
  (void)plung_registry_release(registry, runner->index);
  return now;
}

/* Equality search needs all values under one key, so they get a new one
 * together with the rule, in one transaction. */
static void write_column(runner_t *runner) {
  plung_engine_t *engine = runner->engine;
  reencrypt_t *job = &engine->job;
  plung_control_column_t *column = &job->report.columns[job->current];
  const plung_policy_entry_t *rule = &job->targets[job->current].rule;
  plung_policy_entry_t wanted = current_rule(runner, rule);
  plung_policy_rewritten_t rewritten = {0U, 0U};
  const plung_policy_change_t change = {&wanted, 1U, &rewritten};
  plung_job_reason_t reason = PLUNG_JOB_REASON_POLICY;

  begin_column(engine);
  if (wanted.mode == rule->mode && wanted.key_id == rule->key_id) {
    wanted.key_id = 0U; /* stands for a new one */
    reason = change_reason(run_change(runner, &change));
  }
  if (atomic_load(&engine->stopping) && reason != PLUNG_JOB_REASON_NONE) {
    return;
  }
  if (reason == PLUNG_JOB_REASON_NONE) {
    wanted = current_rule(runner, rule);
    plung_mutex_lock(&engine->mutex);
    column->key_id = wanted.key_id;
    column->values = rewritten.values;
    column->bytes = rewritten.bytes;
    plung_mutex_unlock(&engine->mutex);
  } else if (reason == PLUNG_JOB_REASON_VALUES) {
    const plung_event_t event = rule_event(PLUNG_EVENT_DECRYPT_FAIL, rule);
    send_event(engine, &event);
  } else if (reason != PLUNG_JOB_REASON_KEYS) {
    break_off(engine, PLUNG_JOB_FAILED, reason);
    return;
  }
  end_column(engine, (reason == PLUNG_JOB_REASON_NONE) ? PLUNG_JOB_DONE : PLUNG_JOB_FAILED, reason);
  next_column(engine);
}

void reencrypt_write(runner_t *runner) {
  plung_engine_t *engine = runner->engine;
  reencrypt_t *job = &engine->job;
  int stop;

  plung_mutex_lock(&engine->mutex);
  stop = job->stop;
  plung_mutex_unlock(&engine->mutex);
  if (!stop && job->wal_waiting > WAL_LIMIT) {
    checkpoint(job);
    if (job->wal_waiting > WAL_LIMIT) {
      hand_over(engine, (turn_t){STEP_WRITE, plung_now_ms() + WAL_RETRY_MS});
      return;
    }
  }
  if (stop) {
    break_off(engine, PLUNG_JOB_STOPPED, PLUNG_JOB_REASON_NONE);
  } else if (job->batch->reason != (uint8_t)PLUNG_JOB_REASON_NONE) {
    break_off(engine, PLUNG_JOB_FAILED, (plung_job_reason_t)job->batch->reason);
  } else if (is_deterministic(job)) {
    write_column(runner);
  } else {
    write_batch(engine);
  }
}

/* ------------------------------------------------------------------ */
/* Control                                                             */
/* ------------------------------------------------------------------ */

/* The columns of a job that is about to start. */
typedef struct plan {
  job_target_t *targets;
  plung_control_column_t *columns;
  job_batch_t *batch;
  uint16_t count;
} plan_t;

static void drop_plan(plan_t *plan) {
  plung_free(plan->targets);
  plung_free(plan->columns);
  plung_free(plan->batch);
}

static plung_control_result_t add_columns(const plung_policy_t *policy,
                                          const plung_control_request_t *request, plan_t *plan) {
  const int all = request->column[0] == '\0';
  uint32_t i;

  for (i = 0U; i < policy->count; i++) {
    const plung_policy_entry_t *rule = &policy->entries[i];
    plung_control_column_t *column = &plan->columns[plan->count];

    (void)snprintf(column->name, sizeof(column->name), "%s.%s", rule->table, rule->column);
    if (!plung_policy_encrypts(rule) || (!all && strcmp(column->name, request->column) != 0)) {
      continue;
    }
    if (rule->mode == (uint8_t)PLUNG_MODE_DETERMINISTIC &&
        (request->flags & PLUNG_CONTROL_DETERMINISTIC) == 0U) {
      if (!all) {
        return PLUNG_CONTROL_NEEDS_FLAG;
      }
      continue;
    }
    plan->targets[plan->count].rule = *rule;
    plan->count++;
  }
  return (plan->count > 0U) ? PLUNG_CONTROL_OK : PLUNG_CONTROL_NO_COLUMN;
}

static plung_control_result_t make_plan(runner_t *runner, const plung_control_request_t *request,
                                        plan_t *plan) {
  plung_registry_t *registry = &runner->engine->registry;
  const plung_policy_t *policy = plung_registry_acquire(registry, runner->index);
  /* One more than needed, so that it is never 0. */
  const size_t room = (size_t)policy->count + 1U;
  plung_control_result_t result = PLUNG_CONTROL_UNAVAILABLE;

  plan->targets = (job_target_t *)plung_calloc(room, sizeof(*plan->targets));
  plan->columns = (plung_control_column_t *)plung_calloc(room, sizeof(*plan->columns));
  plan->batch = (job_batch_t *)plung_calloc(1U, sizeof(*plan->batch));
  if (plan->targets != NULL && plan->columns != NULL && plan->batch != NULL) {
    result = add_columns(policy, request, plan);
  }
  run_release(runner);
  return result;
}

static plung_control_result_t start_job(runner_t *runner, const plung_control_request_t *request) {
  plung_engine_t *engine = runner->engine;
  reencrypt_t *job = &engine->job;
  plan_t plan = {NULL, NULL, NULL, 0U};
  plung_control_result_t result = make_plan(runner, request, &plan);

  plung_mutex_lock(&engine->mutex);
  if (job->step != STEP_NONE) {
    result = PLUNG_CONTROL_RUNNING;
  }
  if (result == PLUNG_CONTROL_OK) {
    plung_control_column_t *old = job->report.columns;

    memset(job, 0, sizeof(*job)); /* the last one has ended and left only its report */
    job->report.columns = plan.columns;
    job->report.count = plan.count;
    job->report.state = (uint8_t)PLUNG_JOB_RUNNING;
    job->report.began = plung_now_ms();
    job->targets = plan.targets;
    job->batch = plan.batch;
    job->rate = request->rate;
    job->pass = 1;
    job->ready_since = job->report.began;
    job->step = is_deterministic(job) ? STEP_WRITE : STEP_SCAN;
    plan = (plan_t){NULL, old, NULL, 0U};
    plung_cond_signal(&engine->read_ready);
    plung_cond_signal(&engine->write_ready);
  }
  plung_mutex_unlock(&engine->mutex);
  drop_plan(&plan);
  return result;
}

static plung_control_result_t stop_job(plung_engine_t *engine) {
  reencrypt_t *job = &engine->job;
  plung_control_result_t result = PLUNG_CONTROL_NOT_RUNNING;

  plung_mutex_lock(&engine->mutex);
  if (job->step != STEP_NONE) {
    result = PLUNG_CONTROL_OK;
    job->stop = 1;
    if (job->step != STEP_TAKEN) {
      job->step = STEP_WRITE; /* the writer ends it */
      job->not_before = 0U;
      plung_cond_signal(&engine->write_ready);
    }
  }
  plung_mutex_unlock(&engine->mutex);
  return result;
}

static int make_answer(plung_engine_t *engine, plung_control_answer_t *answer, plung_buf_t *out) {
  const reencrypt_t *job = &engine->job;
  size_t size;
  int rc;

  plung_mutex_lock(&engine->mutex);
  answer->state = job->report.state;
  answer->reason = job->report.reason;
  answer->elapsed_ms =
      ((job->report.state == (uint8_t)PLUNG_JOB_RUNNING) ? plung_now_ms() : job->report.ended) -
      job->report.began;
  answer->column_count = job->report.count;
  answer->failed_count = job->report.failed_count;
  size = PLUNG_CONTROL_ANSWER_MAX(answer->column_count, answer->failed_count);
  *out = plung_buf(plung_malloc(size), size);
  rc = (out->ptr != NULL)
           ? plung_control_answer_encode(answer, job->report.columns, job->report.failed, out)
           : PLUNG_ERR_NOMEM;
  plung_mutex_unlock(&engine->mutex);
  return rc;
}

int reencrypt_control(runner_t *runner, plung_bytes_t payload, plung_buf_t *out) {
  plung_engine_t *engine = runner->engine;
  session_t *session = runner->session;
  plung_control_request_t request;
  plung_control_answer_t answer;
  plung_bytes_t proof;

  if (plung_control_request_decode(payload, &request, &proof) != PLUNG_OK) {
    return PLUNG_ERR_FORMAT;
  }
  memset(&answer, 0, sizeof(answer));
  if (request.op != (uint8_t)PLUNG_CONTROL_STATUS) {
    plung_control_result_t result = PLUNG_CONTROL_DENIED;

    if (session->has_challenge &&
        plung_control_request_verify(payload, engine->auth_key, session->challenge)) {
      result = (request.op == (uint8_t)PLUNG_CONTROL_START) ? start_job(runner, &request)
                                                            : stop_job(engine);
    }
    answer.result = (uint8_t)result;
  }
  session->has_challenge =
      plung_crypto_random_bytes(session->challenge, sizeof(session->challenge)) == PLUNG_OK;
  if (session->has_challenge) {
    memcpy(answer.challenge, session->challenge, sizeof(answer.challenge));
  }
  return make_answer(engine, &answer, out);
}

void reencrypt_destroy(plung_engine_t *engine) {
  reencrypt_t *job = &engine->job;

  if (job->step != STEP_NONE) {
    if (job->report.columns[job->current].state == (uint8_t)PLUNG_JOB_RUNNING) {
      end_column(engine, PLUNG_JOB_STOPPED, PLUNG_JOB_REASON_NONE);
    }
    release_job(job);
    job->step = STEP_NONE;
  }
  plung_free(job->report.columns);
  job->report.columns = NULL;
}
