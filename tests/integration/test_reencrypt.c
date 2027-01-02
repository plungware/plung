/*
 * The job that gives stored values the current key of their column, through the
 * whole daemon (docs/v1.1.0/reencrypt.md): it finds every value, loses no write
 * of a client, leaves what it cannot read alone, and can end at any point.
 *
 * Tables have a column `copy` that is not encrypted. Clients write the same text
 * to both, so afterwards each value can be compared with what it should be.
 */
#include <plung/plung_bytes.h>
#include <plung/plung_change.h>
#include <plung/plung_control.h>
#include <plung/plung_crypto.h>
#include <plung/plung_engine.h>
#include <plung/plung_err.h>
#include <plung/plung_event.h>
#include <plung/plung_io.h>
#include <plung/plung_keyring.h>
#include <plung/plung_policy.h>
#include <plung/plung_serialize.h>
#include <plung/plung_status.h>
#include <plung/plung_store.h>
#include <plung/plung_wire.h>

#include "plung_test.h"
#include "test_db.h"
#include "test_server.h"
#include "test_support.h"
#include "toy_crypto.h"

#include <sqlite3.h>

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DB "test_reencrypt.db"
#define IMAGE "test_reencrypt_image.db"
#define BATCH 256

static pt_server_t server;

/* ---- database ---- */

static void protect(const char *column, plung_policy_mode_t mode) {
  plung_policy_entry_t rule = pt_rule(column, mode);
  PT_CHECK_EQ_INT(PLUNG_OK, pt_db_protect(DB, &rule, 1U));
}

/* Table t with an encrypted column and its copy. */
static void setup(void) {
  pt_db_remove(DB);
  plung_crypto_set_det_enabled(1);
  PT_CHECK_EQ_INT(PLUNG_OK, plung_store_create(DB, pt_master_key));
  PT_CHECK_EQ_INT(0, pt_db_run(DB, "CREATE TABLE t(id INTEGER PRIMARY KEY, v, copy)"));
  protect("t.v", PLUNG_MODE_RANDOM);
}

static long long key_of(const char *column) {
  char sql[256];

  (void)snprintf(sql, sizeof(sql),
                 "SELECT key_id FROM plunged_policy WHERE table_name || '.' || column_name = '%s'",
                 column);
  return pt_db_int(DB, sql);
}

/* Values that do not have this key. `select` returns only the values. */
static size_t count_without_key(const char *path, long long key_id, const char *select) {
  sqlite3_stmt *stmt = NULL;
  sqlite3 *db = NULL;
  size_t count = 0U;
  int step = sqlite3_open(path, &db);

  if (step == SQLITE_OK) {
    (void)sqlite3_busy_timeout(db, 10000);
    step = sqlite3_prepare_v2(db, select, -1, &stmt, NULL);
  }
  if (step == SQLITE_OK) {
    step = sqlite3_step(stmt);
  }
  while (step == SQLITE_ROW) {
    const plung_bytes_t blob = plung_bytes((const uint8_t *)sqlite3_column_blob(stmt, 0),
                                           (size_t)sqlite3_column_bytes(stmt, 0));
    plung_ct_header_t header;

    if (sqlite3_column_type(stmt, 0) != SQLITE_NULL &&
        (blob.ptr == NULL || plung_ct_header_parse(blob, &header) != PLUNG_OK ||
         (long long)header.key_id != key_id)) {
      count++;
    }
    step = sqlite3_step(stmt);
  }
  PT_CHECK_EQ_INT(SQLITE_DONE, step);
  (void)sqlite3_finalize(stmt);
  (void)sqlite3_close(db);
  return count;
}

/* ---- daemon ---- */

static pt_gate_t gate; /* holds the job */

static void start_on(const char *path) {
  int rc = pt_server_start_gated(&server, path, NULL, 3U, &gate);

  PT_CHECK_EQ_INT(PLUNG_OK, rc);
  if (rc != PLUNG_OK) {
    pt_give_up();
  }
}

static void start(void) { start_on(DB); }

static void stop(void) {
  PT_CHECK_EQ_INT(0, server.fatal);
  pt_server_stop(&server);
}

static void log_in(pt_client_t *client) {
  PT_CHECK_EQ_INT(0, pt_server_connect_newest(&server, client));
}

static uint64_t run_ok(pt_client_t *client, const char *sql) {
  pt_result_t result;

  PT_CHECK_EQ_INT(0, pt_run(client, sql, &result));
  if (result.error != 0) {
    (void)fprintf(stderr, "%s: %s\n", sql, result.text);
  }
  return result.row_count;
}

/* Insert rows 1 to `count`: a number, the text, and the text again. */
static void fill(pt_client_t *client, const char *sql, const char *map, int count) {
  pt_result_t result;
  uint32_t id = pt_prepare(client, sql, map, &result);
  int i;

  PT_CHECK(id != 0U);
  (void)run_ok(client, "BEGIN");
  for (i = 1; i <= count; i++) {
    char text[32];
    plung_value_t params[3];

    (void)snprintf(text, sizeof(text), "value %d", i);
    params[0] = pt_int(i);
    params[1] = pt_text(text);
    params[2] = params[1];
    pt_exec(client, id, params, 3U, &result);
    PT_CHECK_EQ_INT(0, result.error);
    if (result.error != 0) {
      (void)fprintf(stderr, "%s: %s\n", sql, result.text);
      pt_give_up();
    }
  }
  (void)run_ok(client, "COMMIT");
}

#define INSERT_T "INSERT INTO t(id, v, copy) VALUES (?1, ?2, ?3)"

static int is_same(const plung_value_t *a, const plung_value_t *b) {
  return a->tag == b->tag &&
         (a->tag == (uint8_t)PLUNG_TAG_NULL ||
          (a->tag == (uint8_t)PLUNG_TAG_STRING && a->as.blob.len == b->as.blob.len &&
           memcmp(a->as.blob.ptr, b->as.blob.ptr, a->as.blob.len) == 0));
}

/* Compare the two columns of each row. Returns the number of rows. */
static size_t check_pairs(pt_client_t *client, const char *sql) {
  plung_frame_view_t frame;
  pt_result_t result;
  size_t rows = 0U;
  size_t wrong = 0U;
  uint32_t id = pt_prepare(client, sql, "", &result);

  PT_CHECK_EQ_INT(0, result.error);
  PT_CHECK_EQ_INT(0, pt_send_exec(client, id, NULL, 0U));
  while (pt_client_recv(client, &frame) == 1 && frame.type == (uint8_t)PLUNG_MSG_ROWS) {
    plung_bytes_t rest = plung_bytes(frame.payload + 2, frame.payload_len - 2U);

    while (rest.len > 0U) {
      plung_value_t pair[2];
      size_t i;

      for (i = 0U; i < 2U; i++) {
        size_t used = 0U;

        if (plung_deserialize_value(rest, &pair[i], &used) != PLUNG_OK) {
          PT_CHECK(0);
          return 0U;
        }
        rest = plung_bytes(rest.ptr + used, rest.len - used);
      }
      rows++;
      wrong += is_same(&pair[0], &pair[1]) ? 0U : 1U;
    }
  }
  PT_CHECK_EQ_INT(PLUNG_MSG_DONE, frame.type);
  PT_CHECK_EQ_INT(0, wrong);
  return rows;
}

#define PAIRS_T "SELECT v, copy FROM t"

/* ---- control ---- */

static void ask_status(pt_client_t *client, pt_job_t *report) {
  PT_CHECK_EQ_INT(0, pt_job_status(client, report));
}

static void auth_key_of(const uint8_t *master_key, plung_crypto_key_t *key) {
  PT_CHECK_EQ_INT(PLUNG_OK, plung_policy_auth_key(master_key, key));
}

static plung_control_request_t start_request(uint8_t flags, const char *column, uint32_t rate) {
  plung_control_request_t request;

  memset(&request, 0, sizeof(request));
  request.op = (uint8_t)PLUNG_CONTROL_START;
  request.flags = flags;
  request.rate = rate;
  (void)snprintf(request.column, sizeof(request.column), "%s", column);
  return request;
}

static int start_job(pt_client_t *client, const char *column, uint8_t flags, uint32_t rate) {
  const plung_control_request_t request = start_request(flags, column, rate);
  pt_job_t report;
  return pt_control(client, &request, &report);
}

static int stop_job(pt_client_t *client) {
  const plung_control_request_t request = {(uint8_t)PLUNG_CONTROL_STOP, 0U, 0U, ""};
  pt_job_t report;
  return pt_control(client, &request, &report);
}

static void wait_for_end(pt_client_t *client, pt_job_t *report) {
  PT_CHECK_EQ_INT(0, pt_job_wait(client, report));
}

static void run_job(pt_client_t *client, pt_job_t *report) {
  PT_CHECK_EQ_INT(PLUNG_CONTROL_OK, start_job(client, "", 0U, 0U));
  wait_for_end(client, report);
}

static void check_ended(plung_job_state_t state, plung_job_reason_t reason,
                        const pt_job_t *report) {
  PT_CHECK_EQ_INT(state, report->answer.state);
  PT_CHECK_EQ_INT(reason, report->answer.reason);
}

static void check_no_old_value(void) {
  PT_CHECK_EQ_INT(0, count_without_key(DB, key_of("t.v"), "SELECT v FROM t"));
}

/* ---- completeness ---- */

static void test_all_values(void) {
  enum { ROWS = 1000 };
  plung_event_t event;
  pt_client_t client;
  pt_job_t report;

  setup();
  start();
  log_in(&client);
  fill(&client, INSERT_T, "-,t.v,-", ROWS);
  (void)run_ok(&client, "INSERT INTO t(id) VALUES (5000)"); /* NULL stays NULL */
  ask_status(&client, &report);
  check_ended(PLUNG_JOB_NONE, PLUNG_JOB_REASON_NONE, &report);
  run_job(&client, &report); /* nothing to do */
  check_ended(PLUNG_JOB_DONE, PLUNG_JOB_REASON_NONE, &report);
  PT_CHECK_EQ_INT(0, report.columns[0].values);
  pt_client_close(&client);
  stop();

  protect("t.v", PLUNG_MODE_RANDOM);
  PT_CHECK_EQ_INT(ROWS, count_without_key(DB, key_of("t.v"), "SELECT v FROM t"));
  start();
  log_in(&client);
  PT_CHECK_EQ_INT(ROWS + 1, check_pairs(&client, PAIRS_T));
  run_job(&client, &report);
  check_ended(PLUNG_JOB_DONE, PLUNG_JOB_REASON_NONE, &report);
  PT_CHECK_EQ_INT(1, report.answer.column_count);
  PT_CHECK_STR_EQ("t.v", report.columns[0].name);
  PT_CHECK_EQ_INT(PLUNG_JOB_DONE, report.columns[0].state);
  PT_CHECK_EQ_INT(ROWS, report.columns[0].values);
  PT_CHECK_EQ_INT(0, report.columns[0].failed);
  PT_CHECK_EQ_INT(key_of("t.v"), report.columns[0].key_id);
  PT_CHECK_EQ_INT(pt_db_int(DB, "SELECT sum(length(v)) FROM t"), report.columns[0].bytes);
  check_no_old_value();
  PT_CHECK_EQ_INT(ROWS + 1, check_pairs(&client, PAIRS_T));
  PT_CHECK_EQ_INT(2, pt_server_events(&server, PLUNG_EVENT_ROTATE_REENCRYPT, &event));
  PT_CHECK_EQ_INT(PLUNG_PHASE_FINISHED, event.phase);
  PT_CHECK_EQ_INT(ROWS, event.count);
  PT_CHECK_EQ_INT(report.columns[0].key_id, event.key_id);
  PT_CHECK_STR_EQ("t.v", event.column);
  pt_client_close(&client);
  stop();
}

/* A database with `rows` values under an old key, and its daemon. */
static void start_rotated(pt_client_t *client, int rows) {
  start();
  log_in(client);
  fill(client, INSERT_T, "-,t.v,-", rows);
  pt_client_close(client);
  stop();
  protect("t.v", PLUNG_MODE_RANDOM);
  start();
  log_in(client);
}

/* Whether the file has these bytes anywhere. */
static int file_contains(const char *path, plung_bytes_t bytes) {
  uint8_t *data = NULL;
  const size_t len = pt_read_file(path, &data);
  int found = 0;
  size_t i;

  for (i = 0U; !found && i + bytes.len <= len; i++) {
    found = memcmp(data + i, bytes.ptr, bytes.len) == 0;
  }
  free(data);
  return found;
}

/* After the job the files of the database have no value with an old key. */
static void test_old_values_are_gone(void) {
  const uint64_t limit = plung_now_ms() + PT_WAIT_LIMIT_MS;
  uint8_t head[13] = {'P', 'L', 'N', 'G', 1U}; /* what every value with key 1 begins with */
  const plung_bytes_t old = plung_bytes(head, sizeof(head));
  pt_client_t client;
  pt_job_t report;

  setup();
  plung_wire_put_u64(head + 5, (uint64_t)key_of("t.v"));
  start_rotated(&client, 2000);
  PT_CHECK_EQ_INT(1, file_contains(DB, old));
  run_job(&client, &report);
  check_ended(PLUNG_JOB_DONE, PLUNG_JOB_REASON_NONE, &report);
  while ((file_contains(DB, old) || file_contains(DB "-wal", old)) && plung_now_ms() < limit) {
    ask_status(&client, &report); /* the WAL is emptied as soon as nobody needs it */
  }
  PT_CHECK(!file_contains(DB, old));
  PT_CHECK(!file_contains(DB "-wal", old));
  pt_client_close(&client);
  stop();
}

typedef struct writer {
  unsigned int seed;
  unsigned int writes;
} writer_t;

static atomic_int writers_go_on;

static unsigned int next_random(unsigned int *state) {
  *state = *state * 1103515245U + 12345U;
  return (*state >> 16) & 0x7FFFU;
}

/* Insert, update and delete rows at random. */
static void write_rows(void *arg) {
  static const char *const statements[] = {
      "INSERT OR REPLACE INTO t(id, v, copy) VALUES (?1, ?2, ?3)",
      "UPDATE t SET v = ?2, copy = ?3 WHERE id = ?1",
      "UPDATE t SET v = ?2, copy = ?3 WHERE id BETWEEN ?1 AND ?1 + 5",
      "UPDATE t SET v = NULL, copy = NULL WHERE id = ?1", "DELETE FROM t WHERE id = ?1"};
  writer_t *writer = (writer_t *)arg;
  pt_client_t client;

  if (pt_server_connect(&server, &client) != 0) {
    return;
  }
  while (atomic_load(&writers_go_on)) {
    const unsigned int which = next_random(&writer->seed) % 5U;
    const int with_text = which < 3U;
    plung_value_t params[3];
    pt_result_t result;
    char text[32];

    (void)snprintf(text, sizeof(text), "new %u", next_random(&writer->seed));
    params[0] = pt_int((int64_t)(next_random(&writer->seed) % 3000U));
    params[1] = pt_text(text);
    params[2] = params[1];
    if (pt_query(&client, statements[which], with_text ? "-,t.v,-" : "", params,
                 with_text ? 3U : 1U, &result) != 0) {
      (void)fprintf(stderr, "%s: %s\n", statements[which], result.text);
      break;
    }
    writer->writes++;
  }
  pt_client_close(&client);
}

/* Gate 1: clients write all the time, and the key changes several times. */
static void test_under_load(void) {
  enum { ROWS = 2000, WRITERS = 3, ROUNDS = 4 };
  pt_thread_t *threads[WRITERS];
  writer_t writers[WRITERS];
  pt_client_t client;
  pt_job_t report;
  size_t i;

  setup();
  start();
  log_in(&client);
  fill(&client, INSERT_T, "-,t.v,-", ROWS);
  atomic_store(&writers_go_on, 1);
  for (i = 0U; i < WRITERS; i++) {
    writers[i] = (writer_t){(unsigned int)i + 1U, 0U};
    threads[i] = pt_thread_start(write_rows, &writers[i]);
    PT_CHECK(threads[i] != NULL);
  }
  for (i = 0U; i < ROUNDS; i++) {
    plung_policy_entry_t rule = pt_rule("t.v", PLUNG_MODE_RANDOM);
    const plung_policy_change_t change = {&rule, 1U, NULL};

    PT_CHECK_EQ_INT(PLUNG_OK, plung_engine_change_policy(server.engine, &change));
    run_job(&client, &report);
    check_ended(PLUNG_JOB_DONE, PLUNG_JOB_REASON_NONE, &report);
    PT_CHECK(report.columns[0].values > 0U);
    check_no_old_value(); /* also nothing that was written since */
  }
  atomic_store(&writers_go_on, 0);
  for (i = 0U; i < WRITERS; i++) {
    if (threads[i] != NULL) {
      pt_thread_join(threads[i]);
    }
    PT_CHECK(writers[i].writes > 0U);
  }
  PT_CHECK_EQ_INT(pt_db_int(DB, "SELECT count(*) FROM t"), check_pairs(&client, PAIRS_T));
  pt_client_close(&client);
  stop();
}

/* ---- interruption ---- */

/* Copy one file of the database; `suffix` is "" or "-wal". */
static void copy_file(const char *suffix) {
  char from[64];
  char to[64];
  uint8_t *data = NULL;
  size_t len;

  (void)snprintf(from, sizeof(from), "%s%s", DB, suffix);
  (void)snprintf(to, sizeof(to), "%s%s", IMAGE, suffix);
  len = pt_read_file(from, &data);
  PT_CHECK_EQ_INT(0, pt_write_file(to, (data != NULL) ? (const void *)data : "", len));
  free(data);
}

/* What is on the disk now, as a crash would leave it. A transaction keeps the
 * end of the WAL where it is meanwhile. */
static void take_image(void) {
  sqlite3 *db = NULL;

  pt_db_remove(IMAGE);
  PT_CHECK_EQ_INT(SQLITE_OK, sqlite3_open(DB, &db));
  PT_CHECK_EQ_INT(SQLITE_OK, sqlite3_exec(db, "BEGIN; SELECT count(*) FROM t", NULL, NULL, NULL));
  copy_file("");
  copy_file("-wal");
  (void)sqlite3_close(db);
}

/* Whether that many batches can have that many values. A slow machine makes
 * smaller ones, because a batch also ends after a time. */
static int is_in_batches(size_t values, int batches) {
  return values >= (size_t)batches && values <= (size_t)batches * BATCH;
}

/* Gate 2: a crash at each point of a batch, the first and a later one. */
static void test_crash(void) {
  static const plung_engine_point_t points[] = {PLUNG_POINT_SEALED, PLUNG_POINT_UNCOMMITTED,
                                                PLUNG_POINT_COMMITTED};
  enum { ROWS = 3 * BATCH };
  size_t i;

  for (i = 0U; i < 6U; i++) {
    const int batch = (int)(i % 2U);
    const int committed = batch + ((points[i / 2U] == PLUNG_POINT_COMMITTED) ? 1 : 0);
    pt_client_t client;
    pt_job_t report;
    size_t left;

    setup();
    start();
    log_in(&client);
    fill(&client, INSERT_T, "-,t.v,-", ROWS);
    pt_client_close(&client);
    stop();
    protect("t.v", PLUNG_MODE_RANDOM);
    start();
    log_in(&client);
    pt_gate_skip(&gate, batch);
    pt_gate_arm(&gate, points[i / 2U]);
    PT_CHECK_EQ_INT(PLUNG_CONTROL_OK, start_job(&client, "", 0U, 0U));
    pt_gate_wait(&gate);
    take_image();
    left = count_without_key(DB, key_of("t.v"), "SELECT v FROM t"); /* what is committed */
    PT_CHECK(is_in_batches(ROWS - left, committed));
    pt_gate_open(&gate, 0);
    wait_for_end(&client, &report);
    check_ended(PLUNG_JOB_DONE, PLUNG_JOB_REASON_NONE, &report);
    pt_client_close(&client);
    stop();

    PT_CHECK_EQ_INT(left, count_without_key(IMAGE, key_of("t.v"), "SELECT v FROM t"));
    start_on(IMAGE);
    log_in(&client);
    PT_CHECK_EQ_INT(ROWS, check_pairs(&client, PAIRS_T));
    ask_status(&client, &report);
    check_ended(PLUNG_JOB_NONE, PLUNG_JOB_REASON_NONE, &report); /* it is not continued */
    run_job(&client, &report);
    check_ended(PLUNG_JOB_DONE, PLUNG_JOB_REASON_NONE, &report);
    PT_CHECK_EQ_INT(left, report.columns[0].values);
    PT_CHECK_EQ_INT(0, count_without_key(IMAGE, key_of("t.v"), "SELECT v FROM t"));
    PT_CHECK_EQ_INT(ROWS, check_pairs(&client, PAIRS_T));
    pt_client_close(&client);
    stop();
  }
  pt_db_remove(IMAGE);
}

/* The daemon ends in the middle of the job. */
static void test_daemon_stops(void) {
  enum { ROWS = 3 * BATCH };
  pt_client_t client;
  pt_job_t report;
  size_t left;

  setup();
  start_rotated(&client, ROWS);
  PT_CHECK_EQ_INT(PLUNG_CONTROL_OK, start_job(&client, "", 0U, 2U * BATCH));
  do {
    ask_status(&client, &report);
  } while (report.columns[0].values == 0U);
  pt_client_close(&client);
  stop();
  left = count_without_key(DB, key_of("t.v"), "SELECT v FROM t");
  PT_CHECK(left > 0U && left < ROWS);
  /* 12 = ROTATE_REENCRYPT; field 10 is the phase, and 3 means stopped. */
  PT_CHECK_EQ_INT(1, pt_db_int(DB, "SELECT count(*) FROM plunged_audit WHERE event_type = 12 AND "
                                   "instr(metadata, x'0A00080000000000000003') > 0"));
  start();
  log_in(&client);
  PT_CHECK_EQ_INT(ROWS, check_pairs(&client, PAIRS_T));
  run_job(&client, &report);
  PT_CHECK_EQ_INT(left, report.columns[0].values);
  check_no_old_value();
  pt_client_close(&client);
  stop();
}

/* ---- clients ---- */

/* Gate 3: what a client writes between reading and writing a batch wins. */
static void test_client_wins(void) {
  pt_client_t client;
  pt_client_t other;
  pt_result_t result;
  const plung_value_t text[2] = {pt_text("written meanwhile"), pt_text("written meanwhile")};
  pt_job_t report;

  setup();
  start_rotated(&client, 100);
  log_in(&other);
  pt_gate_arm(&gate, PLUNG_POINT_SEALED);
  PT_CHECK_EQ_INT(PLUNG_CONTROL_OK, start_job(&client, "", 0U, 0U));
  pt_gate_wait(&gate);
  PT_CHECK_EQ_INT(0, pt_query(&other, "UPDATE t SET v = ?, copy = ? WHERE id <= 10", "t.v,-", text,
                              2U, &result));
  PT_CHECK_EQ_INT(10, result.row_count);
  PT_CHECK_EQ_INT(10, run_ok(&other, "DELETE FROM t WHERE id > 90"));
  PT_CHECK_EQ_INT(5, run_ok(&other, "UPDATE t SET v = NULL, copy = NULL WHERE id > 85"));
  /* Another row under the same number. */
  PT_CHECK_EQ_INT(0, pt_query(&other, "INSERT INTO t(id, v, copy) VALUES (95, ?, ?)", "t.v,-", text,
                              2U, &result));
  pt_gate_open(&gate, 0);
  wait_for_end(&client, &report);
  check_ended(PLUNG_JOB_DONE, PLUNG_JOB_REASON_NONE, &report);
  PT_CHECK_EQ_INT(75, report.columns[0].values);
  PT_CHECK_EQ_INT(91, check_pairs(&client, PAIRS_T));
  PT_CHECK_EQ_INT(11, pt_db_int(DB, "SELECT count(*) FROM t WHERE copy = 'written meanwhile'"));
  check_no_old_value();
  pt_client_close(&other);
  pt_client_close(&client);
  stop();
}

/* ---- values that cannot be read ---- */

#define DAMAGED "id IN (3, 4, 5, 6, 300)"

/* Gate 4. */
static void test_damaged_values(void) {
  plung_event_t event;
  pt_client_t client;
  pt_job_t report;

  setup();
  PT_CHECK_EQ_INT(0, pt_db_run(DB, "CREATE TABLE z(id INTEGER PRIMARY KEY, v, copy)"));
  protect("z.v", PLUNG_MODE_RANDOM);
  start();
  log_in(&client);
  fill(&client, "INSERT INTO z(id, v, copy) VALUES (?1, ?2, ?3)", "-,z.v,-", 10);
  pt_client_close(&client);
  stop();
  protect("z.v", PLUNG_MODE_RANDOM);
  start_rotated(&client, 400);
  /* A changed byte, an unknown key, no ciphertext in two forms, and cut off. */
  PT_CHECK_EQ_INT(
      0, pt_db_run(DB, "UPDATE t SET v = CAST(substr(v, 1, length(v) - 1) || "
                       "CASE substr(v, -1) WHEN x'00' THEN x'01' ELSE x'00' END AS BLOB) "
                       "WHERE id = 3;"
                       "UPDATE t SET v = CAST(substr(v, 1, 12) || x'63' || substr(v, 14) AS BLOB) "
                       "WHERE id = 4;"
                       "UPDATE t SET v = 'plaintext' WHERE id = 5;"
                       "UPDATE t SET v = 17 WHERE id = 6;"
                       "UPDATE t SET v = substr(v, 1, 20) WHERE id = 300;"
                       "CREATE TABLE before AS SELECT id, v FROM t WHERE " DAMAGED));
  run_job(&client, &report);
  check_ended(PLUNG_JOB_FAILED, PLUNG_JOB_REASON_VALUES, &report);
  PT_CHECK_EQ_INT(2, report.answer.column_count);
  PT_CHECK_EQ_INT(PLUNG_JOB_FAILED, report.columns[0].state);
  PT_CHECK_EQ_INT(PLUNG_JOB_REASON_VALUES, report.columns[0].reason);
  PT_CHECK_EQ_INT(395, report.columns[0].values);
  PT_CHECK_EQ_INT(5, report.columns[0].failed);
  PT_CHECK_EQ_INT(5, report.answer.failed_count);
  PT_CHECK_EQ_INT(3, report.failed[0].rowid);
  PT_CHECK_EQ_INT(0, report.failed[0].column);
  PT_CHECK_EQ_INT(300, report.failed[4].rowid);
  PT_CHECK_EQ_INT(PLUNG_JOB_DONE, report.columns[1].state); /* the job went on */
  PT_CHECK_EQ_INT(10, report.columns[1].values);
  PT_CHECK_EQ_INT(5, pt_db_int(DB, "SELECT count(*) FROM t JOIN before USING (id) WHERE "
                                   "t.v IS before.v AND typeof(t.v) = typeof(before.v)"));
  PT_CHECK_EQ_INT(5, pt_server_events(&server, PLUNG_EVENT_DECRYPT_FAIL, &event));
  PT_CHECK_STR_EQ("t.v", event.column);
  PT_CHECK_EQ_INT(4, pt_server_events(&server, PLUNG_EVENT_ROTATE_REENCRYPT, &event));
  PT_CHECK_EQ_INT(395, check_pairs(&client, PAIRS_T " WHERE NOT " DAMAGED));
  /* The same again, and then without them. */
  run_job(&client, &report);
  check_ended(PLUNG_JOB_FAILED, PLUNG_JOB_REASON_VALUES, &report);
  PT_CHECK_EQ_INT(0, report.columns[0].values);
  PT_CHECK_EQ_INT(5, report.columns[0].failed);
  PT_CHECK_EQ_INT(5, run_ok(&client, "DELETE FROM t WHERE " DAMAGED));
  run_job(&client, &report);
  check_ended(PLUNG_JOB_DONE, PLUNG_JOB_REASON_NONE, &report);
  pt_client_close(&client);
  stop();
}

/* More of them than an answer or the audit log should hold. */
static void test_many_damaged_values(void) {
  enum { ROWS = 700 };
  plung_event_t event;
  pt_client_t client;
  pt_job_t report;

  setup();
  start_rotated(&client, ROWS);
  PT_CHECK_EQ_INT(0, pt_db_run(DB, "UPDATE t SET v = 'plaintext' WHERE id > 100"));
  run_job(&client, &report);
  check_ended(PLUNG_JOB_FAILED, PLUNG_JOB_REASON_VALUES, &report);
  PT_CHECK_EQ_INT(100, report.columns[0].values);
  PT_CHECK_EQ_INT(ROWS - 100, report.columns[0].failed);
  PT_CHECK_EQ_INT(PLUNG_CONTROL_FAILED_MAX, report.answer.failed_count);
  PT_CHECK_EQ_INT(101, report.failed[0].rowid);
  PT_CHECK_EQ_INT(200, report.failed[99].rowid);
  PT_CHECK_EQ_INT(PLUNG_CONTROL_FAILED_MAX,
                  pt_server_events(&server, PLUNG_EVENT_DECRYPT_FAIL, &event));
  pt_client_close(&client);
  stop();
}

/* ---- kinds of tables ---- */

static void test_triggers(void) {
  pt_client_t client;
  pt_job_t report;

  setup();
  PT_CHECK_EQ_INT(0, pt_db_run(DB, "CREATE TABLE seen(id);"
                                   "CREATE TRIGGER t_seen AFTER UPDATE ON t BEGIN "
                                   "INSERT INTO seen VALUES (new.id); END;"
                                   "CREATE TRIGGER t_no BEFORE UPDATE OF v ON t WHEN old.id = 7 "
                                   "BEGIN SELECT raise(ABORT, 'no'); END"));
  start_rotated(&client, 50);
  run_job(&client, &report);
  check_ended(PLUNG_JOB_DONE, PLUNG_JOB_REASON_NONE, &report);
  PT_CHECK_EQ_INT(50, report.columns[0].values);
  PT_CHECK_EQ_INT(0, pt_db_int(DB, "SELECT count(*) FROM seen"));
  PT_CHECK_EQ_INT(1, run_ok(&client, "UPDATE t SET copy = copy WHERE id = 1"));
  PT_CHECK_EQ_INT(1, pt_db_int(DB, "SELECT count(*) FROM seen")); /* clients still have them */
  pt_client_close(&client);
  stop();
}

/* What identifies a row is different in each of these. */
static void test_kinds_of_tables(void) {
  static const struct {
    const char *create;
    const char *insert;
    int rows;
  } cases[] = {
      {"CREATE TABLE t(id, v, copy)", INSERT_T, 600},
      {"CREATE TABLE t(id TEXT PRIMARY KEY, v, copy) WITHOUT ROWID", INSERT_T, 600},
      {"CREATE TABLE t(a, id, v, copy, c, PRIMARY KEY (c, id, a)) WITHOUT ROWID",
       "INSERT INTO t(a, c, id, v, copy) VALUES (x'00', ?1 % 3, ?1, ?2, ?3)", 600},
      {"CREATE TABLE t(id TEXT COLLATE NOCASE PRIMARY KEY, v, copy) WITHOUT ROWID",
       "INSERT INTO t(id, v, copy) VALUES (char(65 + ?1 % 26) || ?1, ?2, ?3)", 600},
      {"CREATE TABLE t(rowid, id, v, copy)",
       "INSERT INTO t(rowid, v, copy) VALUES (0 * ?1, ?2, ?3)", 600},
      {"CREATE TABLE t(RowID, _rowid_, id, v, copy)", INSERT_T, 600},
      {"CREATE TABLE t(rowid, _rowid_, oid INTEGER PRIMARY KEY, v, copy)",
       "INSERT INTO t(oid, v, copy) VALUES (?1, ?2, ?3)", 600},
      {"CREATE TABLE t(id, v, copy, w AS (length(v)) STORED)", INSERT_T, 600},
  };
  size_t i;

  for (i = 0U; i < sizeof(cases) / sizeof(cases[0]); i++) {
    pt_client_t client;
    pt_job_t report;

    setup();
    protect("t.v", PLUNG_MODE_PLAINTEXT);
    PT_CHECK_EQ_INT(0, pt_db_run(DB, "DROP TABLE t"));
    PT_CHECK_EQ_INT(0, pt_db_run(DB, cases[i].create));
    protect("t.v", PLUNG_MODE_RANDOM);
    start();
    log_in(&client);
    fill(&client, cases[i].insert, "-,t.v,-", cases[i].rows);
    pt_client_close(&client);
    stop();
    protect("t.v", PLUNG_MODE_RANDOM);
    start();
    log_in(&client);
    run_job(&client, &report);
    check_ended(PLUNG_JOB_DONE, PLUNG_JOB_REASON_NONE, &report);
    PT_CHECK_EQ_INT(cases[i].rows, report.columns[0].values);
    check_no_old_value();
    PT_CHECK_EQ_INT(cases[i].rows, check_pairs(&client, PAIRS_T));
    pt_client_close(&client);
    stop();
  }
}

/* Names that need quotes, and letters in upper case, which a policy spells in
 * lower case. */
static void test_odd_names(void) {
  pt_client_t client;
  pt_job_t report;

  setup();
  PT_CHECK_EQ_INT(0, pt_db_run(DB, "CREATE TABLE \"Order By; --\"(\"k \"\"]'\" PRIMARY KEY, "
                                   "\"Select\", copy) WITHOUT ROWID"));
  protect("order by; --.select", PLUNG_MODE_RANDOM);
  start();
  log_in(&client);
  fill(&client, "INSERT INTO \"order by; --\" VALUES (?1, ?2, ?3)", "-,order by; --.select,-", 300);
  pt_client_close(&client);
  stop();
  protect("order by; --.select", PLUNG_MODE_RANDOM);
  start();
  log_in(&client);
  PT_CHECK_EQ_INT(PLUNG_CONTROL_OK, start_job(&client, "order by; --.select", 0U, 0U));
  wait_for_end(&client, &report);
  check_ended(PLUNG_JOB_DONE, PLUNG_JOB_REASON_NONE, &report);
  PT_CHECK_EQ_INT(300, report.columns[0].values);
  PT_CHECK_EQ_INT(300, check_pairs(&client, "SELECT \"select\", copy FROM \"order by; --\""));
  pt_client_close(&client);
  stop();
}

/* VACUUM gives the rows of this table new numbers between two batches, so some
 * that were ahead are behind the cursor then. */
static void test_vacuum(void) {
  enum { ROWS = 1200 };
  pt_client_t client;
  pt_job_t report;

  setup();
  protect("t.v", PLUNG_MODE_PLAINTEXT);
  PT_CHECK_EQ_INT(0, pt_db_run(DB, "DROP TABLE t; CREATE TABLE t(id, v, copy)"));
  protect("t.v", PLUNG_MODE_RANDOM);
  start_rotated(&client, ROWS);
  PT_CHECK_EQ_INT(200, run_ok(&client, "DELETE FROM t WHERE id <= 200"));
  pt_gate_arm(&gate, PLUNG_POINT_COMMITTED);
  PT_CHECK_EQ_INT(PLUNG_CONTROL_OK, start_job(&client, "", 0U, 0U));
  pt_gate_wait(&gate);
  PT_CHECK_EQ_INT(0, pt_db_run(DB, "VACUUM"));
  PT_CHECK_EQ_INT(1, pt_db_int(DB, "SELECT min(rowid) FROM t"));
  pt_gate_skip(&gate, 1);
  pt_gate_arm(&gate, PLUNG_POINT_SEALED);
  pt_gate_open(&gate, 1);
  pt_gate_wait(&gate);
  PT_CHECK_EQ_INT(ROWS - 200, run_ok(&client, "UPDATE t SET copy = copy")); /* and between */
  PT_CHECK_EQ_INT(0, pt_db_run(DB, "DELETE FROM t WHERE id <= 300; VACUUM"));
  pt_gate_open(&gate, 0);
  wait_for_end(&client, &report);
  check_ended(PLUNG_JOB_DONE, PLUNG_JOB_REASON_NONE, &report);
  check_no_old_value();
  PT_CHECK_EQ_INT(ROWS - 300, check_pairs(&client, PAIRS_T));
  pt_client_close(&client);
  stop();
}

/* ---- control ---- */

static void test_start_and_stop(void) {
  enum { ROWS = 3 * BATCH };
  plung_event_t event;
  pt_client_t client;
  pt_job_t report;
  size_t done;

  setup();
  PT_CHECK_EQ_INT(0, pt_db_run(DB, "CREATE TABLE d(v)"));
  protect("d.v", PLUNG_MODE_DETERMINISTIC);
  start_rotated(&client, ROWS);
  PT_CHECK_EQ_INT(PLUNG_CONTROL_NOT_RUNNING, stop_job(&client));
  PT_CHECK_EQ_INT(PLUNG_CONTROL_NO_COLUMN, start_job(&client, "t.copy", 0U, 0U));
  PT_CHECK_EQ_INT(PLUNG_CONTROL_NO_COLUMN, start_job(&client, "plunged_meta.value", 0U, 0U));
  PT_CHECK_EQ_INT(PLUNG_CONTROL_NEEDS_FLAG, start_job(&client, "d.v", 0U, 0U));
  pt_gate_arm(&gate, PLUNG_POINT_COMMITTED);
  PT_CHECK_EQ_INT(PLUNG_CONTROL_OK, start_job(&client, "", 0U, 0U));
  pt_gate_wait(&gate);
  PT_CHECK_EQ_INT(PLUNG_CONTROL_RUNNING, start_job(&client, "", 0U, 0U));
  PT_CHECK_EQ_INT(PLUNG_CONTROL_OK, stop_job(&client));
  PT_CHECK_EQ_INT(PLUNG_CONTROL_OK, stop_job(&client)); /* it has not ended yet */
  pt_gate_open(&gate, 0);
  wait_for_end(&client, &report);
  check_ended(PLUNG_JOB_STOPPED, PLUNG_JOB_REASON_NONE, &report);
  PT_CHECK_EQ_INT(1, report.answer.column_count); /* without the deterministic one */
  PT_CHECK_EQ_INT(PLUNG_JOB_STOPPED, report.columns[0].state);
  done = (size_t)report.columns[0].values;
  PT_CHECK(is_in_batches(done, 1));
  PT_CHECK_EQ_INT(ROWS - done, count_without_key(DB, key_of("t.v"), "SELECT v FROM t"));
  PT_CHECK_EQ_INT(2, pt_server_events(&server, PLUNG_EVENT_ROTATE_REENCRYPT, &event));
  PT_CHECK_EQ_INT(PLUNG_PHASE_STOPPED, event.phase);
  PT_CHECK_EQ_INT(done, event.count);
  run_job(&client, &report);
  check_ended(PLUNG_JOB_DONE, PLUNG_JOB_REASON_NONE, &report);
  PT_CHECK_EQ_INT(ROWS - done, report.columns[0].values);
  pt_client_close(&client);
  stop();
}

/* The token alone is not enough to change something. */
static void test_proof(void) {
  const plung_control_request_t request = start_request(0U, "", 0U);
  uint8_t bytes[PLUNG_CONTROL_REQUEST_MAX];
  uint8_t other_master_key[PLUNG_KEY_LEN];
  uint8_t old_challenge[PLUNG_CONTROL_CHALLENGE_LEN] = {0U};
  plung_buf_t out = plung_buf(bytes, sizeof(bytes));
  plung_crypto_key_t key;
  pt_client_t client;
  pt_client_t other;
  pt_job_t report;

  memcpy(other_master_key, pt_master_key, sizeof(other_master_key));
  other_master_key[31] ^= 1U;
  setup();
  start();
  log_in(&client);
  log_in(&other);
  /* No challenge was ever asked for. */
  auth_key_of(pt_master_key, &key);
  PT_CHECK_EQ_INT(PLUNG_OK, plung_control_request_encode(&request, &key, old_challenge, &out));
  PT_CHECK_EQ_INT(0, pt_control_send(&client, plung_bytes(out.ptr, out.len), &report));
  PT_CHECK_EQ_INT(PLUNG_CONTROL_DENIED, report.answer.result);
  /* Another master key. */
  auth_key_of(other_master_key, &key);
  out.len = 0U;
  PT_CHECK_EQ_INT(PLUNG_OK,
                  plung_control_request_encode(&request, &key, report.answer.challenge, &out));
  PT_CHECK_EQ_INT(0, pt_control_send(&client, plung_bytes(out.ptr, out.len), &report));
  PT_CHECK_EQ_INT(PLUNG_CONTROL_DENIED, report.answer.result);
  PT_CHECK_EQ_INT(PLUNG_JOB_NONE, report.answer.state);
  /* The challenge of one connection is of no use on another one. */
  auth_key_of(pt_master_key, &key);
  out.len = 0U;
  PT_CHECK_EQ_INT(PLUNG_OK,
                  plung_control_request_encode(&request, &key, report.answer.challenge, &out));
  {
    pt_job_t elsewhere;

    ask_status(&other, &elsewhere);
    PT_CHECK_EQ_INT(0, pt_control_send(&other, plung_bytes(out.ptr, out.len), &elsewhere));
    PT_CHECK_EQ_INT(PLUNG_CONTROL_DENIED, elsewhere.answer.result);
  }
  PT_CHECK_EQ_INT(0, pt_control_send(&client, plung_bytes(out.ptr, out.len), &report));
  PT_CHECK_EQ_INT(PLUNG_CONTROL_OK, report.answer.result);
  wait_for_end(&client, &report);
  /* And it works once. */
  PT_CHECK_EQ_INT(0, pt_control_send(&client, plung_bytes(out.ptr, out.len), &report));
  PT_CHECK_EQ_INT(PLUNG_CONTROL_DENIED, report.answer.result);
  pt_client_close(&other);
  pt_client_close(&client);
  stop();
}

static void test_malformed_control(void) {
  static const struct {
    const char *payload;
    size_t len;
  } cases[] = {{"", 0U}, {"\0", 1U}, {"\4", 1U}, {"\1\0", 2U}, {"\2", 1U}, {"\3", 1U}};
  pt_client_t client;
  pt_result_t result;
  size_t i;

  setup();
  start();
  for (i = 0U; i < sizeof(cases) / sizeof(cases[0]); i++) {
    log_in(&client);
    PT_CHECK_EQ_INT(0, pt_client_send_frame(&client, (uint8_t)PLUNG_MSG_CONTROL,
                                            (const uint8_t *)cases[i].payload, cases[i].len));
    pt_receive(&client, &result);
    PT_CHECK(result.error > 0);
    PT_CHECK_EQ_INT(PLUNG_ERR_FLAG_FATAL_CONN, result.flags & PLUNG_ERR_FLAG_FATAL_CONN);
    pt_receive(&client, &result);
    PT_CHECK_EQ_INT(-1, result.error); /* the connection is closed */
    pt_client_close(&client);
  }
  /* These messages are not part of version 1.0. */
  PT_CHECK_EQ_INT(0, pt_server_connect(&server, &client));
  PT_CHECK_EQ_INT(
      0, pt_client_send_frame(&client, (uint8_t)PLUNG_MSG_CONTROL, (const uint8_t *)"\1", 1U));
  pt_receive(&client, &result);
  PT_CHECK_EQ_INT(PLUNG_ERR_FLAG_FATAL_CONN, result.flags & PLUNG_ERR_FLAG_FATAL_CONN);
  pt_client_close(&client);
  stop();
}

static void test_speed_limit(void) {
  pt_client_t client;
  pt_job_t report;

  setup();
  start_rotated(&client, 100);
  PT_CHECK_EQ_INT(PLUNG_CONTROL_OK, start_job(&client, "", 0U, 200U));
  wait_for_end(&client, &report);
  check_ended(PLUNG_JOB_DONE, PLUNG_JOB_REASON_NONE, &report);
  PT_CHECK_EQ_INT(100, report.columns[0].values);
  /* 50 at a time: the second half waits for what the first one is worth, and the
   * look back for the second. */
  PT_CHECK(report.answer.elapsed_ms >= 450U);
  pt_client_close(&client);
  stop();
}

/* ---- policy changes ---- */

static void change_rule(const char *column, plung_policy_mode_t mode) {
  plung_policy_entry_t rule = pt_rule(column, mode);
  const plung_policy_change_t change = {&rule, 1U, NULL};

  PT_CHECK_EQ_INT(PLUNG_OK, plung_engine_change_policy(server.engine, &change));
}

static void test_policy_changes(void) {
  static const plung_policy_mode_t modes[] = {PLUNG_MODE_RANDOM, PLUNG_MODE_PLAINTEXT};
  pt_client_t client;
  pt_job_t report;
  size_t i;

  setup();
  PT_CHECK_EQ_INT(0, pt_db_run(DB, "CREATE TABLE other(v)"));
  start_rotated(&client, 3 * BATCH);
  /* The rule of another column. */
  pt_gate_skip(&gate, 1);
  pt_gate_arm(&gate, PLUNG_POINT_SEALED);
  PT_CHECK_EQ_INT(PLUNG_CONTROL_OK, start_job(&client, "", 0U, 0U));
  pt_gate_wait(&gate);
  change_rule("other.v", PLUNG_MODE_RANDOM);
  pt_gate_open(&gate, 0);
  wait_for_end(&client, &report);
  check_ended(PLUNG_JOB_DONE, PLUNG_JOB_REASON_NONE, &report);
  PT_CHECK_EQ_INT(3 * BATCH, report.columns[0].values);
  check_no_old_value();
  /* The column gets another key, and then no encryption. */
  for (i = 0U; i < 2U; i++) {
    change_rule("t.v", PLUNG_MODE_RANDOM);
    pt_gate_skip(&gate, 1);
    pt_gate_arm(&gate, PLUNG_POINT_SEALED);
    PT_CHECK_EQ_INT(PLUNG_CONTROL_OK, start_job(&client, "t.v", 0U, 0U));
    pt_gate_wait(&gate);
    change_rule("t.v", modes[i]);
    pt_gate_open(&gate, 0);
    wait_for_end(&client, &report);
    check_ended(PLUNG_JOB_FAILED, PLUNG_JOB_REASON_POLICY, &report);
    PT_CHECK(is_in_batches((size_t)report.columns[0].values, 1));
    PT_CHECK_EQ_INT(3 * BATCH, check_pairs(&client, PAIRS_T));
  }
  PT_CHECK_EQ_INT(0, pt_db_int(DB, "SELECT count(*) FROM t WHERE v IS NOT copy"));
  pt_client_close(&client);
  stop();
}

/* ---- deterministic columns ---- */

/* Look each value up by itself. Every one has to be found, whatever its key. */
static void search_rows(void *arg) {
  unsigned int *found = (unsigned int *)arg;
  pt_client_t client;
  unsigned int i = 0U;

  if (pt_server_connect(&server, &client) != 0) {
    return;
  }
  while (atomic_load(&writers_go_on)) {
    plung_value_t text;
    pt_result_t result;
    char value[32];

    (void)snprintf(value, sizeof(value), "value %u", i % 500U + 1U);
    text = pt_text(value);
    if (pt_query(&client, "SELECT v FROM d WHERE v = ?", "d.v", &text, 1U, &result) != 0 ||
        result.rows != 1U || strcmp(value, result.text) != 0) {
      (void)fprintf(stderr, "%s: error %d, rows %zu\n", value, result.error, result.rows);
      *found = 0U;
      break;
    }
    i++;
    *found = i;
  }
  pt_client_close(&client);
}

/* Gate 6. */
static void test_deterministic(void) {
  enum { ROWS = 500, READERS = 2, ROUNDS = 5 };
  pt_thread_t *threads[READERS];
  unsigned int found[READERS] = {0U};
  plung_value_t taken = pt_text("value 17");
  pt_client_t client;
  pt_result_t result;
  pt_job_t report;
  long long key = 0;
  size_t i;

  setup();
  PT_CHECK_EQ_INT(0, pt_db_run(DB, "CREATE TABLE d(id INTEGER PRIMARY KEY, v UNIQUE, copy)"));
  protect("d.v", PLUNG_MODE_DETERMINISTIC);
  start();
  log_in(&client);
  fill(&client, "INSERT INTO d(id, v, copy) VALUES (?1, ?2, ?3)", "-,d.v,-", ROWS);
  atomic_store(&writers_go_on, 1);
  for (i = 0U; i < READERS; i++) {
    threads[i] = pt_thread_start(search_rows, &found[i]);
    PT_CHECK(threads[i] != NULL);
  }
  for (i = 0U; i < ROUNDS; i++) {
    PT_CHECK_EQ_INT(PLUNG_CONTROL_OK, start_job(&client, "d.v", PLUNG_CONTROL_DETERMINISTIC, 0U));
    PT_CHECK_EQ_INT(PLUNG_ERR_CONSTRAINT_FAILED,
                    pt_query(&client, "INSERT INTO d(v) VALUES (?)", "d.v", &taken, 1U, &result));
    wait_for_end(&client, &report);
    check_ended(PLUNG_JOB_DONE, PLUNG_JOB_REASON_NONE, &report);
    PT_CHECK_EQ_INT(ROWS, report.columns[0].values);
    PT_CHECK(report.columns[0].bytes > 0U);
    PT_CHECK(key_of("d.v") > key);
    key = key_of("d.v");
    PT_CHECK_EQ_INT(key, report.columns[0].key_id);
    PT_CHECK_EQ_INT(0, count_without_key(DB, key, "SELECT v FROM d"));
  }
  atomic_store(&writers_go_on, 0);
  for (i = 0U; i < READERS; i++) {
    if (threads[i] != NULL) {
      pt_thread_join(threads[i]);
    }
    PT_CHECK(found[i] > 0U);
  }
  PT_CHECK_EQ_INT(ROWS, check_pairs(&client, "SELECT v, copy FROM d"));
  /* All columns, with the damaged deterministic one left as it was. */
  PT_CHECK_EQ_INT(0, pt_db_run(DB, "UPDATE d SET v = 'plaintext' WHERE id = 1"));
  PT_CHECK_EQ_INT(PLUNG_CONTROL_OK, start_job(&client, "", PLUNG_CONTROL_DETERMINISTIC, 0U));
  wait_for_end(&client, &report);
  check_ended(PLUNG_JOB_FAILED, PLUNG_JOB_REASON_VALUES, &report);
  PT_CHECK_EQ_INT(2, report.answer.column_count);
  PT_CHECK_EQ_INT(key, key_of("d.v"));
  PT_CHECK_EQ_INT(1, count_without_key(DB, key, "SELECT v FROM d"));
  pt_client_close(&client);
  stop();
}

/* A keyring without room for another key. */
static void test_full_keyring(void) {
  pt_client_t client;
  pt_job_t report;
  size_t i;

  setup();
  PT_CHECK_EQ_INT(0, pt_db_run(DB, "CREATE TABLE d(v)"));
  protect("d.v", PLUNG_MODE_DETERMINISTIC);
  start();
  log_in(&client);
  fill(&client, INSERT_T, "-,t.v,-", 10);
  for (i = 2U; i < PLUNG_KEYRING_MAX_DEKS; i++) {
    change_rule("t.v", PLUNG_MODE_RANDOM);
  }
  PT_CHECK_EQ_INT(PLUNG_CONTROL_OK, start_job(&client, "", PLUNG_CONTROL_DETERMINISTIC, 0U));
  wait_for_end(&client, &report);
  check_ended(PLUNG_JOB_FAILED, PLUNG_JOB_REASON_KEYS, &report);
  PT_CHECK_EQ_INT(2, report.answer.column_count);
  check_no_old_value(); /* the other column needs no new key */
  PT_CHECK_EQ_INT(10, check_pairs(&client, PAIRS_T));
  pt_client_close(&client);
  stop();
}

int main(int argc, char **argv) {
  pt_use_transport(argc, argv);
  if (pt_register_crypto() != PLUNG_OK || plung_io_init() != 0 || pt_gate_init(&gate) != 0) {
    return 1;
  }
  PT_RUN(test_all_values);
  PT_RUN(test_old_values_are_gone);
  PT_RUN(test_under_load);
  PT_RUN(test_crash);
  PT_RUN(test_daemon_stops);
  PT_RUN(test_client_wins);
  PT_RUN(test_damaged_values);
  PT_RUN(test_many_damaged_values);
  PT_RUN(test_triggers);
  PT_RUN(test_kinds_of_tables);
  PT_RUN(test_odd_names);
  PT_RUN(test_vacuum);
  PT_RUN(test_start_and_stop);
  PT_RUN(test_proof);
  PT_RUN(test_malformed_control);
  PT_RUN(test_speed_limit);
  PT_RUN(test_policy_changes);
  PT_RUN(test_deterministic);
  PT_RUN(test_full_keyring);
  pt_gate_destroy(&gate);
  pt_db_remove(DB);
  plung_crypto_fini();
  plung_io_cleanup();
  return pt_report();
}
