/*
 * Statements through the whole daemon: sockets, reactor, worker threads, the
 * writer, policy and database.
 */
#include <plung/plung_address.h>
#include <plung/plung_change.h>
#include <plung/plung_crypto.h>
#include <plung/plung_engine.h>
#include <plung/plung_err.h>
#include <plung/plung_event.h>
#include <plung/plung_io.h>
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

#define DB "test_engine.db"
#define CHUNK_MAX ((size_t)PLUNG_ROWS_MAX_CHUNK)

/* Counts up to a number; long enough to be interrupted, and no table is
 * needed. */
#define ENDLESS                                                                                    \
  "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 100000000000) "        \
  "SELECT count(*) FROM n"
#define NUMBERS(limit)                                                                             \
  "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < " limit ") "

static pt_server_t server;

/* A database with a table of people: ssn deterministic, note random. */
static void setup(void) {
  plung_policy_entry_t rules[2];

  pt_db_remove(DB);
  plung_crypto_set_det_enabled(1);
  PT_CHECK_EQ_INT(PLUNG_OK, plung_store_create(DB, pt_master_key));
  PT_CHECK_EQ_INT(0, pt_db_run(DB, "CREATE TABLE people(id INTEGER PRIMARY KEY, ssn, note);"
                                   "CREATE TABLE plain(a, b);"
                                   "CREATE UNIQUE INDEX plain_a ON plain(a)"));
  rules[0] = pt_rule("people.ssn", PLUNG_MODE_DETERMINISTIC);
  rules[1] = pt_rule("people.note", PLUNG_MODE_RANDOM);
  PT_CHECK_EQ_INT(PLUNG_OK, pt_db_protect(DB, rules, 2U));
  plung_crypto_set_det_enabled(0); /* the engine has to do that itself */
}

static void start(const plung_engine_limits_t *limits, uint32_t workers) {
  int rc = pt_server_start(&server, DB, limits, workers);

  PT_CHECK_EQ_INT(PLUNG_OK, rc);
  if (rc != PLUNG_OK) {
    pt_give_up();
  }
}

static void stop(void) {
  PT_CHECK_EQ_INT(0, server.fatal);
  pt_server_stop(&server);
}

static void log_in(pt_client_t *client) { PT_CHECK_EQ_INT(0, pt_server_connect(&server, client)); }

/* Run SQL that has to succeed; returns its row count. */
static uint64_t run_ok(pt_client_t *client, const char *sql) {
  pt_result_t result;

  PT_CHECK_EQ_INT(0, pt_run(client, sql, &result));
  if (result.error != 0) {
    (void)fprintf(stderr, "%s: %s\n", sql, result.text);
  }
  return result.row_count;
}

static int64_t number_of(pt_client_t *client, const char *sql) {
  pt_result_t result;

  PT_CHECK_EQ_INT(0, pt_run(client, sql, &result));
  PT_CHECK_EQ_INT(1, result.rows);
  return result.number;
}

static void check_error(int code, const char *text, const pt_result_t *result) {
  PT_CHECK_EQ_INT(code, result->error);
  PT_CHECK_STR_EQ(text, result->text);
}

static int insert_person(pt_client_t *client, const char *ssn, const char *note) {
  plung_value_t params[2];
  pt_result_t result;

  params[0] = pt_text(ssn);
  params[1] = pt_text(note);
  return pt_query(client, "INSERT INTO people(ssn, note) VALUES (?, ?)", "people.ssn,people.note",
                  params, 2U, &result);
}

/* ---- statements ---- */

static void test_round_trip(void) {
  pt_client_t client;
  pt_result_t result;
  plung_value_t param = pt_text("123-45-6789");

  setup();
  start(NULL, 0U);
  PT_CHECK_EQ_INT(1, atomic_load(&server.logged)); /* the deterministic mode is announced */
  log_in(&client);
  PT_CHECK_EQ_INT(0, insert_person(&client, "123-45-6789", "a secret note"));
  PT_CHECK_EQ_INT(0, insert_person(&client, "987-65-4321", "another note"));
  PT_CHECK_EQ_INT(
      0, pt_query(&client, "SELECT note FROM people WHERE ssn = ?", "", &param, 1U, &result));
  PT_CHECK_EQ_INT(1, result.row_count);
  PT_CHECK_STR_EQ("a secret note", result.text);
  PT_CHECK_EQ_INT(
      PLUNG_ERR_NOT_SEARCHABLE,
      pt_query(&client, "SELECT id FROM people WHERE note = ?", "", &param, 1U, &result));
  /* Changed rows are counted, and nothing for a schema change. */
  PT_CHECK_EQ_INT(2, run_ok(&client, "UPDATE people SET id = id + 10"));
  PT_CHECK_EQ_INT(0, run_ok(&client, "CREATE TABLE other(a)"));
  PT_CHECK_EQ_INT(0, run_ok(&client, "DELETE FROM people WHERE id = 1"));
  PT_CHECK_EQ_INT(1, run_ok(&client, "DELETE FROM people WHERE id = 11"));
  PT_CHECK_EQ_INT(0, run_ok(&client, "SELECT * FROM plain"));
  pt_client_close(&client);
  stop();
  PT_CHECK(!pt_db_contains(DB, "a secret note"));
  PT_CHECK(!pt_db_contains(DB, "987-65-4321"));
}

static void test_refused(void) {
  static const struct {
    int code;
    const char *sql;
  } cases[] = {{PLUNG_ERR_POLICY_MAP_UNAVAILABLE, "SELECT lower(ssn) FROM people"},
               {PLUNG_ERR_POLICY_MAP_UNAVAILABLE, "INSERT INTO people(ssn) VALUES ('1')"},
               {PLUNG_ERR_POLICY_MAP_UNAVAILABLE, "INSERT INTO people(ssn) SELECT a FROM plain"},
               {PLUNG_ERR_INTERNAL, "SELECT * FROM plunged_policy"},
               {PLUNG_ERR_INTERNAL, "ATTACH 'x' AS y"},
               {PLUNG_ERR_INTERNAL, "SELECT 1; SELECT 2"},
               {PLUNG_ERR_INTERNAL, "SELEC 1"},
               {PLUNG_ERR_INTERNAL, ""},
               {PLUNG_ERR_INTERNAL, "COMMIT"},
               {PLUNG_ERR_INTERNAL, "ROLLBACK"},
               {PLUNG_ERR_INTERNAL, "SAVEPOINT s"}};
  pt_client_t client;
  pt_result_t result;
  size_t i;

  setup();
  start(NULL, 0U);
  log_in(&client);
  for (i = 0U; i < sizeof(cases) / sizeof(cases[0]); i++) {
    PT_CHECK_EQ_INT(cases[i].code, pt_run(&client, cases[i].sql, &result));
    PT_CHECK_EQ_INT(0, result.flags & PLUNG_ERR_FLAG_FATAL_CONN);
  }
  PT_CHECK_EQ_INT(1, number_of(&client, "SELECT 1")); /* the connection goes on */
  pt_client_close(&client);
  stop();
}

/* What breaks the protocol ends the connection. */
static void test_malformed(void) {
  static const struct {
    uint8_t type;
    const char *payload;
    size_t len;
  } cases[] = {{PLUNG_MSG_PREPARE, "", 0U},
               {PLUNG_MSG_PREPARE, "\0\0\0\x09SELECT 1\0\0", 14U},
               {PLUNG_MSG_PREPARE, "\0\0\0\x08SELECT 1\0\0x", 15U},
               {PLUNG_MSG_EXEC, "", 0U},
               {PLUNG_MSG_EXEC, "\0\0", 2U},
               {PLUNG_MSG_EXEC, "\0\0\0\1\x77", 5U}};
  size_t i;

  setup();
  start(NULL, 0U);
  for (i = 0U; i < sizeof(cases) / sizeof(cases[0]); i++) {
    pt_client_t client;
    pt_result_t result;

    log_in(&client);
    PT_CHECK_EQ_INT(1, pt_prepare(&client, "SELECT ?", "", &result));
    PT_CHECK_EQ_INT(0, pt_client_send_frame(&client, cases[i].type,
                                            (const uint8_t *)cases[i].payload, cases[i].len));
    pt_receive(&client, &result);
    PT_CHECK_EQ_INT(PLUNG_ERR_INTERNAL, result.error);
    PT_CHECK_EQ_INT(PLUNG_ERR_FLAG_FATAL_CONN, result.flags & PLUNG_ERR_FLAG_FATAL_CONN);
    pt_receive(&client, &result);
    PT_CHECK_EQ_INT(-1, result.error);
    pt_client_close(&client);
  }
  stop();
}

/* Requests sent without waiting are answered in order, also after the client
 * has finished sending. */
static void test_pipelined(void) {
  pt_client_t client;
  pt_result_t result;
  uint32_t write_id;
  uint32_t read_id;
  int i;

  setup();
  start(NULL, 0U);
  log_in(&client);
  write_id = pt_prepare(&client, "INSERT INTO plain(b) VALUES (?)", "", &result);
  read_id = pt_prepare(&client, "SELECT count(*) FROM plain", "", &result);
  for (i = 0; i < 20; i++) {
    plung_value_t param = pt_int(i);
    PT_CHECK_EQ_INT(0, pt_send_exec(&client, write_id, &param, 1U));
    PT_CHECK_EQ_INT(0, pt_send_exec(&client, read_id, NULL, 0U));
  }
  (void)pt_client_finish(&client);
  for (i = 0; i < 20; i++) {
    pt_receive(&client, &result);
    PT_CHECK_EQ_INT(1, result.row_count);
    pt_receive(&client, &result);
    PT_CHECK_EQ_INT(i + 1, result.number);
  }
  if (pt_transport() != PLUNG_TRANSPORT_PIPE) {
    pt_receive(&client, &result);
    PT_CHECK_EQ_INT(-1, result.error); /* closed */
  }
  pt_client_close(&client);
  stop();
}

/* ---- chunks ---- */

/* Exit criterion 4. */
static void test_chunks_by_rows(void) {
  static const int counts[] = {0, 1, 63, 64, 65, 127, 128, 129, 1000};
  pt_client_t client;
  size_t i;

  setup();
  start(NULL, 0U);
  log_in(&client);
  (void)run_ok(&client, "INSERT INTO plain(a) " NUMBERS("1000") "SELECT i FROM n");
  for (i = 0U; i < sizeof(counts) / sizeof(counts[0]); i++) {
    plung_value_t param = pt_int(counts[i]);
    pt_result_t result;
    uint32_t frame;

    PT_CHECK_EQ_INT(0, pt_query(&client, "SELECT a FROM plain LIMIT ?", "", &param, 1U, &result));
    if (result.error != 0) {
      (void)fprintf(stderr, "%s\n", result.text);
    }
    PT_CHECK_EQ_INT(counts[i], result.row_count);
    PT_CHECK_EQ_INT(counts[i], result.rows);
    PT_CHECK_EQ_INT((counts[i] + 63) / 64, result.frames);
    for (frame = 0U; frame < result.frames; frame++) {
      int left = counts[i] - (int)frame * 64;
      PT_CHECK_EQ_INT((left < 64) ? left : 64, result.frame_rows[frame]);
    }
  }
  pt_client_close(&client);
  stop();
}

static void test_chunks_by_size(void) {
  /* row count (2) + tag (1) + length (4) in a frame with a header of 6 */
  static const int largest = 65536 - 6 - 2 - 5;
  pt_client_t client;
  pt_result_t result;
  plung_value_t params[2];
  uint32_t frame;

  setup();
  start(NULL, 0U);
  log_in(&client);
  /* 100 rows of 10,000 bytes: six fit into a frame. */
  PT_CHECK_EQ_INT(0, pt_run(&client, NUMBERS("100") "SELECT randomblob(10000) FROM n", &result));
  PT_CHECK_EQ_INT(100, result.row_count);
  PT_CHECK_EQ_INT(100, result.rows);
  PT_CHECK_EQ_INT(17, result.frames);
  for (frame = 0U; frame < result.frames; frame++) {
    PT_CHECK_EQ_INT((frame < 16U) ? 6 : 4, result.frame_rows[frame]);
    PT_CHECK(result.frame_bytes[frame] <= CHUNK_MAX);
  }
  /* A frame of exactly 64 KiB, with one row and with two. */
  params[0] = pt_int(largest);
  PT_CHECK_EQ_INT(0, pt_query(&client, "SELECT zeroblob(?)", "", params, 1U, &result));
  PT_CHECK_EQ_INT(1, result.frames);
  PT_CHECK_EQ_INT(CHUNK_MAX, result.frame_bytes[0]);
  params[1] = pt_int(100);
  params[0] = pt_int(largest - 105);
  PT_CHECK_EQ_INT(0, pt_query(&client, "SELECT zeroblob(?1) UNION ALL SELECT zeroblob(?2)", "",
                              params, 2U, &result));
  PT_CHECK_EQ_INT(1, result.frames);
  PT_CHECK_EQ_INT(CHUNK_MAX, result.frame_bytes[0]);
  /* One byte more: the second row moves on. */
  params[0] = pt_int(largest - 104);
  PT_CHECK_EQ_INT(0, pt_query(&client, "SELECT zeroblob(?1) UNION ALL SELECT zeroblob(?2)", "",
                              params, 2U, &result));
  PT_CHECK_EQ_INT(2, result.frames);
  PT_CHECK_EQ_INT(2, result.row_count);
  pt_client_close(&client);
  stop();
}

/* A row above the chunk limit travels alone, in a frame of up to 1 MiB. */
static void test_large_rows(void) {
  static const int limit = 65536 - 6 - 2 - 5;
  /* version (1) + type (1) + row count (2) + tag (1) + length (4) */
  static const int largest = 1024 * 1024 - 9;
  static char note[100001];
  pt_client_t client;
  pt_result_t result;
  plung_value_t param = pt_int(limit + 1);
  uint32_t i;

  setup();
  start(NULL, 0U);
  log_in(&client);
  PT_CHECK_EQ_INT(0, pt_query(&client,
                              "SELECT 1 UNION ALL SELECT 2 UNION ALL SELECT zeroblob(?) "
                              "UNION ALL SELECT 3 UNION ALL SELECT 4",
                              "", &param, 1U, &result));
  PT_CHECK_EQ_INT(5, result.row_count);
  PT_CHECK_EQ_INT(5, result.rows);
  PT_CHECK_EQ_INT(3, result.frames);
  PT_CHECK_EQ_INT(2, result.frame_rows[0]);
  PT_CHECK_EQ_INT(1, result.frame_rows[1]);
  PT_CHECK_EQ_INT(CHUNK_MAX + 1U, result.frame_bytes[1]);
  PT_CHECK_EQ_INT(2, result.frame_rows[2]);

  param = pt_int(largest);
  PT_CHECK_EQ_INT(0, pt_query(&client, "SELECT zeroblob(?)", "", &param, 1U, &result));
  PT_CHECK_EQ_INT(1, result.rows);
  PT_CHECK_EQ_INT(PLUNG_FRAME_MAX_WIRE, result.frame_bytes[0]);
  param = pt_int(largest + 1);
  (void)pt_query(&client, "SELECT zeroblob(?)", "", &param, 1U, &result);
  check_error(PLUNG_ERR_INTERNAL, "a row is larger than 1 MiB", &result);

  /* More of them than the outbox takes at once. */
  PT_CHECK_EQ_INT(0, pt_run(&client, NUMBERS("20") "SELECT randomblob(900000) FROM n", &result));
  PT_CHECK_EQ_INT(20, result.rows);
  PT_CHECK_EQ_INT(20, result.frames);

  /* Encrypted, and returned by a write. */
  memset(note, 'n', sizeof(note) - 1U);
  PT_CHECK_EQ_INT(0, insert_person(&client, "1", note));
  for (i = 0U; i < 2U; i++) {
    static const char *const texts[] = {"SELECT note FROM people",
                                        "UPDATE people SET id = 7 RETURNING note"};
    PT_CHECK_EQ_INT(0, pt_run(&client, texts[i], &result));
    PT_CHECK_EQ_INT(1, result.frames);
    PT_CHECK_EQ_INT(sizeof(note) - 1U + 6U + 2U + 5U, result.frame_bytes[0]);
  }
  pt_client_close(&client);
  stop();
}

/* Rows that a write returns arrive after the commit, or not at all. */
static void test_returning(void) {
  pt_client_t client;
  pt_result_t result;

  setup();
  start(NULL, 0U);
  log_in(&client);
  PT_CHECK_EQ_INT(0, pt_run(&client,
                            "INSERT INTO plain(a) " NUMBERS("300") "SELECT i FROM n RETURNING a",
                            &result));
  PT_CHECK_EQ_INT(300, result.row_count);
  PT_CHECK_EQ_INT(300, result.rows);
  PT_CHECK_EQ_INT(5, result.frames);
  (void)pt_run(&client, "UPDATE plain SET b = randomblob(9000) RETURNING b", &result);
  check_error(PLUNG_ERR_INTERNAL, "the write returns too many rows", &result);
  PT_CHECK_EQ_INT(0, result.frames);
  PT_CHECK_EQ_INT(0, number_of(&client, "SELECT count(b) FROM plain"));
  pt_client_close(&client);
  stop();
}

/* ---- handles ---- */

static void check_columns(pt_client_t *client, const char *sql, uint16_t count, const char *names) {
  pt_result_t result;

  PT_CHECK(pt_prepare(client, sql, "", &result) != 0U);
  PT_CHECK_EQ_INT(count, result.columns);
  PT_CHECK_STR_EQ(names, result.names);
}

static void check_changed(pt_client_t *client, uint32_t id) {
  pt_result_t result;

  pt_exec(client, id, NULL, 0U, &result);
  check_error(PLUNG_ERR_INTERNAL, "the columns have changed, prepare it again", &result);
  PT_CHECK_EQ_INT(id, result.stmt_id);
}

/* PREPARED names the columns, and EXEC keeps to them. */
static void test_columns(void) {
  static char name[40001];
  static char sql[sizeof(name) + 32U];
  pt_client_t client;
  pt_client_t other;
  pt_result_t result;
  uint32_t all;
  uint32_t one;

  setup();
  start(NULL, 0U);
  log_in(&client);
  log_in(&other);
  check_columns(&client, "SELECT * FROM people", 3U, "id,ssn,note,");
  check_columns(&client, "SELECT p.ssn, note AS \"The Note\", 1+1 FROM people p", 3U,
                "ssn,The Note,1+1,");
  check_columns(&client, "SELECT a, a FROM plain WHERE a = ?", 2U, "a,a,");
  check_columns(&client, "INSERT INTO plain(a) VALUES (1)", 0U, "");
  check_columns(&client, "DELETE FROM people RETURNING *", 3U, "id,ssn,note,");
  check_columns(&client, "BEGIN", 0U, "");

  /* The schema changes between PREPARE and EXEC. */
  (void)run_ok(&other, "INSERT INTO plain VALUES (1, 2)");
  all = pt_prepare(&client, "SELECT * FROM plain", "", &result);
  one = pt_prepare(&client, "SELECT a FROM plain", "", &result);
  pt_exec(&client, all, NULL, 0U, &result);
  PT_CHECK_EQ_INT(1, result.rows);
  (void)run_ok(&other, "ALTER TABLE plain ADD COLUMN c");
  check_changed(&client, all);
  all = pt_prepare(&client, "SELECT * FROM plain", "", &result);
  PT_CHECK_STR_EQ("a,b,c,", result.names);
  (void)run_ok(&other, "ALTER TABLE plain RENAME COLUMN c TO d");
  check_changed(&client, all);
  all = pt_prepare(&client, "DELETE FROM plain RETURNING *", "", &result);
  (void)run_ok(&other, "ALTER TABLE plain DROP COLUMN d");
  check_changed(&client, all);
  pt_exec(&client, one, NULL, 0U, &result);
  PT_CHECK_EQ_INT(1, result.rows); /* nothing was deleted, and this one still works */

  /* Names that do not fit into a frame: 30 of 40,000 bytes. */
  memset(name, 'x', sizeof(name) - 1U);
  (void)snprintf(sql, sizeof(sql), "CREATE TABLE wide(%s)", name);
  (void)run_ok(&other, sql);
  (void)pt_prepare(&client,
                   "SELECT *,*,*,*,*,*,*,*,*,*,*,*,*,*,*,*,*,*,*,*,*,*,*,*,*,*,*,*,*,* FROM wide",
                   "", &result);
  check_error(PLUNG_ERR_INTERNAL, "the column names are too long", &result);
  PT_CHECK_EQ_INT(1, number_of(&client, "SELECT 1"));
  pt_client_close(&client);
  pt_client_close(&other);
  stop();
}

/* Prepared again, a statement has its new columns at once and can be executed. */
static void check_prepared_again(pt_client_t *client, const char *sql, uint16_t count,
                                 const char *names) {
  pt_result_t result;
  uint32_t id = pt_prepare(client, sql, "", &result);

  PT_CHECK_EQ_INT(count, result.columns);
  PT_CHECK_STR_EQ(names, result.names);
  pt_exec(client, id, NULL, 0U, &result);
  PT_CHECK_EQ_INT(PLUNG_OK, result.error);
  PT_CHECK(result.rows >= 1U);
}

/* Every connection to the database keeps statements that it compiled, and the
 * schema may change without one of them noticing. There is one reader here, so
 * that it is always the one with the old statement. */
static void test_columns_of_kept_statements(void) {
  static const char read[] = "SELECT * FROM plain";
  static const char write[] = "INSERT INTO plain(b) VALUES (7) RETURNING *";
  pt_client_t client;
  pt_client_t other;

  setup();
  start(NULL, 1U);
  log_in(&client);
  log_in(&other);
  check_prepared_again(&client, write, 2U, "a,b,");
  check_prepared_again(&client, read, 2U, "a,b,");
  (void)run_ok(&other, "ALTER TABLE plain ADD COLUMN c");
  check_prepared_again(&client, read, 3U, "a,b,c,");
  check_prepared_again(&client, write, 3U, "a,b,c,");

  /* The writer keeps one from a transaction that was rolled back. */
  (void)run_ok(&client, "BEGIN");
  (void)run_ok(&client, "ALTER TABLE plain ADD COLUMN d");
  check_prepared_again(&client, read, 4U, "a,b,c,d,");
  check_prepared_again(&client, write, 4U, "a,b,c,d,");
  (void)run_ok(&client, "ROLLBACK");
  (void)run_ok(&other, "ALTER TABLE plain ADD COLUMN e");
  check_prepared_again(&client, write, 4U, "a,b,c,e,");
  (void)run_ok(&client, "BEGIN");
  check_prepared_again(&client, read, 4U, "a,b,c,e,");
  (void)run_ok(&client, "ROLLBACK");
  pt_client_close(&client);
  pt_client_close(&other);
  stop();
}

/* Exit criterion 5. */
static void test_handles(void) {
  static uint32_t ids[PLUNG_STMT_CACHE_CAP + 1U];
  plung_policy_entry_t rule = pt_rule("people.note", PLUNG_MODE_PLAINTEXT);
  plung_policy_change_t change = {&rule, 1U, NULL};
  pt_client_t client;
  pt_client_t other;
  pt_result_t result;
  uint8_t payload[4];
  uint32_t i;

  setup();
  start(NULL, 0U);
  log_in(&client);
  PT_CHECK_EQ_INT(0, insert_person(&client, "1", "note one"));
  ids[0] = pt_prepare(&client, "SELECT note FROM people", "", &result);
  for (i = 1U; i < PLUNG_STMT_CACHE_CAP; i++) {
    char sql[64];
    (void)snprintf(sql, sizeof(sql), "SELECT %u", i);
    ids[i] = pt_prepare(&client, sql, "", &result);
    PT_CHECK(ids[i] != 0U && ids[i] != ids[i - 1U]);
  }
  /* All 256 are there; using the first makes the second the oldest. */
  pt_exec(&client, ids[1], NULL, 0U, &result);
  PT_CHECK_EQ_INT(1, result.number);
  for (i = 2U; i < PLUNG_STMT_CACHE_CAP; i++) {
    pt_exec(&client, ids[i], NULL, 0U, &result);
    PT_CHECK_EQ_INT(i, result.number);
  }
  pt_exec(&client, ids[0], NULL, 0U, &result);
  PT_CHECK_STR_EQ("note one", result.text);
  ids[256] = pt_prepare(&client, "SELECT 256", "", &result);
  pt_exec(&client, ids[1], NULL, 0U, &result);
  check_error(PLUNG_ERR_INTERNAL, "unknown statement, prepare it again", &result);
  PT_CHECK_EQ_INT(ids[1], result.stmt_id);
  PT_CHECK_EQ_INT(0, result.flags);
  pt_exec(&client, ids[256], NULL, 0U, &result);
  PT_CHECK_EQ_INT(256, result.number);
  ids[1] = pt_prepare(&client, "SELECT 1", "", &result); /* evicts "SELECT 2" */
  pt_exec(&client, ids[1], NULL, 0U, &result);
  PT_CHECK_EQ_INT(1, result.number);
  pt_exec(&client, ids[2], NULL, 0U, &result);
  PT_CHECK_EQ_INT(PLUNG_ERR_INTERNAL, result.error);

  /* A handle outlives a change of the policy. */
  PT_CHECK_EQ_INT(PLUNG_OK, plung_engine_change_policy(server.engine, &change));
  pt_exec(&client, ids[0], NULL, 0U, &result);
  PT_CHECK_STR_EQ("note one", result.text);
  PT_CHECK_EQ_INT(1, result.row_count);

  /* Another client cannot use it, and a closed one is gone. */
  log_in(&other);
  pt_exec(&other, ids[0], NULL, 0U, &result);
  PT_CHECK_EQ_INT(PLUNG_ERR_INTERNAL, result.error);
  plung_wire_put_u32(payload, ids[0]);
  PT_CHECK_EQ_INT(0, pt_client_send_frame(&client, PLUNG_MSG_CLOSE, payload, sizeof(payload)));
  PT_CHECK_EQ_INT(0, pt_client_send_frame(&client, PLUNG_MSG_CLOSE, payload, sizeof(payload)));
  pt_exec(&client, ids[0], NULL, 0U, &result);
  PT_CHECK_EQ_INT(PLUNG_ERR_INTERNAL, result.error);
  pt_client_close(&other);
  pt_client_close(&client);
  stop();
}

/* ---- transactions ---- */

static void test_transaction(void) {
  pt_client_t client;
  pt_client_t other;
  pt_result_t result;

  setup();
  start(NULL, 0U);
  log_in(&client);
  log_in(&other);
  (void)run_ok(&client, "BEGIN");
  PT_CHECK_EQ_INT(0, insert_person(&client, "1", "x"));
  PT_CHECK_EQ_INT(1, run_ok(&client, "INSERT INTO plain(a) VALUES (1)"));
  PT_CHECK_EQ_INT(1, number_of(&client, "SELECT count(*) FROM people")); /* sees its own */
  PT_CHECK_EQ_INT(0, number_of(&other, "SELECT count(*) FROM people"));  /* others do not */
  (void)pt_run(&client, "BEGIN", &result);
  check_error(PLUNG_ERR_INTERNAL, "a transaction is open already", &result);
  /* A failing statement does not end it. */
  (void)pt_run(&client, "INSERT INTO plain(a) VALUES (1)", &result);
  check_error(PLUNG_ERR_CONSTRAINT_FAILED, "a constraint was violated (2067)", &result);
  PT_CHECK_EQ_INT(0, result.flags);
  (void)run_ok(&client, "SAVEPOINT s");
  PT_CHECK_EQ_INT(1, run_ok(&client, "INSERT INTO plain(a) VALUES (2)"));
  (void)run_ok(&client, "ROLLBACK TO s");
  (void)run_ok(&client, "RELEASE s");
  (void)run_ok(&client, "COMMIT");
  PT_CHECK_EQ_INT(1, number_of(&other, "SELECT count(*) FROM people"));
  PT_CHECK_EQ_INT(1, number_of(&other, "SELECT count(*) FROM plain"));

  (void)run_ok(&other, "BEGIN EXCLUSIVE");
  (void)run_ok(&other, "CREATE TABLE made(a)");
  (void)run_ok(&other, "INSERT INTO made VALUES (1)");
  PT_CHECK_EQ_INT(1, run_ok(&other, "DELETE FROM people"));
  (void)run_ok(&other, "ROLLBACK");
  PT_CHECK_EQ_INT(1, number_of(&client, "SELECT count(*) FROM people"));
  PT_CHECK_EQ_INT(PLUNG_ERR_INTERNAL, pt_run(&client, "SELECT * FROM made", &result));

  /* SQLite itself rolls back: the client has to notice. */
  (void)run_ok(&client, "BEGIN");
  (void)run_ok(&client, "DELETE FROM people");
  PT_CHECK_EQ_INT(PLUNG_ERR_CONSTRAINT_FAILED,
                  pt_run(&client, "INSERT OR ROLLBACK INTO plain(a) VALUES (1)", &result));
  (void)pt_run(&client, "SELECT 1", &result);
  check_error(PLUNG_ERR_TXN_ROLLED_BACK, "the transaction was rolled back", &result);
  (void)pt_run(&client, "COMMIT", &result);
  check_error(PLUNG_ERR_TXN_ROLLED_BACK, "the transaction was rolled back", &result);
  PT_CHECK_EQ_INT(1, number_of(&client, "SELECT count(*) FROM people"));
  pt_client_close(&client);
  pt_client_close(&other);
  stop();
}

/* A client that leaves does not keep the writer, whatever it was doing. */
static void check_left_open(void (*leave)(pt_client_t *)) {
  /* No limit ends the statement before this test gives up. */
  plung_engine_limits_t limits = {600000U, 600000U, 600000U, 600000U, 0U};
  pt_client_t client;
  pt_client_t other;
  pt_result_t result;
  uint32_t id;

  setup();
  start(&limits, 0U);
  log_in(&other);
  log_in(&client);
  (void)run_ok(&client, "BEGIN");
  (void)run_ok(&client, "INSERT INTO plain(a) VALUES (1)");
  leave(&client);
  PT_CHECK_EQ_INT(1, run_ok(&other, "INSERT INTO plain(a) VALUES (2)"));
  log_in(&client);
  (void)run_ok(&client, "BEGIN");
  (void)run_ok(&client, "INSERT INTO plain(a) VALUES (1)");
  id = pt_prepare(&client, ENDLESS, "", &result);
  PT_CHECK_EQ_INT(0, pt_send_exec(&client, id, NULL, 0U));
  leave(&client);
  PT_CHECK_EQ_INT(1, run_ok(&other, "INSERT INTO plain(a) VALUES (3)"));
  PT_CHECK_EQ_INT(2, number_of(&other, "SELECT count(*) FROM plain"));
  pt_client_close(&other);
  stop();
}

static void test_left_open(void) {
  check_left_open(pt_client_close);
  check_left_open(pt_client_reset);
}

/* Transactions that take too long, with and without statements. */
static void check_expiry(const plung_engine_limits_t *limits, int busy) {
  pt_client_t client;
  pt_client_t other;
  pt_result_t result;

  setup();
  start(limits, 0U);
  log_in(&client);
  log_in(&other);
  (void)run_ok(&client, "BEGIN");
  (void)run_ok(&client, "INSERT INTO plain(a) VALUES (1)");
  if (busy) {
    (void)pt_run(&client, ENDLESS, &result);
    check_error(PLUNG_ERR_INTERNAL, "statement stopped at the time limit", &result);
  }
  PT_CHECK_EQ_INT(1, run_ok(&other, "INSERT INTO plain(a) VALUES (2)")); /* waits, then works */
  (void)pt_run(&client, "INSERT INTO plain(a) VALUES (3)", &result);
  check_error(PLUNG_ERR_TXN_ROLLED_BACK, "the transaction was rolled back", &result);
  (void)pt_run(&client, "SELECT count(*) FROM plain", &result);
  check_error(PLUNG_ERR_TXN_ROLLED_BACK, "the transaction was rolled back", &result);
  (void)run_ok(&client, "ROLLBACK");
  PT_CHECK_EQ_INT(1, number_of(&client, "SELECT count(*) FROM plain"));
  PT_CHECK_EQ_INT(1, run_ok(&client, "INSERT INTO plain(a) VALUES (3)"));
  pt_client_close(&client);
  pt_client_close(&other);
  stop();
}

static void test_expiry(void) {
  plung_engine_limits_t idle = {0U, 200U, 60000U, 60000U, 0U};
  plung_engine_limits_t total = {60000U, 60000U, 300U, 60000U, 0U};

  check_expiry(&idle, 0);
  check_expiry(&total, 1);
}

/* A statement that arrives while the writer rolls the transaction back gets its
 * answer, and a client that leaves then leaves nothing behind. */
static void check_late_statement(int leaves) {
  plung_engine_limits_t limits = {0U, 50U, 60000U, 60000U, 0U};
  pt_gate_t gate;
  pt_client_t client;
  pt_client_t other;
  pt_result_t result;
  uint32_t id;

  setup();
  PT_CHECK_EQ_INT(0, pt_gate_init(&gate));
  pt_gate_arm(&gate, PLUNG_POINT_EXPIRED);
  PT_CHECK_EQ_INT(PLUNG_OK, pt_server_start_gated(&server, DB, &limits, 0U, &gate));
  log_in(&client);
  log_in(&other);
  id = pt_prepare(&client, "INSERT INTO plain(a) VALUES (1)", "", &result);
  (void)run_ok(&client, "BEGIN");
  pt_gate_wait(&gate);
  PT_CHECK_EQ_INT(0, pt_send_exec(&client, id, NULL, 0U));
  /* The second answer shows that the reactor has seen what came before. */
  PT_CHECK_EQ_INT(0, number_of(&other, "SELECT count(*) FROM plain"));
  PT_CHECK_EQ_INT(0, number_of(&other, "SELECT count(*) FROM plain"));
  if (leaves) {
    pt_client_reset(&client);
    PT_CHECK_EQ_INT(0, number_of(&other, "SELECT count(*) FROM plain"));
    PT_CHECK_EQ_INT(0, number_of(&other, "SELECT count(*) FROM plain"));
  }
  pt_gate_open(&gate, 0);
  if (!leaves) {
    pt_receive(&client, &result);
    check_error(PLUNG_ERR_TXN_ROLLED_BACK, "the transaction was rolled back", &result);
    (void)run_ok(&client, "ROLLBACK");
    PT_CHECK_EQ_INT(1, run_ok(&client, "INSERT INTO plain(a) VALUES (1)"));
    pt_client_close(&client);
  }
  PT_CHECK_EQ_INT(1, run_ok(&other, "INSERT INTO plain(a) VALUES (2)"));
  pt_client_close(&other);
  stop();
  pt_gate_destroy(&gate);
}

static void test_late_statement(void) {
  check_late_statement(0);
  check_late_statement(1);
}

/* The queue does not grow old behind a long transaction. */
static void test_queue_limit(void) {
  plung_engine_limits_t limits = {0U, 60000U, 60000U, 200U, 0U};
  pt_client_t client;
  pt_client_t other;
  pt_result_t result;

  setup();
  start(&limits, 0U);
  log_in(&client);
  log_in(&other);
  (void)run_ok(&client, "BEGIN");
  (void)pt_run(&other, "INSERT INTO plain(a) VALUES (2)", &result);
  check_error(PLUNG_ERR_DB_ERROR, "busy, try again later", &result);
  PT_CHECK_EQ_INT(PLUNG_ERR_FLAG_RETRYABLE, result.flags);
  PT_CHECK_EQ_INT(0, number_of(&other, "SELECT count(*) FROM plain")); /* reading works */
  (void)run_ok(&client, "INSERT INTO plain(a) VALUES (1)");
  (void)run_ok(&client, "COMMIT");
  PT_CHECK_EQ_INT(1, run_ok(&other, "INSERT INTO plain(a) VALUES (2)"));
  pt_client_close(&client);
  pt_client_close(&other);
  stop();
}

/* ---- slow statements and clients ---- */

/* Exit criterion 8. */
static void test_slow_query(void) {
  pt_client_t slow;
  pt_client_t other;
  pt_result_t result;
  uint32_t id;
  int i;

  setup();
  start(NULL, 2U);
  log_in(&slow);
  log_in(&other);
  id = pt_prepare(&slow, ENDLESS, "", &result);
  PT_CHECK_EQ_INT(0, pt_send_exec(&slow, id, NULL, 0U));
  for (i = 0; i < 200; i++) {
    PT_CHECK_EQ_INT(i, run_ok(&other, "SELECT * FROM plain"));
    PT_CHECK_EQ_INT(1, run_ok(&other, "INSERT INTO plain(b) VALUES (1)"));
  }
  pt_client_close(&slow);
  pt_client_close(&other);
  stop(); /* interrupts it */
}

static void test_statement_limit(void) {
  plung_engine_limits_t limits = {200U, 0U, 0U, 0U, 0U};
  pt_client_t client;
  pt_result_t result;

  setup();
  start(&limits, 1U);
  log_in(&client);
  (void)pt_run(&client, ENDLESS, &result);
  check_error(PLUNG_ERR_INTERNAL, "statement stopped at the time limit", &result);
  (void)pt_run(&client, "INSERT INTO plain(a) " ENDLESS, &result);
  check_error(PLUNG_ERR_INTERNAL, "statement stopped at the time limit", &result);
  PT_CHECK_EQ_INT(0, number_of(&client, "SELECT count(*) FROM plain"));
  pt_client_close(&client);
  stop();
}

/* A sort that needs more memory than SQLite may have fails, and nothing else
 * does. */
static void test_memory_limit(void) {
  /* Sorting may take long under valgrind. */
  plung_engine_limits_t limits = {600000U, 0U, 0U, 0U, 0U};
  pt_client_t client;
  pt_client_t other;
  pt_result_t result;

  setup();
  start(&limits, 0U);
  PT_CHECK(sqlite3_hard_heap_limit64(-1) == PLUNG_ENGINE_DB_MEMORY);
  (void)sqlite3_hard_heap_limit64(INT64_C(32) * 1024 * 1024);
  PT_CHECK_EQ_INT(0, pt_server_connect(&server, &client));
  PT_CHECK_EQ_INT(0, pt_server_connect(&server, &other));
  PT_CHECK_EQ_INT(PLUNG_ERR_DB_ERROR,
                  pt_run(&client,
                         "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE "
                         "i < 100000) SELECT i, zeroblob(1000) FROM n ORDER BY -i",
                         &result));
  PT_CHECK_STR_EQ("database error 7", result.text); /* SQLITE_NOMEM */
  PT_CHECK_EQ_INT(0, pt_run(&client, "SELECT count(*) FROM plain", &result));
  PT_CHECK_EQ_INT(0, pt_run(&client, "INSERT INTO plain VALUES (1, 2)", &result));
  PT_CHECK_EQ_INT(0, pt_run(&other, "SELECT count(*) FROM plain", &result));
  (void)sqlite3_hard_heap_limit64(PLUNG_ENGINE_DB_MEMORY);
  PT_CHECK_EQ_INT(0, pt_run(&client,
                            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE "
                            "i < 100000) SELECT i, zeroblob(1000) FROM n ORDER BY -i LIMIT 1",
                            &result));
  PT_CHECK_EQ_INT(1, result.rows);
  pt_client_close(&client);
  pt_client_close(&other);
  stop();
}

/* The only worker is waiting for a client that does not read. */
static void test_slow_client(void) {
  /* Computing the rows may take long under valgrind. */
  plung_engine_limits_t limits = {600000U, 0U, 0U, 0U, 200U};
  pt_client_t slow;
  pt_client_t other;
  pt_result_t result;
  uint32_t id;

  setup();
  start(&limits, 1U);
  log_in(&slow);
  log_in(&other);
  id = pt_prepare(&slow, NUMBERS("40000") "SELECT randomblob(1000) FROM n", "", &result);
  PT_CHECK_EQ_INT(0, pt_send_exec(&slow, id, NULL, 0U));
  /* Otherwise the other one might be served first, and then nobody waits. */
  PT_CHECK_EQ_INT(1, pt_client_wait(&slow, PT_WAIT_LIMIT_MS));
  PT_CHECK_EQ_INT(1, number_of(&other, "SELECT 1"));
  pt_receive(&slow, &result); /* what was on its way, then the error */
  check_error(PLUNG_ERR_INTERNAL, "the client takes its rows too slowly", &result);
  PT_CHECK(result.rows > 0U && result.rows < 40000U);
  /* With nobody waiting it gets everything. */
  pt_exec(&slow, id, NULL, 0U, &result);
  PT_CHECK_EQ_INT(40000, result.row_count);
  PT_CHECK_EQ_INT(40000, result.rows);
  pt_client_close(&slow);
  pt_client_close(&other);
  stop();
}

/* ---- policy ---- */

#define READER_CLIENTS 6U
#define POLICY_CHANGES 30U

static atomic_int changes_done;

static void read_people(void *arg) {
  static const char *const queries[] = {"SELECT ssn, note FROM people WHERE id = 1",
                                        "SELECT * FROM people WHERE id = 1"};
  unsigned int *answers = (unsigned int *)arg;
  pt_client_t client;
  unsigned int i;

  if (pt_server_connect(&server, &client) != 0) {
    return;
  }
  for (i = 0U; !atomic_load(&changes_done) || i < 20U; i++) {
    pt_result_t result;

    if (i % 5U == 4U && insert_person(&client, "77", "more") != 0) {
      break;
    }
    if (pt_run(&client, queries[i % 2U], &result) != 0 || result.rows != 1U ||
        (i % 2U == 0U && strcmp(result.text, "ssn of the first") != 0)) {
      (void)fprintf(stderr, "reader: %d %s\n", result.error, result.text);
      break;
    }
    (*answers)++;
  }
  if (i < 20U || !atomic_load(&changes_done)) {
    *answers = 0U;
  }
  pt_client_close(&client);
}

/* Exit criterion 6. */
static void test_policy_change_under_load(void) {
  static const plung_policy_mode_t modes[] = {PLUNG_MODE_RANDOM, PLUNG_MODE_PLAINTEXT,
                                              PLUNG_MODE_DETERMINISTIC};
  pt_thread_t *threads[READER_CLIENTS];
  unsigned int answers[READER_CLIENTS] = {0U};
  pt_client_t client;
  uint32_t i;

  setup();
  start(NULL, 0U);
  log_in(&client);
  PT_CHECK_EQ_INT(0, insert_person(&client, "ssn of the first", "note of the first"));
  atomic_store(&changes_done, 0);
  for (i = 0U; i < READER_CLIENTS; i++) {
    threads[i] = pt_thread_start(read_people, &answers[i]);
    PT_CHECK(threads[i] != NULL);
  }
  for (i = 0U; i < POLICY_CHANGES; i++) {
    plung_policy_entry_t rules[2];
    plung_policy_change_t change = {rules, 2U, NULL};

    /* A keyring has room for 64 keys, so do not make new ones each time. */
    rules[0] = pt_rule("people.ssn", modes[i % 3U]);
    rules[1] = pt_rule("people.note", modes[(i + 1U) % 3U]);
    PT_CHECK_EQ_INT(PLUNG_OK, plung_engine_change_policy(server.engine, &change));
  }
  atomic_store(&changes_done, 1);
  for (i = 0U; i < READER_CLIENTS; i++) {
    if (threads[i] != NULL) {
      pt_thread_join(threads[i]);
    }
    PT_CHECK(answers[i] >= 20U);
  }
  PT_CHECK_EQ_INT(POLICY_CHANGES + 2U, number_of(&client, "PRAGMA user_version") +
                                           pt_db_int(DB, "SELECT value FROM plunged_meta WHERE "
                                                         "name = 'policy_version'"));
  pt_client_close(&client);
  stop();
}

/* Exit criterion 7, with a client watching. */
static void test_failed_change(void) {
  plung_policy_entry_t rules[2];
  plung_policy_change_t change = {rules, 2U, NULL};
  pt_client_t client;
  pt_result_t result;

  setup();
  start(NULL, 0U);
  log_in(&client);
  (void)run_ok(&client, "INSERT INTO plain VALUES (1, 'kept as it is')");
  rules[0] = pt_rule("plain.b", PLUNG_MODE_RANDOM);
  rules[1] = pt_rule("plain.missing", PLUNG_MODE_RANDOM);
  PT_CHECK_EQ_INT(PLUNG_ERR_NOT_FOUND, plung_engine_change_policy(server.engine, &change));
  PT_CHECK_EQ_INT(0, pt_run(&client, "SELECT lower(b) FROM plain", &result));
  PT_CHECK_STR_EQ("kept as it is", result.text);
  change.count = 1U;
  PT_CHECK_EQ_INT(PLUNG_OK, plung_engine_change_policy(server.engine, &change));
  PT_CHECK_EQ_INT(PLUNG_ERR_POLICY_MAP_UNAVAILABLE,
                  pt_run(&client, "SELECT lower(b) FROM plain", &result));
  PT_CHECK_EQ_INT(0, pt_run(&client, "SELECT b FROM plain", &result));
  PT_CHECK_STR_EQ("kept as it is", result.text);
  pt_client_close(&client);
  stop();
  PT_CHECK(!pt_db_contains(DB, "kept as it is"));
}

static int wal_contains(const char *text) {
  size_t text_len = strlen(text);
  uint8_t *data = NULL;
  size_t len = pt_read_file(DB "-wal", &data);
  int found = 0;
  size_t i;

  for (i = 0U; !found && data != NULL && i + text_len <= len; i++) {
    found = memcmp(data + i, text, text_len) == 0;
  }
  free(data);
  return found;
}

/* The WAL need not stay empty: audit events are written at any time. */
static void check_wal_forgets(const char *text) {
  const uint64_t give_up_ms = plung_now_ms() + PT_WAIT_LIMIT_MS;
  int found = 1;

  while (found && plung_now_ms() < give_up_ms) {
    found = wal_contains(text);
  }
  PT_CHECK(!found);
}

/* A crash can leave plaintext of a column in the WAL that is protected since.
 * The next start empties it. */
static void test_wal_is_emptied(void) {
  plung_policy_entry_t rule = pt_rule("plain.b", PLUNG_MODE_RANDOM);
  plung_policy_change_t change = {&rule, 1U, NULL};
  sqlite3 *db = NULL;

  setup();
  /* While this connection is open, nobody else removes the file. */
  PT_CHECK_EQ_INT(SQLITE_OK, sqlite3_open(DB, &db));
  PT_CHECK_EQ_INT(SQLITE_OK, sqlite3_busy_timeout(db, 10000)); /* the engine may be at it */
  PT_CHECK_EQ_INT(SQLITE_OK,
                  sqlite3_exec(db, "INSERT INTO plain VALUES (1, 'left over')", NULL, NULL, NULL));
  PT_CHECK(wal_contains("left over"));
  start(NULL, 0U);
  check_wal_forgets("left over");
  /* The values that a policy change has replaced are not kept there either. */
  PT_CHECK_EQ_INT(SQLITE_OK,
                  sqlite3_exec(db, "INSERT INTO plain VALUES (2, 'replaced')", NULL, NULL, NULL));
  PT_CHECK(wal_contains("replaced"));
  PT_CHECK_EQ_INT(PLUNG_OK, plung_engine_change_policy(server.engine, &change));
  check_wal_forgets("replaced");
  stop();
  (void)sqlite3_close(db);
  PT_CHECK_EQ_INT(2, pt_db_int(DB, "SELECT count(*) FROM plain"));
}

/* The last check of a written row finds what the analysis could not know: here
 * somebody else has given the table a default value. The transaction ends with
 * everything in it, because the row is there already. */
static void test_refused_row_in_transaction(void) {
  pt_client_t client;
  pt_result_t result;

  setup();
  start(NULL, 0U);
  PT_CHECK_EQ_INT(0, pt_db_run(DB, "DROP TABLE people;"
                                   "CREATE TABLE people(id INTEGER PRIMARY KEY, "
                                   "ssn DEFAULT 'not encrypted', note)"));
  log_in(&client);
  PT_CHECK(pt_run(&client, "INSERT INTO people(id) VALUES (1)", &result) != 0);
  (void)run_ok(&client, "BEGIN");
  (void)run_ok(&client, "INSERT INTO plain(a) VALUES (1)");
  PT_CHECK(pt_run(&client, "INSERT INTO people(id) VALUES (1)", &result) != 0);
  PT_CHECK(pt_run(&client, "COMMIT", &result) != 0);
  PT_CHECK_EQ_INT(0, number_of(&client, "SELECT count(*) FROM people"));
  PT_CHECK_EQ_INT(0, number_of(&client, "SELECT count(*) FROM plain"));
  pt_client_close(&client);
  stop();
}

/* A policy change waits for an open transaction, and only for a while. */
static void test_change_and_transaction(void) {
  plung_engine_limits_t limits = {0U, 60000U, 60000U, 300U, 0U};
  plung_policy_entry_t rule = pt_rule("plain.b", PLUNG_MODE_RANDOM);
  plung_policy_change_t change = {&rule, 1U, NULL};
  pt_client_t client;

  setup();
  start(&limits, 0U);
  log_in(&client);
  (void)run_ok(&client, "BEGIN");
  PT_CHECK_EQ_INT(PLUNG_ERR_BUSY, plung_engine_change_policy(server.engine, &change));
  (void)run_ok(&client, "COMMIT");
  PT_CHECK_EQ_INT(PLUNG_OK, plung_engine_change_policy(server.engine, &change));
  pt_client_close(&client);
  stop();
}

/* Someone changes the stored policy behind the running daemon. */
static void test_tampered_while_running(void) {
  static const char *const statements[] = {"SELECT 1", "INSERT INTO plain(a) VALUES (1)", "BEGIN"};
  size_t i;

  setup();
  start(NULL, 0U);
  for (i = 0U; i < 3U; i++) {
    pt_client_t client;
    pt_result_t result;
    uint32_t id;

    log_in(&client);
    id = pt_prepare(&client, statements[i], "", &result);
    PT_CHECK_EQ_INT(0, pt_db_run(DB, "UPDATE plunged_meta SET value = value + 1 WHERE name = "
                                     "'policy_version'"));
    pt_exec(&client, id, NULL, 0U, &result);
    PT_CHECK_EQ_INT(PLUNG_ERR_POLICY_TAMPERED, result.error);
    PT_CHECK_EQ_INT(PLUNG_ERR_FLAG_FATAL_CONN, result.flags);
    pt_receive(&client, &result);
    PT_CHECK_EQ_INT(-1, result.error);
    pt_client_close(&client);
    PT_CHECK_EQ_INT(0, pt_db_run(DB, "UPDATE plunged_meta SET value = value - 1 WHERE name = "
                                     "'policy_version'"));
  }
  stop();
}

/* ---- events ---- */

static void check_event(plung_event_kind_t kind, unsigned int count, const char *column) {
  plung_event_t event;

  PT_CHECK_EQ_INT(count, pt_server_events(&server, kind, &event));
  PT_CHECK_EQ_INT(kind, event.kind);
  PT_CHECK_STR_EQ(column, event.column);
}

static void test_events(void) {
  plung_policy_entry_t rule = pt_rule("plain.b", PLUNG_MODE_RANDOM);
  const plung_policy_change_t change = {&rule, 1U, NULL};
  plung_event_t event;
  pt_client_t client;
  pt_result_t result;
  uint32_t conn_id;
  uint32_t id;

  setup();
  start(NULL, 0U);
  check_event(PLUNG_EVENT_POLICY_LOADED, 1U, "");
  log_in(&client);
  check_event(PLUNG_EVENT_AUTH_OK, 1U, "");
  (void)pt_server_events(&server, PLUNG_EVENT_AUTH_OK, &event);
  conn_id = event.conn_id;
  PT_CHECK_EQ_INT(0, insert_person(&client, "1", "note"));

  PT_CHECK_EQ_INT(PLUNG_ERR_POLICY_MAP_UNAVAILABLE,
                  pt_run(&client, "SELECT lower(ssn) FROM people", &result));
  check_event(PLUNG_EVENT_MAP_REJECTED, 1U, "");
  (void)pt_server_events(&server, PLUNG_EVENT_MAP_REJECTED, &event);
  PT_CHECK_EQ_INT(conn_id, event.conn_id);
  PT_CHECK_EQ_INT(PLUNG_ERR_STMT_NONE, event.stmt_id);

  PT_CHECK_EQ_INT(0, pt_db_run(DB, "UPDATE people SET note = CAST(note || x'00' AS BLOB)"));
  id = pt_prepare(&client, "SELECT note FROM people", "", &result);
  pt_exec(&client, id, NULL, 0U, &result);
  PT_CHECK_EQ_INT(PLUNG_ERR_DECRYPT_FAILED, result.error);
  check_event(PLUNG_EVENT_DECRYPT_FAIL, 1U, "people.note");
  (void)pt_server_events(&server, PLUNG_EVENT_DECRYPT_FAIL, &event);
  PT_CHECK_EQ_INT(conn_id, event.conn_id);
  PT_CHECK_EQ_INT(id, event.stmt_id);
  PT_CHECK_EQ_INT(PLUNG_ALGO_AES_256_GCM, event.algo);
  PT_CHECK(event.key_id != 0U);
  PT_CHECK_EQ_INT(pt_db_int(DB, "SELECT length(note) FROM people"), event.ct_len);

  plung_crypto_set_det_enabled(0);
  PT_CHECK_EQ_INT(PLUNG_ERR_INTERNAL, insert_person(&client, "2", "note"));
  plung_crypto_set_det_enabled(1);
  check_event(PLUNG_EVENT_ENCRYPT_FAIL, 1U, "people.ssn");

  PT_CHECK_EQ_INT(PLUNG_OK, plung_engine_change_policy(server.engine, &change));
  check_event(PLUNG_EVENT_POLICY_LOADED, 2U, "");
  PT_CHECK_EQ_INT(0, pt_db_run(DB, "UPDATE plunged_meta SET value = value + 1 WHERE name = "
                                   "'policy_version'"));
  PT_CHECK_EQ_INT(PLUNG_ERR_POLICY_TAMPERED, pt_run(&client, "SELECT 1", &result));
  check_event(PLUNG_EVENT_POLICY_TAMPERED, 1U, "");
  PT_CHECK_EQ_INT(PLUNG_ERR_TAMPERED, plung_engine_change_policy(server.engine, &change));
  check_event(PLUNG_EVENT_POLICY_TAMPERED, 2U, "");
  pt_client_close(&client);
  stop();
}

/* ---- everything at once ---- */

#define MIXED_CLIENTS 8U
#define MIXED_ROUNDS 40U

static void mix(void *arg) {
  uint32_t self = *(const uint32_t *)arg;
  pt_client_t client;
  pt_result_t result;
  uint32_t i;

  if (pt_server_connect(&server, &client) != 0) {
    return;
  }
  for (i = 0U; i < MIXED_ROUNDS; i++) {
    int error = pt_run(&client, "BEGIN", &result);

    error |= insert_person(&client, "5", "in a transaction");
    if ((i + self) % 4U == 0U) {
      if (i % 2U == 0U) {
        pt_client_reset(&client);
      } else {
        pt_client_close(&client);
      }
      error |= pt_server_connect(&server, &client);
    } else {
      error |= pt_run(&client, ((i + self) % 4U == 1U) ? "ROLLBACK" : "COMMIT", &result);
    }
    error |= pt_run(&client, "SELECT ssn, note FROM people LIMIT 200", &result);
    if (error != 0) {
      (void)fprintf(stderr, "mixed: %d %s\n", result.error, result.text);
      return;
    }
  }
  (void)pt_run(&client, "INSERT INTO plain(b) VALUES (1)", &result);
  pt_client_close(&client);
}

static void test_mixed(void) {
  pt_thread_t *threads[MIXED_CLIENTS];
  uint32_t numbers[MIXED_CLIENTS];
  uint32_t i;

  setup();
  start(NULL, 0U);
  for (i = 0U; i < MIXED_CLIENTS; i++) {
    numbers[i] = i;
    threads[i] = pt_thread_start(mix, &numbers[i]);
    PT_CHECK(threads[i] != NULL);
  }
  for (i = 0U; i < MIXED_CLIENTS; i++) {
    if (threads[i] != NULL) {
      pt_thread_join(threads[i]);
    }
  }
  stop();
  /* Two of four rounds commit, and everybody came to the end. */
  PT_CHECK_EQ_INT(MIXED_CLIENTS * MIXED_ROUNDS / 2U, pt_db_int(DB, "SELECT count(*) FROM people"));
  PT_CHECK_EQ_INT(MIXED_CLIENTS, pt_db_int(DB, "SELECT count(*) FROM plain"));
}

int main(int argc, char **argv) {
  pt_use_transport(argc, argv);
  PT_CHECK_EQ_INT(0, plung_io_init());
  PT_CHECK_EQ_INT(PLUNG_OK, pt_register_crypto());
  PT_RUN(test_round_trip);
  PT_RUN(test_refused);
  PT_RUN(test_malformed);
  PT_RUN(test_pipelined);
  PT_RUN(test_chunks_by_rows);
  PT_RUN(test_chunks_by_size);
  PT_RUN(test_large_rows);
  PT_RUN(test_returning);
  PT_RUN(test_columns);
  PT_RUN(test_columns_of_kept_statements);
  PT_RUN(test_handles);
  PT_RUN(test_transaction);
  PT_RUN(test_left_open);
  PT_RUN(test_expiry);
  PT_RUN(test_late_statement);
  PT_RUN(test_queue_limit);
  PT_RUN(test_slow_query);
  PT_RUN(test_statement_limit);
  PT_RUN(test_memory_limit);
  PT_RUN(test_slow_client);
  PT_RUN(test_policy_change_under_load);
  PT_RUN(test_failed_change);
  PT_RUN(test_wal_is_emptied);
  PT_RUN(test_refused_row_in_transaction);
  PT_RUN(test_change_and_transaction);
  PT_RUN(test_tampered_while_running);
  PT_RUN(test_events);
  PT_RUN(test_mixed);
  pt_db_remove(DB);
  plung_crypto_fini();
  plung_io_cleanup();
  return pt_report();
}
