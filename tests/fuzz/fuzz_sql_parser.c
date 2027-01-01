/*
 * Fuzz target for everything that decides about a client's SQL: lexer, parser,
 * the comparison with SQLite's authorizer, and what then happens to parameters
 * and rows (roadmap phase 3, release gate 6).
 *
 * Input: up to four statements separated by the byte 1. Each is SQL text,
 * optionally followed by a zero byte and a column map such as "users.ssn,-".
 * They run one after the other in a transaction that is rolled back, with a
 * marked plaintext for every parameter. Checked besides memory safety:
 *   - a statement that was accepted never tries to store anything but
 *     ciphertext or NULL in an encrypted column, so the check of written rows
 *     finds nothing to refuse;
 *   - after each statement the encrypted columns hold only that;
 *   - what comes back never contains stored ciphertext, and every value that
 *     is taken for ciphertext can be decrypted;
 *   - every error is one of the fixed texts below, so nothing of the input can
 *     be in it;
 *   - the tokens cover the text in order.
 *
 * The crypto backend is the toy of tests/harness, so results do not change.
 */
#include <plung/plung_alloc.h>
#include <plung/plung_bytes.h>
#include <plung/plung_crypto.h>
#include <plung/plung_db.h>
#include <plung/plung_err.h>
#include <plung/plung_policy.h>
#include <plung/plung_sql.h>
#include <plung/plung_statement.h>
#include <plung/plung_status.h>
#include <plung/plung_store.h>
#include <plung/plung_utf8.h>
#include <plung/plung_wire.h>

#include "fuzz_target.h"
#include "test_db.h"
#include "toy_crypto.h"

#include <sqlite3.h>

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define DB "fuzz_sql_parser.db"
#define STATEMENTS_MAX 4
#define SEPARATOR 1U
/* Questions of SQLite whether to go on, each after 2000 instructions. */
#define PATIENCE 50U
#define MARKED "marked plaintext"
#define SAMPLE_LEN 16U
#define SAMPLES_MAX 32U

#define REQUIRE(cond)                                                                              \
  do {                                                                                             \
    if (!(cond)) {                                                                                 \
      abort();                                                                                     \
    }                                                                                              \
  } while (0)

/* Every text a statement can fail with. A new one has to be added here, which
 * is the moment to check that it is safe to show. A %d is a number of SQLite or
 * of plung. */
static const char *const known_texts[] = {
    "SQL error %d",
    "a column name is not UTF-8",
    "a constraint was violated (%d)",
    "a stored value cannot be decrypted",
    "a stored value is not encrypted",
    "an encrypted column is used in a way its mode does not allow",
    "cannot tell for certain how the statement uses encrypted columns",
    "database error %d",
    "date outside the years 1 to 9999",
    "empty statement",
    "encryption failed (%d)",
    "malformed parameter",
    "only one statement at a time",
    "out of memory",
    "refused to store an unencrypted value",
    "statement is not allowed",
    "statement is not supported",
    "statement stopped at the time limit",
    "stored text is not UTF-8",
    "the column map does not match the statement",
    "the column names are too long",
    "the table is protected: change its policy first",
    "the value of an encrypted column must be a parameter or NULL",
    "too many parameters",
    "wrong number of parameters",
};

static const char schema[] =
    "CREATE TABLE users(id INTEGER PRIMARY KEY, name TEXT, ssn TEXT, email TEXT, notes BLOB);"
    "CREATE INDEX users_email ON users(email);"
    "CREATE TABLE plain(a, b);"
    "CREATE TABLE secrets(k TEXT PRIMARY KEY, v BLOB) WITHOUT ROWID;"
    "CREATE TABLE watched(a);"
    "CREATE TRIGGER t_copy AFTER INSERT ON watched BEGIN INSERT INTO users(ssn) VALUES (NEW.a); "
    "END;"
    "CREATE TRIGGER t_touch AFTER INSERT ON plain BEGIN UPDATE users SET name = 'x' WHERE id = 1; "
    "END;"
    "CREATE VIEW v_all AS SELECT * FROM users;"
    "CREATE VIEW v_ids AS SELECT id FROM users;"
    "INSERT INTO users VALUES (1, 'one', 'ssn of one', 'one@example.org', x'0102');"
    "INSERT INTO users VALUES (2, 'two', 'ssn of two', 'two@example.org', NULL);"
    "INSERT INTO plain VALUES (1, 'x');"
    "INSERT INTO secrets VALUES ('key', 'value of key');";

/* Counts what an encrypted column must never hold. */
static const char wrong_values[] =
    "SELECT (SELECT count(*) FROM users WHERE typeof(ssn) NOT IN ('blob', 'null') OR "
    "typeof(email) NOT IN ('blob', 'null') OR typeof(notes) NOT IN ('blob', 'null') OR "
    "length(notes) < 40) + (SELECT count(*) FROM secrets WHERE typeof(k) <> 'blob' OR "
    "typeof(v) NOT IN ('blob', 'null'))";

static plung_dbconn_t *conn;
static plung_policy_t *policy;
static uint8_t samples[SAMPLES_MAX][SAMPLE_LEN]; /* parts of stored ciphertexts */
static size_t sample_count;
static uint32_t asked;
static pt_message_t message;
static pt_message_t params;
static uint8_t rows[65536];

/* ---- set-up ---- */

static int watch(void *user) {
  (void)user;
  asked++;
  return asked > PATIENCE;
}

static void clean_up(void) {
  plung_dbconn_close(conn);
  plung_policy_destroy(policy);
  plung_crypto_fini();
  pt_db_remove(DB);
}

static void take_samples(void) {
  sqlite3_stmt *stmt = NULL;

  REQUIRE(sqlite3_prepare_v2(plung_dbconn_db(conn),
                             "SELECT ssn FROM users UNION ALL SELECT email FROM users UNION ALL "
                             "SELECT notes FROM users UNION ALL SELECT k FROM secrets UNION ALL "
                             "SELECT v FROM secrets",
                             -1, &stmt, NULL) == SQLITE_OK);
  while (sqlite3_step(stmt) == SQLITE_ROW) {
    int len = sqlite3_column_bytes(stmt, 0);

    if (sqlite3_column_type(stmt, 0) == SQLITE_NULL) {
      continue;
    }
    REQUIRE(len > (int)SAMPLE_LEN && sample_count < SAMPLES_MAX);
    /* The end, because all ciphertexts begin alike. */
    memcpy(samples[sample_count],
           (const uint8_t *)sqlite3_column_blob(stmt, 0) + (size_t)len - SAMPLE_LEN, SAMPLE_LEN);
    sample_count++;
  }
  (void)sqlite3_finalize(stmt);
  REQUIRE(sample_count == 7U);
}

static void set_up(void) {
  plung_policy_entry_t rules[6];

  if (conn != NULL) {
    return;
  }
  rules[0] = pt_rule("users.ssn", PLUNG_MODE_RANDOM);
  rules[1] = pt_rule("users.email", PLUNG_MODE_DETERMINISTIC);
  rules[2] = pt_rule("users.notes", PLUNG_MODE_RANDOM);
  rules[3] = pt_rule("users.name", PLUNG_MODE_PLAINTEXT);
  rules[4] = pt_rule("secrets.k", PLUNG_MODE_DETERMINISTIC);
  rules[5] = pt_rule("secrets.v", PLUNG_MODE_RANDOM);
  pt_db_remove(DB);
  REQUIRE(pt_register_toy_crypto() == PLUNG_OK);
  plung_crypto_set_det_enabled(1);
  REQUIRE(plung_store_create(DB, pt_master_key) == PLUNG_OK);
  REQUIRE(pt_db_run(DB, schema) == 0);
  REQUIRE(pt_db_protect(DB, rules, 6U) == PLUNG_OK);
  REQUIRE(plung_store_open(DB, pt_master_key, plung_schema_current(), &policy) == PLUNG_OK);
  REQUIRE(plung_dbconn_open(DB, PLUNG_DB_WRITER, &conn) == PLUNG_OK);
  plung_dbconn_set_watch(conn, watch, NULL);
  take_samples();
  (void)atexit(clean_up);
}

/* ---- checks ---- */

static void check_tokens(plung_bytes_t sql) {
  plung_sql_lexer_t lexer = {sql, 0U};
  const uint8_t *end = sql.ptr;
  plung_sql_token_t token;

  do {
    token = plung_sql_next(&lexer);
    REQUIRE(lexer.at <= sql.len);
    if (token.type == PLUNG_SQL_END || token.type == PLUNG_SQL_BAD) {
      break;
    }
    REQUIRE(token.text.len > 0U && token.text.ptr >= end);
    end = token.text.ptr + token.text.len;
    REQUIRE(end <= sql.ptr + sql.len);
  } while (1);
}

static void check_parser(plung_bytes_t sql) {
  plung_sql_t parsed;
  uint32_t i;

  if (plung_sql_parse(sql, &parsed) == PLUNG_OK) {
    REQUIRE(plung_sql_text(&parsed, parsed.table)[0] != '\0');
    for (i = 0U; i < parsed.param_count; i++) {
      const plung_sql_param_t *param = &parsed.params[i];
      REQUIRE(param->column == PLUNG_SQL_NO_COLUMN ||
              param->column < (param->target ? parsed.target_count : parsed.ref_count));
    }
    for (i = 0U; i < parsed.result_count; i++) {
      REQUIRE(parsed.results[i].ref == PLUNG_SQL_NO_COLUMN ||
              parsed.results[i].ref < parsed.ref_count);
    }
  }
  plung_sql_free(&parsed);
}

static void check_row(plung_bytes_t row) {
  size_t i;
  size_t at;

  for (at = 0U; at + SAMPLE_LEN <= row.len; at++) {
    for (i = 0U; i < sample_count; i++) {
      REQUIRE(memcmp(row.ptr + at, samples[i], SAMPLE_LEN) != 0);
    }
  }
}

/* Drops and new columns are allowed on tables without encrypted columns only,
 * so this query always works. */
static void check_stored(void) {
  sqlite3_stmt *stmt = NULL;

  REQUIRE(sqlite3_prepare_v2(plung_dbconn_db(conn), wrong_values, -1, &stmt, NULL) == SQLITE_OK);
  REQUIRE(sqlite3_step(stmt) == SQLITE_ROW);
  REQUIRE(sqlite3_column_int(stmt, 0) == 0);
  (void)sqlite3_finalize(stmt);
}

static void check_fault(const plung_fault_t *fault) {
  size_t i;

  REQUIRE(fault->text != NULL);
  for (i = 0U; i < sizeof(known_texts) / sizeof(known_texts[0]); i++) {
    if (strcmp(known_texts[i], fault->text) == 0) {
      return;
    }
  }
  abort(); /* a text that is not in the list */
}

/* ---- running ---- */

static void read_rows(plung_stmt_t *stmt, plung_step_t step, plung_fault_t *fault) {
  while (step == PLUNG_STEP_ROW) {
    plung_buf_t out = plung_buf(rows, sizeof(rows));

    if (plung_stmt_row(stmt, policy, &out, fault) == PLUNG_OK) {
      check_row(plung_bytes(rows, out.len));
    } else {
      REQUIRE(fault->code != PLUNG_ERR_DECRYPT_FAILED);
      check_fault(fault);
    }
    step = plung_stmt_step(stmt, fault);
  }
  if (step == PLUNG_STEP_ERROR) {
    check_fault(fault);
  }
}

static void check_description(const plung_stmt_t *stmt) {
  plung_fault_t fault = {.code = PLUNG_ERR_INTERNAL, .text = NULL};
  plung_buf_t out;

  if (plung_stmt_describe(stmt, &out, &fault) != PLUNG_OK) {
    check_fault(&fault);
    return;
  }
  REQUIRE(out.len >= 8U && plung_wire_get_u16(out.ptr + 4) == plung_stmt_param_count(stmt) &&
          plung_wire_get_u16(out.ptr + 6) == plung_stmt_column_count(stmt));
  plung_free(out.ptr);
}

static void run(const plung_request_t *request) {
  plung_fault_t fault = {.code = PLUNG_ERR_INTERNAL, .text = ""};
  plung_step_t step = PLUNG_STEP_STALE;
  int attempt;

  REQUIRE(plung_dbconn_check_writes(conn, policy) == PLUNG_OK);
  for (attempt = 0; step == PLUNG_STEP_STALE && attempt < 2; attempt++) {
    plung_stmt_t *stmt = NULL;
    uint16_t i;

    if (plung_stmt_get(conn, policy, request, &stmt, &fault) != PLUNG_OK) {
      check_fault(&fault);
      return;
    }
    check_description(stmt);
    params.len = 0U;
    for (i = 0U; i < plung_stmt_param_count(stmt) && params.len < sizeof(params.bytes) / 2U; i++) {
      pt_add_value(&params, pt_text(MARKED));
    }
    if (plung_stmt_class(stmt) > PLUNG_STMT_WRITE) {
      plung_stmt_done(stmt);
      return;
    }
    if (plung_stmt_bind(stmt, policy, plung_bytes(params.bytes, params.len), &fault) != PLUNG_OK) {
      check_fault(&fault);
      plung_stmt_done(stmt);
      return;
    }
    asked = 0U;
    step = plung_stmt_step(stmt, &fault);
    read_rows(stmt, step, &fault);
    plung_stmt_done(stmt);
  }
  REQUIRE(!plung_dbconn_write_refused(conn));
  check_stored();
}

/* One statement with its map. */
static void run_input(const char *text, size_t len) {
  const char *map = memchr(text, 0, len);
  static char sql[4097];
  static char names[4097];
  size_t sql_len = (map != NULL) ? (size_t)(map - text) : len;
  size_t map_len = (map != NULL) ? len - sql_len - 1U : 0U;
  plung_request_t request;

  if (sql_len >= sizeof(sql) || map_len >= sizeof(names) ||
      (map_len > 0U && !plung_utf8_valid((const uint8_t *)map + 1, map_len))) {
    return; /* the helper for PREPARE cannot write such a map */
  }
  memcpy(sql, text, sql_len);
  sql[sql_len] = '\0';
  if (map_len > 0U) {
    memcpy(names, map + 1, map_len);
  }
  names[map_len] = '\0';
  check_tokens(plung_bytes((const uint8_t *)sql, sql_len));
  check_parser(plung_bytes((const uint8_t *)sql, sql_len));
  pt_make_prepare(&message, sql, names);
  if (plung_request_parse(plung_bytes(message.bytes, message.len), &request) == PLUNG_OK) {
    run(&request);
  }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  const char *text = (const char *)data;
  sqlite3 *db;
  int count;

  set_up();
  db = plung_dbconn_db(conn);
  REQUIRE(plung_db_run(db, "BEGIN IMMEDIATE") == PLUNG_OK);
  for (count = 0; count < STATEMENTS_MAX && size > 0U; count++) {
    const char *end = memchr(text, SEPARATOR, size);
    size_t len = (end != NULL) ? (size_t)(end - text) : size;

    run_input(text, len);
    if (sqlite3_get_autocommit(db)) {
      return 0; /* INSERT OR ROLLBACK, for example */
    }
    len += (end != NULL) ? 1U : 0U;
    text += len;
    size -= len;
  }
  REQUIRE(plung_db_run(db, "ROLLBACK") == PLUNG_OK);
  return 0;
}
