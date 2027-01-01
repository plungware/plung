/*
 * Client statements on a real database: which ones run, what is stored, what
 * comes back, and what is refused with which error code.
 */
#include <plung/plung_bytes.h>
#include <plung/plung_crypto.h>
#include <plung/plung_db.h>
#include <plung/plung_err.h>
#include <plung/plung_policy.h>
#include <plung/plung_serialize.h>
#include <plung/plung_statement.h>
#include <plung/plung_status.h>
#include <plung/plung_store.h>

#include "plung_test.h"
#include "test_db.h"
#include "test_support.h"
#include "toy_crypto.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define DB "test_statement.db"

/* users: ssn and notes random, email deterministic, name plaintext by policy,
 * the rest without a rule. */
static const char schema[] =
    "CREATE TABLE Users(id INTEGER PRIMARY KEY, Name TEXT, SSN TEXT, email TEXT, notes BLOB, "
    "len AS (length(name)));"
    "CREATE TABLE orders(id INTEGER PRIMARY KEY, uid INTEGER REFERENCES users(id) ON UPDATE "
    "CASCADE, item TEXT, ssn TEXT);"
    "CREATE TABLE plain(a, b);"
    "CREATE TABLE secrets(k TEXT PRIMARY KEY, v BLOB) WITHOUT ROWID;"
    "CREATE TABLE copied(ssn);"
    "CREATE TABLE watched(a);"
    "CREATE TRIGGER t_copy AFTER INSERT ON watched BEGIN INSERT INTO users(ssn) VALUES (NEW.a); "
    "END;"
    "CREATE TABLE touched(uid);"
    "CREATE TRIGGER t_touch AFTER INSERT ON touched BEGIN UPDATE users SET name = 'touched' WHERE "
    "id = NEW.uid; END;"
    "CREATE VIEW v_all AS SELECT * FROM users;"
    "CREATE VIEW v_ids AS SELECT id FROM users;";

static plung_dbconn_t *writer;
static plung_dbconn_t *reader;
static plung_policy_t *policy;
static pt_message_t prepare;
static pt_message_t params;
static uint8_t rows[65536];
static plung_buf_t out;
static plung_fault_t fault;

static void open_all(void) {
  plung_policy_entry_t rules[6];

  rules[0] = pt_rule("users.ssn", PLUNG_MODE_RANDOM);
  rules[1] = pt_rule("users.email", PLUNG_MODE_DETERMINISTIC);
  rules[2] = pt_rule("users.notes", PLUNG_MODE_RANDOM);
  rules[2].algo = PLUNG_ALGO_CHACHA20_POLY1305;
  rules[3] = pt_rule("users.name", PLUNG_MODE_PLAINTEXT);
  rules[4] = pt_rule("secrets.k", PLUNG_MODE_DETERMINISTIC);
  rules[5] = pt_rule("secrets.v", PLUNG_MODE_RANDOM);
  pt_db_remove(DB);
  PT_CHECK_EQ_INT(PLUNG_OK, plung_store_create(DB, pt_master_key));
  PT_CHECK_EQ_INT(0, pt_db_run(DB, schema));
  PT_CHECK_EQ_INT(PLUNG_OK, pt_db_protect(DB, rules, 6U));
  PT_CHECK_EQ_INT(PLUNG_OK, plung_store_open(DB, pt_master_key, plung_schema_current(), &policy));
  PT_CHECK_EQ_INT(PLUNG_OK, plung_dbconn_open(DB, PLUNG_DB_WRITER, &writer));
  PT_CHECK_EQ_INT(PLUNG_OK, plung_dbconn_open(DB, PLUNG_DB_READER, &reader));
  if (policy == NULL || writer == NULL || reader == NULL) {
    pt_give_up();
  }
}

static void close_all(void) {
  plung_dbconn_close(writer);
  plung_dbconn_close(reader);
  plung_policy_destroy(policy);
  pt_db_remove(DB);
}

/* ---- running a statement ---- */

static void no_params(void) { params.len = 0U; }

/* Run to the end. Returns the number of rows, or minus the error code. */
static int run_on(plung_dbconn_t *conn, const char *sql, const char *map) {
  plung_request_t request;
  plung_stmt_t *stmt = NULL;
  plung_step_t step = PLUNG_STEP_ERROR;
  int count = 0;
  int tries;

  out = plung_buf(rows, sizeof(rows));
  memset(&fault, 0, sizeof(fault));
  pt_make_prepare(&prepare, sql, map);
  PT_CHECK_EQ_INT(PLUNG_OK, plung_request_parse(plung_bytes(prepare.bytes, prepare.len), &request));
  PT_CHECK_EQ_INT(PLUNG_OK, plung_dbconn_check_writes(conn, (conn == writer) ? policy : NULL));
  for (tries = 0; tries < 2; tries++) {
    if (plung_stmt_get(conn, policy, &request, &stmt, &fault) != PLUNG_OK) {
      return -(int)fault.code;
    }
    if (plung_stmt_bind(stmt, policy, plung_bytes(params.bytes, params.len), &fault) != PLUNG_OK) {
      break;
    }
    step = plung_stmt_step(stmt, &fault);
    if (step != PLUNG_STEP_STALE) {
      break;
    }
    plung_stmt_done(stmt);
  }
  while (step == PLUNG_STEP_ROW) {
    count++;
    if (plung_stmt_row(stmt, policy, &out, &fault) != PLUNG_OK) {
      step = PLUNG_STEP_ERROR;
      break;
    }
    step = plung_stmt_step(stmt, &fault);
  }
  plung_stmt_done(stmt);
  return (step == PLUNG_STEP_DONE) ? count : -(int)fault.code;
}

/* Value number `index` of the rows that came back. */
static plung_value_t result(uint32_t index) {
  plung_bytes_t rest = plung_bytes(rows, out.len);
  plung_value_t value = pt_null();
  size_t used = 0U;
  uint32_t i;

  for (i = 0U; i <= index; i++) {
    if (plung_deserialize_value(rest, &value, &used) != PLUNG_OK) {
      PT_CHECK(!"a result is missing");
      return pt_null();
    }
    rest.ptr += used;
    rest.len -= used;
  }
  return value;
}

static void check_text(const char *expected, uint32_t index) {
  plung_value_t value = result(index);

  PT_CHECK_EQ_INT(PLUNG_TAG_STRING, value.tag);
  PT_CHECK(
      value.tag == PLUNG_TAG_STRING && value.as.blob.len == strlen(expected) &&
      (value.as.blob.len == 0U || memcmp(value.as.blob.ptr, expected, value.as.blob.len) == 0));
}

static void check_run(int expected, const char *sql, const char *map) {
  int got = run_on(writer, sql, map);

  if (got != expected) {
    (void)fprintf(stderr, "%s [%s]: %d, %s (%d)\n", sql, map, got,
                  (fault.text != NULL) ? fault.text : "-", fault.detail);
  }
  PT_CHECK_EQ_INT(expected, got);
}

static void insert_user(int64_t id, const char *name, const char *ssn, const char *email) {
  no_params();
  pt_add_value(&params, pt_int(id));
  pt_add_value(&params, pt_text(name));
  pt_add_value(&params, (ssn != NULL) ? pt_text(ssn) : pt_null());
  pt_add_value(&params, pt_text(email));
  check_run(0, "INSERT INTO users(id, name, ssn, email) VALUES (?, ?, ?, ?)", "");
}

static void add_users(void) {
  no_params();
  check_run(0, "DELETE FROM orders", "");
  check_run(0, "DELETE FROM users", "");
  insert_user(1, "Ada", "111-11", "ada@example.org");
  insert_user(2, "Bob", "222-22", "bob@example.org");
  insert_user(3, "Cyd", NULL, "ada@example.org");
}

/* ---- write and read ---- */

static void test_stored_encrypted(void) {
  add_users();
  PT_CHECK_EQ_INT(2, pt_db_int(DB, "SELECT count(*) FROM users WHERE typeof(ssn) = 'blob' AND "
                                   "substr(ssn, 1, 4) = x'504c4e47'"));
  PT_CHECK_EQ_INT(1, pt_db_int(DB, "SELECT count(*) FROM users WHERE ssn IS NULL AND id = 3"));
  PT_CHECK_EQ_INT(3, pt_db_int(DB, "SELECT count(*) FROM users WHERE typeof(email) = 'blob'"));
  PT_CHECK_EQ_INT(2, pt_db_int(DB, "SELECT count(DISTINCT email) FROM users"));
  PT_CHECK_EQ_INT(1, pt_db_int(DB, "SELECT count(*) FROM users WHERE name = 'Ada'"));
  PT_CHECK(!pt_db_contains(DB, "111-11"));
  PT_CHECK(!pt_db_contains(DB, "ada@example"));
  PT_CHECK(pt_db_contains(DB, "Cyd"));
}

static void test_read_back(void) {
  no_params();
  check_run(3, "SELECT ssn, name, email FROM users ORDER BY id",
            "users.ssn,users.name,users.email");
  check_text("111-11", 0U);
  check_text("Ada", 1U);
  check_text("ada@example.org", 2U);
  check_text("222-22", 3U);
  PT_CHECK_EQ_INT(PLUNG_TAG_NULL, result(6U).tag);

  check_run(1, "SELECT * FROM users WHERE id = 2", "");
  PT_CHECK_EQ_INT(2, result(0U).as.i64);
  check_text("222-22", 2U);
  check_text("bob@example.org", 3U);
  PT_CHECK_EQ_INT(PLUNG_TAG_NULL, result(4U).tag);
  PT_CHECK_EQ_INT(3, result(5U).as.i64); /* the generated column */

  /* The same on the connection of a worker. */
  PT_CHECK_EQ_INT(1, run_on(reader, "SELECT ssn AS s FROM main.users u WHERE u.id = 1", ""));
  check_text("111-11", 0U);
}

static void test_types(void) {
  plung_value_t values[8];
  uint32_t i;

  memset(values, 0, sizeof(values));
  values[0] = pt_int(INT64_MIN);
  values[1].tag = PLUNG_TAG_FLOAT64;
  values[1].as.f64 = -0.5;
  values[2] = pt_text("");
  values[3] = pt_text("bytes");
  values[3].tag = PLUNG_TAG_BYTES;
  values[4].tag = PLUNG_TAG_BOOL;
  values[4].as.boolean = 1U;
  values[5].tag = PLUNG_TAG_DATETIME;
  values[5].as.i64 = -1;
  values[6].tag = PLUNG_TAG_DECIMAL;
  values[6].as.decimal.unscaled = -5;
  values[6].as.decimal.scale = 3U;
  values[7].tag = PLUNG_TAG_DATE;
  values[7].as.date_days = 11016; /* 2000-02-29 */
  no_params();
  check_run(0, "DELETE FROM users", "");
  for (i = 0U; i < 8U; i++) {
    no_params();
    pt_add_value(&params, values[i]);
    check_run(0, "INSERT INTO users(notes) VALUES (?)", "users.notes");
    pt_add_value(&params, values[i]);
    check_run(0, "INSERT INTO plain VALUES (?, ?)", "");
  }
  no_params();
  check_run(8, "SELECT notes FROM users ORDER BY id", "users.notes");
  for (i = 0U; i < 8U; i++) {
    plung_value_t back = result(i);
    uint8_t want[64];
    uint8_t got[64];
    plung_buf_t want_buf = plung_buf(want, sizeof(want));
    plung_buf_t got_buf = plung_buf(got, sizeof(got));

    PT_CHECK_EQ_INT(PLUNG_OK, plung_serialize_value(&values[i], &want_buf));
    PT_CHECK_EQ_INT(PLUNG_OK, plung_serialize_value(&back, &got_buf));
    PT_CHECK(want_buf.len == got_buf.len && memcmp(want, got, want_buf.len) == 0);
  }
  /* Without encryption SQLite's own types remain. */
  check_run(8, "SELECT a FROM plain ORDER BY rowid", "");
  PT_CHECK(result(0U).tag == PLUNG_TAG_INT64 && result(0U).as.i64 == INT64_MIN);
  PT_CHECK(result(1U).tag == PLUNG_TAG_FLOAT64 && result(1U).as.f64 == -0.5);
  check_text("", 2U);
  PT_CHECK_EQ_INT(PLUNG_TAG_BYTES, result(3U).tag);
  PT_CHECK(result(4U).tag == PLUNG_TAG_INT64 && result(4U).as.i64 == 1);
  check_text("1969-12-31 23:59:59.999999", 5U);
  check_text("-0.005", 6U);
  check_text("2000-02-29", 7U);
}

static void check_stored_text(const char *expected, plung_value_t value) {
  no_params();
  pt_add_value(&params, value);
  check_run((expected != NULL) ? 1 : -(int)PLUNG_ERR_INTERNAL, "SELECT ?", "");
  if (expected != NULL) {
    check_text(expected, 0U);
  }
}

static void test_text_forms(void) {
  static const struct {
    int32_t days;
    const char *text;
  } dates[] = {{0, "1970-01-01"},      {-1, "1969-12-31"},      {-25509, "1900-02-28"},
               {-25508, "1900-03-01"}, {-719162, "0001-01-01"}, {2932896, "9999-12-31"},
               {-719163, NULL},        {2932897, NULL},         {INT32_MIN, NULL},
               {INT32_MAX, NULL}};
  static const struct {
    int64_t unscaled;
    uint8_t scale;
    const char *text;
  } decimals[] = {{0, 0U, "0"},
                  {0, 2U, "0.00"},
                  {12345, 2U, "123.45"},
                  {INT64_MIN, 0U, "-9223372036854775808"},
                  {INT64_MIN, 18U, "-9.223372036854775808"},
                  {1, 18U, "0.000000000000000001"}};
  size_t i;

  for (i = 0U; i < sizeof(dates) / sizeof(dates[0]); i++) {
    plung_value_t value = pt_null();
    value.tag = PLUNG_TAG_DATE;
    value.as.date_days = dates[i].days;
    check_stored_text(dates[i].text, value);
  }
  for (i = 0U; i < sizeof(decimals) / sizeof(decimals[0]); i++) {
    plung_value_t value = pt_null();
    value.tag = PLUNG_TAG_DECIMAL;
    value.as.decimal.unscaled = decimals[i].unscaled;
    value.as.decimal.scale = decimals[i].scale;
    check_stored_text(decimals[i].text, value);
  }
  {
    plung_value_t value = pt_null();
    value.tag = PLUNG_TAG_DATETIME;
    value.as.i64 = INT64_C(951782399000001);
    check_stored_text("2000-02-28 23:59:59.000001", value);
    value.as.i64 = INT64_MIN;
    check_stored_text(NULL, value);
    value.as.i64 = INT64_MAX;
    check_stored_text(NULL, value);
  }
}

static void test_update(void) {
  add_users();
  no_params();
  pt_add_value(&params, pt_text("999-99"));
  pt_add_value(&params, pt_int(1));
  check_run(0, "UPDATE users SET ssn = ?, name = 'x' WHERE id = ?", "users.ssn,-");
  no_params();
  check_run(1, "SELECT ssn, name FROM users WHERE id = 1", "");
  check_text("999-99", 0U);
  check_text("x", 1U);
  PT_CHECK(!pt_db_contains(DB, "999-99"));
  /* An update that leaves an encrypted column alone. */
  check_run(0, "UPDATE users SET name = upper(name), id = id + 10 WHERE id > 1", "");
  check_run(2, "SELECT ssn, name FROM users WHERE id > 10 ORDER BY id", "");
  check_text("222-22", 0U);
  check_text("BOB", 1U);
  /* RETURNING is decrypted as well. */
  no_params();
  pt_add_value(&params, pt_text("7"));
  check_run(1, "UPDATE users SET ssn = ? WHERE id = 12 RETURNING ssn, *", "");
  check_text("7", 0U);
  check_text("bob@example.org", 4U);
  no_params();
  pt_add_value(&params, pt_text("8"));
  check_run(1, "INSERT INTO users(ssn) VALUES (?) RETURNING id, ssn", "users.ssn");
  check_text("8", 1U);
}

/* ---- search ---- */

static void check_found(int expected, const char *sql, plung_value_t value) {
  no_params();
  pt_add_value(&params, value);
  check_run(expected, sql, "");
}

static void test_equality_search(void) {
  add_users();
  check_found(2, "SELECT id FROM users WHERE email = ?", pt_text("ada@example.org"));
  check_found(2, "SELECT id FROM users WHERE ? = users.email", pt_text("ada@example.org"));
  check_found(0, "SELECT id FROM users WHERE email = ?", pt_text("nobody"));
  check_found(1, "SELECT id FROM users WHERE email <> ?", pt_text("ada@example.org"));
  check_found(1, "SELECT id FROM users WHERE email IS NOT ?", pt_text("ada@example.org"));
  check_found(2, "SELECT DISTINCT email FROM users WHERE id > 0 OR email = ?", pt_text("x"));
  check_found(3, "SELECT email = ? FROM users ORDER BY id", pt_text("bob@example.org"));
  PT_CHECK_EQ_INT(0, result(0U).as.i64);
  PT_CHECK_EQ_INT(1, result(1U).as.i64);
  no_params();
  pt_add_value(&params, pt_text("ada@example.org"));
  pt_add_value(&params, pt_text("bob@example.org"));
  check_run(3, "SELECT id FROM users WHERE email IN (?, ?)", "");
  check_run(0, "SELECT id FROM users WHERE email NOT IN (?, ?)", "");
  check_run(0, "UPDATE users SET email = ? WHERE email = ?", "users.email,-");
  check_found(3, "SELECT id FROM users WHERE email = ?", pt_text("ada@example.org"));
  check_found(0, "DELETE FROM users WHERE email = ?", pt_text("ada@example.org"));
  PT_CHECK_EQ_INT(0, pt_db_int(DB, "SELECT count(*) FROM users"));
  /* The type belongs to the value: 1 and '1' are different. */
  no_params();
  pt_add_value(&params, pt_int(1));
  check_run(0, "INSERT INTO users(email) VALUES (?)", "");
  check_run(1, "SELECT 1 FROM users WHERE email = ?", "");
  check_found(0, "SELECT 1 FROM users WHERE email = ?", pt_text("1"));
}

static void test_not_searchable(void) {
  static const char *const cases[] = {"SELECT id FROM users WHERE ssn = ?",
                                      "SELECT id FROM users WHERE ? = ssn",
                                      "SELECT id FROM users WHERE ssn IN (?)",
                                      "SELECT id FROM users WHERE ssn IS NOT ?",
                                      "SELECT ssn = ? FROM users",
                                      "SELECT id FROM users WHERE ssn > ?",
                                      "SELECT id FROM users WHERE ssn LIKE ?",
                                      "SELECT id FROM users WHERE email > ?",
                                      "SELECT id FROM users WHERE email LIKE ?",
                                      "SELECT id FROM users WHERE email = name || ?",
                                      "SELECT id FROM users WHERE lower(email) = ?",
                                      "SELECT id FROM users WHERE email COLLATE nocase = ?",
                                      "SELECT id FROM users WHERE id = ? ORDER BY email",
                                      "SELECT ssn FROM users WHERE id = ? ORDER BY ssn",
                                      "SELECT ssn FROM users WHERE id = ? ORDER BY 1",
                                      "SELECT ssn AS s FROM users WHERE id = ? ORDER BY s",
                                      "SELECT ssn AS s FROM users WHERE s = ?",
                                      "SELECT ssn AS email FROM users WHERE email = ?",
                                      "SELECT * FROM users WHERE id = ? ORDER BY 3",
                                      "SELECT count(*) FROM users WHERE id = ? GROUP BY email",
                                      "SELECT DISTINCT ssn FROM users WHERE id = ?",
                                      "SELECT DISTINCT * FROM users WHERE id = ?",
                                      "DELETE FROM users WHERE ssn = ?",
                                      "UPDATE users SET name = 'x' WHERE ssn = ?"};
  size_t i;

  for (i = 0U; i < sizeof(cases) / sizeof(cases[0]); i++) {
    check_found(-(int)PLUNG_ERR_NOT_SEARCHABLE, cases[i], pt_text("1"));
  }
  no_params();
  check_run(-(int)PLUNG_ERR_NOT_SEARCHABLE, "SELECT id FROM users WHERE email = 'literal'", "");
  check_run(-(int)PLUNG_ERR_NOT_SEARCHABLE, "CREATE INDEX i ON users(ssn)", "");
  /* Whether there is a value is no secret. */
  check_run(0, "SELECT ssn FROM users WHERE ssn IS NULL AND id < 0", "");
}

/* ---- refused maps ---- */

static void test_unmapped(void) {
  static const char *const cases[] = {
      /* reads the parser cannot follow, without a map */
      "SELECT u.ssn FROM users u JOIN orders o ON o.uid = u.id",
      "SELECT ssn FROM (SELECT ssn FROM users)", "SELECT (SELECT ssn FROM users LIMIT 1)",
      "WITH c AS (SELECT ssn FROM users) SELECT ssn FROM c",
      "SELECT ssn FROM users UNION SELECT a FROM plain", "SELECT ssn FROM v_all",
      "SELECT * FROM v_all", "SELECT id FROM v_all",
      "SELECT 1 FROM orders o WHERE o.ssn IN (SELECT ssn FROM users)",
      "SELECT o.item FROM orders o JOIN users USING (ssn)",
      "SELECT o.item FROM orders o NATURAL JOIN users",
      "SELECT o.item FROM orders o NATURAL JOIN 'users'",
      "SELECT o.item FROM orders o JOIN \"Users\" USING (id, SSN)",
      "SELECT CASE WHEN ssn THEN 1 END FROM users", "SELECT max(ssn) FROM users",
      "SELECT ssn || '' FROM users", "SELECT hex(ssn) FROM users",
      "SELECT count(*) OVER (ORDER BY ssn) FROM users", "EXPLAIN SELECT ssn FROM users",
      /* plaintext into an encrypted column */
      "INSERT INTO users(ssn) VALUES ('1')", "INSERT INTO users(ssn) VALUES (NULL), ('1')",
      "INSERT INTO users VALUES (1, 'n', 's', 'e', 'n')",
      "INSERT INTO users(ssn) SELECT a FROM plain", "INSERT INTO users(ssn) SELECT ssn FROM users",
      "INSERT INTO plain SELECT ssn, 1 FROM users", "REPLACE INTO users(ssn) VALUES (lower('1'))",
      "UPDATE users SET ssn = '1'", "UPDATE users SET ssn = name", "UPDATE users SET ssn = ssn",
      "UPDATE users SET ssn = (SELECT a FROM plain)", "UPDATE users SET ssn = a FROM plain",
      "UPDATE users SET (ssn, name) = ('1', '2')",
      "INSERT INTO users(id) VALUES (1) ON CONFLICT(id) DO UPDATE SET ssn = '1'",
      "INSERT INTO watched VALUES ('1')", "EXPLAIN INSERT INTO users(ssn) VALUES ('1')",
      /* ciphertext into another place */
      "UPDATE users SET name = ssn", "INSERT INTO plain(a) SELECT ssn FROM users",
      "CREATE TABLE stolen AS SELECT ssn FROM users",
      "UPDATE plain SET a = (SELECT ssn FROM users)"};
  size_t i;

  no_params();
  for (i = 0U; i < sizeof(cases) / sizeof(cases[0]); i++) {
    check_run(-(int)PLUNG_ERR_POLICY_MAP_UNAVAILABLE, cases[i], "");
  }
  /* A map does not help a write that cannot be checked. */
  no_params();
  pt_add_value(&params, pt_text("1"));
  check_run(-(int)PLUNG_ERR_POLICY_MAP_UNAVAILABLE,
            "INSERT INTO users(id, ssn) VALUES (1, ?) ON CONFLICT(id) DO NOTHING", "users.ssn");
  check_run(-(int)PLUNG_ERR_POLICY_MAP_UNAVAILABLE, "INSERT INTO users(ssn) SELECT ?", "users.ssn");
  /* One parameter that would have to be both. */
  check_run(-(int)PLUNG_ERR_POLICY_MAP_UNAVAILABLE, "INSERT INTO users(ssn, name) VALUES (?1, ?1)",
            "");
  check_run(-(int)PLUNG_ERR_POLICY_MAP_UNAVAILABLE, "INSERT INTO users(ssn, email) VALUES (?1, ?1)",
            "");
  check_run(-(int)PLUNG_ERR_POLICY_MAP_UNAVAILABLE, "UPDATE users SET ssn = ?1, ssn = ?1", "");
  PT_CHECK_EQ_INT(0, pt_db_int(DB, "SELECT count(*) FROM users WHERE typeof(ssn) NOT IN ('null', "
                                   "'blob') OR typeof(email) NOT IN ('null', 'blob')"));
}

static void test_wrong_map(void) {
  static const struct {
    const char *sql;
    const char *map;
  } cases[] = {{"INSERT INTO users(ssn, name) VALUES (?, ?)", "users.name,users.ssn"},
               {"INSERT INTO users(ssn, name) VALUES (?, ?)", "-,-"},
               {"INSERT INTO users(ssn, name) VALUES (?, ?)", "users.ssn"},
               {"INSERT INTO users(ssn, name) VALUES (?, ?)", "users.ssn,-,-"},
               {"INSERT INTO users(ssn, name) VALUES (?, ?)", "users.email,-"},
               {"INSERT INTO users(ssn, name) VALUES (?, ?)", "Users.ssn,-"},
               {"UPDATE users SET ssn = ? WHERE id = ?", "-,users.ssn"},
               {"INSERT INTO plain VALUES (?, ?)", "users.ssn,-"},
               {"SELECT ssn, name FROM users WHERE id IN (?, ?)", "-,users.name"},
               {"SELECT ssn, name FROM users WHERE id IN (?, ?)", "users.ssn"},
               {"SELECT name, id FROM users WHERE id IN (?, ?)", "users.ssn,-"},
               {"SELECT u.ssn, o.id FROM users u, orders o WHERE u.id IN (?, ?)", "-,users.ssn"},
               {"SELECT u.ssn, o.id FROM users u, orders o WHERE u.id IN (?, ?)", "users.ssn"}};
  size_t i;

  no_params();
  pt_add_value(&params, pt_int(1));
  pt_add_value(&params, pt_int(2));
  for (i = 0U; i < sizeof(cases) / sizeof(cases[0]); i++) {
    check_run(-(int)PLUNG_ERR_POLICY_MAP_UNAVAILABLE, cases[i].sql, cases[i].map);
  }
  check_run(0, "INSERT INTO users(ssn, name) VALUES (?, ?)", "users.ssn,-");
}

/* A query beyond the parser, with a map that SQLite confirms. */
static void test_declared(void) {
  static const char *const refused[] = {"SELECT u.ssn FROM users u, orders o ORDER BY u.ssn",
                                        "SELECT u.ssn FROM users u, plain ORDER BY ssn",
                                        "SELECT u.ssn FROM users u, orders o WHERE u.ssn = '1'",
                                        "SELECT u.ssn AS s FROM users u, orders o ORDER BY s",
                                        "SELECT DISTINCT u.ssn FROM users u, orders o",
                                        "SELECT u.ssn FROM users u, orders o GROUP BY o.id",
                                        "SELECT o.ssn FROM users u, orders o WHERE u.ssn = o.ssn",
                                        "SELECT ssn FROM (SELECT ssn FROM users) WHERE ssn = '1'",
                                        "SELECT ssn FROM v_all",
                                        "SELECT u.ssn FROM users u JOIN orders USING (ssn)",
                                        "SELECT u.ssn FROM users u NATURAL JOIN orders"};
  size_t i;

  add_users();
  no_params();
  check_run(0, "INSERT INTO orders(uid, item, ssn) VALUES (2, 'pen', 'open')", "");
  check_run(1, "SELECT o.item, u.ssn, u.email FROM orders o LEFT JOIN users u ON u.id = o.uid",
            "orders.item,users.ssn,users.email");
  check_text("pen", 0U);
  check_text("222-22", 1U);
  check_text("bob@example.org", 2U);
  pt_add_value(&params, pt_text("Bob"));
  check_run(1, "SELECT u.ssn, o.item AS i FROM users u, orders o WHERE u.name = ? ORDER BY i, o.id",
            "users.ssn,-");
  no_params();
  for (i = 0U; i < sizeof(refused) / sizeof(refused[0]); i++) {
    check_run(-(int)PLUNG_ERR_POLICY_MAP_UNAVAILABLE, refused[i], "users.ssn");
  }
  check_run(-(int)PLUNG_ERR_NOT_SEARCHABLE, "SELECT u.ssn FROM users u, orders o ORDER BY 1",
            "users.ssn");
  check_run(-(int)PLUNG_ERR_POLICY_MAP_UNAVAILABLE, "SELECT u.ssn, u.ssn FROM users u, orders o",
            "users.ssn,users.ssn");
}

/* ---- statements without encrypted columns ---- */

static void test_untouched(void) {
  add_users();
  no_params();
  check_run(1, "SELECT count(*) FROM users", "");
  PT_CHECK_EQ_INT(3, result(0U).as.i64);
  check_run(3, "SELECT name FROM users ORDER BY name", "users.name");
  check_run(3, "SELECT id FROM v_ids", "");
  check_run(1, "WITH c AS (SELECT id FROM users) SELECT max(id) FROM c", "");
  check_run(0, "INSERT INTO orders(uid, ssn) SELECT id, name FROM users", "");
  check_run(3, "SELECT o.ssn FROM orders o JOIN users u ON u.id = o.uid", "");
  check_run(3, "SELECT o.ssn FROM orders o JOIN users u USING (id)", "");
  check_run(1, "SELECT count(*) FROM orders o NATURAL JOIN orders p", "");
  check_run(0, "UPDATE users SET name = o.item FROM orders o WHERE o.uid = users.id", "");
  check_run(0, "INSERT INTO touched VALUES (1)", ""); /* a trigger on a plain column */
  check_run(1, "SELECT name FROM users WHERE name = 'touched'", "");
  check_run(0, "INSERT INTO copied VALUES ('x') ", "");
  check_run(1, "SELECT 1; -- end", "");
  check_run(1, "EXPLAIN QUERY PLAN SELECT id FROM users WHERE id = 1", "");
  check_run(0, "CREATE TABLE extra(x)", "");
  check_run(0, "INSERT INTO extra VALUES (1)", "");
  check_run(0, "ALTER TABLE extra RENAME TO extra2", "");
  check_run(0, "ALTER TABLE extra2 RENAME COLUMN x TO y", "");
  check_run(1, "SELECT y FROM extra2", "");
  check_run(0, "DROP TABLE extra2", "");
  check_run(5, "PRAGMA table_info(users)", "");
  check_run(5, "SELECT name FROM pragma_table_info('users')", "");
  check_run(1, "SELECT count(*) FROM sqlite_schema", "");
  check_run(1, "SELECT 'plunged_meta'", "");
  check_run(-(int)PLUNG_ERR_INTERNAL, "SELECT nothing FROM users", "");
  check_run(-(int)PLUNG_ERR_INTERNAL, "SELEC 1", "");
}

/* ---- forbidden ---- */

static void test_forbidden(void) {
  static const char *const cases[] = {
      /* plung's own tables, under every spelling */
      "SELECT * FROM plunged_policy", "SELECT * FROM \"PLUNGED_Meta\"",
      "SELECT * FROM 'plunged_meta'", "SELECT * FROM [plunged_keyring]",
      "SELECT * FROM main.`plunged_audit`", "SELECT (SELECT count(*) FROM plunged_meta)",
      "SELECT a FROM plain WHERE a IN plunged_meta",
      "SELECT a FROM plain WHERE a IN 'plunged_meta'", "INSERT INTO plunged_policy DEFAULT VALUES",
      "UPDATE plunged_meta SET value = 1", "UPDATE 'plunged_meta' SET value = 1",
      "DELETE FROM plunged_policy", "DELETE FROM 'plunged_policy'", "DROP TABLE plunged_policy",
      "DROP TABLE 'plunged_policy'", "ALTER TABLE plunged_policy RENAME TO x",
      "ALTER TABLE 'plunged_policy' ADD COLUMN x", "ALTER TABLE plain RENAME TO plunged_extra",
      "ALTER TABLE plain RENAME TO 'plunged_extra'", "CREATE TABLE plunged_extra(a)",
      "CREATE TABLE 'plunged_extra'(a)", "CREATE VIEW plunged_v AS SELECT 1",
      "CREATE VIEW v AS SELECT * FROM plunged_meta",
      "CREATE VIEW v AS SELECT * FROM 'plunged_meta'", "CREATE INDEX plunged_i ON plain(a)",
      "CREATE INDEX i ON plunged_meta(value)",
      "CREATE TRIGGER plunged_t AFTER INSERT ON plain BEGIN SELECT 1; END",
      "CREATE TRIGGER t AFTER INSERT ON plain BEGIN DELETE FROM plunged_policy; END",
      "CREATE TRIGGER t AFTER INSERT ON plunged_audit BEGIN SELECT 1; END",
      /* out of the database */
      "ATTACH 'other.db' AS other", "DETACH main", "VACUUM", "VACUUM INTO 'copy.db'",
      "SELECT load_extension('x')", "SELECT LOAD_EXTENSION('x', 'y')",
      /* temporary objects shadow real ones */
      "CREATE TEMP TABLE users(ssn)", "CREATE TABLE temp.users(ssn)",
      "CREATE VIEW temp.users AS SELECT 1 AS ssn",
      "CREATE TRIGGER temp.x AFTER INSERT ON users BEGIN SELECT 1; END",
      "CREATE TRIGGER \"TEMP\" . x AFTER INSERT ON plain BEGIN SELECT 1; END",
      "CREATE TEMP VIEW x AS SELECT 1",
      "CREATE TEMP TRIGGER x AFTER INSERT ON users BEGIN SELECT 1; END",
      "CREATE VIRTUAL TABLE x USING fts5(a)", "ANALYZE", "REINDEX", "PRAGMA writable_schema = ON",
      "PRAGMA writable_schema", "PRAGMA journal_mode = DELETE", "PRAGMA journal_mode",
      "PRAGMA foreign_keys = OFF", "PRAGMA user_version = 5", "PRAGMA schema_version = 5",
      "PRAGMA query_only = OFF", "PRAGMA secure_delete = OFF", "PRAGMA locking_mode = EXCLUSIVE",
      "PRAGMA wal_checkpoint(TRUNCATE)", "PRAGMA temp_store_directory = 'x'",
      "PRAGMA integrity_check", "SELECT 1; SELECT 2", "SELECT 1; DROP TABLE plain", "",
      "  -- nothing", ";", "SELECT 1_000", "SELECT $a::b"};
  size_t i;

  no_params();
  for (i = 0U; i < sizeof(cases) / sizeof(cases[0]); i++) {
    check_run(-(int)PLUNG_ERR_INTERNAL, cases[i], "");
  }
  /* The PRAGMA inside a table-valued function is only compiled while it runs. */
  check_run(-(int)PLUNG_ERR_INTERNAL, "SELECT * FROM pragma_integrity_check", "");
  check_run(-(int)PLUNG_ERR_INTERNAL, "SELECT * FROM pragma_optimize", "");
  PT_CHECK_EQ_INT(4, pt_db_int(DB, "SELECT count(*) FROM sqlite_schema WHERE name LIKE "
                                   "'plunged%'"));
}

static void test_schema_changes(void) {
  static const char *const refused[] = {
      "ALTER TABLE users RENAME TO people",
      "ALTER TABLE users RENAME COLUMN ssn TO number",
      "ALTER TABLE users RENAME COLUMN id TO number",
      "ALTER TABLE users DROP COLUMN ssn",
      "ALTER TABLE users DROP COLUMN name",
      "ALTER TABLE users ADD COLUMN x AS (ssn)",
      "ALTER TABLE users ADD COLUMN x GENERATED ALWAYS AS (ssn)",
      "ALTER TABLE users ADD COLUMN x CHECK (ssn <> '1')",
      "ALTER TABLE users ADD COLUMN x REFERENCES plain(a)",
      "DROP TABLE users",
      "DROP TABLE IF EXISTS main.users",
      "CREATE TRIGGER x AFTER INSERT ON users BEGIN SELECT 1; END",
      ("CREATE TRIGGER x AFTER UPDATE OF ssn ON users BEGIN INSERT INTO plain(a) VALUES (NEW.ssn); "
       "END"),
      "CREATE INDEX i ON users(lower(email))",
      "CREATE INDEX i ON users(email) WHERE ssn IS NULL",
      "CREATE INDEX i ON users(email COLLATE nocase)"};
  size_t i;

  no_params();
  for (i = 0U; i < sizeof(refused) / sizeof(refused[0]); i++) {
    check_run(-(int)PLUNG_ERR_POLICY_MAP_UNAVAILABLE, refused[i], "");
  }
  check_run(-(int)PLUNG_ERR_NOT_SEARCHABLE, "CREATE UNIQUE INDEX i ON users(ssn)", "");
  check_run(0, "DELETE FROM orders", "");
  check_run(0, "DELETE FROM users", "");
  check_run(0, "CREATE UNIQUE INDEX IF NOT EXISTS i ON users(email DESC, name)", "");
  check_run(0, "DROP INDEX i", "");
  check_run(0, "ALTER TABLE main.users ADD COLUMN phone VARCHAR(20) NOT NULL DEFAULT ''", "");
  /* Statements compiled before see the new column. */
  add_users();
  no_params();
  check_run(3, "SELECT * FROM users", "");
  PT_CHECK_EQ_INT(7, plung_dbconn_db(writer) != NULL ? pt_db_int(DB, "SELECT count(*) FROM "
                                                                     "pragma_table_xinfo('users')")
                                                     : 0);
}

/* A table without rowid stores its rows in an index, which the row check has
 * to see just the same. */
static void test_without_rowid(void) {
  no_params();
  pt_add_value(&params, pt_text("key"));
  pt_add_value(&params, pt_text("value"));
  check_run(0, "INSERT INTO secrets VALUES (?, ?)", "secrets.k,secrets.v");
  no_params();
  pt_add_value(&params, pt_text("new"));
  pt_add_value(&params, pt_text("key"));
  check_run(0, "UPDATE secrets SET v = ? WHERE k = ?", "");
  check_found(1, "SELECT v FROM secrets WHERE k = ?", pt_text("key"));
  check_text("new", 0U);
  no_params();
  pt_add_value(&params, pt_text("key"));
  pt_add_value(&params, pt_text("other"));
  check_run(-(int)PLUNG_ERR_CONSTRAINT_FAILED, "INSERT INTO secrets VALUES (?, ?)",
            ""); /* unique */
  check_run(0, "REPLACE INTO secrets VALUES (?, ?)", "");
  PT_CHECK_EQ_INT(1, pt_db_int(DB, "SELECT count(*) FROM secrets"));
}

/* ---- parameters ---- */

static void test_parameters(void) {
  no_params();
  check_run(-(int)PLUNG_ERR_INTERNAL, "SELECT ?", "");
  PT_CHECK_EQ_INT(0, fault.fatal);
  pt_add_value(&params, pt_int(1));
  pt_add_value(&params, pt_int(1));
  check_run(-(int)PLUNG_ERR_INTERNAL, "SELECT ?", "");
  PT_CHECK_EQ_INT(0, fault.fatal);
  params.bytes[0] = 0x77U; /* no such type */
  check_run(-(int)PLUNG_ERR_INTERNAL, "SELECT ?", "");
  PT_CHECK_EQ_INT(1, fault.fatal);
  /* A gap: ?1 is bound, but not used. */
  no_params();
  pt_add_value(&params, pt_text("unused"));
  pt_add_value(&params, pt_text("ada@example.org"));
  check_run(2, "SELECT id FROM users WHERE email = ?2", "");
  /* SQLite would like to look at the values of these and compile again. */
  add_users();
  no_params();
  pt_add_value(&params, pt_text("b%"));
  pt_add_value(&params, pt_int(5));
  check_run(1, "SELECT id FROM users WHERE name LIKE ? LIMIT ?", "");
}

static void test_request(void) {
  plung_request_t request;
  size_t i;

  pt_make_prepare(&prepare, "SELECT 1", "users.ssn,-");
  for (i = 0U; i < prepare.len; i++) {
    PT_CHECK_EQ_INT(PLUNG_ERR_FORMAT, plung_request_parse(plung_bytes(prepare.bytes, i), &request));
  }
  PT_CHECK_EQ_INT(PLUNG_OK, plung_request_parse(plung_bytes(prepare.bytes, prepare.len), &request));
  PT_CHECK_EQ_INT(2, request.map_count);
  prepare.bytes[prepare.len] = 0U;
  PT_CHECK_EQ_INT(PLUNG_ERR_FORMAT,
                  plung_request_parse(plung_bytes(prepare.bytes, prepare.len + 1U), &request));
  prepare.bytes[prepare.len - 1U] = PLUNG_TAG_BOOL;
  prepare.bytes[prepare.len] = 1U;
  PT_CHECK_EQ_INT(PLUNG_ERR_FORMAT,
                  plung_request_parse(plung_bytes(prepare.bytes, prepare.len + 1U), &request));
  prepare.bytes[4] = 0xFFU; /* not UTF-8 */
  PT_CHECK_EQ_INT(PLUNG_ERR_FORMAT,
                  plung_request_parse(plung_bytes(prepare.bytes, prepare.len), &request));
}

/* ---- damaged values ---- */

static void test_damaged(void) {
  add_users();
  no_params();
  PT_CHECK_EQ_INT(0, pt_db_run(DB, "UPDATE users SET ssn = '111-11' WHERE id = 1"));
  check_run(-(int)PLUNG_ERR_DECRYPT_FAILED, "SELECT ssn FROM users WHERE id = 1", "");
  PT_CHECK_EQ_INT(0, pt_db_run(DB, "UPDATE users SET ssn = x'' WHERE id = 1"));
  check_run(-(int)PLUNG_ERR_DECRYPT_FAILED, "SELECT ssn FROM users WHERE id = 1", "");
  /* A value of another column does not pass for this one. */
  PT_CHECK_EQ_INT(0, pt_db_run(DB, "UPDATE users SET ssn = email WHERE id = 1"));
  check_run(-(int)PLUNG_ERR_DECRYPT_FAILED, "SELECT ssn FROM users WHERE id = 1", "");
  check_run(1, "SELECT ssn FROM users WHERE id = 2", ""); /* others are not affected */
  PT_CHECK_EQ_INT(0, pt_db_run(DB, "UPDATE users SET name = CAST(x'ff' AS TEXT) WHERE id = 1"));
  check_run(-(int)PLUNG_ERR_INTERNAL, "SELECT name FROM users WHERE id = 1", "");
}

static void test_small_buffer(void) {
  plung_request_t request;
  plung_stmt_t *stmt = NULL;
  plung_buf_t small = plung_buf(rows, 0U);

  add_users();
  pt_make_prepare(&prepare, "SELECT name, ssn FROM users WHERE id = 1", "");
  PT_CHECK_EQ_INT(PLUNG_OK, plung_request_parse(plung_bytes(prepare.bytes, prepare.len), &request));
  PT_CHECK_EQ_INT(PLUNG_OK, plung_stmt_get(writer, policy, &request, &stmt, &fault));
  PT_CHECK_EQ_INT(2, plung_stmt_column_count(stmt));
  PT_CHECK_EQ_INT(PLUNG_STEP_ROW, plung_stmt_step(stmt, &fault));
  for (small.cap = 0U; small.cap < 19U; small.cap++) { /* 1+4+3 and 1+4+6 */
    PT_CHECK_EQ_INT(PLUNG_ERR_RANGE, plung_stmt_row(stmt, policy, &small, &fault));
    PT_CHECK_EQ_INT(0, small.len);
  }
  PT_CHECK_EQ_INT(PLUNG_OK, plung_stmt_row(stmt, policy, &small, &fault));
  PT_CHECK_EQ_INT(19, small.len);
  plung_stmt_done(stmt);
}

/* ---- the check of written rows ---- */

/* Writes that did not go through the analysis, as a mistake in it would let
 * them. */
static void test_row_check(void) {
  static const char *const refused[] = {"INSERT INTO users(ssn) VALUES ('plain')",
                                        "INSERT INTO users(ssn) VALUES (x'00')",
                                        "INSERT INTO users(email) VALUES (5)",
                                        "UPDATE users SET ssn = 'plain' WHERE id = 1",
                                        "UPDATE users SET ssn = email",
                                        "INSERT INTO watched VALUES ('plain')",
                                        "REPLACE INTO secrets VALUES ('a', NULL)",
                                        "UPDATE secrets SET v = 'plain'",
                                        "UPDATE secrets SET k = 'plain'",
                                        "INSERT INTO secrets SELECT 'a', NULL"};
  static const char *const fine[] = {
      "UPDATE users SET name = 'x'",    "UPDATE users SET ssn = NULL",
      "DELETE FROM users WHERE id = 2", "INSERT INTO plain VALUES ('plain', 1)",
      "UPDATE secrets SET v = NULL",    "UPDATE users SET id = id + 5"};
  size_t i;

  add_users();
  for (i = 0U; i < sizeof(refused) / sizeof(refused[0]); i++) {
    PT_CHECK_EQ_INT(PLUNG_OK, plung_db_run(plung_dbconn_db(writer), "BEGIN IMMEDIATE"));
    PT_CHECK_EQ_INT(PLUNG_OK, plung_dbconn_check_writes(writer, policy));
    PT_CHECK_EQ_INT(PLUNG_OK, plung_db_run(plung_dbconn_db(writer), refused[i]));
    if (!plung_dbconn_write_refused(writer)) {
      (void)fprintf(stderr, "not noticed: %s\n", refused[i]);
    }
    PT_CHECK_EQ_INT(1, plung_dbconn_write_refused(writer));
    PT_CHECK_EQ_INT(PLUNG_OK, plung_db_run(plung_dbconn_db(writer), "ROLLBACK"));
  }
  for (i = 0U; i < sizeof(fine) / sizeof(fine[0]); i++) {
    PT_CHECK_EQ_INT(PLUNG_OK, plung_dbconn_check_writes(writer, policy));
    PT_CHECK_EQ_INT(PLUNG_OK, plung_db_run(plung_dbconn_db(writer), fine[i]));
    PT_CHECK_EQ_INT(0, plung_dbconn_write_refused(writer));
  }
}

/* ---- cache ---- */

static void test_cache(void) {
  char sql[64];
  int i;

  no_params();
  for (i = 0; i < 200; i++) { /* more than the cache holds */
    (void)snprintf(sql, sizeof(sql), "SELECT %d", i);
    check_run(1, sql, "");
    PT_CHECK_EQ_INT(i, result(0U).as.i64);
  }
  /* The map is part of the key. */
  add_users();
  no_params();
  check_run(3, "SELECT ssn FROM users", "users.ssn");
  check_run(-(int)PLUNG_ERR_POLICY_MAP_UNAVAILABLE, "SELECT ssn FROM users", "users.email");
  check_run(3, "SELECT ssn FROM users", "");
}

/* A statement compiled before a schema change is checked again, not run by
 * SQLite's own recompilation. */
static void test_stale(void) {
  no_params();
  check_run(0, "CREATE TABLE shape(a, b)", "");
  check_run(0, "INSERT INTO shape VALUES (1, 2)", "");
  check_run(1, "SELECT * FROM shape", "");
  PT_CHECK_EQ_INT(1, result(0U).as.i64);
  PT_CHECK_EQ_INT(0, pt_db_run(DB, "DROP TABLE shape; CREATE VIEW shape AS SELECT ssn, email FROM "
                                   "users"));
  check_run(-(int)PLUNG_ERR_POLICY_MAP_UNAVAILABLE, "SELECT * FROM shape", "");
  PT_CHECK_EQ_INT(0, pt_db_run(DB, "DROP VIEW shape"));
}

static int stop_now(void *user) {
  int *asked = (int *)user;
  (*asked)++;
  return *asked >= 3;
}

static void test_watch(void) {
  int asked = 0;

  no_params();
  plung_dbconn_set_watch(writer, stop_now, &asked);
  check_run(
      -(int)PLUNG_ERR_INTERNAL,
      "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n) SELECT count(*) FROM n", "");
  PT_CHECK_EQ_INT(3, asked);
  plung_dbconn_set_watch(writer, NULL, NULL);
}

static void test_reader_cannot_write(void) {
  no_params();
  PT_CHECK(run_on(reader, "INSERT INTO plain VALUES (1, 2)", "") < 0);
  PT_CHECK(run_on(reader, "CREATE TABLE nothing(a)", "") < 0);
}

static void check_class(plung_stmt_class_t expected, const char *sql) {
  plung_request_t request;
  plung_stmt_t *stmt = NULL;

  pt_make_prepare(&prepare, sql, "");
  PT_CHECK_EQ_INT(PLUNG_OK, plung_request_parse(plung_bytes(prepare.bytes, prepare.len), &request));
  PT_CHECK_EQ_INT(PLUNG_OK, plung_stmt_get(reader, policy, &request, &stmt, &fault));
  if (stmt != NULL) {
    PT_CHECK_EQ_INT(expected, plung_stmt_class(stmt));
    plung_stmt_done(stmt);
  }
}

static void test_classes(void) {
  check_class(PLUNG_STMT_READ, "SELECT 1");
  check_class(PLUNG_STMT_READ, "PRAGMA table_info(users)");
  check_class(PLUNG_STMT_WRITE, "INSERT INTO plain VALUES (1, 2)");
  check_class(PLUNG_STMT_WRITE, "CREATE TABLE x(a)");
  check_class(PLUNG_STMT_BEGIN, "BEGIN");
  check_class(PLUNG_STMT_BEGIN, "BEGIN EXCLUSIVE TRANSACTION");
  check_class(PLUNG_STMT_COMMIT, "COMMIT");
  check_class(PLUNG_STMT_COMMIT, "END");
  check_class(PLUNG_STMT_ROLLBACK, "ROLLBACK");
  check_class(PLUNG_STMT_SAVEPOINT, "SAVEPOINT a");
  check_class(PLUNG_STMT_SAVEPOINT, "RELEASE a");
  check_class(PLUNG_STMT_SAVEPOINT, "ROLLBACK TO a");
  check_class(PLUNG_STMT_READ, "EXPLAIN COMMIT");
  check_class(PLUNG_STMT_READ, "EXPLAIN QUERY PLAN ROLLBACK");
}

int main(void) {
  PT_CHECK_EQ_INT(PLUNG_OK, pt_register_crypto());
  plung_crypto_set_det_enabled(1);
  open_all();
  PT_RUN(test_request);
  PT_RUN(test_stored_encrypted);
  PT_RUN(test_read_back);
  PT_RUN(test_types);
  PT_RUN(test_text_forms);
  PT_RUN(test_update);
  PT_RUN(test_equality_search);
  PT_RUN(test_not_searchable);
  PT_RUN(test_unmapped);
  PT_RUN(test_wrong_map);
  PT_RUN(test_declared);
  PT_RUN(test_untouched);
  PT_RUN(test_forbidden);
  PT_RUN(test_without_rowid);
  PT_RUN(test_parameters);
  PT_RUN(test_damaged);
  PT_RUN(test_small_buffer);
  PT_RUN(test_row_check);
  PT_RUN(test_cache);
  PT_RUN(test_stale);
  PT_RUN(test_watch);
  PT_RUN(test_reader_cannot_write);
  PT_RUN(test_classes);
  PT_RUN(test_schema_changes);
  close_all();
  plung_crypto_fini();
  return pt_report();
}
