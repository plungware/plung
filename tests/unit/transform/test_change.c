/*
 * Policy changes: the policy and the data it governs change together or not at
 * all.
 */
#include <plung/plung_bytes.h>
#include <plung/plung_crypto.h>
#include <plung/plung_db.h>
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

#define DB "test_change.db"

static void create(const char *schema) {
  pt_db_remove(DB);
  PT_CHECK_EQ_INT(PLUNG_OK, plung_store_create(DB, pt_master_key));
  PT_CHECK_EQ_INT(0, pt_db_run(DB, schema));
}

static int protect(const char *column, plung_policy_mode_t mode) {
  plung_policy_entry_t rule = pt_rule(column, mode);
  return pt_db_protect(DB, &rule, 1U);
}

static plung_policy_t *load(void) {
  plung_policy_t *policy = NULL;
  PT_CHECK_EQ_INT(PLUNG_OK, plung_store_open(DB, pt_master_key, plung_schema_current(), &policy));
  if (policy == NULL) {
    pt_give_up();
  }
  return policy;
}

/* All values of t.c, one per line, read as a client would. */
static const char *read_all(void) {
  static char text[1024];
  static pt_message_t prepare;
  uint8_t mem[512];
  plung_policy_t *policy = load();
  plung_dbconn_t *conn = NULL;
  plung_stmt_t *stmt = NULL;
  plung_request_t request;
  plung_fault_t fault;
  size_t len = 0U;

  text[0] = '\0';
  pt_make_prepare(&prepare, "SELECT c FROM t ORDER BY rowid", "");
  PT_CHECK_EQ_INT(PLUNG_OK, plung_request_parse(plung_bytes(prepare.bytes, prepare.len), &request));
  PT_CHECK_EQ_INT(PLUNG_OK, plung_dbconn_open(DB, PLUNG_DB_READER, &conn));
  PT_CHECK_EQ_INT(PLUNG_OK, plung_stmt_get(conn, policy, &request, &stmt, &fault));
  while (plung_stmt_step(stmt, &fault) == PLUNG_STEP_ROW) {
    plung_buf_t row = plung_buf(mem, sizeof(mem));
    plung_value_t value;
    size_t used = 0U;

    PT_CHECK_EQ_INT(PLUNG_OK, plung_stmt_row(stmt, policy, &row, &fault));
    PT_CHECK_EQ_INT(PLUNG_OK, plung_deserialize_value(plung_bytes(mem, row.len), &value, &used));
    switch (value.tag) {
    case PLUNG_TAG_NULL:
      len += (size_t)snprintf(text + len, sizeof(text) - len, "null\n");
      break;
    case PLUNG_TAG_INT64:
      len += (size_t)snprintf(text + len, sizeof(text) - len, "int %d\n", (int)value.as.i64);
      break;
    case PLUNG_TAG_FLOAT64:
      len += (size_t)snprintf(text + len, sizeof(text) - len, "float %g\n", value.as.f64);
      break;
    default:
      len += (size_t)snprintf(text + len, sizeof(text) - len, "%s %.*s\n",
                              (value.tag == PLUNG_TAG_STRING) ? "text" : "bytes",
                              (int)value.as.blob.len, (const char *)value.as.blob.ptr);
      break;
    }
  }
  plung_stmt_done(stmt);
  plung_dbconn_close(conn);
  plung_policy_destroy(policy);
  return text;
}

static const char schema[] =
    "CREATE TABLE t(c, updated);"
    "CREATE TRIGGER stamp AFTER UPDATE ON t BEGIN UPDATE t SET updated = 'now' WHERE rowid = "
    "NEW.rowid; END;"
    "INSERT INTO t(c) VALUES (7), (1.5), ('top secret'), (x'6162'), (NULL), ('top secret'), ('');";
static const char contents[] =
    "int 7\nfloat 1.5\ntext top secret\nbytes ab\nnull\ntext top secret\ntext \n";

static void test_all_modes(void) {
  /* Every mode after every other one. */
  static const plung_policy_mode_t modes[] = {PLUNG_MODE_RANDOM,    PLUNG_MODE_DETERMINISTIC,
                                              PLUNG_MODE_PLAINTEXT, PLUNG_MODE_DETERMINISTIC,
                                              PLUNG_MODE_RANDOM,    PLUNG_MODE_PLAINTEXT};
  static const int distinct[] = {6, 5, 5, 5, 6, 5};
  uint32_t version = 1U;
  size_t i;

  create(schema);
  for (i = 0U; i < sizeof(modes) / sizeof(modes[0]); i++) {
    plung_policy_t *policy;

    PT_CHECK_EQ_INT(PLUNG_OK, protect("t.c", modes[i]));
    version++;
    policy = load();
    PT_CHECK_EQ_INT(version, policy->version);
    PT_CHECK_EQ_INT(1, policy->count);
    PT_CHECK_EQ_INT(modes[i], policy->entries[0].mode);
    plung_policy_destroy(policy);
    PT_CHECK_EQ_INT((modes[i] == PLUNG_MODE_PLAINTEXT) ? 0 : 6,
                    pt_db_int(DB, "SELECT count(*) FROM t WHERE substr(c, 1, 4) = x'504c4e47'"));
    PT_CHECK_EQ_INT(distinct[i], pt_db_int(DB, "SELECT count(DISTINCT c) FROM t"));
    PT_CHECK_STR_EQ(contents, read_all());
    /* Overwritten in the file, not only in the table: a checkpoint is the last
     * thing the closing connection does. */
    PT_CHECK_EQ_INT(modes[i] == PLUNG_MODE_PLAINTEXT, pt_db_contains(DB, "top secret"));
  }
  PT_CHECK_EQ_INT(0, pt_db_int(DB, "SELECT count(*) FROM t WHERE updated IS NOT NULL"));
}

/* A new DEK for a random column leaves the old values, which stay readable. All
 * values of a deterministic one move, so that equal ones stay equal. */
static void test_new_key(void) {
  create(schema);
  PT_CHECK_EQ_INT(PLUNG_OK, protect("t.c", PLUNG_MODE_RANDOM));
  PT_CHECK_EQ_INT(0, pt_db_run(DB, "CREATE TABLE before AS SELECT c FROM t"));
  PT_CHECK_EQ_INT(PLUNG_OK, protect("t.c", PLUNG_MODE_RANDOM));
  PT_CHECK_EQ_INT(6, pt_db_int(DB, "SELECT count(*) FROM t WHERE c IN before"));
  PT_CHECK_STR_EQ(contents, read_all());
  PT_CHECK_EQ_INT(PLUNG_OK, protect("t.c", PLUNG_MODE_DETERMINISTIC));
  PT_CHECK_EQ_INT(0, pt_db_run(DB, "DELETE FROM before; INSERT INTO before SELECT c FROM t"));
  PT_CHECK_EQ_INT(PLUNG_OK, protect("t.c", PLUNG_MODE_DETERMINISTIC));
  PT_CHECK_EQ_INT(0, pt_db_int(DB, "SELECT count(*) FROM t WHERE c IN before"));
  PT_CHECK_EQ_INT(5, pt_db_int(DB, "SELECT count(DISTINCT c) FROM t"));
  PT_CHECK_STR_EQ(contents, read_all());
}

/* ---- failures ---- */

/* The database is the same before and after, byte for byte in what a client
 * and the policy can see. */
static void check_refused(int expected, const plung_policy_entry_t *rules, size_t count) {
  static const char digest[] =
      "SELECT count(*) + 1000 * (SELECT sum(length(c)) FROM t) + (SELECT value FROM plunged_meta "
      "WHERE name = 'policy_version') * 1000000 FROM plunged_policy";
  long long before = pt_db_int(DB, digest);
  plung_policy_t *policy;

  PT_CHECK_EQ_INT(expected, pt_db_protect(DB, rules, count));
  PT_CHECK_EQ_INT(before, pt_db_int(DB, digest));
  policy = load();
  plung_policy_destroy(policy);
}

/* Fails in the last row, when the policy rows and two other columns have been
 * written already. */
static void test_failure_in_the_middle(void) {
  plung_policy_entry_t rules[3];
  int i;

  create("CREATE TABLE t(c, a TEXT, z TEXT);"
         "INSERT INTO t VALUES ('one', 'x', 'fine'), ('two', 'y', CAST(x'fffe' AS TEXT))");
  rules[0] = pt_rule("t.a", PLUNG_MODE_RANDOM);
  rules[1] = pt_rule("t.c", PLUNG_MODE_DETERMINISTIC);
  rules[2] = pt_rule("t.z", PLUNG_MODE_RANDOM);
  for (i = 0; i < 2; i++) {
    check_refused(PLUNG_ERR_FORMAT, rules, 3U);
    PT_CHECK_EQ_INT(1, pt_db_int(DB, "SELECT count(*) FROM t WHERE c = 'one' AND a = 'x'"));
    PT_CHECK_EQ_INT(0, pt_db_int(DB, "SELECT count(*) FROM plunged_policy"));
  }
  PT_CHECK_EQ_INT(0, pt_db_run(DB, "UPDATE t SET z = 'repaired' WHERE a = 'y'"));
  PT_CHECK_EQ_INT(PLUNG_OK, pt_db_protect(DB, rules, 3U));
  PT_CHECK_EQ_INT(3, pt_db_int(DB, "SELECT count(*) FROM plunged_policy"));
}

static void test_damaged_value(void) {
  plung_policy_entry_t rule = pt_rule("t.c", PLUNG_MODE_PLAINTEXT);

  create(schema);
  PT_CHECK_EQ_INT(PLUNG_OK, protect("t.c", PLUNG_MODE_RANDOM));
  PT_CHECK_EQ_INT(0, pt_db_run(DB, "UPDATE t SET c = 'x' WHERE rowid = 7"));
  check_refused(PLUNG_ERR_AUTH, &rule, 1U);
  PT_CHECK_EQ_INT(0, pt_db_run(DB, "UPDATE t SET c = (SELECT substr(c, 1, 40) || x'00' FROM t "
                                   "WHERE rowid = 6) WHERE rowid = 7"));
  check_refused(PLUNG_ERR_AUTH, &rule, 1U);
}

static void test_unfit_columns(void) {
  static const struct {
    const char *column;
    plung_policy_mode_t mode;
    int rc;
  } cases[] = {{"t.id", PLUNG_MODE_DETERMINISTIC, PLUNG_ERR_ARG},     /* rowid */
               {"t.gen", PLUNG_MODE_RANDOM, PLUNG_ERR_NOT_FOUND},     /* computed */
               {"t.def", PLUNG_MODE_RANDOM, PLUNG_ERR_ARG},           /* default value */
               {"t.uni", PLUNG_MODE_RANDOM, PLUNG_ERR_ARG},           /* UNIQUE */
               {"t.fk", PLUNG_MODE_DETERMINISTIC, PLUNG_ERR_ARG},     /* child of a foreign key */
               {"parent.k", PLUNG_MODE_DETERMINISTIC, PLUNG_ERR_ARG}, /* parent, by primary key */
               {"parent.u", PLUNG_MODE_DETERMINISTIC, PLUNG_ERR_ARG}, /* parent, by name */
               {"typed.n", PLUNG_MODE_RANDOM, PLUNG_ERR_ARG}, /* STRICT column that is no blob */
               {"pk.a", PLUNG_MODE_RANDOM, PLUNG_ERR_ARG},    /* part of the primary key */
               {"t.none", PLUNG_MODE_RANDOM, PLUNG_ERR_NOT_FOUND},
               {"none.c", PLUNG_MODE_RANDOM, PLUNG_ERR_NOT_FOUND},
               {"v.c", PLUNG_MODE_RANDOM, PLUNG_ERR_NOT_FOUND}, /* a view */
               {"t.C", PLUNG_MODE_RANDOM, PLUNG_ERR_NOT_FOUND},
               {"plunged_meta.value", PLUNG_MODE_RANDOM, PLUNG_ERR_ARG}};
  size_t i;

  create("CREATE TABLE parent(k TEXT PRIMARY KEY, u TEXT UNIQUE);"
         "CREATE TABLE t(id INTEGER PRIMARY KEY, c, gen AS (c), def TEXT DEFAULT 'x', uni UNIQUE, "
         "fk REFERENCES parent, fk2 REFERENCES parent(u), nul DEFAULT NULL);"
         "INSERT INTO t(c) VALUES ('x');"
         "CREATE TABLE typed(n TEXT, b BLOB) STRICT;"
         "CREATE TABLE pk(a, b, PRIMARY KEY (a, b)) WITHOUT ROWID;"
         "CREATE VIEW v AS SELECT c FROM t;");
  for (i = 0U; i < sizeof(cases) / sizeof(cases[0]); i++) {
    plung_policy_entry_t rule = pt_rule(cases[i].column, cases[i].mode);
    check_refused(cases[i].rc, &rule, 1U);
  }
  PT_CHECK_EQ_INT(PLUNG_OK, protect("t.uni", PLUNG_MODE_DETERMINISTIC));
  PT_CHECK_EQ_INT(PLUNG_OK, protect("t.nul", PLUNG_MODE_RANDOM));
  PT_CHECK_EQ_INT(PLUNG_OK, protect("typed.b", PLUNG_MODE_RANDOM));
  PT_CHECK_EQ_INT(PLUNG_OK, protect("pk.a", PLUNG_MODE_DETERMINISTIC));
}

static void test_contradictions(void) {
  plung_policy_entry_t rules[2];

  create(schema);
  check_refused(PLUNG_ERR_ARG, NULL, 0U);
  rules[0] = pt_rule("t.c", PLUNG_MODE_RANDOM);
  rules[1] = pt_rule("t.c", PLUNG_MODE_PLAINTEXT);
  check_refused(PLUNG_ERR_ARG, rules, 2U);
  rules[0].algo = PLUNG_ALGO_AES_256_SIV; /* not random */
  check_refused(PLUNG_ERR_ARG, rules, 1U);
  rules[0] = pt_rule("t.c", PLUNG_MODE_RANDOM);
  rules[0].key_id = 99U;
  check_refused(PLUNG_ERR_NOT_FOUND, rules, 1U);
  rules[0] = pt_rule("t.c", PLUNG_MODE_RANDOM);
  rules[0].mode = 3U; /* unknown */
  check_refused(PLUNG_ERR_ARG, rules, 1U);
  /* Deterministic mode only works if someone has enabled it. */
  plung_crypto_set_det_enabled(0);
  rules[0] = pt_rule("t.c", PLUNG_MODE_DETERMINISTIC);
  check_refused(PLUNG_ERR_DISABLED, rules, 1U);
  plung_crypto_set_det_enabled(1);
}

int main(void) {
  PT_CHECK_EQ_INT(PLUNG_OK, pt_register_crypto());
  plung_crypto_set_det_enabled(1);
  PT_RUN(test_all_modes);
  PT_RUN(test_new_key);
  PT_RUN(test_failure_in_the_middle);
  PT_RUN(test_damaged_value);
  PT_RUN(test_unfit_columns);
  PT_RUN(test_contradictions);
  pt_db_remove(DB);
  plung_crypto_fini();
  return pt_report();
}
