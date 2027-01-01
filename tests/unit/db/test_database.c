/*
 * Connections with the settings plung relies on, and new database files. What
 * the tables contain is tested in tests/unit/policy.
 */
#include <plung/plung_db.h>
#include <plung/plung_status.h>

#include "plung_test.h"
#include "test_db.h"

#include <sqlite3.h>

#include <stddef.h>
#include <string.h>

#define DB "test_database.db"

static void setup(void) {
  pt_db_remove(DB);
  PT_CHECK_EQ_INT(0, pt_db_run(DB, "CREATE TABLE t(a TEXT PRIMARY KEY COLLATE NOCASE)"));
}

static sqlite3 *open_as(plung_db_role_t role) {
  sqlite3 *db = NULL;

  PT_CHECK_EQ_INT(PLUNG_OK, plung_db_open(DB, role, &db));
  return db;
}

/* First value of a statement as an integer, or -1. */
static int number(sqlite3 *db, const char *sql) {
  sqlite3_stmt *stmt = NULL;
  int value = -1;

  if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) == SQLITE_OK &&
      sqlite3_step(stmt) == SQLITE_ROW) {
    value = sqlite3_column_int(stmt, 0);
  }
  (void)sqlite3_finalize(stmt);
  return value;
}

static void test_refused_paths(void) {
  static const char *const paths[] = {NULL, "", ":memory:", "missing_directory/x.db",
                                      "test_database_missing.db"};
  size_t i;

  for (i = 0U; i < sizeof(paths) / sizeof(paths[0]); i++) {
    sqlite3 *db = NULL;
    PT_CHECK(plung_db_open(paths[i], PLUNG_DB_WRITER, &db) != PLUNG_OK);
    PT_CHECK(db == NULL);
  }
  PT_CHECK(!pt_file_exists("test_database_missing.db")); /* opening never creates one */
}

/* Replaced plaintext is overwritten, and temporary data stays in memory. */
static void test_nothing_left_behind(void) {
  sqlite3 *writer;

  setup();
  writer = open_as(PLUNG_DB_WRITER);
  PT_CHECK_EQ_INT(1, number(writer, "PRAGMA secure_delete"));
  PT_CHECK_EQ_INT(1, sqlite3_compileoption_used("TEMP_STORE=3"));
  PT_CHECK_EQ_INT(PLUNG_OK, plung_db_run(writer, "INSERT INTO t VALUES ('gone for good')"));
  PT_CHECK_EQ_INT(PLUNG_OK, plung_db_run(writer, "DELETE FROM t"));
  PT_CHECK_EQ_INT(PLUNG_OK, plung_db_run(writer, "PRAGMA wal_checkpoint(TRUNCATE)"));
  plung_db_close(writer);
  PT_CHECK_EQ_INT(0, pt_db_contains(DB, "gone for good"));
}

static void test_settings(void) {
  sqlite3 *writer;
  sqlite3 *reader;

  setup();
  writer = open_as(PLUNG_DB_WRITER);
  reader = open_as(PLUNG_DB_READER);
  PT_CHECK_EQ_INT(1, number(writer, "PRAGMA foreign_keys"));
  PT_CHECK_EQ_INT(1, number(reader, "PRAGMA foreign_keys"));
  PT_CHECK_EQ_INT(1, number(writer, "PRAGMA synchronous")); /* NORMAL */
  PT_CHECK_EQ_INT(PLUNG_OK, plung_db_run(writer, "INSERT INTO t VALUES ('x')"));
  PT_CHECK_EQ_INT(1, number(reader, "SELECT count(*) FROM t"));
  PT_CHECK(plung_db_run(reader, "INSERT INTO t VALUES ('y')") != PLUNG_OK);
  PT_CHECK(plung_db_run(writer, "ATTACH ':memory:' AS other") != PLUNG_OK);
  PT_CHECK(plung_db_run(writer, "SELECT \"x\" FROM t") != PLUNG_OK); /* never a string */
  (void)plung_db_run(writer, "PRAGMA writable_schema=ON");
  PT_CHECK(plung_db_run(writer, "DELETE FROM sqlite_schema") != PLUNG_OK);
  plung_db_close(reader);
  plung_db_close(writer);
}

/* A statement stays the one that was checked when its parameters are bound:
 * SQLite would like to look at them and compile it once more. */
static void test_not_compiled_again(void) {
  sqlite3 *db;
  sqlite3_stmt *stmt = NULL;

  setup();
  db = open_as(PLUNG_DB_WRITER);
  PT_CHECK_EQ_INT(
      SQLITE_OK, sqlite3_prepare_v2(db, "SELECT a FROM t WHERE a LIKE ? LIMIT ?", -1, &stmt, NULL));
  PT_CHECK_EQ_INT(SQLITE_OK, sqlite3_bind_text(stmt, 1, "x%", -1, SQLITE_STATIC));
  PT_CHECK_EQ_INT(SQLITE_OK, sqlite3_bind_int(stmt, 2, 5));
  PT_CHECK_EQ_INT(SQLITE_DONE, sqlite3_step(stmt));
  PT_CHECK_EQ_INT(0, sqlite3_stmt_status(stmt, SQLITE_STMTSTATUS_REPREPARE, 0));
  (void)sqlite3_finalize(stmt);
  plung_db_close(db);
}

/* Commands of plungctl that change the database rely on this: neither can they
 * start while anybody has it open, nor the other way round. Between processes
 * tests/python/test_ctl.py checks it. */
static void test_exclusive(void) {
  static const plung_db_role_t others[] = {PLUNG_DB_INSPECT, PLUNG_DB_READER, PLUNG_DB_WRITER,
                                           PLUNG_DB_EXCLUSIVE};
  sqlite3 *alone = NULL;
  size_t i;

  setup();
  plung_db_close(open_as(PLUNG_DB_WRITER)); /* WAL mode, as plung leaves it */
  for (i = 0U; i < sizeof(others) / sizeof(others[0]); i++) {
    sqlite3 *other = open_as(others[i]); /* idle, outside of a transaction */

    PT_CHECK_EQ_INT(PLUNG_ERR_BUSY, plung_db_open(DB, PLUNG_DB_EXCLUSIVE, &alone));
    PT_CHECK(alone == NULL);
    PT_CHECK_EQ_INT(0, number(other, "SELECT count(*) FROM t")); /* not disturbed */
    plung_db_close(other);
    alone = open_as(PLUNG_DB_EXCLUSIVE);
    if (others[i] != PLUNG_DB_READER) { /* which opens like a writer, after a wait */
      PT_CHECK_EQ_INT(PLUNG_ERR_BUSY, plung_db_open(DB, others[i], &other));
      PT_CHECK(other == NULL);
    }
    PT_CHECK_EQ_INT(PLUNG_OK, plung_db_run(alone, "INSERT INTO t VALUES ('x')"));
    PT_CHECK_EQ_INT(PLUNG_OK, plung_db_run(alone, "DELETE FROM t"));
    PT_CHECK_EQ_INT(1, number(alone, "PRAGMA secure_delete"));
    plung_db_close(alone);
    alone = NULL;
  }
}

static void test_new_file(void) {
  const plung_db_new_file_t file = {DB, NULL};
  const plung_db_new_file_t nameless = {NULL, NULL};
  const plung_db_new_file_t nowhere = {"missing_directory/x.db", NULL};
  const plung_db_new_file_t unlike = {DB, "test_database_missing.db"};

  pt_db_remove(DB);
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_db_create_file(&nameless));
  PT_CHECK_EQ_INT(PLUNG_ERR_IO, plung_db_create_file(&nowhere));
  PT_CHECK(plung_db_create_file(&unlike) != PLUNG_OK);
  PT_CHECK(!pt_file_exists(DB)); /* not left behind with other permissions */
  PT_CHECK_EQ_INT(PLUNG_OK, plung_db_create_file(&file));
  PT_CHECK(pt_file_exists(DB));
  PT_CHECK_EQ_INT(PLUNG_ERR_STATE, plung_db_create_file(&file));
  plung_db_remove_file(DB);
  PT_CHECK(!pt_file_exists(DB));
}

int main(void) {
  PT_RUN(test_refused_paths);
  PT_RUN(test_nothing_left_behind);
  PT_RUN(test_settings);
  PT_RUN(test_not_compiled_again);
  PT_RUN(test_exclusive);
  PT_RUN(test_new_file);
  pt_db_remove(DB);
  return pt_report();
}
