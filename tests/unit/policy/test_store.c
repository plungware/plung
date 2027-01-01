/*
 * Creating, opening and upgrading a database, and going back to an older
 * version. The newer versions are made up here.
 */
#include <plung/plung_crypto.h>
#include <plung/plung_db.h>
#include <plung/plung_policy.h>
#include <plung/plung_status.h>
#include <plung/plung_store.h>

#include "plung_test.h"
#include "test_db.h"
#include "test_support.h"
#include "toy_crypto.h"

#include <sqlite3.h>

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef _WIN32
#include <sys/stat.h>
#endif

#define DB "test_store.db"
#define BACKUP DB ".backup-v1"

static int open_with(const plung_schema_t *schema) {
  plung_policy_t *policy = NULL;
  int rc = plung_store_open(DB, pt_master_key, schema, &policy);

  PT_CHECK((rc == PLUNG_OK) == (policy != NULL));
  plung_policy_destroy(policy);
  return rc;
}

/* The bytes of the file and whether there is a WAL. */
typedef struct image {
  uint8_t *data;
  size_t len;
} image_t;

static image_t take_image(void) {
  image_t image;
  image.len = pt_read_file(DB, &image.data);
  return image;
}

static void check_same_image(image_t *before) {
  image_t now = take_image();

  PT_CHECK_EQ_INT(before->len, now.len);
  PT_CHECK(before->len == now.len && memcmp(before->data, now.data, now.len) == 0);
  free(before->data);
  free(now.data);
}

/* SQLite makes an empty one for reading and leaves it there. */
static int wal_is_empty(void) {
  uint8_t *data = NULL;
  size_t len = pt_file_exists(DB "-wal") ? pt_read_file(DB "-wal", &data) : 0U;

  free(data);
  return len == 0U;
}

/* ---- made-up newer versions ---- */

#define EXTRA_SQL "CREATE TABLE plunged_extra(a INTEGER NOT NULL) STRICT"

static int fail_now;

static int step_to_2(sqlite3 *db) {
  int rc = plung_db_run(db, EXTRA_SQL);

  if (rc == PLUNG_OK) {
    rc = plung_db_run(db, "INSERT INTO plunged_extra VALUES (2)");
  }
  return (rc == PLUNG_OK && fail_now == 2) ? PLUNG_ERR_STATE : rc;
}

static int step_to_3(sqlite3 *db) {
  int rc = plung_db_run(db, "UPDATE plunged_extra SET a = a + 1");
  return (rc == PLUNG_OK && fail_now == 3) ? PLUNG_ERR_STATE : rc;
}

static const plung_schema_t *newer(uint32_t version) {
  static plung_schema_table_t tables[8];
  static const plung_schema_step_fn steps[] = {step_to_2, step_to_3};
  static plung_schema_t schema;
  const plung_schema_t *current = plung_schema_current();

  memcpy(tables, current->tables, current->table_count * sizeof(tables[0]));
  tables[current->table_count].name = "plunged_extra";
  tables[current->table_count].sql = EXTRA_SQL;
  schema.version = version;
  schema.tables = tables;
  schema.table_count = current->table_count + 1U;
  schema.steps = steps;
  return &schema;
}

static void setup(void) {
  plung_policy_entry_t rule = pt_rule("t.c", PLUNG_MODE_RANDOM);

  fail_now = 0;
  pt_db_remove(DB);
  PT_CHECK_EQ_INT(PLUNG_OK, plung_store_create(DB, pt_master_key));
  PT_CHECK_EQ_INT(0, pt_db_run(DB, "CREATE TABLE t(c, d); INSERT INTO t VALUES ('secret', 1)"));
  PT_CHECK_EQ_INT(PLUNG_OK, pt_db_protect(DB, &rule, 1U));
}

/* ---- create ---- */

static void test_create(void) {
  image_t before;

  pt_db_remove(DB);
  PT_CHECK_EQ_INT(PLUNG_ERR_IO, open_with(plung_schema_current()));
  PT_CHECK(!pt_file_exists(DB)); /* opening never creates */
  PT_CHECK_EQ_INT(PLUNG_OK, plung_store_create(DB, pt_master_key));
  PT_CHECK_EQ_INT(4, pt_db_int(DB, "SELECT count(*) FROM sqlite_schema WHERE type = 'table'"));
  PT_CHECK_EQ_INT(1, pt_db_int(DB, "SELECT value FROM plunged_meta WHERE name = 'schema_version'"));
#ifndef _WIN32
  {
    struct stat info;
    PT_CHECK_EQ_INT(0, stat(DB, &info));
    PT_CHECK_EQ_INT(0600, info.st_mode & 0777);
  }
#endif
  /* Not twice, and starting again changes nothing. */
  before = take_image();
  PT_CHECK_EQ_INT(PLUNG_ERR_STATE, plung_store_create(DB, pt_master_key));
  PT_CHECK_EQ_INT(PLUNG_OK, open_with(plung_schema_current()));
  PT_CHECK_EQ_INT(PLUNG_OK, open_with(plung_schema_current()));
  check_same_image(&before);
}

static void test_create_in_existing(void) {
  pt_db_remove(DB);
  PT_CHECK_EQ_INT(0, pt_db_run(DB, "CREATE TABLE mine(a); INSERT INTO mine VALUES (5)"));
  /* Never set up in passing. */
  PT_CHECK_EQ_INT(PLUNG_ERR_NOT_FOUND, open_with(plung_schema_current()));
  PT_CHECK_EQ_INT(1, pt_db_int(DB, "SELECT count(*) FROM sqlite_schema"));
  PT_CHECK_EQ_INT(PLUNG_OK, plung_store_create(DB, pt_master_key));
  PT_CHECK_EQ_INT(PLUNG_OK, open_with(plung_schema_current()));
  PT_CHECK_EQ_INT(5, pt_db_int(DB, "SELECT a FROM mine"));
}

static void test_not_a_database(void) {
  static const char text[] = "This is just some text, longer than the header of a database file. "
                             "This is just some text, longer than the header of a database file.";
  image_t before;

  pt_db_remove(DB);
  PT_CHECK_EQ_INT(0, pt_write_file(DB, text, sizeof(text)));
  before = take_image();
  PT_CHECK(open_with(plung_schema_current()) != PLUNG_OK);
  PT_CHECK(plung_store_create(DB, pt_master_key) != PLUNG_OK);
  check_same_image(&before);
}

/* ---- newer versions ---- */

static int load_from(sqlite3 *db, const uint8_t *key, const plung_schema_t *schema) {
  plung_policy_t *policy = NULL;
  int rc = plung_store_load(db, key, schema, &policy);

  PT_CHECK((rc == PLUNG_OK) == (policy != NULL));
  plung_policy_destroy(policy);
  return rc;
}

/* Loading on an open connection gives the same answers as opening, but never
 * upgrades anything. */
static void test_load(void) {
  static const uint8_t other_key[PLUNG_KEY_LEN] = {1U};
  sqlite3 *db = NULL;
  image_t before;

  pt_db_remove(DB);
  PT_CHECK_EQ_INT(0, pt_db_run(DB, "CREATE TABLE mine(a)"));
  PT_CHECK_EQ_INT(PLUNG_OK, plung_db_open(DB, PLUNG_DB_INSPECT, &db));
  PT_CHECK_EQ_INT(PLUNG_ERR_NOT_FOUND, load_from(db, pt_master_key, plung_schema_current()));
  plung_db_close(db);

  pt_db_remove(DB);
  PT_CHECK_EQ_INT(PLUNG_OK, plung_store_create(DB, pt_master_key));
  before = take_image();
  db = NULL;
  PT_CHECK_EQ_INT(PLUNG_OK, plung_db_open(DB, PLUNG_DB_INSPECT, &db));
  PT_CHECK_EQ_INT(PLUNG_OK, plung_db_run(db, "BEGIN"));
  PT_CHECK_EQ_INT(PLUNG_OK, load_from(db, pt_master_key, plung_schema_current()));
  PT_CHECK_EQ_INT(PLUNG_ERR_TAMPERED, load_from(db, other_key, plung_schema_current()));
  PT_CHECK_EQ_INT(PLUNG_ERR_STATE, load_from(db, pt_master_key, newer(2U)));
  plung_db_close(db);
  check_same_image(&before);
  PT_CHECK(!pt_file_exists(BACKUP));
}

static void test_newer_is_refused(void) {
  image_t before;

  setup();
  PT_CHECK_EQ_INT(PLUNG_OK, open_with(newer(2U)));
  PT_CHECK_EQ_INT(2, pt_db_int(DB, "SELECT value FROM plunged_meta WHERE name = 'schema_version'"));
  before = take_image();
  PT_CHECK_EQ_INT(PLUNG_ERR_UNSUPPORTED, open_with(plung_schema_current()));
  check_same_image(&before);
  PT_CHECK(wal_is_empty());
  PT_CHECK(!pt_file_exists(DB ".backup-v2"));
  PT_CHECK_EQ_INT(PLUNG_OK, open_with(newer(2U)));
}

/* ---- upgrade ---- */

static void test_upgrade(void) {
  setup();
#ifndef _WIN32
  PT_CHECK_EQ_INT(0, chmod(DB, 0640));
#endif
  PT_CHECK_EQ_INT(PLUNG_OK, open_with(newer(3U)));
  PT_CHECK_EQ_INT(3, pt_db_int(DB, "SELECT value FROM plunged_meta WHERE name = 'schema_version'"));
  PT_CHECK_EQ_INT(3, pt_db_int(DB, "SELECT a FROM plunged_extra"));
  PT_CHECK(pt_file_exists(BACKUP));
#ifndef _WIN32
  {
    struct stat info;
    PT_CHECK_EQ_INT(0, stat(BACKUP, &info));
    PT_CHECK_EQ_INT(0640, info.st_mode & 0777);
  }
#endif
  PT_CHECK_EQ_INT(1, pt_db_int(BACKUP, "SELECT value FROM plunged_meta WHERE name = "
                                       "'schema_version'"));
  /* Done once; the next start neither upgrades nor backs up. */
  PT_CHECK_EQ_INT(PLUNG_OK, open_with(newer(3U)));
  PT_CHECK_EQ_INT(3, pt_db_int(DB, "SELECT a FROM plunged_extra"));
  PT_CHECK(!pt_file_exists(BACKUP "-2"));
}

/* Data that has not left the WAL yet is part of the backup. */
static void test_backup_includes_wal(void) {
  sqlite3 *db = NULL;

  setup();
  PT_CHECK_EQ_INT(SQLITE_OK, sqlite3_open(DB, &db));
  PT_CHECK_EQ_INT(SQLITE_OK, sqlite3_exec(db, "INSERT INTO t(d) VALUES (77)", NULL, NULL, NULL));
  PT_CHECK(pt_file_exists(DB "-wal"));
  PT_CHECK_EQ_INT(PLUNG_OK, open_with(newer(2U)));
  PT_CHECK_EQ_INT(1, pt_db_int(BACKUP, "SELECT count(*) FROM t WHERE d = 77"));
  (void)sqlite3_close(db);
}

static void check_untouched(int policy_rows) {
  PT_CHECK_EQ_INT(1, pt_db_int(DB, "SELECT value FROM plunged_meta WHERE name = 'schema_version'"));
  PT_CHECK_EQ_INT(0, pt_db_int(DB, "SELECT count(*) FROM sqlite_schema WHERE name = "
                                   "'plunged_extra'"));
  PT_CHECK_EQ_INT(policy_rows, pt_db_int(DB, "SELECT count(*) FROM plunged_policy"));
  PT_CHECK_EQ_INT(PLUNG_OK, open_with(plung_schema_current())); /* the older version goes on */
}

static void test_interrupted_upgrade(void) {
  setup();
  for (fail_now = 2; fail_now <= 3; fail_now++) {
    PT_CHECK_EQ_INT(PLUNG_ERR_STATE, open_with(newer(3U)));
    check_untouched(1);
  }
  /* The backups of the failed attempts are kept, and so is this one. */
  fail_now = 0;
  PT_CHECK_EQ_INT(PLUNG_OK, open_with(newer(3U)));
  PT_CHECK(pt_file_exists(BACKUP) && pt_file_exists(BACKUP "-2") && pt_file_exists(BACKUP "-3"));
}

static void backup_name(char *name, size_t cap, unsigned int i) {
  if (i == 1U) {
    (void)snprintf(name, cap, "%s", BACKUP);
  } else {
    (void)snprintf(name, cap, "%s-%u", BACKUP, i);
  }
}

/* No backup, no upgrade: here every name for one is taken. */
static void test_failed_backup(void) {
  char name[64];
  unsigned int made = 0U;
  unsigned int i;

  setup();
  for (i = 1U; i <= 1000U; i++) {
    backup_name(name, sizeof(name), i);
    made += (pt_write_file(name, NULL, 0U) == 0) ? 1U : 0U;
  }
  PT_CHECK_EQ_INT(1000, made);
  PT_CHECK_EQ_INT(PLUNG_ERR_STATE, open_with(newer(2U)));
  check_untouched(1);
  for (i = 1U; i <= 1000U; i++) {
    backup_name(name, sizeof(name), i);
    pt_remove_file(name);
  }
}

/* A tampered database is not upgraded: signing it again would hide that. */
static void test_tampered_is_not_upgraded(void) {
  setup();
  PT_CHECK_EQ_INT(0, pt_db_run(DB, "DELETE FROM plunged_policy"));
  PT_CHECK_EQ_INT(PLUNG_ERR_TAMPERED, open_with(newer(2U)));
  PT_CHECK_EQ_INT(1, pt_db_int(DB, "SELECT value FROM plunged_meta WHERE name = 'schema_version'"));
  PT_CHECK(!pt_file_exists(BACKUP));
}

/* A new table that is not what the version should have: nothing is kept. */
static void test_wrong_upgrade(void) {
  plung_schema_t schema = *newer(2U);
  static const plung_schema_step_fn none[] = {step_to_3};

  setup();
  schema.steps = none;
  PT_CHECK(open_with(&schema) != PLUNG_OK);
  check_untouched(1);
}

/* ---- going back ---- */

/* The documented way: stop, put the backup in place, start the old version. */
static void test_going_back(void) {
  uint8_t *data = NULL;
  size_t len;
  plung_policy_entry_t rule = pt_rule("t.c", PLUNG_MODE_PLAINTEXT);

  setup();
  PT_CHECK_EQ_INT(PLUNG_OK, open_with(newer(2U)));
  PT_CHECK_EQ_INT(0, pt_db_run(DB, "INSERT INTO t(d) VALUES (99)"));
  PT_CHECK_EQ_INT(PLUNG_ERR_UNSUPPORTED, open_with(plung_schema_current()));
  len = pt_read_file(BACKUP, &data);
  PT_CHECK(len > 0U);
  pt_remove_file(DB);
  pt_remove_file(DB "-wal");
  pt_remove_file(DB "-shm");
  PT_CHECK_EQ_INT(0, pt_write_file(DB, data, len));
  free(data);
  PT_CHECK_EQ_INT(PLUNG_OK, open_with(plung_schema_current()));
  PT_CHECK_EQ_INT(0,
                  pt_db_int(DB, "SELECT count(*) FROM t WHERE d = 99")); /* lost, as documented */
  /* The value still decrypts. */
  PT_CHECK_EQ_INT(0, pt_db_int(DB, "SELECT count(*) FROM t WHERE c = 'secret'"));
  PT_CHECK_EQ_INT(PLUNG_OK, pt_db_protect(DB, &rule, 1U));
  PT_CHECK_EQ_INT(1, pt_db_int(DB, "SELECT count(*) FROM t WHERE c = 'secret'"));
}

int main(void) {
  PT_CHECK_EQ_INT(PLUNG_OK, pt_register_crypto());
  PT_RUN(test_create);
  PT_RUN(test_create_in_existing);
  PT_RUN(test_not_a_database);
  PT_RUN(test_load);
  PT_RUN(test_newer_is_refused);
  PT_RUN(test_upgrade);
  PT_RUN(test_backup_includes_wal);
  PT_RUN(test_interrupted_upgrade);
  PT_RUN(test_failed_backup);
  PT_RUN(test_tampered_is_not_upgraded);
  PT_RUN(test_wrong_upgrade);
  PT_RUN(test_going_back);
  pt_db_remove(DB);
  plung_crypto_fini();
  return pt_report();
}
