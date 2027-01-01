/*
 * The signed policy in the database: what is stored is what is loaded, and
 * every change to it from outside is noticed.
 */
#include <plung/plung_crypto.h>
#include <plung/plung_db.h>
#include <plung/plung_mem.h>
#include <plung/plung_policy.h>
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

#define DB "test_policy.db"

static int open_with(const uint8_t *key, plung_policy_t **policy) {
  plung_policy_t *loaded = NULL;
  int rc = plung_store_open(DB, key, plung_schema_current(), &loaded);

  PT_CHECK((rc == PLUNG_OK) == (loaded != NULL));
  if (policy != NULL) {
    *policy = loaded;
  } else {
    plung_policy_destroy(loaded);
  }
  return rc;
}

static void setup(void) {
  plung_policy_entry_t rules[3];

  pt_db_remove(DB);
  PT_CHECK_EQ_INT(PLUNG_OK, plung_store_create(DB, pt_master_key));
  PT_CHECK_EQ_INT(0, pt_db_run(DB, "CREATE TABLE a(x, y); CREATE TABLE b(x)"));
  rules[0] = pt_rule("b.x", PLUNG_MODE_RANDOM);
  rules[1] = pt_rule("a.y", PLUNG_MODE_DETERMINISTIC);
  rules[2] = pt_rule("a.x", PLUNG_MODE_PLAINTEXT);
  PT_CHECK_EQ_INT(PLUNG_OK, pt_db_protect(DB, rules, 3U));
}

static void test_round_trip(void) {
  plung_policy_t *policy = NULL;

  setup();
  PT_CHECK_EQ_INT(PLUNG_OK, open_with(pt_master_key, &policy));
  if (policy == NULL) {
    return;
  }
  PT_CHECK_EQ_INT(2, policy->version);
  PT_CHECK_EQ_INT(3, policy->count);
  /* The key that opens all others must not reach the swap file. A sanitizer
   * runtime reports mlock as successful without locking (see
   * cmake/PlungCompilerFlags.cmake), so there the two sources disagree. */
#ifndef PLUNG_SANITIZED
  PT_CHECK_EQ_INT(plung_secret_all_locked(), pt_is_kept_in_memory(&policy->keyring->kek));
#endif
  PT_CHECK_STR_EQ("a", policy->entries[0].table);
  PT_CHECK_STR_EQ("x", policy->entries[0].column);
  PT_CHECK(!plung_policy_encrypts(&policy->entries[0]));
  PT_CHECK_EQ_INT(PLUNG_ALGO_AES_256_SIV, policy->entries[1].algo);
  PT_CHECK_EQ_INT(2, policy->keyring->dek_count);
  PT_CHECK_EQ_INT(0, plung_policy_find_table(policy, "a"));
  PT_CHECK_EQ_INT(2, plung_policy_find_table(policy, "b"));
  PT_CHECK_EQ_INT(3, plung_policy_find_table(policy, "c"));
  PT_CHECK_EQ_INT(3, plung_policy_find_table(policy, ""));
  PT_CHECK(plung_policy_find(policy, "b", "x") == &policy->entries[2]);
  PT_CHECK(plung_policy_find(policy, "b", "y") == NULL);
  plung_policy_destroy(policy);
}

/* ---- tampering ---- */

static void check_tampered(int expected, const char *sql) {
  int rc;

  setup();
  PT_CHECK_EQ_INT(0, pt_db_run(DB, sql));
  rc = open_with(pt_master_key, NULL);
  if (rc != expected) {
    (void)fprintf(stderr, "after: %s\n", sql);
  }
  PT_CHECK_EQ_INT(expected, rc);
}

static void test_changed_rows(void) {
  static const char *const cases[] = {
      /* changed */
      "UPDATE plunged_policy SET mode = 0, algo = 0, key_id = 0 WHERE table_name = 'b'",
      "UPDATE plunged_policy SET table_name = 'c' WHERE table_name = 'b'",
      "UPDATE plunged_policy SET column_name = 'z' WHERE column_name = 'y'",
      "UPDATE plunged_policy SET key_id = 1 WHERE column_name = 'y'",
      "UPDATE plunged_policy SET key_id = -1 WHERE column_name = 'y'",
      "UPDATE plunged_policy SET signature = zeroblob(32)",
      "UPDATE plunged_policy SET signature = x''",
      /* signatures of two rows exchanged */
      ("UPDATE plunged_policy SET signature = (SELECT signature FROM plunged_policy AS o WHERE "
       "o.table_name <> plunged_policy.table_name LIMIT 1)"),
      /* missing */
      "DELETE FROM plunged_policy WHERE table_name = 'b'", "DELETE FROM plunged_policy",
      "DELETE FROM plunged_keyring", "DELETE FROM plunged_meta WHERE name = 'policy_seal'",
      "DELETE FROM plunged_meta WHERE name = 'policy_version'", "DELETE FROM plunged_meta",
      "DROP TABLE plunged_policy", "DROP TABLE plunged_meta", "DROP TABLE plunged_audit",
      /* versions */
      "UPDATE plunged_meta SET value = value + 1 WHERE name = 'policy_version'",
      "UPDATE plunged_meta SET value = 'x' WHERE name = 'policy_version'",
      "UPDATE plunged_meta SET value = -1 WHERE name = 'schema_version'",
      "UPDATE plunged_meta SET value = 0 WHERE name = 'schema_version'",
      /* keyring */
      "UPDATE plunged_keyring SET data = zeroblob(length(data))",
      "UPDATE plunged_keyring SET data = substr(data, 1, length(data) - 1)",
      /* objects that do not belong there */
      "CREATE TABLE plunged_extra(a)", "CREATE VIEW plunged_extra AS SELECT 1",
      "CREATE TRIGGER t AFTER INSERT ON plunged_audit BEGIN DELETE FROM plunged_audit; END",
      "CREATE INDEX i ON plunged_audit(ts)",
      "DROP TABLE plunged_audit; CREATE TABLE plunged_audit(seq)",
      /* protected columns that are gone */
      "DROP TABLE b", "ALTER TABLE b RENAME TO c", "ALTER TABLE a RENAME COLUMN y TO z",
      "DROP TABLE b; CREATE VIEW b AS SELECT 1 AS x",
      "DROP TABLE b; CREATE TABLE b(x INTEGER PRIMARY KEY)"};
  size_t i;

  for (i = 0U; i < sizeof(cases) / sizeof(cases[0]); i++) {
    check_tampered(PLUNG_ERR_TAMPERED, cases[i]);
  }
}

/* What a newer version may have written stops this one; it is never ignored. */
static void test_unknown_entries(void) {
  static const char *const cases[] = {
      ("INSERT INTO plunged_policy SELECT 2, 'role', 'reader', 0, 0, 0, signature FROM "
       "plunged_policy LIMIT 1"),
      "UPDATE plunged_policy SET kind = 9 WHERE table_name = 'b'",
      "UPDATE plunged_policy SET mode = 3 WHERE table_name = 'b'",
      "UPDATE plunged_policy SET algo = 4 WHERE table_name = 'b'",
      "UPDATE plunged_policy SET algo = 300 WHERE table_name = 'b'",
      "INSERT INTO plunged_keyring VALUES (2, x'00')",
      "UPDATE plunged_keyring SET kind = 2",
      ("UPDATE plunged_keyring SET data = CAST(substr(data, 1, 4) || x'02' || substr(data, 6) AS "
       "BLOB)"),
      "INSERT INTO plunged_meta VALUES ('future', 1)",
      "UPDATE plunged_meta SET value = 2 WHERE name = 'schema_version'"};
  size_t i;

  for (i = 0U; i < sizeof(cases) / sizeof(cases[0]); i++) {
    check_tampered(PLUNG_ERR_UNSUPPORTED, cases[i]);
  }
}

/* An older policy with its own valid signatures is still not the current one:
 * single rows, and everything except the version. */
static void test_older_rows(void) {
  plung_policy_entry_t rule = pt_rule("a.y", PLUNG_MODE_PLAINTEXT);

  setup();
  PT_CHECK_EQ_INT(0, pt_db_run(DB, "CREATE TABLE old_policy AS SELECT * FROM plunged_policy;"
                                   "CREATE TABLE old_ring AS SELECT * FROM plunged_keyring;"
                                   "CREATE TABLE old_meta AS SELECT * FROM plunged_meta;"));
  PT_CHECK_EQ_INT(PLUNG_OK, pt_db_protect(DB, &rule, 1U));
  rule = pt_rule("b.x", PLUNG_MODE_RANDOM);
  PT_CHECK_EQ_INT(PLUNG_OK, pt_db_protect(DB, &rule, 1U));
  PT_CHECK_EQ_INT(PLUNG_OK, open_with(pt_master_key, NULL));
  PT_CHECK_EQ_INT(0, pt_db_run(DB, "REPLACE INTO plunged_policy SELECT * FROM old_policy WHERE "
                                   "column_name = 'y'"));
  PT_CHECK_EQ_INT(PLUNG_ERR_TAMPERED, open_with(pt_master_key, NULL));
  PT_CHECK_EQ_INT(0, pt_db_run(DB, "REPLACE INTO plunged_policy SELECT * FROM old_policy;"
                                   "REPLACE INTO plunged_keyring SELECT * FROM old_ring;"));
  PT_CHECK_EQ_INT(PLUNG_ERR_TAMPERED, open_with(pt_master_key, NULL));
  PT_CHECK_EQ_INT(0, pt_db_run(DB, "REPLACE INTO plunged_meta SELECT * FROM old_meta WHERE name = "
                                   "'policy_seal'"));
  PT_CHECK_EQ_INT(PLUNG_ERR_TAMPERED, open_with(pt_master_key, NULL));
  /* A known limit: the complete old state is valid again. */
  PT_CHECK_EQ_INT(0, pt_db_run(DB, "REPLACE INTO plunged_meta SELECT * FROM old_meta"));
  PT_CHECK_EQ_INT(PLUNG_OK, open_with(pt_master_key, NULL));
}

static void test_wrong_key(void) {
  uint8_t key[PLUNG_KEY_LEN];

  setup();
  memcpy(key, pt_master_key, sizeof(key));
  key[31] ^= 1U;
  PT_CHECK_EQ_INT(PLUNG_ERR_TAMPERED, open_with(key, NULL));
  PT_CHECK_EQ_INT(PLUNG_OK, open_with(pt_master_key, NULL));
}

/* Flip one bit in every byte of the policy, keyring and meta rows. */
static void test_every_byte(void) {
  static const struct {
    const char *table;
    const char *column;
    const char *key;
  } cells[] = {{"plunged_policy", "signature", "table_name = 'b'"},
               {"plunged_policy", "table_name", "table_name = 'b'"},
               {"plunged_keyring", "data", "kind = 1"},
               {"plunged_meta", "value", "name = 'policy_seal'"}};
  size_t c;

  for (c = 0U; c < sizeof(cells) / sizeof(cells[0]); c++) {
    char sql[1024];
    long long len;
    long long i;

    setup();
    (void)snprintf(sql, sizeof(sql), "SELECT length(CAST(%s AS BLOB)) FROM %s WHERE %s",
                   cells[c].column, cells[c].table, cells[c].key);
    len = pt_db_int(DB, sql);
    PT_CHECK(len > 0);
    (void)snprintf(sql, sizeof(sql), "CREATE TABLE good AS SELECT * FROM %s", cells[c].table);
    PT_CHECK_EQ_INT(0, pt_db_run(DB, sql));
    for (i = 0; i < len; i++) {
      int rc;

      /* 'b' + 1 is still a name; a changed blob byte is any other byte. */
      (void)snprintf(sql, sizeof(sql),
                     "UPDATE %s SET %s = CAST(CAST(substr(CAST(%s AS BLOB), 1, %d) AS BLOB) || "
                     "(CASE substr(CAST(%s AS BLOB), %d, 1) WHEN x'63' THEN x'64' ELSE x'63' END) "
                     "|| substr(CAST(%s AS BLOB), %d) AS %s) WHERE %s",
                     cells[c].table, cells[c].column, cells[c].column, (int)i, cells[c].column,
                     (int)i + 1, cells[c].column, (int)i + 2,
                     (strcmp(cells[c].column, "table_name") == 0) ? "TEXT" : "BLOB", cells[c].key);
      PT_CHECK_EQ_INT(0, pt_db_run(DB, sql));
      rc = open_with(pt_master_key, NULL);
      PT_CHECK(rc == PLUNG_ERR_TAMPERED || (c == 2U && i == 4 && rc == PLUNG_ERR_UNSUPPORTED));
      (void)snprintf(sql, sizeof(sql), "DELETE FROM %s; INSERT INTO %s SELECT * FROM good",
                     cells[c].table, cells[c].table);
      PT_CHECK_EQ_INT(0, pt_db_run(DB, sql));
    }
    PT_CHECK_EQ_INT(PLUNG_OK, open_with(pt_master_key, NULL));
  }
}

/* ---- in memory ---- */

static void test_limits(void) {
  plung_policy_entry_t entry = pt_rule("t.c", PLUNG_MODE_PLAINTEXT);
  plung_policy_t *policy = NULL;
  plung_policy_t *copy = NULL;
  uint32_t i;

  PT_CHECK_EQ_INT(PLUNG_OK, plung_policy_create(pt_master_key, &policy));
  for (i = 0U; i < PLUNG_POLICY_MAX_ENTRIES; i++) {
    (void)snprintf(entry.column, sizeof(entry.column), "c%u", (unsigned int)(i * 7919U % 10007U));
    PT_CHECK_EQ_INT(PLUNG_OK, plung_policy_set(policy, &entry));
  }
  PT_CHECK_EQ_INT(PLUNG_POLICY_MAX_ENTRIES, policy->count);
  for (i = 1U; i < policy->count; i++) {
    PT_CHECK(strcmp(policy->entries[i - 1U].column, policy->entries[i].column) < 0);
  }
  PT_CHECK_EQ_INT(PLUNG_OK, plung_policy_set(policy, &entry)); /* replaces */
  (void)snprintf(entry.column, sizeof(entry.column), "more");
  PT_CHECK_EQ_INT(PLUNG_ERR_RANGE, plung_policy_set(policy, &entry));
  policy->version = (uint64_t)INT64_MAX;
  PT_CHECK_EQ_INT(PLUNG_ERR_RANGE, plung_policy_copy(policy, &copy));
  PT_CHECK(copy == NULL);
  plung_policy_destroy(policy);
}

int main(void) {
  PT_CHECK_EQ_INT(PLUNG_OK, pt_register_crypto());
  plung_crypto_set_det_enabled(1);
  PT_RUN(test_round_trip);
  PT_RUN(test_changed_rows);
  PT_RUN(test_unknown_entries);
  PT_RUN(test_older_rows);
  PT_RUN(test_wrong_key);
  PT_RUN(test_every_byte);
  PT_RUN(test_limits);
  pt_db_remove(DB);
  plung_crypto_fini();
  return pt_report();
}
