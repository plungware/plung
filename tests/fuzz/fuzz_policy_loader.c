/*
 * Fuzz target for the stored policy: whatever stands in plunged_policy,
 * plunged_keyring and plunged_meta, loading it ends with a sound policy or an
 * error (roadmap phase 3, release gate 6).
 *
 * Input: byte 0 chooses whether rows and seal are signed again with the right
 * key after the changes, which lets the fuzzer look behind the signatures.
 * Then changes to a good database follow, see apply(). They are rolled back
 * afterwards. Checked besides memory safety:
 *   - without new signatures, only the unchanged tables are accepted;
 *   - an accepted policy is consistent, and storing and loading it again
 *     gives the same;
 *   - a refusal is one of the two documented ones.
 *
 * The signatures are computed here from the description in policy_store.c, not
 * with its code.
 */
#include <plung/plung_bytes.h>
#include <plung/plung_crypto.h>
#include <plung/plung_db.h>
#include <plung/plung_keyring.h>
#include <plung/plung_policy.h>
#include <plung/plung_status.h>
#include <plung/plung_store.h>

#include "fuzz_target.h"
#include "test_db.h"
#include "toy_crypto.h"

#include <sqlite3.h>

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DB "fuzz_policy_loader.db"
#define CHANGES_MAX 16
#define MESSAGE_MAX ((size_t)64U * 1024U)

#define REQUIRE(cond)                                                                              \
  do {                                                                                             \
    if (!(cond)) {                                                                                 \
      abort();                                                                                     \
    }                                                                                              \
  } while (0)

static sqlite3 *db;
static plung_crypto_key_t auth_key;
static uint8_t original[MESSAGE_MAX];
static uint8_t current[MESSAGE_MAX];
static size_t original_len;

/* ---- reading the input ---- */

typedef struct input {
  const uint8_t *data;
  size_t size;
} input_t;

static uint8_t take_byte(input_t *input) {
  if (input->size == 0U) {
    return 0U;
  }
  input->size--;
  return *input->data++;
}

/* A length byte and as many bytes, or what is left. */
static plung_bytes_t take_bytes(input_t *input) {
  size_t len = take_byte(input);
  plung_bytes_t bytes;

  if (len > input->size) {
    len = input->size;
  }
  bytes = plung_bytes(input->data, len);
  input->data += len;
  input->size -= len;
  return bytes;
}

/* ---- database ---- */

static sqlite3_stmt *prepare(const char *sql) {
  sqlite3_stmt *stmt = NULL;

  REQUIRE(sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) == SQLITE_OK);
  return stmt;
}

/* Run it; constraints may refuse a row. */
static void finish(sqlite3_stmt *stmt) {
  (void)sqlite3_step(stmt);
  (void)sqlite3_finalize(stmt);
}

static void bind_text(sqlite3_stmt *stmt, int at, plung_bytes_t bytes) {
  (void)sqlite3_bind_text(stmt, at, (bytes.len > 0U) ? (const char *)bytes.ptr : "", (int)bytes.len,
                          SQLITE_STATIC);
}

static void bind_blob(sqlite3_stmt *stmt, int at, plung_bytes_t bytes) {
  (void)sqlite3_bind_blob(stmt, at, (bytes.len > 0U) ? (const void *)bytes.ptr : "", (int)bytes.len,
                          SQLITE_STATIC);
}

/* Everything that has a meaning, one value after the other. */
static size_t dump(uint8_t *out) {
  static const char *const queries[] = {
      "SELECT * FROM plunged_policy ORDER BY kind, table_name, column_name",
      "SELECT * FROM plunged_keyring ORDER BY kind",
      "SELECT * FROM plunged_meta WHERE name <> 'audit_head' ORDER BY name"};
  size_t len = 0U;
  size_t i;

  for (i = 0U; i < sizeof(queries) / sizeof(queries[0]); i++) {
    sqlite3_stmt *stmt = prepare(queries[i]);

    while (sqlite3_step(stmt) == SQLITE_ROW) {
      int column;
      for (column = 0; column < sqlite3_column_count(stmt); column++) {
        const void *bytes = sqlite3_column_blob(stmt, column);
        size_t size = (size_t)sqlite3_column_bytes(stmt, column);

        REQUIRE(len + size + 4U <= MESSAGE_MAX);
        out[len++] = (uint8_t)i;
        out[len++] = (uint8_t)sqlite3_column_type(stmt, column);
        out[len++] = (uint8_t)(size >> 8);
        out[len++] = (uint8_t)(size & 0xFFU);
        if (size > 0U) {
          memcpy(out + len, bytes, size);
          len += size;
        }
      }
    }
    (void)sqlite3_finalize(stmt);
  }
  return len;
}

/* ---- signatures ---- */

static size_t put_integer(uint8_t *out, uint64_t value, size_t len) {
  size_t i;

  for (i = 0U; i < len; i++) {
    out[i] = (uint8_t)(value >> (8U * (len - 1U - i)));
  }
  return len;
}

static size_t put_label(uint8_t *out, const char *label) {
  memcpy(out, label, strlen(label) + 1U);
  return strlen(label) + 1U;
}

static size_t put_name(uint8_t *out, sqlite3_stmt *row, int column) {
  const void *text = sqlite3_column_blob(row, column);
  size_t len = (size_t)sqlite3_column_bytes(row, column);
  size_t at = put_integer(out, len, 2U);

  if (len > 0U) {
    memcpy(out + at, text, len);
  }
  return at + len;
}

static void sign(const uint8_t *message, size_t len, uint8_t out[PLUNG_HMAC_LEN]) {
  REQUIRE(plung_crypto_hmac_sha256(auth_key.bytes, sizeof(auth_key.bytes),
                                   plung_bytes(message, len), out) == PLUNG_OK);
}

static uint64_t integer_of(const char *sql) {
  sqlite3_stmt *stmt = prepare(sql);
  uint64_t value =
      (sqlite3_step(stmt) == SQLITE_ROW) ? (uint64_t)sqlite3_column_int64(stmt, 0) : 0U;

  (void)sqlite3_finalize(stmt);
  return value;
}

static void sign_rows(uint8_t *seal, size_t *seal_len) {
  sqlite3_stmt *row = prepare("SELECT kind, mode, algo, key_id, table_name, column_name FROM "
                              "plunged_policy ORDER BY kind, table_name, column_name");

  while (sqlite3_step(row) == SQLITE_ROW) {
    uint8_t message[1024];
    uint8_t signature[PLUNG_HMAC_LEN];
    size_t len = put_label(message, "plung.policy.row.v1");
    sqlite3_stmt *update =
        prepare("UPDATE plunged_policy SET signature = ?1 WHERE kind = ?2 AND table_name = ?3 AND "
                "column_name = ?4");

    len += put_integer(message + len, (uint64_t)sqlite3_column_int64(row, 0), 1U);
    len += put_integer(message + len, (uint64_t)sqlite3_column_int64(row, 1), 1U);
    len += put_integer(message + len, (uint64_t)sqlite3_column_int64(row, 2), 1U);
    len += put_integer(message + len, (uint64_t)sqlite3_column_int64(row, 3), 8U);
    len += put_name(message + len, row, 4);
    len += put_name(message + len, row, 5);
    sign(message, len, signature);
    (void)sqlite3_bind_blob(update, 1, signature, (int)sizeof(signature), SQLITE_STATIC);
    (void)sqlite3_bind_value(update, 2, sqlite3_column_value(row, 0));
    (void)sqlite3_bind_value(update, 3, sqlite3_column_value(row, 4));
    (void)sqlite3_bind_value(update, 4, sqlite3_column_value(row, 5));
    finish(update);
    memcpy(seal + *seal_len, signature, sizeof(signature));
    *seal_len += sizeof(signature);
  }
  (void)sqlite3_finalize(row);
}

static void sign_all(void) {
  static uint8_t message[MESSAGE_MAX];
  uint8_t signature[PLUNG_HMAC_LEN];
  size_t len = put_label(message, "plung.policy.key.v1");
  sqlite3_stmt *stmt = prepare("SELECT data FROM plunged_keyring WHERE kind = 1");

  if (sqlite3_step(stmt) == SQLITE_ROW) {
    size_t size = (size_t)sqlite3_column_bytes(stmt, 0);
    REQUIRE(len + size <= sizeof(message));
    if (size > 0U) {
      memcpy(message + len, sqlite3_column_blob(stmt, 0), size);
    }
    len += size;
  }
  (void)sqlite3_finalize(stmt);
  sign(message, len, signature);

  len = put_label(message, "plung.policy.set.v1");
  len +=
      put_integer(message + len,
                  integer_of("SELECT value FROM plunged_meta WHERE name = 'schema_version'"), 4U);
  len +=
      put_integer(message + len,
                  integer_of("SELECT value FROM plunged_meta WHERE name = 'policy_version'"), 8U);
  memcpy(message + len, signature, sizeof(signature));
  len += sizeof(signature);
  len += put_integer(message + len, integer_of("SELECT count(*) FROM plunged_policy"), 4U);
  sign_rows(message, &len);
  sign(message, len, signature);
  stmt = prepare("UPDATE plunged_meta SET value = ?1 WHERE name = 'policy_seal'");
  (void)sqlite3_bind_blob(stmt, 1, signature, (int)sizeof(signature), SQLITE_STATIC);
  finish(stmt);
}

/* ---- changes ---- */

/* 0 kind mode algo key_id table column signature   add or replace a policy row
 * 1 column                                         delete policy rows
 * 2 kind data                                      replace a keyring row
 * 3 position byte                                  change a byte of the keyring
 * 4 name integer                                   set an integer in plunged_meta
 * 5 name bytes                                     set a blob there
 * 6 name                                           delete an entry there */
static void apply(input_t *input) {
  uint8_t what = take_byte(input) % 7U;
  uint8_t byte; /* stays until the statement has run */
  sqlite3_stmt *stmt;

  if (what == 0U) {
    int i;
    stmt = prepare("REPLACE INTO plunged_policy(kind, mode, algo, key_id, table_name, column_name, "
                   "signature) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)");
    for (i = 1; i <= 4; i++) {
      (void)sqlite3_bind_int(stmt, i, (int8_t)take_byte(input));
    }
    bind_text(stmt, 5, take_bytes(input));
    bind_text(stmt, 6, take_bytes(input));
    bind_blob(stmt, 7, take_bytes(input));
  } else if (what == 1U) {
    stmt = prepare("DELETE FROM plunged_policy WHERE column_name = ?1");
    bind_text(stmt, 1, take_bytes(input));
  } else if (what == 2U) {
    stmt = prepare("REPLACE INTO plunged_keyring(kind, data) VALUES (?1, ?2)");
    (void)sqlite3_bind_int(stmt, 1, (int8_t)take_byte(input));
    bind_blob(stmt, 2, take_bytes(input));
  } else if (what == 3U) {
    stmt = prepare("UPDATE plunged_keyring SET data = CAST(substr(data, 1, ?1) || ?2 || "
                   "substr(data, ?1 + 2) AS BLOB)");
    (void)sqlite3_bind_int(stmt, 1, take_byte(input));
    byte = take_byte(input);
    (void)sqlite3_bind_blob(stmt, 2, &byte, 1, SQLITE_STATIC);
  } else if (what == 6U) {
    stmt = prepare("DELETE FROM plunged_meta WHERE name = ?1");
    bind_text(stmt, 1, take_bytes(input));
  } else {
    stmt = prepare("REPLACE INTO plunged_meta(name, value) VALUES (?1, ?2)");
    bind_text(stmt, 1, take_bytes(input));
    if (what == 4U) {
      (void)sqlite3_bind_int(stmt, 2, (int8_t)take_byte(input));
    } else {
      bind_blob(stmt, 2, take_bytes(input));
    }
  }
  finish(stmt);
}

/* ---- checks ---- */

static void check_policy(const plung_policy_t *policy) {
  uint32_t i;

  REQUIRE(policy->count <= PLUNG_POLICY_MAX_ENTRIES);
  for (i = 0U; i < policy->count; i++) {
    const plung_policy_entry_t *entry = &policy->entries[i];
    int encrypts = plung_policy_encrypts(entry);

    REQUIRE(entry->table[0] != '\0' && entry->column[0] != '\0');
    REQUIRE(strncmp(entry->table, "plunged_", 8U) != 0);
    REQUIRE(entry->mode <= (uint8_t)PLUNG_MODE_DETERMINISTIC);
    REQUIRE(encrypts == (entry->algo != 0U) && encrypts == (entry->key_id != 0U));
    REQUIRE((entry->mode == (uint8_t)PLUNG_MODE_DETERMINISTIC) ==
            (entry->algo == PLUNG_ALGO_AES_256_SIV));
    REQUIRE(plung_policy_find(policy, entry->table, entry->column) == entry);
    if (i > 0U) {
      int order = strcmp(policy->entries[i - 1U].table, entry->table);
      REQUIRE(order < 0 ||
              (order == 0 && strcmp(policy->entries[i - 1U].column, entry->column) < 0));
    }
  }
}

static void check_again(const plung_policy_t *policy) {
  plung_policy_t *again = NULL;

  REQUIRE(plung_policy_store(db, &auth_key, policy) == PLUNG_OK);
  REQUIRE(plung_policy_load(db, pt_master_key, &again) == PLUNG_OK);
  REQUIRE(again->version == policy->version && again->count == policy->count);
  REQUIRE(policy->count == 0U ||
          memcmp(again->entries, policy->entries, policy->count * sizeof(policy->entries[0])) == 0);
  plung_policy_destroy(again);
}

/* ---- main ---- */

static void clean_up(void) {
  plung_db_close(db);
  plung_crypto_fini();
  pt_db_remove(DB);
}

static void set_up(void) {
  plung_policy_entry_t rules[3];

  if (db != NULL) {
    return;
  }
  rules[0] = pt_rule("t.a", PLUNG_MODE_RANDOM);
  rules[1] = pt_rule("t.b", PLUNG_MODE_DETERMINISTIC);
  rules[2] = pt_rule("t.c", PLUNG_MODE_PLAINTEXT);
  pt_db_remove(DB);
  REQUIRE(pt_register_toy_crypto() == PLUNG_OK);
  plung_crypto_set_det_enabled(1);
  REQUIRE(plung_store_create(DB, pt_master_key) == PLUNG_OK);
  REQUIRE(pt_db_run(DB, "CREATE TABLE t(a, b, c)") == 0);
  REQUIRE(pt_db_protect(DB, rules, 3U) == PLUNG_OK);
  REQUIRE(plung_policy_auth_key(pt_master_key, &auth_key) == PLUNG_OK);
  REQUIRE(plung_db_open(DB, PLUNG_DB_WRITER, &db) == PLUNG_OK);
  original_len = dump(original);
  /* Signing the unchanged tables must give what is there already. */
  sign_all();
  REQUIRE(dump(current) == original_len && memcmp(current, original, original_len) == 0);
  (void)atexit(clean_up);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  input_t input = {data, size};
  plung_policy_t *policy = NULL;
  int resign;
  int unchanged;
  int count;
  int rc;

  set_up();
  resign = (take_byte(&input) & 1U) != 0U;
  REQUIRE(plung_db_run(db, "BEGIN IMMEDIATE") == PLUNG_OK);
  for (count = 0; count < CHANGES_MAX && input.size > 0U; count++) {
    apply(&input);
  }
  if (resign) {
    sign_all();
  }
  unchanged = dump(current) == original_len && memcmp(current, original, original_len) == 0;
  rc = plung_policy_load(db, pt_master_key, &policy);
  REQUIRE((rc == PLUNG_OK) == (policy != NULL));
  if (rc == PLUNG_OK) {
    REQUIRE(unchanged || resign);
    check_policy(policy);
    check_again(policy);
  } else {
    REQUIRE(rc == PLUNG_ERR_TAMPERED || rc == PLUNG_ERR_UNSUPPORTED);
  }
  plung_policy_destroy(policy);
  REQUIRE(plung_db_run(db, "ROLLBACK") == PLUNG_OK);
  return 0;
}
