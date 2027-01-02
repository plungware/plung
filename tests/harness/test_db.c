/* See test_db.h. */
#include "test_db.h"

#include <plung/plung_bytes.h>
#include <plung/plung_change.h>
#include <plung/plung_crypto.h>
#include <plung/plung_db.h>
#include <plung/plung_keyring.h>
#include <plung/plung_mem.h>
#include <plung/plung_policy.h>
#include <plung/plung_serialize.h>
#include <plung/plung_statement.h>
#include <plung/plung_status.h>
#include <plung/plung_store.h>
#include <plung/plung_wire.h>

#include <sqlite3.h>

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

const uint8_t pt_master_key[PLUNG_KEY_LEN] = {
    0x91, 0x02, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01,
    0x12, 0x23, 0x34, 0x45, 0x56, 0x67, 0x78, 0x89, 0x9a, 0xab, 0xbc, 0xcd, 0xde, 0xef, 0xf0, 0x0f};

/* ---- files ---- */

void pt_db_remove(const char *path) {
  static const char *const suffixes[] = {
      "", "-wal", "-shm", "-journal", ".backup-v1", ".backup-v1-2", ".backup-v1-3", ".backup-v2"};
  char name[512];
  size_t i;

  for (i = 0U; i < sizeof(suffixes) / sizeof(suffixes[0]); i++) {
    (void)snprintf(name, sizeof(name), "%s%s", path, suffixes[i]);
    (void)remove(name);
  }
}

size_t pt_read_file(const char *path, uint8_t **data) {
  FILE *file = fopen(path, "rb");
  size_t cap = 0U;
  size_t len = 0U;

  *data = NULL;
  if (file == NULL) {
    return 0U;
  }
  for (;;) {
    size_t got;

    if (len == cap) {
      uint8_t *bigger = (uint8_t *)realloc(*data, cap + 65536U);
      if (bigger == NULL) {
        break;
      }
      *data = bigger;
      cap += 65536U;
    }
    got = fread(*data + len, 1U, cap - len, file);
    len += got;
    if (len < cap) {
      break;
    }
  }
  (void)fclose(file);
  return len;
}

int pt_write_file(const char *path, const void *data, size_t len) {
  FILE *file = fopen(path, "wb");
  int written;

  if (file == NULL) {
    return -1;
  }
  written = len == 0U || fwrite(data, 1U, len, file) == len;
  return (fclose(file) == 0 && written) ? 0 : -1;
}

int pt_file_exists(const char *path) {
  FILE *file = fopen(path, "rb");

  if (file == NULL) {
    return 0;
  }
  (void)fclose(file);
  return 1;
}

int pt_db_contains(const char *path, const char *text) {
  size_t text_len = strlen(text);
  int found = 0;
  int pass;

  for (pass = 0; pass < 2; pass++) {
    char name[512];
    uint8_t *data = NULL;
    size_t len;
    size_t i;

    (void)snprintf(name, sizeof(name), "%s%s", path, (pass == 0) ? "" : "-wal");
    len = pt_read_file(name, &data);
    if (pass == 0 && len == 0U) {
      (void)fprintf(stderr, "pt_db_contains: cannot look for \"%s\" in %s\n", text, path);
      free(data);
      return -1;
    }
    for (i = 0U; !found && data != NULL && i + text_len <= len; i++) {
      found = memcmp(data + i, text, text_len) == 0;
    }
    free(data);
  }
  return found;
}

/* ---- raw SQL ---- */

int pt_db_run(const char *path, const char *sql) {
  sqlite3 *db = NULL;
  char *message = NULL;
  int rc = sqlite3_open(path, &db);

  if (rc == SQLITE_OK) {
    (void)sqlite3_busy_timeout(db, 10000);
    rc = sqlite3_exec(db, sql, NULL, NULL, &message);
  }
  if (rc != SQLITE_OK) {
    (void)fprintf(stderr, "pt_db_run: %s: %s: %s\n", path, sql,
                  (message != NULL) ? message : "cannot open");
  }
  sqlite3_free(message);
  (void)sqlite3_close(db);
  return (rc == SQLITE_OK) ? 0 : -1;
}

long long pt_db_int(const char *path, const char *sql) {
  sqlite3_stmt *stmt = NULL;
  sqlite3 *db = NULL;
  long long value = -1;
  int prepared = 0;

  if (sqlite3_open(path, &db) == SQLITE_OK) {
    (void)sqlite3_busy_timeout(db, 10000);
    prepared = sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) == SQLITE_OK;
    if (prepared && sqlite3_step(stmt) == SQLITE_ROW) {
      value = (long long)sqlite3_column_int64(stmt, 0);
    }
  }
  if (!prepared) {
    (void)fprintf(stderr, "pt_db_int: %s: %s: cannot be prepared\n", path, sql);
  }
  (void)sqlite3_finalize(stmt);
  (void)sqlite3_close(db);
  return value;
}

/* ---- policy ---- */

plung_policy_entry_t pt_rule(const char *column, plung_policy_mode_t mode) {
  plung_policy_entry_t entry;
  const char *dot = strchr(column, '.');

  memset(&entry, 0, sizeof(entry));
  if (dot != NULL) {
    (void)snprintf(entry.table, sizeof(entry.table), "%.*s", (int)(dot - column), column);
    (void)snprintf(entry.column, sizeof(entry.column), "%s", dot + 1);
  }
  entry.mode = (uint8_t)mode;
  return entry;
}

int pt_db_protect(const char *path, const plung_policy_entry_t *rules, size_t count) {
  return pt_db_protect_with(path, pt_master_key, rules, count);
}

int pt_db_protect_with(const char *path, const uint8_t master_key[PLUNG_KEY_LEN],
                       const plung_policy_entry_t *rules, size_t count) {
  plung_policy_change_t change = {rules, count, NULL};
  plung_policy_t *current = NULL;
  plung_policy_t *next = NULL;
  plung_dbconn_t *conn = NULL;
  plung_crypto_key_t key;
  int rc = plung_store_open(path, master_key, plung_schema_current(), &current);

  if (rc == PLUNG_OK) {
    rc = plung_dbconn_open(path, PLUNG_DB_WRITER, &conn);
  }
  if (rc == PLUNG_OK) {
    rc = plung_policy_auth_key(master_key, &key);
  }
  if (rc == PLUNG_OK) {
    rc = plung_db_run(plung_dbconn_db(conn), "BEGIN IMMEDIATE");
  }
  if (rc == PLUNG_OK) {
    rc = plung_policy_change_apply(conn, &key, current, &change, &next);
    (void)plung_db_run(plung_dbconn_db(conn), (rc == PLUNG_OK) ? "COMMIT" : "ROLLBACK");
  }
  plung_memzero(&key, sizeof(key));
  plung_dbconn_close(conn);
  plung_policy_destroy(current);
  plung_policy_destroy(next);
  return rc;
}

/* ---- payloads ---- */

plung_value_t pt_int(int64_t value) {
  plung_value_t v;
  memset(&v, 0, sizeof(v));
  v.tag = PLUNG_TAG_INT64;
  v.as.i64 = value;
  return v;
}

plung_value_t pt_text(const char *text) {
  plung_value_t v;
  memset(&v, 0, sizeof(v));
  v.tag = PLUNG_TAG_STRING;
  v.as.blob.ptr = (const uint8_t *)text;
  v.as.blob.len = (uint32_t)strlen(text);
  return v;
}

plung_value_t pt_null(void) {
  plung_value_t v;
  memset(&v, 0, sizeof(v));
  return v;
}

void pt_add_u32(pt_message_t *message, uint32_t value) {
  if (message->len + 4U <= sizeof(message->bytes)) {
    plung_wire_put_u32(message->bytes + message->len, value);
    message->len += 4U;
  }
}

void pt_add_value(pt_message_t *message, plung_value_t value) {
  plung_buf_t rest =
      plung_buf(message->bytes + message->len, sizeof(message->bytes) - message->len);

  if (plung_serialize_value(&value, &rest) != PLUNG_OK) {
    (void)fputs("pt_add_value: does not fit\n", stderr);
    abort();
  }
  message->len += rest.len;
}

void pt_make_prepare(pt_message_t *message, const char *sql, const char *map) {
  /* An entry of the map has five bytes besides its name. */
  int fits = 6U + strlen(sql) + 6U * (strlen(map) + 1U) <= sizeof(message->bytes);
  size_t sql_len = strlen(sql);
  size_t count_at;
  uint16_t count = 0U;

  if (!fits) {
    (void)fputs("pt_make_prepare: does not fit\n", stderr);
    abort();
  }
  message->len = 0U;
  pt_add_u32(message, (uint32_t)sql_len);
  memcpy(message->bytes + message->len, sql, sql_len);
  message->len += sql_len;
  count_at = message->len;
  message->len += 2U;
  while (*map != '\0') {
    size_t len = strcspn(map, ",");
    plung_value_t name = pt_null();

    if (len != 1U || map[0] != '-') {
      name.tag = PLUNG_TAG_STRING;
      name.as.blob.ptr = (const uint8_t *)map;
      name.as.blob.len = (uint32_t)len;
    }
    pt_add_value(message, name);
    count++;
    map += len;
    map += (*map == ',') ? 1 : 0;
  }
  plung_wire_put_u16(message->bytes + count_at, count);
}
