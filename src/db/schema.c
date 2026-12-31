/* plung's own tables, see include/plung/plung_db.h. */
#include <plung/plung_bytes.h>
#include <plung/plung_db.h>
#include <plung/plung_status.h>

#include <sqlite3.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* The tables are STRICT, so a value of the wrong type cannot even be stored
 * through SQLite. docs/v1/security.md §6 says what they are for. */
static const plung_schema_table_t tables_v1[] = {
    {"plunged_meta", "CREATE TABLE plunged_meta("
                     "name TEXT PRIMARY KEY NOT NULL, "
                     "value ANY NOT NULL"
                     ") STRICT, WITHOUT ROWID"},
    {"plunged_policy", "CREATE TABLE plunged_policy("
                       "kind INTEGER NOT NULL, "
                       "table_name TEXT NOT NULL, "
                       "column_name TEXT NOT NULL, "
                       "mode INTEGER NOT NULL, "
                       "algo INTEGER NOT NULL, "
                       "key_id INTEGER NOT NULL, "
                       "signature BLOB NOT NULL, "
                       "PRIMARY KEY(kind, table_name, column_name)"
                       ") STRICT, WITHOUT ROWID"},
    {"plunged_keyring", "CREATE TABLE plunged_keyring("
                        "kind INTEGER PRIMARY KEY NOT NULL, "
                        "data BLOB NOT NULL"
                        ") STRICT"},
    {"plunged_audit", "CREATE TABLE plunged_audit("
                      "seq INTEGER PRIMARY KEY NOT NULL, "
                      "prev_hash BLOB NOT NULL, "
                      "hash BLOB NOT NULL, "
                      "event_type INTEGER NOT NULL, "
                      "ts INTEGER NOT NULL, "
                      "metadata BLOB NOT NULL"
                      ") STRICT"},
};

const plung_schema_t *plung_schema_current(void) {
  static const plung_schema_t current = {PLUNG_SCHEMA_VERSION, tables_v1,
                                         sizeof(tables_v1) / sizeof(tables_v1[0]), NULL};
  return &current;
}

/* Every object in plung's namespace or attached to one of its tables. The
 * underscore is a wildcard for LIKE, hence the escape. */
#define OWN_OBJECTS                                                                                \
  " FROM sqlite_schema WHERE name LIKE 'plunged\\_%' ESCAPE '\\' "                                 \
  "OR tbl_name LIKE 'plunged\\_%' ESCAPE '\\'"

static int count_objects(sqlite3 *db, sqlite3_int64 *count) {
  sqlite3_stmt *stmt = NULL;
  int rc = sqlite3_prepare_v2(db, "SELECT count(*)" OWN_OBJECTS, -1, &stmt, NULL);

  if (rc == SQLITE_OK) {
    rc = sqlite3_step(stmt);
    *count = (rc == SQLITE_ROW) ? sqlite3_column_int64(stmt, 0) : 0;
  }
  (void)sqlite3_finalize(stmt);
  return plung_db_status(rc);
}

int plung_schema_create(struct sqlite3 *db, const plung_schema_t *schema) {
  sqlite3_int64 count = 0;
  int rc = count_objects(db, &count);
  size_t i;

  if (rc != PLUNG_OK) {
    return rc;
  }
  if (count != 0) {
    return PLUNG_ERR_STATE;
  }
  for (i = 0U; rc == PLUNG_OK && i < schema->table_count; i++) {
    rc = plung_db_run(db, schema->tables[i].sql);
  }
  if (rc == PLUNG_OK) {
    rc = plung_meta_set_int(db, PLUNG_META_SCHEMA_VERSION, schema->version);
  }
  return rc;
}

int plung_schema_version(struct sqlite3 *db, uint32_t *version) {
  sqlite3_int64 count = 0;
  uint64_t stored = 0U;
  int rc = count_objects(db, &count);

  *version = 0U;
  if (rc != PLUNG_OK) {
    return rc;
  }
  if (count == 0) {
    return PLUNG_ERR_NOT_FOUND;
  }
  rc = plung_meta_get_int(db, PLUNG_META_SCHEMA_VERSION, &stored);
  if (rc != PLUNG_OK || stored == 0U || stored > UINT32_MAX) {
    return (rc == PLUNG_ERR_BUSY || rc == PLUNG_ERR_IO || rc == PLUNG_ERR_NOMEM)
               ? rc
               : PLUNG_ERR_TAMPERED;
  }
  *version = (uint32_t)stored;
  return PLUNG_OK;
}

static int is_expected(const plung_schema_t *schema, sqlite3_stmt *row) {
  const char *type = (const char *)sqlite3_column_text(row, 0);
  const char *name = (const char *)sqlite3_column_text(row, 1);
  const char *sql = (const char *)sqlite3_column_text(row, 2);
  size_t i;

  if (type == NULL || name == NULL || sql == NULL || strcmp(type, "table") != 0) {
    return 0;
  }
  for (i = 0U; i < schema->table_count; i++) {
    if (strcmp(schema->tables[i].name, name) == 0) {
      return strcmp(schema->tables[i].sql, sql) == 0;
    }
  }
  return 0;
}

int plung_schema_check(struct sqlite3 *db, const plung_schema_t *schema) {
  sqlite3_stmt *stmt = NULL;
  size_t found = 0U;
  int same = 1;
  int rc = sqlite3_prepare_v2(db, "SELECT type, name, sql" OWN_OBJECTS, -1, &stmt, NULL);

  while (rc == SQLITE_OK || rc == SQLITE_ROW) {
    rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
      same = same && is_expected(schema, stmt);
      found++;
    }
  }
  (void)sqlite3_finalize(stmt);
  if (rc != SQLITE_DONE) {
    return plung_db_status(rc);
  }
  /* Names are unique in a database, so the right number is the right set. */
  return (same && found == schema->table_count) ? PLUNG_OK : PLUNG_ERR_TAMPERED;
}

/* ------------------------------------------------------------------ */
/* plunged_meta                                                        */
/* ------------------------------------------------------------------ */

/* Step to the entry. PLUNG_ERR_TAMPERED if it does not exist. */
static int find_entry(sqlite3 *db, const char *name, sqlite3_stmt **stmt) {
  int rc = sqlite3_prepare_v2(db, "SELECT value FROM plunged_meta WHERE name = ?1", -1, stmt, NULL);

  if (rc == SQLITE_OK) {
    rc = sqlite3_bind_text(*stmt, 1, name, -1, SQLITE_STATIC);
  }
  if (rc == SQLITE_OK) {
    rc = sqlite3_step(*stmt);
  }
  return (rc == SQLITE_DONE) ? PLUNG_ERR_TAMPERED : plung_db_status(rc);
}

int plung_meta_get_int(struct sqlite3 *db, const char *name, uint64_t *value) {
  sqlite3_stmt *stmt = NULL;
  int rc = find_entry(db, name, &stmt);

  *value = 0U;
  if (rc == PLUNG_OK) {
    if (sqlite3_column_type(stmt, 0) == SQLITE_INTEGER && sqlite3_column_int64(stmt, 0) >= 0) {
      *value = (uint64_t)sqlite3_column_int64(stmt, 0);
    } else {
      rc = PLUNG_ERR_TAMPERED;
    }
  }
  (void)sqlite3_finalize(stmt);
  return rc;
}

int plung_meta_get_blob(struct sqlite3 *db, const char *name, plung_buf_t *out) {
  sqlite3_stmt *stmt = NULL;
  int rc = find_entry(db, name, &stmt);

  out->len = 0U;
  if (rc == PLUNG_OK) {
    const void *blob =
        (sqlite3_column_type(stmt, 0) == SQLITE_BLOB) ? sqlite3_column_blob(stmt, 0) : NULL;
    if (blob != NULL && (size_t)sqlite3_column_bytes(stmt, 0) == out->cap) {
      memcpy(out->ptr, blob, out->cap);
      out->len = out->cap;
    } else {
      rc = PLUNG_ERR_TAMPERED;
    }
  }
  (void)sqlite3_finalize(stmt);
  return rc;
}

static int prepare_entry(sqlite3 *db, const char *name, sqlite3_stmt **stmt) {
  int rc = sqlite3_prepare_v2(db, "INSERT OR REPLACE INTO plunged_meta(name, value) VALUES(?1, ?2)",
                              -1, stmt, NULL);
  return (rc == SQLITE_OK) ? sqlite3_bind_text(*stmt, 1, name, -1, SQLITE_STATIC) : rc;
}

int plung_meta_set_int(struct sqlite3 *db, const char *name, uint64_t value) {
  sqlite3_stmt *stmt = NULL;
  int rc;

  if (value > (uint64_t)INT64_MAX) {
    return PLUNG_ERR_RANGE;
  }
  rc = prepare_entry(db, name, &stmt);
  if (rc == SQLITE_OK) {
    rc = sqlite3_bind_int64(stmt, 2, (sqlite3_int64)value);
  }
  if (rc == SQLITE_OK) {
    rc = sqlite3_step(stmt);
  }
  (void)sqlite3_finalize(stmt);
  return plung_db_status(rc);
}

int plung_meta_set_blob(struct sqlite3 *db, const char *name, plung_bytes_t value) {
  sqlite3_stmt *stmt = NULL;
  int rc = prepare_entry(db, name, &stmt);

  if (rc == SQLITE_OK) {
    rc = sqlite3_bind_blob64(stmt, 2, value.ptr, value.len, SQLITE_STATIC);
  }
  if (rc == SQLITE_OK) {
    rc = sqlite3_step(stmt);
  }
  (void)sqlite3_finalize(stmt);
  return plung_db_status(rc);
}

int plung_meta_check_names(struct sqlite3 *db) {
  sqlite3_stmt *stmt = NULL;
  int rc = sqlite3_prepare_v2(db,
                              "SELECT 1 FROM plunged_meta WHERE name NOT IN "
                              "('" PLUNG_META_SCHEMA_VERSION "', '" PLUNG_META_POLICY_VERSION
                              "', '" PLUNG_META_POLICY_SEAL "', '" PLUNG_META_AUDIT_HEAD "')",
                              -1, &stmt, NULL);

  if (rc == SQLITE_OK) {
    rc = sqlite3_step(stmt);
  }
  (void)sqlite3_finalize(stmt);
  return (rc == SQLITE_ROW) ? PLUNG_ERR_UNSUPPORTED : plung_db_status(rc);
}
