/* Database life cycle, see include/plung/plung_store.h. */
#include <plung/plung_alloc.h>
#include <plung/plung_bytes.h>
#include <plung/plung_crypto.h>
#include <plung/plung_db.h>
#include <plung/plung_keyring.h>
#include <plung/plung_mem.h>
#include <plung/plung_policy.h>
#include <plung/plung_status.h>
#include <plung/plung_store.h>

#include <sqlite3.h>

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Room for ".backup-v<version>-<number>". */
#define BACKUP_SUFFIX_MAX 40U
/* Backups kept per version before the upgrade gives up. */
#define BACKUP_TRIES 1000U

/* ------------------------------------------------------------------ */
/* Protected columns                                                   */
/* ------------------------------------------------------------------ */

/* First row of a query with up to two text parameters. SQLITE_ROW, _DONE or an
 * error; finalize *stmt in any case. */
static int query(sqlite3 *db, const char *sql, const plung_policy_entry_t *entry,
                 sqlite3_stmt **stmt) {
  int rc = sqlite3_prepare_v2(db, sql, -1, stmt, NULL);

  if (rc == SQLITE_OK) {
    rc = sqlite3_bind_text(*stmt, 1, entry->table, -1, SQLITE_STATIC);
  }
  if (rc == SQLITE_OK && sqlite3_bind_parameter_count(*stmt) > 1) {
    rc = sqlite3_bind_text(*stmt, 2, entry->column, -1, SQLITE_STATIC);
  }
  return (rc == SQLITE_OK) ? sqlite3_step(*stmt) : rc;
}

typedef struct table_info {
  int without_rowid;
  int strict;
} table_info_t;

static int find_table(sqlite3 *db, const plung_policy_entry_t *entry, table_info_t *info) {
  sqlite3_stmt *stmt = NULL;
  int step = query(db,
                   "SELECT wr, strict FROM pragma_table_list(?1) "
                   "WHERE schema = 'main' AND type = 'table'",
                   entry, &stmt);

  if (step == SQLITE_ROW) {
    info->without_rowid = sqlite3_column_int(stmt, 0);
    info->strict = sqlite3_column_int(stmt, 1);
  }
  (void)sqlite3_finalize(stmt);
  return (step == SQLITE_DONE) ? PLUNG_ERR_NOT_FOUND : plung_db_status(step);
}

/* Whether a column of this declaration can hold ciphertext. */
static int can_encrypt(sqlite3_stmt *row, const table_info_t *info,
                       const plung_policy_entry_t *entry) {
  const char *type = (const char *)sqlite3_column_text(row, 0);
  int key_part = sqlite3_column_int(row, 1);
  int has_default = sqlite3_column_int(row, 2);

  if (type == NULL) {
    return 0;
  }
  if (info->strict && sqlite3_stricmp(type, "BLOB") != 0 && sqlite3_stricmp(type, "ANY") != 0) {
    return 0;
  }
  if (key_part != 0 && (entry->mode == (uint8_t)PLUNG_MODE_RANDOM ||
                        (!info->without_rowid && sqlite3_stricmp(type, "INTEGER") == 0))) {
    return 0; /* a random value is never found again; a rowid is an integer */
  }
  return !has_default; /* SQLite would store the default as it is */
}

/* A UNIQUE constraint never fires on values that are all different. */
static int is_unique(sqlite3 *db, const plung_policy_entry_t *entry, int *unique) {
  sqlite3_stmt *stmt = NULL;
  int step = query(db,
                   "SELECT 1 FROM pragma_index_list(?1) AS l, pragma_index_info(l.name) AS i "
                   "WHERE l.\"unique\" AND lower(i.name) = ?2",
                   entry, &stmt);

  *unique = (step == SQLITE_ROW);
  (void)sqlite3_finalize(stmt);
  return plung_db_status(step);
}

int plung_store_check_column(struct sqlite3 *db, const plung_policy_entry_t *entry) {
  sqlite3_stmt *stmt = NULL;
  table_info_t info = {0, 0};
  int unique = 0;
  int rc = find_table(db, entry, &info);
  int step;

  if (rc != PLUNG_OK) {
    return rc;
  }
  step = query(db,
               "SELECT type, pk, dflt_value IS NOT NULL AND upper(dflt_value) <> 'NULL' "
               "FROM pragma_table_xinfo(?1) WHERE lower(name) = ?2 AND hidden = 0",
               entry, &stmt);
  if (step == SQLITE_DONE) {
    rc = PLUNG_ERR_NOT_FOUND;
  } else {
    rc = plung_db_status(step);
  }
  if (rc == PLUNG_OK && plung_policy_encrypts(entry) && !can_encrypt(stmt, &info, entry)) {
    rc = PLUNG_ERR_ARG;
  }
  (void)sqlite3_finalize(stmt);
  if (rc == PLUNG_OK && entry->mode == (uint8_t)PLUNG_MODE_RANDOM) {
    rc = is_unique(db, entry, &unique);
    if (rc == PLUNG_OK && unique) {
      rc = PLUNG_ERR_ARG;
    }
  }
  return rc;
}

int plung_store_check_references(struct sqlite3 *db, const plung_policy_entry_t *entry) {
  /* A NULL in "to" stands for the primary key of the parent. */
  static const char sql[] =
      "SELECT 1 FROM pragma_table_list AS t, pragma_foreign_key_list(t.name) AS f "
      "WHERE t.schema = 'main' AND ("
      "(lower(t.name) = ?1 AND lower(f.\"from\") = ?2) OR "
      "(lower(f.\"table\") = ?1 AND (lower(f.\"to\") = ?2 OR (f.\"to\" IS NULL AND ?2 IN "
      "(SELECT lower(name) FROM pragma_table_info(?1) WHERE pk > 0)))))";
  sqlite3_stmt *stmt = NULL;
  int step;

  if (!plung_policy_encrypts(entry)) {
    return PLUNG_OK;
  }
  step = query(db, sql, entry, &stmt);
  (void)sqlite3_finalize(stmt);
  return (step == SQLITE_ROW) ? PLUNG_ERR_ARG : plung_db_status(step);
}

static int check_columns(sqlite3 *db, const plung_policy_t *policy) {
  uint32_t i;

  for (i = 0U; i < policy->count; i++) {
    int rc = plung_store_check_column(db, &policy->entries[i]);
    if (rc != PLUNG_OK) {
      return (rc == PLUNG_ERR_NOT_FOUND || rc == PLUNG_ERR_ARG) ? PLUNG_ERR_TAMPERED : rc;
    }
  }
  return PLUNG_OK;
}

/* ------------------------------------------------------------------ */
/* Create                                                              */
/* ------------------------------------------------------------------ */

/* End a transaction according to `rc` and return the final status. */
static int finish(sqlite3 *db, int rc) {
  if (rc == PLUNG_OK) {
    rc = plung_db_run(db, "COMMIT");
  }
  if (rc != PLUNG_OK) {
    (void)plung_db_run(db, "ROLLBACK");
  }
  return rc;
}

static int write_initial(sqlite3 *db, const plung_crypto_key_t *key, const plung_policy_t *policy) {
  static const uint8_t no_hash[32] = {0U};
  int rc = plung_schema_create(db, plung_schema_current());

  if (rc == PLUNG_OK) {
    rc = plung_meta_set_blob(db, PLUNG_META_AUDIT_HEAD, plung_bytes(no_hash, sizeof(no_hash)));
  }
  return (rc == PLUNG_OK) ? plung_policy_store(db, key, policy) : rc;
}

int plung_store_create(const char *path, const uint8_t master_key[PLUNG_KEY_LEN]) {
  plung_policy_t *policy = NULL;
  plung_crypto_key_t key;
  const plung_db_new_file_t file = {path, NULL};
  sqlite3 *db = NULL;
  int created = 0;
  int rc = plung_policy_auth_key(master_key, &key);

  if (rc == PLUNG_OK) {
    rc = plung_policy_create(master_key, &policy);
  }
  if (rc == PLUNG_OK) {
    policy->version = 1U;
    /* Fails if the file exists, which is fine: opening it then tells more. */
    created = plung_db_create_file(&file) == PLUNG_OK;
    rc = plung_db_open(path, PLUNG_DB_WRITER, &db);
  }
  if (rc == PLUNG_OK) {
    rc = plung_db_run(db, "BEGIN IMMEDIATE");
    if (rc == PLUNG_OK) {
      rc = finish(db, write_initial(db, &key, policy));
    }
  }
  plung_db_close(db);
  if (rc != PLUNG_OK && created) {
    plung_db_remove_file(path);
  }
  plung_policy_destroy(policy);
  plung_memzero(&key, sizeof(key));
  return rc;
}

/* ------------------------------------------------------------------ */
/* Upgrade                                                             */
/* ------------------------------------------------------------------ */

static int make_backup(const char *path, uint32_t version) {
  size_t path_len = strlen(path);
  size_t cap = 0U;
  char *name;
  uint32_t number;
  int rc = PLUNG_ERR_IO;

  if (plung_size_add(path_len, BACKUP_SUFFIX_MAX, &cap) != 0) {
    return PLUNG_ERR_RANGE;
  }
  name = (char *)plung_malloc(cap);
  if (name == NULL) {
    return PLUNG_ERR_NOMEM;
  }
  memcpy(name, path, path_len + 1U);
  for (number = 1U; number <= BACKUP_TRIES; number++) {
    int len = (number == 1U)
                  ? snprintf(name + path_len, BACKUP_SUFFIX_MAX, ".backup-v%u", version)
                  : snprintf(name + path_len, BACKUP_SUFFIX_MAX, ".backup-v%u-%u", version, number);

    if (len < 0 || (size_t)len >= BACKUP_SUFFIX_MAX) {
      rc = PLUNG_ERR_RANGE;
      break;
    }
    rc = plung_db_backup(path, name);
    if (rc != PLUNG_ERR_STATE) {
      break; /* done or failed; only a taken name is worth another try */
    }
  }
  plung_free(name);
  return rc;
}

/* Runs inside a write transaction of `db`, so nobody else can write between
 * the backup and the upgrade. */
static int upgrade_locked(sqlite3 *db, const char *path, const uint8_t master_key[PLUNG_KEY_LEN],
                          const plung_schema_t *schema) {
  plung_policy_t *policy = NULL;
  plung_crypto_key_t key;
  uint32_t version = 0U;
  uint32_t at;
  int rc = plung_schema_version(db, &version);

  if (rc != PLUNG_OK) {
    return rc;
  }
  if (version >= schema->version) {
    return PLUNG_OK; /* someone else was faster; the caller looks again */
  }
  rc = plung_policy_load(db, master_key, &policy);
  if (rc == PLUNG_OK) {
    rc = make_backup(path, version);
  }
  for (at = version; rc == PLUNG_OK && at < schema->version; at++) {
    rc = schema->steps[at - 1U](db);
  }
  if (rc == PLUNG_OK) {
    rc = plung_meta_set_int(db, PLUNG_META_SCHEMA_VERSION, schema->version);
  }
  if (rc == PLUNG_OK) {
    rc = plung_policy_auth_key(master_key, &key);
  }
  if (rc == PLUNG_OK) {
    rc = plung_policy_store(db, &key, policy); /* the seal covers the schema version */
    plung_memzero(&key, sizeof(key));
  }
  if (rc == PLUNG_OK) {
    rc = plung_schema_check(db, schema);
  }
  plung_policy_destroy(policy);
  return rc;
}

/* ------------------------------------------------------------------ */
/* Open                                                                */
/* ------------------------------------------------------------------ */

/* Decide what the file is without changing it. */
static int inspect(const char *path, const plung_schema_t *schema, uint32_t *version) {
  sqlite3 *db = NULL;
  int rc = plung_db_open(path, PLUNG_DB_INSPECT, &db);

  if (rc == PLUNG_OK) {
    rc = plung_schema_version(db, version);
  }
  plung_db_close(db);
  if (rc == PLUNG_OK && *version > schema->version) {
    rc = PLUNG_ERR_UNSUPPORTED;
  }
  return rc;
}

static int load(sqlite3 *db, const uint8_t master_key[PLUNG_KEY_LEN], const plung_schema_t *schema,
                plung_policy_t **policy) {
  int rc = plung_schema_check(db, schema);

  if (rc == PLUNG_OK) {
    rc = plung_policy_load(db, master_key, policy);
  }
  return (rc == PLUNG_OK) ? check_columns(db, *policy) : rc;
}

int plung_store_load(struct sqlite3 *db, const uint8_t master_key[PLUNG_KEY_LEN],
                     const plung_schema_t *schema, plung_policy_t **policy) {
  uint32_t version = 0U;
  int rc = plung_schema_version(db, &version);

  *policy = NULL;
  if (rc != PLUNG_OK) {
    return rc;
  }
  if (version != schema->version) {
    return (version > schema->version) ? PLUNG_ERR_UNSUPPORTED : PLUNG_ERR_STATE;
  }
  rc = load(db, master_key, schema, policy);
  if (rc != PLUNG_OK) {
    plung_policy_destroy(*policy);
    *policy = NULL;
  }
  return rc;
}

int plung_store_open(const char *path, const uint8_t master_key[PLUNG_KEY_LEN],
                     const plung_schema_t *schema, plung_policy_t **policy) {
  uint32_t version = 0U;
  sqlite3 *db = NULL;
  int rc;

  *policy = NULL;
  rc = inspect(path, schema, &version);
  if (rc == PLUNG_OK) {
    rc = plung_db_open(path, PLUNG_DB_WRITER, &db);
  }
  if (rc == PLUNG_OK && version < schema->version) {
    rc = plung_db_run(db, "BEGIN IMMEDIATE");
    if (rc == PLUNG_OK) {
      rc = finish(db, upgrade_locked(db, path, master_key, schema));
    }
  }
  if (rc == PLUNG_OK) {
    rc = plung_db_run(db, "BEGIN");
    if (rc == PLUNG_OK) {
      rc = finish(db, load(db, master_key, schema, policy));
    }
  }
  plung_db_close(db);
  if (rc != PLUNG_OK) {
    plung_policy_destroy(*policy);
    *policy = NULL;
  }
  return rc;
}
