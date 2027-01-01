/*
 * What SQLite reports about client statements: the authorizer while they are
 * compiled, and the hook that sees every row before it is written.
 */
#include <plung/plung_alloc.h>
#include <plung/plung_bytes.h>
#include <plung/plung_crypto.h>
#include <plung/plung_db.h>
#include <plung/plung_policy.h>
#include <plung/plung_statement.h>
#include <plung/plung_status.h>

#include "guard.h"
#include "statement_impl.h"

#include <sqlite3.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Far more than any reasonable statement needs. */
#define MAX_TOUCHES 65536U

int plung_lower_name(const char *name, char out[PLUNG_NAME_MAX + 1U]) {
  size_t i;

  for (i = 0U; name[i] != '\0'; i++) {
    if (i >= PLUNG_NAME_MAX) {
      out[0] = '\0';
      return 0;
    }
    out[i] = name[i];
    if (name[i] >= 'A' && name[i] <= 'Z') {
      out[i] = (char)(name[i] - 'A' + 'a');
    }
  }
  out[i] = '\0';
  return 1;
}

/* ------------------------------------------------------------------ */
/* Authorizer                                                          */
/* ------------------------------------------------------------------ */

static int is_own(const char *name) {
  return name != NULL && sqlite3_strnicmp(name, "plunged_", 8) == 0;
}

/* PRAGMAs that only tell something about the schema or the file. */
static int pragma_allowed(const char *name, const char *argument) {
  static const char *const with_argument[] = {"table_info",      "table_xinfo", "table_list",
                                              "index_list",      "index_info",  "index_xinfo",
                                              "foreign_key_list"};
  static const char *const without_argument[] = {
      "foreign_keys",   "encoding",       "user_version",  "application_id",
      "schema_version", "collation_list", "function_list", "module_list",
      "freelist_count", "page_count",     "page_size",     "table_list"};
  size_t i;

  for (i = 0U; i < sizeof(with_argument) / sizeof(with_argument[0]); i++) {
    if (argument != NULL && sqlite3_stricmp(name, with_argument[i]) == 0) {
      return 1;
    }
  }
  for (i = 0U; i < sizeof(without_argument) / sizeof(without_argument[0]); i++) {
    if (argument == NULL && sqlite3_stricmp(name, without_argument[i]) == 0) {
      return 1;
    }
  }
  /* Foreign keys are always on, and drivers like to ask for it. */
  return argument != NULL && sqlite3_stricmp(name, "foreign_keys") == 0 &&
         (sqlite3_stricmp(argument, "on") == 0 || strcmp(argument, "1") == 0);
}

static int add_touch(guard_t *guard, const touch_t *touch) {
  if (guard->touch_count == guard->touch_cap) {
    uint32_t cap = (guard->touch_cap == 0U) ? 16U : guard->touch_cap * 2U;
    touch_t *bigger;

    if (cap > MAX_TOUCHES) {
      return -1;
    }
    bigger = (touch_t *)plung_calloc(cap, sizeof(*bigger));
    if (bigger == NULL) {
      return -1;
    }
    if (guard->touch_count > 0U) {
      memcpy(bigger, guard->touches, (size_t)guard->touch_count * sizeof(*bigger));
    }
    plung_free(guard->touches);
    guard->touches = bigger;
    guard->touch_cap = cap;
  }
  guard->touches[guard->touch_count] = *touch;
  guard->touch_count++;
  return 0;
}

/* Whether an action concerns a temporary object, which would hide the real one
 * of the same name. ALTER TABLE looks through the list of them, which is
 * harmless. "CREATE TABLE temp.x" has the same action code as a normal one. */
static int is_temporary(const char *database, const char *table) {
  return database != NULL && sqlite3_stricmp(database, "temp") == 0 &&
         (table == NULL || (sqlite3_stricmp(table, "sqlite_temp_master") != 0 &&
                            sqlite3_stricmp(table, "sqlite_temp_schema") != 0));
}

/* Remember an action on a table if the policy names that table. */
static int record(guard_t *guard, touch_t touch, const char *table, const char *column) {
  const plung_policy_t *policy = guard->policy;
  char table_name[PLUNG_NAME_MAX + 1U];
  char column_name[PLUNG_NAME_MAX + 1U];
  const plung_policy_entry_t *entry;

  if (table == NULL || !plung_lower_name(table, table_name)) {
    return 0;
  }
  touch.table = plung_policy_find_table(policy, table_name);
  if (touch.table == policy->count) {
    return 0;
  }
  touch.entry = NO_ENTRY;
  if (column != NULL && plung_lower_name(column, column_name)) {
    entry = plung_policy_find(policy, table_name, column_name);
    if (entry != NULL && plung_policy_encrypts(entry)) {
      touch.entry = (uint32_t)(entry - policy->entries);
    }
  }
  return add_touch(guard, &touch);
}

static void note_transaction(guard_t *guard, const char *what) {
  if (what != NULL && strcmp(what, "BEGIN") == 0) {
    guard->kind = PLUNG_STMT_BEGIN;
  } else if (what != NULL && strcmp(what, "COMMIT") == 0) {
    guard->kind = PLUNG_STMT_COMMIT;
  } else {
    guard->kind = PLUNG_STMT_ROLLBACK;
  }
}

/* Returns 0 to allow the action. `a` and `b` mean what SQLite's documentation
 * says for each action code. */
static int consider(guard_t *guard, touch_t touch, const char *a, const char *b) {
  switch (touch.code) {
  case SQLITE_SELECT:
  case SQLITE_RECURSIVE:
    return 0;
  case SQLITE_FUNCTION:
    return b != NULL && sqlite3_stricmp(b, "load_extension") == 0;
  case SQLITE_PRAGMA:
    return !pragma_allowed(a, b);
  case SQLITE_TRANSACTION:
    note_transaction(guard, a);
    return 0;
  case SQLITE_SAVEPOINT:
    guard->kind = PLUNG_STMT_SAVEPOINT;
    return 0;
  case SQLITE_READ:
  case SQLITE_INSERT:
  case SQLITE_UPDATE:
  case SQLITE_DELETE:
  case SQLITE_DROP_TABLE:
    return is_own(a) || record(guard, touch, a, b) != 0;
  case SQLITE_CREATE_TABLE:
  case SQLITE_CREATE_VIEW:
  case SQLITE_DROP_VIEW:
    return is_own(a);
  case SQLITE_ALTER_TABLE: /* a is the database */
  case SQLITE_CREATE_INDEX:
  case SQLITE_CREATE_TRIGGER:
  case SQLITE_DROP_INDEX:
  case SQLITE_DROP_TRIGGER:
    return is_own(a) || is_own(b) || record(guard, touch, b, NULL) != 0;
  case SQLITE_REINDEX: /* part of CREATE INDEX; the statement REINDEX is refused by its name */
    return 0;
  default: /* ATTACH, DETACH, ANALYZE, temporary and virtual tables, anything new */
    return 1;
  }
}

/* Names SQLite gives with an action. */
typedef struct names {
  const char *a; /* see consider() */
  const char *b;
  const char *database;
  const char *inside; /* view, trigger or common table expression, or NULL */
} names_t;

static int authorize(void *user, int code, const char *a, const char *b, const char *database,
                     const char *context) {
  guard_t *guard = (guard_t *)user;
  const names_t names = {a, b, database, context};
  const touch_t touch = {code, 0U, NO_ENTRY, names.inside != NULL};

  if (guard->mode == GUARD_OFF) {
    return SQLITE_OK;
  }
  if (guard->mode == GUARD_EXEC) {
    /* Table-valued PRAGMA functions compile their PRAGMA only now. Anything else
     * here is a statement that SQLite compiles again after a schema change,
     * which has to be checked again as well. */
    return (code == SQLITE_PRAGMA && pragma_allowed(names.a, names.b)) ? SQLITE_OK : SQLITE_DENY;
  }
  if (is_temporary(names.database, names.a) || consider(guard, touch, names.a, names.b) != 0) {
    guard->forbidden = 1;
    return SQLITE_DENY;
  }
  return SQLITE_OK;
}

void plung_guard_begin(guard_t *guard, const plung_policy_t *policy) {
  guard->mode = GUARD_RECORD;
  guard->policy = policy;
  guard->touch_count = 0U;
  guard->forbidden = 0;
  guard->kind = PLUNG_STMT_READ;
}

/* ------------------------------------------------------------------ */
/* Written rows                                                        */
/* ------------------------------------------------------------------ */

/* Whether a value may be stored in the column of `entry`. */
static int is_sealed(sqlite3_value *value, const plung_policy_entry_t *entry) {
  plung_ct_header_t header;

  if (sqlite3_value_type(value) == SQLITE_NULL) {
    return 1;
  }
  if (sqlite3_value_type(value) != SQLITE_BLOB) {
    return 0;
  }
  return plung_ct_header_parse(
             plung_bytes(sqlite3_value_blob(value), (size_t)sqlite3_value_bytes(value)), &header) ==
             PLUNG_OK &&
         header.key_id == entry->key_id && header.algo == entry->algo;
}

/* An update that leaves the column alone may keep what is there: a value of an
 * older key, or in a policy change one that is rewritten later. */
static int is_unchanged(sqlite3 *db, int position, sqlite3_value *value) {
  sqlite3_value *old = NULL;
  const void *old_bytes;
  const void *new_bytes;
  int type = sqlite3_value_type(value);
  int len;

  if (sqlite3_preupdate_old(db, position, &old) != SQLITE_OK || old == NULL ||
      sqlite3_value_type(old) != type) {
    return 0;
  }
  if (type == SQLITE_INTEGER) {
    return sqlite3_value_int64(old) == sqlite3_value_int64(value);
  }
  if (type == SQLITE_FLOAT) {
    return sqlite3_value_double(old) == sqlite3_value_double(value);
  }
  old_bytes = sqlite3_value_blob(old);
  new_bytes = sqlite3_value_blob(value);
  len = sqlite3_value_bytes(old);
  return len == sqlite3_value_bytes(value) &&
         (len == 0 || (old_bytes != NULL && new_bytes != NULL &&
                       memcmp(old_bytes, new_bytes, (size_t)len) == 0));
}

/* What SQLite says about a row besides its values. */
typedef struct written {
  const char *database;
  const char *table;
  sqlite3_int64 rowids[2];
} written_t;

static void before_write(void *user, sqlite3 *db, int op, const char *database, const char *table,
                         sqlite3_int64 old_rowid, sqlite3_int64 new_rowid) {
  const written_t row = {database, table, {old_rowid, new_rowid}};
  plung_dbconn_t *conn = (plung_dbconn_t *)user;
  const plung_policy_t *policy = conn->write_policy;
  char name[PLUNG_NAME_MAX + 1U];
  uint32_t i;

  if (policy == NULL || op == SQLITE_DELETE || !plung_lower_name(row.table, name)) {
    return;
  }
  for (i = plung_policy_find_table(policy, name);
       i < policy->count && strcmp(policy->entries[i].table, name) == 0; i++) {
    const plung_policy_entry_t *entry = &policy->entries[i];
    sqlite3_value *value = NULL;

    if (!plung_policy_encrypts(entry)) {
      continue;
    }
    if (conn->positions[i] < 0 ||
        sqlite3_preupdate_new(db, conn->positions[i], &value) != SQLITE_OK || value == NULL ||
        (!is_sealed(value, entry) &&
         (op != SQLITE_UPDATE || !is_unchanged(db, conn->positions[i], value)))) {
      conn->write_refused = 1;
    }
  }
}

static int read_schema_version(plung_dbconn_t *conn, sqlite3_int64 *version) {
  int rc = SQLITE_OK;

  if (conn->schema_version == NULL) {
    rc = sqlite3_prepare_v2(conn->db, "PRAGMA schema_version", -1, &conn->schema_version, NULL);
  }
  if (rc == SQLITE_OK) {
    rc = sqlite3_step(conn->schema_version);
  }
  if (rc == SQLITE_ROW) {
    *version = sqlite3_column_int64(conn->schema_version, 0);
  }
  (void)sqlite3_reset(conn->schema_version);
  return plung_db_status(rc);
}

static int find_positions(plung_dbconn_t *conn, const plung_policy_t *policy) {
  sqlite3_stmt *stmt = NULL;
  uint32_t i;
  int rc = sqlite3_prepare_v2(
      conn->db, "SELECT cid FROM pragma_table_xinfo(?1) WHERE lower(name) = ?2", -1, &stmt, NULL);

  for (i = 0U; rc == SQLITE_OK && i < policy->count; i++) {
    int bad = sqlite3_bind_text(stmt, 1, policy->entries[i].table, -1, SQLITE_STATIC);

    bad |= sqlite3_bind_text(stmt, 2, policy->entries[i].column, -1, SQLITE_STATIC);
    rc = (bad == SQLITE_OK) ? sqlite3_step(stmt) : SQLITE_NOMEM;
    conn->positions[i] = (rc == SQLITE_ROW) ? (int32_t)sqlite3_column_int(stmt, 0) : -1;
    if (rc == SQLITE_ROW || rc == SQLITE_DONE) {
      rc = sqlite3_reset(stmt);
    }
  }
  (void)sqlite3_finalize(stmt);
  return plung_db_status(rc);
}

int plung_dbconn_check_writes(plung_dbconn_t *conn, const plung_policy_t *policy) {
  sqlite3_int64 schema = 0;
  int rc = PLUNG_OK;

  conn->write_policy = NULL;
  conn->write_refused = 0;
  if (policy == NULL) {
    return PLUNG_OK;
  }
  if (conn->positions == NULL) {
    conn->positions = (int32_t *)plung_calloc(PLUNG_POLICY_MAX_ENTRIES, sizeof(*conn->positions));
    if (conn->positions == NULL) {
      return PLUNG_ERR_NOMEM;
    }
    conn->positions_policy = 0U; /* a stored policy starts at version 1 */
  }
  rc = read_schema_version(conn, &schema);
  if (rc == PLUNG_OK &&
      (conn->positions_policy != policy->version || conn->positions_schema != schema)) {
    conn->positions_policy = 0U;
    rc = find_positions(conn, policy);
    if (rc == PLUNG_OK) {
      conn->positions_policy = policy->version;
      conn->positions_schema = schema;
    }
  }
  if (rc == PLUNG_OK) {
    conn->write_policy = policy;
  }
  return rc;
}

int plung_dbconn_write_refused(const plung_dbconn_t *conn) { return conn->write_refused; }

int plung_guard_install(plung_dbconn_t *conn, plung_db_role_t role) {
  if (role == PLUNG_DB_WRITER || role == PLUNG_DB_EXCLUSIVE) {
    (void)sqlite3_preupdate_hook(conn->db, before_write, conn);
  }
  return plung_db_status(sqlite3_set_authorizer(conn->db, authorize, &conn->guard));
}
