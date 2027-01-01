/* Database connections and backups, see include/plung/plung_db.h. */
#include <plung/plung_alloc.h>
#include <plung/plung_db.h>
#include <plung/plung_status.h>

#include "db_file.h"

#include <sqlite3.h>

#include <stddef.h>
#include <string.h>

int plung_db_status(int sqlite_rc) {
  switch (sqlite_rc & 0xFF) {
  case SQLITE_OK:
  case SQLITE_ROW:
  case SQLITE_DONE:
    return PLUNG_OK;
  case SQLITE_BUSY:
  case SQLITE_LOCKED:
  case SQLITE_INTERRUPT:
    return PLUNG_ERR_BUSY;
  case SQLITE_NOMEM:
    return PLUNG_ERR_NOMEM;
  case SQLITE_CANTOPEN:
  case SQLITE_IOERR:
  case SQLITE_FULL:
  case SQLITE_READONLY:
    return PLUNG_ERR_IO;
  default:
    return PLUNG_ERR_DB;
  }
}

int plung_db_run(struct sqlite3 *db, const char *sql) {
  return plung_db_status(sqlite3_exec(db, sql, NULL, NULL, NULL));
}

/* A PRAGMA and the answer it has to give. */
typedef struct question {
  const char *pragma;
  const char *answer;
} question_t;

static const question_t set_wal = {"PRAGMA journal_mode=WAL", "wal"};
static const question_t set_exclusive = {"PRAGMA main.locking_mode=EXCLUSIVE", "exclusive"};
static const question_t is_wal = {"PRAGMA journal_mode", "wal"};
static const question_t set_no_wal = {"PRAGMA journal_mode=DELETE", "delete"};
static const question_t is_intact = {"PRAGMA integrity_check(1)", "ok"};

/* PLUNG_ERR_DB for another answer. */
static int ask(sqlite3 *db, const question_t *question) {
  sqlite3_stmt *stmt = NULL;
  int same = 0;
  int rc = sqlite3_prepare_v2(db, question->pragma, -1, &stmt, NULL);

  if (rc == SQLITE_OK) {
    rc = sqlite3_step(stmt);
  }
  if (rc == SQLITE_ROW) {
    const char *text = (const char *)sqlite3_column_text(stmt, 0);
    same = text != NULL && strcmp(text, question->answer) == 0;
  }
  (void)sqlite3_finalize(stmt);
  rc = plung_db_status(rc);
  return (rc == PLUNG_OK && !same) ? PLUNG_ERR_DB : rc;
}

/* Settings that do not depend on what the file contains. */
static int harden(sqlite3 *db) {
  /* DEFENSIVE rules out writable_schema and other ways to corrupt the file;
   * TRUSTED_SCHEMA keeps functions with side effects out of views and triggers
   * someone may have planted. Without DQS a double-quoted name is always a
   * name, never a string, which the SQL parser relies on. QPSG keeps SQLite
   * from compiling a statement again because of the values bound to it, as it
   * would for LIMIT ? or LIKE ?; that happens after it was checked. */
  static const struct {
    int option;
    int value;
  } config[] = {{SQLITE_DBCONFIG_DEFENSIVE, 1},   {SQLITE_DBCONFIG_TRUSTED_SCHEMA, 0},
                {SQLITE_DBCONFIG_DQS_DML, 0},     {SQLITE_DBCONFIG_DQS_DDL, 0},
                {SQLITE_DBCONFIG_ENABLE_FKEY, 1}, {SQLITE_DBCONFIG_ENABLE_QPSG, 1}};
  size_t i;

  for (i = 0U; i < sizeof(config) / sizeof(config[0]); i++) {
    int now = -1;
    if (sqlite3_db_config(db, config[i].option, config[i].value, &now) != SQLITE_OK ||
        now != config[i].value) {
      return PLUNG_ERR_DB;
    }
  }
  (void)sqlite3_extended_result_codes(db, 1);
  (void)sqlite3_limit(db, SQLITE_LIMIT_LENGTH, PLUNG_DB_MAX_VALUE);
  (void)sqlite3_limit(db, SQLITE_LIMIT_ATTACHED, 0);
  return plung_db_status(sqlite3_busy_timeout(db, PLUNG_DB_BUSY_MS));
}

/* The lock is taken by the first access after the PRAGMA. Without shared memory
 * for the WAL, which exclusive mode does not use, nobody else can join. There
 * is no point in waiting: a daemon keeps its connections open. */
static int take_exclusive(sqlite3 *db) {
  int rc = ask(db, &set_exclusive);

  if (rc == PLUNG_OK) {
    rc = plung_db_status(sqlite3_busy_timeout(db, 0));
  }
  if (rc == PLUNG_OK) {
    rc = plung_db_run(db, "BEGIN IMMEDIATE");
  }
  if (rc == PLUNG_OK) {
    rc = plung_db_run(db, "COMMIT");
  }
  return (rc == PLUNG_OK) ? plung_db_status(sqlite3_busy_timeout(db, PLUNG_DB_BUSY_MS)) : rc;
}

static int configure(sqlite3 *db, plung_db_role_t role) {
  const int writes = role == PLUNG_DB_WRITER || role == PLUNG_DB_EXCLUSIVE;
  int rc = harden(db);

  if (rc != PLUNG_OK) {
    return rc;
  }
  if (role == PLUNG_DB_INSPECT) {
    /* The first read shows whether this is a database at all. */
    return plung_db_run(db, "SELECT count(*) FROM sqlite_schema");
  }
  if (role == PLUNG_DB_EXCLUSIVE) {
    rc = take_exclusive(db);
  }
  if (rc == PLUNG_OK) {
    rc = ask(db, writes ? &set_wal : &is_wal);
  }
  if (rc != PLUNG_OK) {
    return rc;
  }
  /* secure_delete overwrites content that is deleted or replaced, such as the
   * plaintext of a column that has just been encrypted. */
  return plung_db_run(db, writes ? "PRAGMA synchronous=NORMAL; PRAGMA secure_delete=ON;"
                                 : "PRAGMA synchronous=NORMAL; PRAGMA query_only=ON;");
}

int plung_db_open(const char *path, plung_db_role_t role, struct sqlite3 **out) {
  int flags = SQLITE_OPEN_NOMUTEX;
  sqlite3 *db = NULL;
  char *native;
  int rc;

  if (out == NULL) {
    return PLUNG_ERR_ARG;
  }
  *out = NULL;
  /* ":memory:" and "" would give every connection a database of its own. */
  if (path == NULL || path[0] == '\0' || path[0] == ':') {
    return PLUNG_ERR_ARG;
  }
  flags |= (role == PLUNG_DB_INSPECT) ? SQLITE_OPEN_READONLY : SQLITE_OPEN_READWRITE;
  native = plung_db_path_utf8(path);
  if (native == NULL) {
    return PLUNG_ERR_IO;
  }
  rc = plung_db_status(sqlite3_open_v2(native, &db, flags, NULL));
  plung_free(native);
  if (rc == PLUNG_OK) {
    rc = configure(db, role);
  }
  if (rc != PLUNG_OK) {
    (void)sqlite3_close(db);
    return rc;
  }
  *out = db;
  return PLUNG_OK;
}

void plung_db_close(struct sqlite3 *db) { (void)sqlite3_close(db); }

/* ------------------------------------------------------------------ */
/* Backup                                                              */
/* ------------------------------------------------------------------ */

static int copy_all(sqlite3 *from, sqlite3 *to) {
  sqlite3_backup *copy = sqlite3_backup_init(to, "main", from, "main");
  int rc;

  if (copy == NULL) {
    return PLUNG_ERR_DB;
  }
  rc = sqlite3_backup_step(copy, -1);
  if (sqlite3_backup_finish(copy) != SQLITE_OK || rc != SQLITE_DONE) {
    return PLUNG_ERR_DB;
  }
  /* Out of WAL mode, so that the backup is one self-contained file. */
  rc = ask(to, &set_no_wal);
  return (rc == PLUNG_OK) ? ask(to, &is_intact) : rc;
}

static int open_copy(const char *path, sqlite3 **out) {
  char *native = plung_db_path_utf8(path);
  int rc;

  if (native == NULL) {
    return PLUNG_ERR_IO;
  }
  rc = plung_db_status(
      sqlite3_open_v2(native, out, SQLITE_OPEN_READWRITE | SQLITE_OPEN_NOMUTEX, NULL));
  plung_free(native);
  return rc;
}

int plung_db_backup(const char *path, const char *copy_path) {
  sqlite3 *from = NULL;
  sqlite3 *to = NULL;
  const plung_db_new_file_t file = {copy_path, path};
  int rc = plung_db_create_file(&file);

  if (rc != PLUNG_OK) {
    return rc;
  }
  rc = plung_db_open(path, PLUNG_DB_READER, &from);
  if (rc == PLUNG_OK) {
    rc = open_copy(copy_path, &to);
  }
  if (rc == PLUNG_OK) {
    rc = copy_all(from, to);
  }
  if (sqlite3_close(to) != SQLITE_OK && rc == PLUNG_OK) {
    rc = PLUNG_ERR_DB;
  }
  plung_db_close(from);
  if (rc != PLUNG_OK) {
    plung_db_remove_file(copy_path);
  }
  return rc;
}
