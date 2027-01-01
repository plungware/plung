/* Connections and their compiled statements, see
 * include/plung/plung_statement.h. */
#include <plung/plung_alloc.h>
#include <plung/plung_bytes.h>
#include <plung/plung_db.h>
#include <plung/plung_err.h>
#include <plung/plung_event.h>
#include <plung/plung_mem.h>
#include <plung/plung_policy.h>
#include <plung/plung_sql.h>
#include <plung/plung_statement.h>
#include <plung/plung_status.h>

#include "guard.h"
#include "statement_impl.h"

#include <sqlite3.h>

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* SQLite instructions between two questions to the watcher. */
#define WATCH_INTERVAL 2000

/* ------------------------------------------------------------------ */
/* Faults                                                              */
/* ------------------------------------------------------------------ */

int plung_fault_set(plung_fault_t *fault, plung_err_code_t code, const char *text) {
  fault->code = code;
  fault->text = text;
  fault->detail = 0;
  fault->fatal = 0;
  fault->event.kind = PLUNG_EVENT_NONE;
  if (code == PLUNG_ERR_POLICY_MAP_UNAVAILABLE) {
    plung_fault_event(fault, PLUNG_EVENT_MAP_REJECTED, NULL);
  }
  return PLUNG_ERR_UNSUPPORTED;
}

void plung_fault_event(plung_fault_t *fault, plung_event_kind_t kind,
                       const plung_policy_entry_t *entry) {
  plung_event_t *event = &fault->event;

  memset(event, 0, sizeof(*event));
  event->kind = kind;
  if (entry != NULL) {
    event->algo = entry->algo;
    event->key_id = entry->key_id;
    (void)snprintf(event->column, sizeof(event->column), "%s.%s", entry->table, entry->column);
  }
}

int plung_fault_sqlite(plung_fault_t *fault, int sqlite_rc) {
  int status = plung_db_status(sqlite_rc);

  if ((sqlite_rc & 0xFF) == SQLITE_INTERRUPT) {
    (void)plung_fault_set(fault, PLUNG_ERR_INTERNAL, "statement stopped at the time limit");
  } else if ((sqlite_rc & 0xFF) == SQLITE_CONSTRAINT) {
    (void)plung_fault_set(fault, PLUNG_ERR_CONSTRAINT_FAILED, "a constraint was violated (%d)");
  } else if (status == PLUNG_ERR_DB && (sqlite_rc & 0xFF) != SQLITE_CORRUPT &&
             (sqlite_rc & 0xFF) != SQLITE_NOTADB) {
    (void)plung_fault_set(fault, PLUNG_ERR_INTERNAL, "SQL error %d");
  } else {
    (void)plung_fault_set(fault, PLUNG_ERR_DB_ERROR, "database error %d");
  }
  fault->detail = sqlite_rc;
  return status;
}

/* ------------------------------------------------------------------ */
/* Connections                                                         */
/* ------------------------------------------------------------------ */

static int on_progress(void *user) {
  const plung_dbconn_t *conn = (const plung_dbconn_t *)user;
  return conn->guard.mode == GUARD_EXEC && conn->watch != NULL && conn->watch(conn->watch_user);
}

int plung_dbconn_open(const char *path, plung_db_role_t role, plung_dbconn_t **out) {
  plung_dbconn_t *conn = (plung_dbconn_t *)plung_calloc(1U, sizeof(*conn));
  int rc;

  *out = NULL;
  if (conn == NULL) {
    return PLUNG_ERR_NOMEM;
  }
  rc = plung_db_open(path, role, &conn->db);
  if (rc == PLUNG_OK) {
    rc = plung_guard_install(conn, role);
  }
  if (rc != PLUNG_OK) {
    plung_dbconn_close(conn);
    return rc;
  }
  sqlite3_progress_handler(conn->db, WATCH_INTERVAL, on_progress, conn);
  *out = conn;
  return PLUNG_OK;
}

static void forget(plung_stmt_t *stmt) {
  plung_dbconn_t *conn = stmt->conn;

  (void)sqlite3_finalize(stmt->native);
  if (stmt->key != NULL) {
    plung_memzero(stmt->key, stmt->key_len); /* the text may hold values */
  }
  plung_free(stmt->key);
  plung_free(stmt->roles);
  memset(stmt, 0, sizeof(*stmt));
  stmt->conn = conn;
}

void plung_dbconn_close(plung_dbconn_t *conn) {
  uint32_t i;

  if (conn == NULL) {
    return;
  }
  for (i = 0U; i < STMT_CACHE_CAP; i++) {
    forget(&conn->stmts[i]);
  }
  (void)sqlite3_finalize(conn->schema_version);
  plung_db_close(conn->db);
  plung_free(conn->guard.touches);
  plung_free(conn->positions);
  plung_free(conn);
}

struct sqlite3 *plung_dbconn_db(plung_dbconn_t *conn) { return conn->db; }

void plung_dbconn_set_watch(plung_dbconn_t *conn, plung_watch_fn watch, void *user) {
  conn->watch = watch;
  conn->watch_user = user;
}

/* ------------------------------------------------------------------ */
/* Compiling                                                           */
/* ------------------------------------------------------------------ */

static int is_own_name(const plung_sql_token_t *token) {
  static const char prefix[] = "plunged_";
  size_t quote = (token->type == PLUNG_SQL_WORD) ? 0U : 1U;
  size_t i;

  if (token->text.len < quote + sizeof(prefix) - 1U) {
    return 0;
  }
  for (i = 0U; i < sizeof(prefix) - 1U; i++) {
    uint8_t c = token->text.ptr[quote + i];
    uint8_t lower = (c >= 'A' && c <= 'Z') ? (uint8_t)(c + 32U) : c;
    if (lower != (uint8_t)prefix[i]) {
      return 0;
    }
  }
  return 1;
}

static int is_one_of(const plung_sql_token_t *token, const char *const *words, size_t count) {
  size_t i;

  for (i = 0U; i < count; i++) {
    if (plung_sql_is_word(token, words[i])) {
      return 1;
    }
  }
  return 0;
}

/* "temp" in front of a dot. The authorizer does not tell that a trigger on an
 * ordinary table is a temporary one. */
static int is_temp_schema(const plung_sql_token_t *token, plung_sql_lexer_t behind) {
  plung_sql_token_t next = plung_sql_next(&behind);
  char name[8];

  return plung_sql_name(token, name, sizeof(name)) == PLUNG_OK && strcmp(name, "temp") == 0 &&
         plung_sql_is_operator(&next, ".");
}

/* What can be told from the words alone. The authorizer sees everything a
 * statement does to tables, but not each name it mentions, and not every kind
 * of statement. */
static int check_words(plung_bytes_t sql, plung_fault_t *fault) {
  static const char *const first_words[] = {"SELECT",  "WITH",   "VALUES", "INSERT",   "REPLACE",
                                            "UPDATE",  "DELETE", "CREATE", "DROP",     "ALTER",
                                            "BEGIN",   "COMMIT", "END",    "ROLLBACK", "SAVEPOINT",
                                            "RELEASE", "PRAGMA", "EXPLAIN"};
  plung_sql_lexer_t lexer = {sql, 0U};
  plung_sql_token_t token = plung_sql_next(&lexer);
  int schema_change = plung_sql_is_word(&token, "CREATE") || plung_sql_is_word(&token, "ALTER");

  if (token.type != PLUNG_SQL_BAD &&
      !is_one_of(&token, first_words, sizeof(first_words) / sizeof(first_words[0]))) {
    return plung_fault_set(fault, PLUNG_ERR_INTERNAL, "statement is not allowed");
  }
  for (; token.type != PLUNG_SQL_END; token = plung_sql_next(&lexer)) {
    if (token.type == PLUNG_SQL_BAD) {
      return plung_fault_set(fault, PLUNG_ERR_INTERNAL, "statement is not supported");
    }
    if ((token.type == PLUNG_SQL_WORD || token.type == PLUNG_SQL_NAME ||
         (schema_change && token.type == PLUNG_SQL_STRING)) &&
        (is_own_name(&token) || (schema_change && is_temp_schema(&token, lexer)))) {
      return plung_fault_set(fault, PLUNG_ERR_INTERNAL, "statement is not allowed");
    }
  }
  return PLUNG_OK;
}

/* Nothing but semicolons and comments may follow the statement. */
static int check_rest(plung_bytes_t sql, const char *rest, plung_fault_t *fault) {
  plung_sql_lexer_t lexer;
  plung_sql_token_t token;

  lexer.sql = sql;
  lexer.at = (size_t)((const uint8_t *)rest - sql.ptr);
  do {
    token = plung_sql_next(&lexer);
  } while (plung_sql_is_operator(&token, ";"));
  return (token.type == PLUNG_SQL_END)
             ? PLUNG_OK
             : plung_fault_set(fault, PLUNG_ERR_INTERNAL, "only one statement at a time");
}

static int compile(plung_stmt_t *stmt, const plung_policy_t *policy, const plung_request_t *request,
                   plung_fault_t *fault) {
  plung_dbconn_t *conn = stmt->conn;
  const char *rest = NULL;
  int rc = check_words(request->sql, fault);

  if (rc != PLUNG_OK) {
    return rc;
  }
  /* The lexer takes NUL for a bad token, so there is none in the text. */
  plung_guard_begin(&conn->guard, policy);
  rc = sqlite3_prepare_v2(conn->db, (const char *)request->sql.ptr, (int)request->sql.len,
                          &stmt->native, &rest);
  conn->guard.mode = GUARD_OFF;
  if (conn->guard.forbidden) {
    return plung_fault_set(fault, PLUNG_ERR_INTERNAL, "statement is not allowed");
  }
  if (rc != SQLITE_OK) {
    return plung_fault_sqlite(fault, rc);
  }
  if (stmt->native == NULL) {
    return plung_fault_set(fault, PLUNG_ERR_INTERNAL, "empty statement");
  }
  rc = check_rest(request->sql, rest, fault);
  return (rc == PLUNG_OK) ? plung_analyse(stmt, policy, request, fault) : rc;
}

/* ------------------------------------------------------------------ */
/* Cache                                                               */
/* ------------------------------------------------------------------ */

static int is_match(const plung_stmt_t *stmt, const plung_policy_t *policy,
                    const plung_request_t *request) {
  size_t map_end = 2U + request->map.len;

  return stmt->native != NULL && stmt->policy_version == policy->version &&
         stmt->key_len == map_end + request->sql.len &&
         stmt->key[0] == (uint8_t)(request->map_count >> 8) &&
         stmt->key[1] == (uint8_t)(request->map_count & 0xFFU) &&
         (request->map.len == 0U ||
          memcmp(stmt->key + 2, request->map.ptr, request->map.len) == 0) &&
         memcmp(stmt->key + map_end, request->sql.ptr, request->sql.len) == 0;
}

static int set_key(plung_stmt_t *stmt, const plung_policy_t *policy,
                   const plung_request_t *request) {
  size_t map_end = 2U + request->map.len; /* both parts come from one frame of at most 1 MiB */

  stmt->key = (uint8_t *)plung_malloc(map_end + request->sql.len);
  if (stmt->key == NULL) {
    return PLUNG_ERR_NOMEM;
  }
  stmt->key[0] = (uint8_t)(request->map_count >> 8);
  stmt->key[1] = (uint8_t)(request->map_count & 0xFFU);
  if (request->map.len > 0U) {
    memcpy(stmt->key + 2, request->map.ptr, request->map.len);
  }
  memcpy(stmt->key + map_end, request->sql.ptr, request->sql.len);
  stmt->key_len = map_end + request->sql.len;
  stmt->policy_version = policy->version;
  return PLUNG_OK;
}

/* A free entry, or the one that was not used for the longest time. */
static plung_stmt_t *choose_victim(plung_dbconn_t *conn) {
  plung_stmt_t *oldest = &conn->stmts[0];
  uint32_t i;

  for (i = 0U; i < STMT_CACHE_CAP; i++) {
    if (conn->stmts[i].native == NULL) {
      return &conn->stmts[i];
    }
    if (conn->stmts[i].last_use < oldest->last_use) {
      oldest = &conn->stmts[i];
    }
  }
  return oldest;
}

static plung_stmt_t *find_kept(plung_dbconn_t *conn, const plung_policy_t *policy,
                               const plung_request_t *request) {
  uint32_t i;

  for (i = 0U; i < STMT_CACHE_CAP; i++) {
    if (is_match(&conn->stmts[i], policy, request)) {
      return &conn->stmts[i];
    }
  }
  return NULL;
}

int plung_stmt_get(plung_dbconn_t *conn, const plung_policy_t *policy,
                   const plung_request_t *request, plung_stmt_t **out, plung_fault_t *fault) {
  plung_stmt_t *kept = find_kept(conn, policy, request);

  if (kept == NULL) {
    return plung_stmt_compile(conn, policy, request, out, fault);
  }
  kept->last_use = ++conn->clock;
  *out = kept;
  return PLUNG_OK;
}

int plung_stmt_compile(plung_dbconn_t *conn, const plung_policy_t *policy,
                       const plung_request_t *request, plung_stmt_t **out, plung_fault_t *fault) {
  plung_stmt_t *stmt;
  int rc;

  *out = NULL;
  conn->clock++;
  if (request->sql.len == 0U) {
    return plung_fault_set(fault, PLUNG_ERR_INTERNAL, "empty statement");
  }
  stmt = find_kept(conn, policy, request);
  if (stmt == NULL) {
    stmt = choose_victim(conn);
  }
  forget(stmt);
  stmt->conn = conn;
  rc = set_key(stmt, policy, request);
  if (rc == PLUNG_OK) {
    rc = compile(stmt, policy, request, fault);
  } else {
    (void)plung_fault_set(fault, PLUNG_ERR_INTERNAL, "out of memory");
  }
  if (rc != PLUNG_OK) {
    forget(stmt);
    return rc;
  }
  stmt->last_use = conn->clock;
  *out = stmt;
  return PLUNG_OK;
}

void plung_stmt_done(plung_stmt_t *stmt) {
  if (stmt == NULL || stmt->native == NULL) {
    return;
  }
  (void)sqlite3_reset(stmt->native);
  (void)sqlite3_clear_bindings(stmt->native);
  if (stmt->key_len > STMT_CACHE_MAX_SQL || stmt->policy_version == 0U) {
    forget(stmt);
  }
}

plung_step_t plung_stmt_step(plung_stmt_t *stmt, plung_fault_t *fault) {
  int rc;

  stmt->conn->guard.mode = GUARD_EXEC;
  rc = sqlite3_step(stmt->native);
  stmt->conn->guard.mode = GUARD_OFF;
  if (stmt->conn->write_refused) {
    (void)plung_fault_set(fault, PLUNG_ERR_INTERNAL, "refused to store an unencrypted value");
    return PLUNG_STEP_ERROR;
  }
  if (rc == SQLITE_ROW) {
    return PLUNG_STEP_ROW;
  }
  if (rc == SQLITE_DONE) {
    return PLUNG_STEP_DONE;
  }
  if ((rc & 0xFF) == SQLITE_AUTH || (rc & 0xFF) == SQLITE_SCHEMA) {
    stmt->policy_version = 0U; /* plung_stmt_done() drops it */
    (void)plung_fault_set(fault, PLUNG_ERR_INTERNAL, "statement is not allowed");
    return PLUNG_STEP_STALE;
  }
  (void)plung_fault_sqlite(fault, rc);
  return PLUNG_STEP_ERROR;
}

plung_stmt_class_t plung_stmt_class(const plung_stmt_t *stmt) { return stmt->kind; }

uint16_t plung_stmt_param_count(const plung_stmt_t *stmt) { return (uint16_t)stmt->param_count; }

uint32_t plung_stmt_column_count(const plung_stmt_t *stmt) { return stmt->column_count; }
