/*
 * Decides whether a compiled statement may run, and which of its parameters
 * and results belong to encrypted columns.
 *
 * Input is what SQLite reported while compiling it (the touches), the result
 * of this program's parser, and the client's column map. The routes:
 *
 *   harmless  no encrypted column is touched and no row is inserted into a
 *             table of the policy: runs as it is
 *   schema    changes the schema of a table of the policy: a few exact forms
 *   parsed    a statement on one table of the policy that the parser can
 *             read; SQLite must report exactly the columns the parser found
 *   declared  any other query: the column map names the result columns, and
 *             SQLite must confirm each one and report no other use of them
 *
 * What fits none of them is refused.
 */
#include <plung/plung_alloc.h>
#include <plung/plung_bytes.h>
#include <plung/plung_crypto.h>
#include <plung/plung_err.h>
#include <plung/plung_policy.h>
#include <plung/plung_sql.h>
#include <plung/plung_statement.h>
#include <plung/plung_status.h>

#include "statement_impl.h"

#include <sqlite3.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* A parameter whose use is not known yet. */
#define NO_ROLE (UINT32_MAX - 1U)

typedef struct table_column {
  char name[PLUNG_NAME_MAX + 1U];
  int generated;
  uint32_t entry; /* policy entry if encrypted, or NO_ENTRY */
} table_column_t;

typedef struct analysis {
  plung_stmt_t *stmt;
  const plung_policy_t *policy;
  const plung_request_t *request;
  plung_fault_t *fault;
  const guard_t *guard;
  plung_sql_t sql;
  uint32_t table; /* first policy entry of the statement's table */
  table_column_t *columns;
  uint32_t column_count;
} analysis_t;

static int refuse_map(analysis_t *a) {
  return plung_fault_set(a->fault, PLUNG_ERR_POLICY_MAP_UNAVAILABLE,
                         "cannot tell for certain how the statement uses encrypted columns");
}

static int refuse_mismatch(analysis_t *a) {
  return plung_fault_set(a->fault, PLUNG_ERR_POLICY_MAP_UNAVAILABLE,
                         "the column map does not match the statement");
}

static int refuse_search(analysis_t *a) {
  return plung_fault_set(a->fault, PLUNG_ERR_NOT_SEARCHABLE,
                         "an encrypted column is used in a way its mode does not allow");
}

static int out_of_memory(analysis_t *a) {
  return plung_fault_set(a->fault, PLUNG_ERR_INTERNAL, "out of memory");
}

/* The policy entry of a column if it is encrypted. */
static uint32_t encrypted_entry(const plung_policy_t *policy, const char *table,
                                const char *column) {
  const plung_policy_entry_t *entry = plung_policy_find(policy, table, column);
  return (entry != NULL && plung_policy_encrypts(entry)) ? (uint32_t)(entry - policy->entries)
                                                         : NO_ENTRY;
}

static int is_deterministic(const analysis_t *a, uint32_t entry) {
  return a->policy->entries[entry].mode == (uint8_t)PLUNG_MODE_DETERMINISTIC;
}

/* ------------------------------------------------------------------ */
/* Column map                                                          */
/* ------------------------------------------------------------------ */

/* The encrypted column that an entry of the map names, or NO_ENTRY. */
static uint32_t map_entry(const analysis_t *a, plung_bytes_t name) {
  char table[PLUNG_NAME_MAX + 1U];
  char column[PLUNG_NAME_MAX + 1U];
  const uint8_t *dot;
  size_t table_len;
  size_t column_len;

  dot = (name.len > 0U) ? (const uint8_t *)memchr(name.ptr, '.', name.len) : NULL;
  if (dot == NULL) {
    return NO_ENTRY;
  }
  table_len = (size_t)(dot - name.ptr);
  column_len = name.len - table_len - 1U;
  if (table_len > PLUNG_NAME_MAX || column_len > PLUNG_NAME_MAX) {
    return NO_ENTRY;
  }
  memcpy(table, name.ptr, table_len);
  table[table_len] = '\0';
  memcpy(column, dot + 1, column_len);
  column[column_len] = '\0';
  return encrypted_entry(a->policy, table, column);
}

/* A statement that needs no map must not come with one that claims it uses
 * encrypted columns. */
static int check_unused_map(analysis_t *a) {
  plung_bytes_t map = a->request->map;
  plung_bytes_t name;

  while (plung_request_next(&map, &name)) {
    if (map_entry(a, name) != NO_ENTRY) {
      return refuse_mismatch(a);
    }
  }
  return PLUNG_OK;
}

/*
 * Compare the map with what was found out: `roles` has one item per position.
 * An encrypted column has to be named, except where `optional` allows NULL
 * for it, which is the rule for WHERE parameters (wire-spec §7.2).
 */
static int check_map(analysis_t *a, const uint32_t *roles, uint32_t count,
                     const uint8_t *optional) {
  plung_bytes_t map = a->request->map;
  plung_bytes_t name;
  uint32_t i = 0U;

  if (a->request->map_count == 0U) {
    return PLUNG_OK;
  }
  if (a->request->map_count != count) {
    return refuse_mismatch(a);
  }
  while (plung_request_next(&map, &name)) {
    uint32_t declared = map_entry(a, name);
    int unmapped = name.len == 0U && optional != NULL && optional[i] != 0U;

    if (declared != roles[i] && !unmapped) {
      return refuse_mismatch(a);
    }
    i++;
  }
  return PLUNG_OK;
}

/* ------------------------------------------------------------------ */
/* Touches                                                             */
/* ------------------------------------------------------------------ */

static uint32_t count_touches(const analysis_t *a, int code, uint32_t entry) {
  uint32_t count = 0U;
  uint32_t i;

  for (i = 0U; i < a->guard->touch_count; i++) {
    if (a->guard->touches[i].code == code && a->guard->touches[i].entry == entry) {
      count++;
    }
  }
  return count;
}

static int is_schema_code(int code) {
  return code == SQLITE_ALTER_TABLE || code == SQLITE_DROP_TABLE || code == SQLITE_CREATE_INDEX ||
         code == SQLITE_CREATE_TRIGGER;
}

/* Whether a touch can neither read, compare nor store a value of an encrypted
 * column. An INSERT cannot be judged alone: SQLite does not say into which
 * columns. */
static int is_harmless(const touch_t *touch) {
  switch (touch->code) {
  case SQLITE_READ:
  case SQLITE_UPDATE:
    return touch->entry == NO_ENTRY;
  case SQLITE_DELETE:
  case SQLITE_DROP_INDEX:
  case SQLITE_DROP_TRIGGER:
    return 1;
  default:
    return 0;
  }
}

/* ------------------------------------------------------------------ */
/* Words                                                               */
/* ------------------------------------------------------------------ */

static uint32_t count_word(const analysis_t *a, const char *keyword) {
  plung_sql_lexer_t lexer = {a->request->sql, 0U};
  plung_sql_token_t token;
  uint32_t count = 0U;

  do {
    token = plung_sql_next(&lexer);
    count += plung_sql_is_word(&token, keyword) ? 1U : 0U;
  } while (token.type != PLUNG_SQL_END);
  return count;
}

/* Whether any table of the policy has an encrypted column of this name. */
static int is_encrypted_name(const analysis_t *a, const char *column) {
  uint32_t i;

  for (i = 0U; i < a->policy->count; i++) {
    if (plung_policy_encrypts(&a->policy->entries[i]) &&
        strcmp(a->policy->entries[i].column, column) == 0) {
      return 1;
    }
  }
  return 0;
}

/* Whether the text names a table that has an encrypted column. */
static int names_encrypted_table(const analysis_t *a) {
  plung_sql_lexer_t lexer = {a->request->sql, 0U};
  plung_sql_token_t token;

  do {
    char name[PLUNG_NAME_MAX + 1U];
    uint32_t i;

    token = plung_sql_next(&lexer);
    if (plung_sql_name(&token, name, sizeof(name)) != PLUNG_OK) {
      continue;
    }
    for (i = plung_policy_find_table(a->policy, name);
         i < a->policy->count && strcmp(a->policy->entries[i].table, name) == 0; i++) {
      if (plung_policy_encrypts(&a->policy->entries[i])) {
        return 1;
      }
    }
  } while (token.type != PLUNG_SQL_END);
  return 0;
}

/* SQLite does not report the columns that USING and NATURAL compare, not even
 * the table if nothing else of it is used. */
static int joins_on_encrypted(const analysis_t *a) {
  plung_sql_lexer_t lexer = {a->request->sql, 0U};
  plung_sql_token_t token;
  int in_using = 0;

  do {
    char name[PLUNG_NAME_MAX + 1U];

    token = plung_sql_next(&lexer);
    if (plung_sql_is_word(&token, "NATURAL")) {
      return 1;
    }
    if (plung_sql_is_word(&token, "USING")) {
      in_using = 1;
    } else if (plung_sql_is_operator(&token, ")")) {
      in_using = 0;
    } else if (in_using && !plung_sql_is_operator(&token, "(") &&
               !plung_sql_is_operator(&token, ",") &&
               (plung_sql_name(&token, name, sizeof(name)) != PLUNG_OK ||
                is_encrypted_name(a, name))) {
      return 1;
    }
  } while (token.type != PLUNG_SQL_END);
  return 0;
}

/* ------------------------------------------------------------------ */
/* Schema changes                                                      */
/* ------------------------------------------------------------------ */

typedef struct words {
  plung_sql_lexer_t lexer;
  plung_sql_token_t token;
} words_t;

static int accept(words_t *w, const char *text) {
  if (!plung_sql_is_word(&w->token, text) && !plung_sql_is_operator(&w->token, text)) {
    return 0;
  }
  w->token = plung_sql_next(&w->lexer);
  return 1;
}

static int accept_name(words_t *w, char out[PLUNG_NAME_MAX + 1U]) {
  if ((w->token.type != PLUNG_SQL_WORD && w->token.type != PLUNG_SQL_NAME) ||
      plung_sql_name(&w->token, out, PLUNG_NAME_MAX + 1U) != PLUNG_OK) {
    return 0;
  }
  w->token = plung_sql_next(&w->lexer);
  return 1;
}

static int at_end(words_t *w) {
  while (accept(w, ";")) {
  }
  return w->token.type == PLUNG_SQL_END;
}

/* ALTER TABLE t ADD [COLUMN] ... with nothing that refers to other columns. */
static int is_add_column(words_t w) {
  static const char *const refused[] = {"AS", "GENERATED", "CHECK", "REFERENCES"};
  char name[PLUNG_NAME_MAX + 1U];
  size_t i;

  if (!accept(&w, "ALTER") || !accept(&w, "TABLE") || !accept_name(&w, name)) {
    return 0;
  }
  if (accept(&w, ".") && !accept_name(&w, name)) {
    return 0;
  }
  if (!accept(&w, "ADD")) {
    return 0;
  }
  while (w.token.type != PLUNG_SQL_END) {
    for (i = 0U; i < sizeof(refused) / sizeof(refused[0]); i++) {
      if (plung_sql_is_word(&w.token, refused[i])) {
        return 0;
      }
    }
    w.token = plung_sql_next(&w.lexer);
  }
  return 1;
}

/* CREATE [UNIQUE] INDEX i ON t(column, ...). An index over random ciphertext
 * finds nothing, so it is refused. */
static int check_create_index(analysis_t *a, words_t w, const char *table) {
  char name[PLUNG_NAME_MAX + 1U];
  int more = 1;

  (void)accept(&w, "CREATE"); /* SQLite says it creates an index */
  (void)accept(&w, "UNIQUE");
  if (!accept(&w, "INDEX")) {
    return refuse_map(a);
  }
  if (accept(&w, "IF") && (!accept(&w, "NOT") || !accept(&w, "EXISTS"))) {
    return refuse_map(a);
  }
  if (!accept_name(&w, name) || (accept(&w, ".") && !accept_name(&w, name)) || !accept(&w, "ON") ||
      !accept_name(&w, name) || !accept(&w, "(")) {
    return refuse_map(a);
  }
  while (more) {
    uint32_t entry;

    if (!accept_name(&w, name)) {
      return refuse_map(a);
    }
    entry = encrypted_entry(a->policy, table, name);
    if (entry != NO_ENTRY && !is_deterministic(a, entry)) {
      return refuse_search(a);
    }
    if (!accept(&w, "ASC")) {
      (void)accept(&w, "DESC");
    }
    more = accept(&w, ",");
  }
  return (accept(&w, ")") && at_end(&w)) ? PLUNG_OK : refuse_map(a);
}

static int check_schema_change(analysis_t *a, const touch_t *touch) {
  const char *table = a->policy->entries[touch->table].table;
  words_t w;

  w.lexer.sql = a->request->sql;
  w.lexer.at = 0U;
  w.token = plung_sql_next(&w.lexer);
  if (touch->code == SQLITE_CREATE_INDEX) {
    return check_create_index(a, w, table);
  }
  if (touch->code == SQLITE_ALTER_TABLE && is_add_column(w)) {
    return PLUNG_OK;
  }
  return plung_fault_set(a->fault, PLUNG_ERR_POLICY_MAP_UNAVAILABLE,
                         "the table is protected: change its policy first");
}

/* ------------------------------------------------------------------ */
/* Parsed statements                                                   */
/* ------------------------------------------------------------------ */

static int load_columns(analysis_t *a) {
  sqlite3 *db = sqlite3_db_handle(a->stmt->native);
  const char *table = a->policy->entries[a->table].table;
  int limit = sqlite3_limit(db, SQLITE_LIMIT_COLUMN, -1);
  sqlite3_stmt *stmt = NULL;
  int rc;

  a->columns = (table_column_t *)plung_calloc((size_t)limit, sizeof(*a->columns));
  if (a->columns == NULL) {
    return out_of_memory(a);
  }
  rc = sqlite3_prepare_v2(
      db, "SELECT name, hidden FROM pragma_table_xinfo(?1) WHERE hidden <> 1 ORDER BY cid", -1,
      &stmt, NULL);
  if (rc == SQLITE_OK) {
    rc = sqlite3_bind_text(stmt, 1, table, -1, SQLITE_STATIC);
  }
  while (rc == SQLITE_OK || rc == SQLITE_ROW) {
    rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW && a->column_count < (uint32_t)limit) {
      table_column_t *column = &a->columns[a->column_count];
      const char *name = (const char *)sqlite3_column_text(stmt, 0);

      /* A name that is too long cannot be one of the policy. */
      if (name == NULL || !plung_lower_name(name, column->name)) {
        column->name[0] = '\0';
      }
      column->generated = sqlite3_column_int(stmt, 1) != 0;
      column->entry = encrypted_entry(a->policy, table, column->name);
      a->column_count++;
    }
  }
  (void)sqlite3_finalize(stmt);
  if (rc != SQLITE_DONE) {
    return plung_fault_sqlite(a->fault, rc);
  }
  return PLUNG_OK;
}

static uint32_t name_entry(const analysis_t *a, uint32_t name) {
  return encrypted_entry(a->policy, a->policy->entries[a->table].table,
                         plung_sql_text(&a->sql, name));
}

/* Whether an encrypted column may be used like this. */
static int check_use(analysis_t *a, const plung_sql_ref_t *ref, uint32_t entry) {
  switch (ref->use) {
  case PLUNG_SQL_USE_NULL_TEST:
    return PLUNG_OK;
  case PLUNG_SQL_USE_RESULT:
    return (a->sql.distinct && !is_deterministic(a, entry)) ? refuse_search(a) : PLUNG_OK;
  case PLUNG_SQL_USE_EQUAL:
    return (is_deterministic(a, entry) && ref->clause != PLUNG_SQL_IN_GROUP &&
            ref->clause != PLUNG_SQL_IN_ORDER)
               ? PLUNG_OK
               : refuse_search(a);
  default:
    return (ref->clause == PLUNG_SQL_IN_RESULT || ref->clause == PLUNG_SQL_IN_VALUE)
               ? refuse_map(a)
               : refuse_search(a);
  }
}

/* A result's name can stand for it in other clauses, where SQLite does not
 * report another use of the column. */
static int check_aliases(analysis_t *a) {
  const plung_sql_t *sql = &a->sql;
  int encrypted_result = 0;
  uint32_t i;
  uint32_t k;

  for (i = 0U; i < sql->result_count; i++) {
    const plung_sql_result_t *result = &sql->results[i];
    const char *alias;

    if (result->star) {
      encrypted_result = 1; /* close enough: see the end */
    }
    if (result->ref == PLUNG_SQL_NO_COLUMN ||
        name_entry(a, sql->refs[result->ref].name) == NO_ENTRY) {
      continue;
    }
    encrypted_result = 1;
    if (result->alias == PLUNG_SQL_NO_COLUMN) {
      continue;
    }
    alias = plung_sql_text(sql, result->alias);
    if (strcmp(alias, plung_sql_text(sql, sql->refs[result->ref].name)) == 0) {
      continue;
    }
    for (k = 0U; k < sql->ref_count; k++) {
      if (sql->refs[k].clause != PLUNG_SQL_IN_RESULT &&
          strcmp(alias, plung_sql_text(sql, sql->refs[k].name)) == 0) {
        return refuse_search(a);
      }
    }
  }
  /* A number in ORDER BY or GROUP BY names a result by position. */
  return (encrypted_result && sql->ordinal) ? refuse_search(a) : PLUNG_OK;
}

static int has_star(const analysis_t *a) {
  uint32_t i;

  for (i = 0U; i < a->sql.result_count; i++) {
    if (a->sql.results[i].star) {
      return 1;
    }
  }
  return 0;
}

static int parser_reads(const analysis_t *a, uint32_t entry) {
  uint32_t i;

  for (i = 0U; i < a->sql.ref_count; i++) {
    if (name_entry(a, a->sql.refs[i].name) == entry) {
      return 1;
    }
  }
  return has_star(a);
}

static int parser_updates(const analysis_t *a, uint32_t entry) {
  uint32_t i;

  for (i = 0U; a->sql.kind == PLUNG_SQL_UPDATE && i < a->sql.target_count; i++) {
    if (name_entry(a, a->sql.targets[i].name) == entry) {
      return 1;
    }
  }
  return 0;
}

/* SQLite and the parser must have seen the same encrypted columns. */
static int compare_touches(analysis_t *a) {
  const char *table = a->policy->entries[a->table].table;
  uint32_t i;

  for (i = 0U; i < a->guard->touch_count; i++) {
    const touch_t *touch = &a->guard->touches[i];
    int direct = touch->table == a->table && !touch->nested;
    int expected = is_harmless(touch);

    if (direct && touch->code == SQLITE_INSERT) {
      expected = a->sql.kind == PLUNG_SQL_INSERT;
    } else if (direct && touch->code == SQLITE_READ && touch->entry != NO_ENTRY) {
      expected = parser_reads(a, touch->entry);
    } else if (direct && touch->code == SQLITE_UPDATE && touch->entry != NO_ENTRY) {
      expected = parser_updates(a, touch->entry);
    }
    if (!expected) {
      return refuse_map(a);
    }
  }
  for (i = a->table; i < a->policy->count && strcmp(a->policy->entries[i].table, table) == 0; i++) {
    if (!plung_policy_encrypts(&a->policy->entries[i])) {
      continue;
    }
    if ((parser_reads(a, i) && count_touches(a, SQLITE_READ, i) == 0U) ||
        (parser_updates(a, i) && count_touches(a, SQLITE_UPDATE, i) == 0U)) {
      return refuse_map(a);
    }
  }
  return PLUNG_OK;
}

/* Give each INSERT or UPDATE target its column. Without a column list, INSERT
 * writes all columns that are not generated, in order. */
static int find_targets(analysis_t *a, uint32_t *targets) {
  uint32_t at = 0U;
  uint32_t i;
  uint32_t k;

  for (i = 0U; i < a->sql.target_count; i++) {
    uint32_t name = a->sql.targets[i].name;

    if (name == PLUNG_SQL_NO_COLUMN) {
      while (at < a->column_count && a->columns[at].generated) {
        at++;
      }
      if (at == a->column_count) {
        return refuse_map(a);
      }
      targets[i] = a->columns[at].entry;
      at++;
    } else {
      targets[i] = name_entry(a, name);
      for (k = 0U; k < i; k++) {
        if (strcmp(plung_sql_text(&a->sql, name),
                   plung_sql_text(&a->sql, a->sql.targets[k].name)) == 0) {
          return refuse_map(a); /* which value wins would be a guess */
        }
      }
    }
    if (targets[i] != NO_ENTRY && a->sql.targets[i].computed) {
      return plung_fault_set(a->fault, PLUNG_ERR_POLICY_MAP_UNAVAILABLE,
                             "the value of an encrypted column must be a parameter or NULL");
    }
  }
  return PLUNG_OK;
}

/* Find out what every parameter is. `optional` marks those that WHERE uses. */
static int find_param_roles(analysis_t *a, const uint32_t *targets, uint8_t *optional) {
  uint32_t *roles = a->stmt->roles;
  uint32_t i;

  for (i = 0U; i < a->stmt->param_count; i++) {
    roles[i] = NO_ROLE;
    optional[i] = 1U;
  }
  for (i = 0U; i < a->sql.param_count; i++) {
    const plung_sql_param_t *param = &a->sql.params[i];
    uint32_t role = NO_ENTRY;

    if (param->index > a->stmt->param_count) {
      return refuse_map(a);
    }
    if (param->target) {
      role = targets[param->column];
      optional[param->index - 1U] = 0U;
    } else if (param->column != PLUNG_SQL_NO_COLUMN) {
      role = name_entry(a, a->sql.refs[param->column].name);
    }
    if (roles[param->index - 1U] != NO_ROLE && roles[param->index - 1U] != role) {
      return refuse_map(a); /* one value cannot be both */
    }
    roles[param->index - 1U] = role;
  }
  for (i = 0U; i < a->stmt->param_count; i++) {
    if (roles[i] == NO_ROLE) {
      roles[i] = NO_ENTRY; /* a gap in ?NNN: bound, but not used */
    }
  }
  return PLUNG_OK;
}

/* The encrypted column SQLite says a result comes from. */
static uint32_t origin_entry(const analysis_t *a, uint32_t column) {
  const char *table = sqlite3_column_table_name(a->stmt->native, (int)column);
  const char *name = sqlite3_column_origin_name(a->stmt->native, (int)column);
  char table_name[PLUNG_NAME_MAX + 1U];
  char column_name[PLUNG_NAME_MAX + 1U];

  if (table == NULL || name == NULL || !plung_lower_name(table, table_name) ||
      !plung_lower_name(name, column_name)) {
    return NO_ENTRY;
  }
  return encrypted_entry(a->policy, table_name, column_name);
}

static int find_result_roles(analysis_t *a) {
  uint32_t *roles = a->stmt->roles + a->stmt->param_count;
  uint32_t at = 0U;
  uint32_t i;
  uint32_t k;

  for (i = 0U; i < a->sql.result_count; i++) {
    const plung_sql_result_t *result = &a->sql.results[i];
    uint32_t width = result->star ? a->column_count : 1U;

    if (width > a->stmt->column_count - at) {
      return refuse_map(a);
    }
    for (k = 0U; k < width; k++) {
      if (result->star) {
        roles[at] = a->columns[k].entry;
      } else {
        roles[at] = (result->ref == PLUNG_SQL_NO_COLUMN)
                        ? NO_ENTRY
                        : name_entry(a, a->sql.refs[result->ref].name);
      }
      if (roles[at] != origin_entry(a, at)) {
        return refuse_map(a);
      }
      at++;
    }
  }
  return (at == a->stmt->column_count) ? PLUNG_OK : refuse_map(a);
}

static int check_uses(analysis_t *a) {
  uint32_t i;

  for (i = 0U; i < a->sql.ref_count; i++) {
    uint32_t entry = name_entry(a, a->sql.refs[i].name);
    int rc = (entry != NO_ENTRY) ? check_use(a, &a->sql.refs[i], entry) : PLUNG_OK;

    if (rc != PLUNG_OK) {
      return rc;
    }
  }
  for (i = 0U; a->sql.distinct && has_star(a) && i < a->column_count; i++) {
    if (a->columns[i].entry != NO_ENTRY && !is_deterministic(a, a->columns[i].entry)) {
      return refuse_search(a);
    }
  }
  return check_aliases(a);
}

static int analyse_parsed(analysis_t *a) {
  uint32_t *targets = NULL;
  uint8_t *optional = NULL;
  int rc = load_columns(a);

  if (rc == PLUNG_OK) {
    targets = (uint32_t *)plung_calloc((size_t)a->sql.target_count + 1U, sizeof(*targets));
    optional = (uint8_t *)plung_calloc((size_t)a->stmt->param_count + 1U, sizeof(*optional));
    if (targets == NULL || optional == NULL) {
      rc = out_of_memory(a);
    }
  }
  if (rc == PLUNG_OK) {
    rc = check_uses(a);
  }
  if (rc == PLUNG_OK) {
    rc = compare_touches(a);
  }
  if (rc == PLUNG_OK) {
    rc = find_targets(a, targets);
  }
  if (rc == PLUNG_OK) {
    rc = find_param_roles(a, targets, optional);
  }
  if (rc == PLUNG_OK) {
    rc = find_result_roles(a);
  }
  if (rc == PLUNG_OK) {
    rc = (a->sql.kind == PLUNG_SQL_SELECT)
             ? check_map(a, a->stmt->roles + a->stmt->param_count, a->stmt->column_count, NULL)
             : check_map(a, a->stmt->roles, a->stmt->param_count, optional);
  }
  plung_free(targets);
  plung_free(optional);
  return rc;
}

/* ------------------------------------------------------------------ */
/* Declared queries                                                    */
/* ------------------------------------------------------------------ */

/* With one SELECT and none of these words, a result column can be used
 * elsewhere only by its name or its position. */
static int check_shape(analysis_t *a) {
  static const char *const refused[] = {"WITH",     "UNION", "INTERSECT", "EXCEPT",
                                        "DISTINCT", "GROUP", "HAVING",    "OVER"};
  plung_sql_lexer_t lexer = {a->request->sql, 0U};
  plung_sql_token_t token = plung_sql_next(&lexer);
  int behind_by = 0;
  size_t i;

  if (!plung_sql_is_word(&token, "SELECT") || count_word(a, "SELECT") != 1U ||
      joins_on_encrypted(a)) {
    return refuse_map(a);
  }
  for (i = 0U; i < sizeof(refused) / sizeof(refused[0]); i++) {
    if (count_word(a, refused[i]) > 0U) {
      return refuse_map(a);
    }
  }
  for (; token.type != PLUNG_SQL_END; token = plung_sql_next(&lexer)) {
    if (plung_sql_is_word(&token, "BY")) {
      behind_by = 1;
    } else if (plung_sql_is_word(&token, "LIMIT")) {
      behind_by = 0;
    } else if (behind_by && token.type == PLUNG_SQL_INTEGER) {
      return refuse_search(a);
    }
  }
  return PLUNG_OK;
}

/* Whether a name occurs behind the first FROM, where it could stand for the
 * result column. */
static int is_used_behind_from(const analysis_t *a, const char *name) {
  plung_sql_lexer_t lexer = {a->request->sql, 0U};
  char wanted[PLUNG_NAME_MAX + 1U];
  char found[PLUNG_NAME_MAX + 1U];
  plung_sql_token_t token;
  int behind = 0;

  if (name == NULL || !plung_lower_name(name, wanted)) {
    return 1;
  }
  do {
    token = plung_sql_next(&lexer);
    if (plung_sql_is_word(&token, "FROM")) {
      behind = 1;
    } else if (behind && (token.type == PLUNG_SQL_WORD || token.type == PLUNG_SQL_NAME) &&
               plung_sql_name(&token, found, sizeof(found)) == PLUNG_OK &&
               strcmp(found, wanted) == 0) {
      return 1;
    }
  } while (token.type != PLUNG_SQL_END);
  return 0;
}

static int check_declared_touches(analysis_t *a, const uint32_t *roles) {
  uint32_t i;
  uint32_t k;

  for (i = 0U; i < a->guard->touch_count; i++) {
    const touch_t *touch = &a->guard->touches[i];
    uint32_t results = 0U;

    if (is_harmless(touch)) {
      continue;
    }
    if (touch->code != SQLITE_READ || touch->nested) {
      return refuse_map(a);
    }
    for (k = 0U; k < a->stmt->column_count; k++) {
      results += (roles[k] == touch->entry) ? 1U : 0U;
    }
    /* The only place that reads it is the result list. */
    if (results != 1U || count_touches(a, SQLITE_READ, touch->entry) != 1U) {
      return refuse_map(a);
    }
  }
  return PLUNG_OK;
}

static int analyse_declared(analysis_t *a) {
  uint32_t *roles = a->stmt->roles + a->stmt->param_count;
  uint32_t i;
  int rc;

  if (!sqlite3_stmt_readonly(a->stmt->native) || a->request->map_count == 0U) {
    return refuse_map(a);
  }
  rc = check_shape(a);
  for (i = 0U; rc == PLUNG_OK && i < a->stmt->column_count; i++) {
    roles[i] = origin_entry(a, i);
    if (roles[i] != NO_ENTRY &&
        (is_used_behind_from(a, sqlite3_column_name(a->stmt->native, (int)i)) ||
         is_used_behind_from(a, sqlite3_column_origin_name(a->stmt->native, (int)i)))) {
      rc = refuse_map(a);
    }
  }
  if (rc == PLUNG_OK) {
    rc = check_declared_touches(a, roles);
  }
  return (rc == PLUNG_OK) ? check_map(a, roles, a->stmt->column_count, NULL) : rc;
}

/* ------------------------------------------------------------------ */
/* Choice of the route                                                 */
/* ------------------------------------------------------------------ */

static int parse_and_analyse(analysis_t *a) {
  int rc = plung_sql_parse(a->request->sql, &a->sql);

  if (rc == PLUNG_ERR_NOMEM) {
    rc = out_of_memory(a);
  } else if (rc == PLUNG_OK) {
    a->table = plung_policy_find_table(a->policy, plung_sql_text(&a->sql, a->sql.table));
    rc = (a->table < a->policy->count) ? analyse_parsed(a) : analyse_declared(a);
  } else {
    rc = analyse_declared(a);
  }
  plung_sql_free(&a->sql);
  plung_free(a->columns);
  return rc;
}

static int choose_route(analysis_t *a) {
  int harmless = 1;
  uint32_t i;

  for (i = 0U; i < a->guard->touch_count; i++) {
    if (is_schema_code(a->guard->touches[i].code)) {
      return check_schema_change(a, &a->guard->touches[i]);
    }
    harmless = harmless && is_harmless(&a->guard->touches[i]);
  }
  if (harmless &&
      (!joins_on_encrypted(a) || (a->guard->touch_count == 0U && !names_encrypted_table(a)))) {
    return check_unused_map(a);
  }
  return parse_and_analyse(a);
}

int plung_analyse(plung_stmt_t *stmt, const plung_policy_t *policy, const plung_request_t *request,
                  plung_fault_t *fault) {
  analysis_t a;
  uint32_t i;

  memset(&a, 0, sizeof(a));
  a.stmt = stmt;
  a.policy = policy;
  a.request = request;
  a.fault = fault;
  a.guard = &stmt->conn->guard;
  stmt->param_count = (uint32_t)sqlite3_bind_parameter_count(stmt->native);
  stmt->column_count = (uint32_t)sqlite3_column_count(stmt->native);
  /* EXPLAIN COMMIT looks like COMMIT to the authorizer, but ends nothing. */
  if (a.guard->kind != PLUNG_STMT_READ && !sqlite3_stmt_isexplain(stmt->native)) {
    stmt->kind = a.guard->kind;
  } else {
    stmt->kind = sqlite3_stmt_readonly(stmt->native) ? PLUNG_STMT_READ : PLUNG_STMT_WRITE;
  }
  if (stmt->param_count > UINT16_MAX) {
    return plung_fault_set(fault, PLUNG_ERR_INTERNAL, "too many parameters");
  }
  /* One more, so that the size is never zero. */
  stmt->roles = (uint32_t *)plung_calloc(
      (size_t)stmt->param_count + (size_t)stmt->column_count + 1U, sizeof(*stmt->roles));
  if (stmt->roles == NULL) {
    return out_of_memory(&a);
  }
  for (i = 0U; i < stmt->param_count + stmt->column_count; i++) {
    stmt->roles[i] = NO_ENTRY;
  }
  return choose_route(&a);
}
