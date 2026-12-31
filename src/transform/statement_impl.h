/* Shared by the files of src/transform. */
#ifndef PLUNG_STATEMENT_IMPL_H
#define PLUNG_STATEMENT_IMPL_H

#include <plung/plung_bytes.h>
#include <plung/plung_event.h>
#include <plung/plung_policy.h>
#include <plung/plung_serialize.h>
#include <plung/plung_sql.h>
#include <plung/plung_statement.h>

#include <sqlite3.h>

#include <stddef.h>
#include <stdint.h>

/* No entry of the policy: a value that is stored as it is. */
#define NO_ENTRY UINT32_MAX

/* Something SQLite says a statement does with a table of the policy. */
typedef struct touch {
  int code;       /* SQLITE_READ, SQLITE_INSERT, ... */
  uint32_t table; /* first policy entry of the table */
  uint32_t entry; /* policy entry of the column if it is encrypted, or NO_ENTRY */
  int nested;     /* inside a view, trigger or common table expression */
} touch_t;

typedef enum guard_mode {
  GUARD_OFF = 0, /* statements of plung itself */
  GUARD_RECORD,  /* a client statement is being compiled */
  GUARD_EXEC     /* a client statement runs; nothing should be compiled now */
} guard_mode_t;

typedef struct guard {
  guard_mode_t mode;
  const plung_policy_t *policy;
  touch_t *touches;
  uint32_t touch_count;
  uint32_t touch_cap;
  int forbidden;           /* the statement may not run at all */
  plung_stmt_class_t kind; /* set by transaction control */
} guard_t;

struct plung_stmt {
  plung_dbconn_t *conn;
  sqlite3_stmt *native; /* NULL = unused */
  uint8_t *key;         /* map count, map and SQL text */
  size_t key_len;
  uint64_t last_use;
  uint64_t policy_version;
  plung_stmt_class_t kind;
  uint32_t param_count;
  uint32_t column_count;
  uint32_t *roles; /* policy entry or NO_ENTRY: parameters, then result columns */
};

/* Compiled statements kept per connection, and the longest one worth keeping. */
#define STMT_CACHE_CAP 64U
#define STMT_CACHE_MAX_SQL ((size_t)16U * 1024U)

struct plung_dbconn {
  sqlite3 *db;
  guard_t guard;
  plung_watch_fn watch;
  void *watch_user;
  /* Check of written rows. */
  const plung_policy_t *write_policy;
  int32_t *positions; /* column number of each policy entry, or -1 */
  uint64_t positions_policy;
  sqlite3_int64 positions_schema;
  sqlite3_stmt *schema_version;
  int write_refused;
  /* Compiled statements. */
  uint64_t clock;
  plung_stmt_t stmts[STMT_CACHE_CAP];
};

/* Set `fault` and return the status for it. */
int plung_fault_set(plung_fault_t *fault, plung_err_code_t code, const char *text);
/* Add the event to report with the fault. `entry` is the column concerned, or
 * NULL if it is not known. */
void plung_fault_event(plung_fault_t *fault, plung_event_kind_t kind,
                       const plung_policy_entry_t *entry);

/* The canonical (ASCII lower-case) form of a name from SQLite. Returns 0 if it
 * is too long to be a name of the policy. */
int plung_lower_name(const char *name, char out[PLUNG_NAME_MAX + 1U]);

/* Longest text of a datetime or decimal, with room to spare. */
#define STORED_TEXT_MAX 64U

/* The form in which a column without encryption stores a value: one of
 * SQLite's own types, with a pointer that is not NULL in strings and bytes. `out`
 * may point into `text`. Returns PLUNG_ERR_RANGE for
 * a date that has no four-digit year. */
int plung_stored_form(const plung_value_t *value, char text[STORED_TEXT_MAX], plung_value_t *out);

/* A copy for SQLite to free with plung_free(), or NULL. */
void *plung_copy(const void *bytes, size_t len);

/* Decide what stmt->native may do and fill in kind and roles; the guard has the
 * record of its compilation. */
int plung_analyse(plung_stmt_t *stmt, const plung_policy_t *policy, const plung_request_t *request,
                  plung_fault_t *fault);

#endif /* PLUNG_STATEMENT_IMPL_H */
