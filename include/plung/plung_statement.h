/**
 * @file
 * Client statements: which may run, which of their parameters are encrypted
 * and which of their results are decrypted (docs/v1/wire-spec.md §7,
 * docs/v1/security.md §2).
 *
 * Two independent readings of a statement have to agree:
 *   - SQLite reports through its authorizer which tables and columns the
 *     statement touches, including those behind views, triggers and foreign
 *     keys;
 *   - this program's own parser (plung_sql.h), or for a query it cannot read
 *     the client's column map, says which parameter and which result belongs
 *     to which column.
 * A statement that touches no encrypted column runs unchanged. Everything
 * else runs only if both readings match exactly; the default answer is an
 * error. As a last check, a hook looks at each row that is written and lets
 * only ciphertext or NULL into an encrypted column.
 *
 * A plung_dbconn_t belongs to one thread at a time.
 */
#ifndef PLUNG_STATEMENT_H
#define PLUNG_STATEMENT_H

#include <plung/plung_bytes.h>
#include <plung/plung_db.h>
#include <plung/plung_err.h>
#include <plung/plung_event.h>
#include <plung/plung_policy.h>
#include <plung/plung_status.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct sqlite3;

/** What to tell the client about a failure. */
typedef struct plung_fault {
  plung_err_code_t code; /**< wire error code */
  const char *text;      /**< literal with at most one %d, never a value or SQL */
  int detail;            /**< for the %d */
  int fatal;             /**< the client broke the protocol: close the connection */
  plung_event_t event;   /**< to report, unless its kind is PLUNG_EVENT_NONE; without the ids */
} plung_fault_t;

/* ------------------------------------------------------------------ */
/* PREPARE                                                             */
/* ------------------------------------------------------------------ */

/** Contents of a PREPARE frame, borrowed from its payload. */
typedef struct plung_request {
  plung_bytes_t sql;  /**< statement text, valid UTF-8 */
  plung_bytes_t map;  /**< encoded column map entries */
  uint16_t map_count; /**< number of entries */
} plung_request_t;

/** Split and check a PREPARE payload. Returns PLUNG_ERR_FORMAT if it is
 * malformed. */
int plung_request_parse(plung_bytes_t payload, plung_request_t *out);

/** Take the next entry off a column map. Returns 1 with the "table.column"
 * text, or with an empty view for an unmapped position; 0 at the end. */
int plung_request_next(plung_bytes_t *map, plung_bytes_t *name);

/* ------------------------------------------------------------------ */
/* Connections                                                         */
/* ------------------------------------------------------------------ */

/** A database connection with its checks and compiled statements. Opaque. */
typedef struct plung_dbconn plung_dbconn_t;

/** Asked regularly while a statement runs; non-zero stops it. */
typedef int (*plung_watch_fn)(void *user);

/** Open a connection for client statements. */
int plung_dbconn_open(const char *path, plung_db_role_t role, plung_dbconn_t **out);
/** Close it and free its compiled statements. Accepts NULL. */
void plung_dbconn_close(plung_dbconn_t *conn);
/** The SQLite connection, for statements of plung itself. */
struct sqlite3 *plung_dbconn_db(plung_dbconn_t *conn);
/** Ask `watch` whether the running statement should go on. */
void plung_dbconn_set_watch(plung_dbconn_t *conn, plung_watch_fn watch, void *user);
/** Check rows written from now on against this policy, which has to stay valid
 * until the next call; NULL ends the checks. Call it inside the transaction
 * that writes. */
int plung_dbconn_check_writes(plung_dbconn_t *conn, const plung_policy_t *policy);
/** Whether a write since the last plung_dbconn_check_writes() would have put
 * something other than ciphertext into an encrypted column. The transaction
 * must be rolled back then. */
int plung_dbconn_write_refused(const plung_dbconn_t *conn);

/* ------------------------------------------------------------------ */
/* Statements                                                          */
/* ------------------------------------------------------------------ */

/** What a statement does. */
typedef enum plung_stmt_class {
  PLUNG_STMT_READ = 0, /**< reads only */
  PLUNG_STMT_WRITE,    /**< changes data or the schema */
  PLUNG_STMT_BEGIN,    /**< BEGIN of any kind */
  PLUNG_STMT_COMMIT,   /**< COMMIT or END */
  PLUNG_STMT_ROLLBACK, /**< ROLLBACK of the whole transaction */
  PLUNG_STMT_SAVEPOINT /**< SAVEPOINT, RELEASE or ROLLBACK TO */
} plung_stmt_class_t;

/** A checked, compiled statement. Opaque. */
typedef struct plung_stmt plung_stmt_t;

/**
 * Compile and check a statement against the schema as it is now. The caller has
 * a transaction open and `policy` is the one that belongs to it. The connection
 * keeps the statement for plung_stmt_get(); give it back with plung_stmt_done()
 * before asking for another. On failure `fault` is set.
 */
int plung_stmt_compile(plung_dbconn_t *conn, const plung_policy_t *policy,
                       const plung_request_t *request, plung_stmt_t **out, plung_fault_t *fault);
/**
 * As plung_stmt_compile(), or find the statement among the ones compiled before
 * under the same policy version. Such a one may be from before a change of the
 * schema. That shows in plung_stmt_step(), and until then
 * plung_stmt_describe() tells the old columns.
 */
int plung_stmt_get(plung_dbconn_t *conn, const plung_policy_t *policy,
                   const plung_request_t *request, plung_stmt_t **out, plung_fault_t *fault);
/** What it does. */
plung_stmt_class_t plung_stmt_class(const plung_stmt_t *stmt);
/** Number of parameters EXEC has to bring. */
uint16_t plung_stmt_param_count(const plung_stmt_t *stmt);
/** Number of result columns; 0 for a statement that returns no rows. */
uint32_t plung_stmt_column_count(const plung_stmt_t *stmt);
/** Create the PREPARED payload that describes it, with the statement id left 0:
 * parameters, result columns and their names. Free out->ptr with plung_free();
 * names may contain text of the statement, so wipe it first. */
int plung_stmt_describe(const plung_stmt_t *stmt, plung_buf_t *out, plung_fault_t *fault);

/** Bind all parameters from their wire encoding, which has to stay valid until
 * plung_stmt_done(), and encrypt those of encrypted columns. */
int plung_stmt_bind(plung_stmt_t *stmt, const plung_policy_t *policy, plung_bytes_t params,
                    plung_fault_t *fault);

/** Result of plung_stmt_step(). */
typedef enum plung_step {
  PLUNG_STEP_ERROR = -1, /**< `fault` says why */
  PLUNG_STEP_DONE = 0,   /**< finished */
  PLUNG_STEP_ROW = 1,    /**< a row is ready for plung_stmt_row() */
  PLUNG_STEP_STALE = 2   /**< the schema changed since it was compiled: call plung_stmt_done(),
                          * then get and bind it again. If that does not help, a part of it is
                          * not allowed, and `fault` says so */
} plung_step_t;

/** Run until the next row or the end. */
plung_step_t plung_stmt_step(plung_stmt_t *stmt, plung_fault_t *fault);
/** Append the current row in its wire encoding to `out`, with encrypted columns
 * decrypted. Returns PLUNG_ERR_RANGE, with out->len unchanged and `fault` not
 * set, if there is not enough room. */
int plung_stmt_row(plung_stmt_t *stmt, const plung_policy_t *policy, plung_buf_t *out,
                   plung_fault_t *fault);
/** Reset the statement and forget its parameters. */
void plung_stmt_done(plung_stmt_t *stmt);

/** Fill in `fault` for an SQLite result code. Returns the matching status. */
int plung_fault_sqlite(plung_fault_t *fault, int sqlite_rc);

#ifdef __cplusplus
}
#endif

#endif /* PLUNG_STATEMENT_H */
