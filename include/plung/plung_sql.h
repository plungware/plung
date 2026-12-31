/**
 * @file
 * The minimal SQL parser (docs/v1/decisions.md #3): it understands plain
 * statements on a single table and finds out which column each parameter and
 * each result belongs to.
 *
 *   SELECT ... FROM t [WHERE] [GROUP BY] [HAVING] [ORDER BY] [LIMIT]
 *   INSERT [OR ...] INTO t [(columns)] VALUES (...), ... [RETURNING ...]
 *   UPDATE [OR ...] t SET column = ..., ... [WHERE] [RETURNING ...]
 *   DELETE FROM t [WHERE] [RETURNING ...]
 *
 * Everything else (joins, subqueries, common table expressions, upserts,
 * CASE, window functions, ...) is PLUNG_ERR_UNSUPPORTED. The parser never
 * guesses: it reads the whole statement or gives up.
 *
 * It only describes the statement. What is allowed is decided in
 * plung_statement.h, where SQLite's own view of the statement must agree.
 */
#ifndef PLUNG_SQL_H
#define PLUNG_SQL_H

#include <plung/plung_bytes.h>
#include <plung/plung_status.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------ */
/* Tokens                                                              */
/* ------------------------------------------------------------------ */

/** Kind of a token. */
typedef enum plung_sql_token_type {
  PLUNG_SQL_END = 0, /**< end of the text */
  PLUNG_SQL_BAD,     /**< not SQL: an unfinished string, an illegal character */
  PLUNG_SQL_WORD,    /**< keyword or bare name */
  PLUNG_SQL_NAME,    /**< quoted name: "x", `x` or [x] */
  PLUNG_SQL_STRING,  /**< 'x' */
  PLUNG_SQL_BLOB,    /**< x'00' */
  PLUNG_SQL_INTEGER, /**< decimal or hexadecimal integer */
  PLUNG_SQL_FLOAT,   /**< number with a fraction or an exponent */
  PLUNG_SQL_PARAM,   /**< ?, ?NNN, :name, @name or $name */
  PLUNG_SQL_OPERATOR /**< operator or punctuation */
} plung_sql_token_type_t;

/** One token; the text is borrowed from the statement. */
typedef struct plung_sql_token {
  plung_sql_token_type_t type; /**< kind */
  plung_bytes_t text;          /**< characters, including quotes */
} plung_sql_token_t;

/** Position in a statement. */
typedef struct plung_sql_lexer {
  plung_bytes_t sql; /**< complete statement */
  size_t at;         /**< offset of the next character */
} plung_sql_lexer_t;

/** Next token; comments and white space are skipped. */
plung_sql_token_t plung_sql_next(plung_sql_lexer_t *lexer);
/** Whether the token is this keyword, given in capitals. A quoted name never
 * is a keyword. */
int plung_sql_is_word(const plung_sql_token_t *token, const char *keyword);
/** Whether the token is this operator. */
int plung_sql_is_operator(const plung_sql_token_t *token, const char *text);
/**
 * Name a WORD, NAME or STRING token stands for: unquoted and with ASCII
 * letters in lower case, since SQLite ignores their case. Returns
 * PLUNG_ERR_RANGE if it does not fit; `out` is NUL-terminated.
 */
int plung_sql_name(const plung_sql_token_t *token, char *out, size_t cap);

/* ------------------------------------------------------------------ */
/* Statements                                                          */
/* ------------------------------------------------------------------ */

/** Kind of a parsed statement. */
typedef enum plung_sql_kind {
  PLUNG_SQL_SELECT = 0, /**< SELECT */
  PLUNG_SQL_INSERT,     /**< INSERT or REPLACE */
  PLUNG_SQL_UPDATE,     /**< UPDATE */
  PLUNG_SQL_DELETE      /**< DELETE */
} plung_sql_kind_t;

/** Part of a statement in which a column is used. */
typedef enum plung_sql_clause {
  PLUNG_SQL_IN_RESULT = 0, /**< SELECT list or RETURNING */
  PLUNG_SQL_IN_WHERE,      /**< WHERE */
  PLUNG_SQL_IN_GROUP,      /**< GROUP BY or HAVING */
  PLUNG_SQL_IN_ORDER,      /**< ORDER BY */
  PLUNG_SQL_IN_VALUE       /**< right side of SET, VALUES, LIMIT */
} plung_sql_clause_t;

/** What is done with a column. */
typedef enum plung_sql_use {
  PLUNG_SQL_USE_OTHER = 0, /**< anything not listed here */
  PLUNG_SQL_USE_RESULT,    /**< returned unchanged as a result column */
  PLUNG_SQL_USE_NULL_TEST, /**< IS NULL or IS NOT NULL */
  PLUNG_SQL_USE_EQUAL      /**< only compared with parameters for equality or inequality */
} plung_sql_use_t;

/** No column. */
#define PLUNG_SQL_NO_COLUMN UINT32_MAX

/** One occurrence of a column in an expression. */
typedef struct plung_sql_ref {
  uint32_t name;             /**< for plung_sql_text() */
  plung_sql_clause_t clause; /**< where */
  plung_sql_use_t use;       /**< what for */
} plung_sql_ref_t;

/** One occurrence of a parameter. */
typedef struct plung_sql_param {
  uint32_t index;  /**< SQLite's number of the parameter, from 1 */
  uint32_t column; /**< column whose value it is or is compared with: an entry of `targets` if
                    * `target` is set, otherwise of `refs`; or PLUNG_SQL_NO_COLUMN */
  int target;      /**< the parameter is stored in the column */
} plung_sql_param_t;

/** One column that an INSERT or UPDATE writes. */
typedef struct plung_sql_target {
  uint32_t name; /**< for plung_sql_text(), or PLUNG_SQL_NO_COLUMN: the table's
                  * column at this position */
  int computed;  /**< in some row the value is neither a parameter nor NULL */
} plung_sql_target_t;

/** One result column. */
typedef struct plung_sql_result {
  int star;       /**< all columns of the table */
  uint32_t ref;   /**< the entry of `refs` it returns, or PLUNG_SQL_NO_COLUMN for an expression */
  uint32_t alias; /**< name after AS for plung_sql_text(), or PLUNG_SQL_NO_COLUMN */
} plung_sql_result_t;

/** A parsed statement. */
typedef struct plung_sql {
  plung_sql_kind_t kind;       /**< kind */
  uint32_t table;              /**< table for plung_sql_text() */
  int distinct;                /**< SELECT DISTINCT */
  int ordinal;                 /**< GROUP BY or ORDER BY names a result column by number */
  uint32_t row_width;          /**< INSERT: values per row */
  plung_sql_ref_t *refs;       /**< columns in expressions, in order */
  uint32_t ref_count;          /**< used entries of refs */
  plung_sql_param_t *params;   /**< parameters, in order */
  uint32_t param_count;        /**< used entries of params */
  plung_sql_target_t *targets; /**< columns written */
  uint32_t target_count;       /**< used entries of targets */
  plung_sql_result_t *results; /**< result columns */
  uint32_t result_count;       /**< used entries of results */
  char *names;                 /**< all names, each NUL-terminated */
  size_t names_cap;            /**< size of names, wiped by plung_sql_free() */
} plung_sql_t;

/** Most expressions inside one another, such as parentheses and arguments. */
#define PLUNG_SQL_MAX_DEPTH 64u

/** Parse one statement. Returns PLUNG_OK, PLUNG_ERR_UNSUPPORTED or
 * PLUNG_ERR_NOMEM. Free the result with plung_sql_free() in every case. */
int plung_sql_parse(plung_bytes_t sql, plung_sql_t *out);
/** Free the parts of a statement. */
void plung_sql_free(plung_sql_t *sql);
/** The canonical (lower-case) text of a name. */
const char *plung_sql_text(const plung_sql_t *sql, uint32_t name);

#ifdef __cplusplus
}
#endif

#endif /* PLUNG_SQL_H */
