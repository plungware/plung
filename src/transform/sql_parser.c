/*
 * Parser for single-table statements, see include/plung/plung_sql.h.
 *
 * It accepts less than SQLite and must never read a statement differently
 * than SQLite does. Precedence, from loosest to tightest:
 *
 *   OR | AND | NOT | = == != <> IS IN LIKE BETWEEN ... | < <= > >= |
 *   & | << >> | + - | * / % | || -> ->> | COLLATE | prefix ~ + -
 */
#include <plung/plung_alloc.h>
#include <plung/plung_bytes.h>
#include <plung/plung_mem.h>
#include <plung/plung_sql.h>
#include <plung/plung_status.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* SQLite's own limit for the number in "?NNN". */
#define MAX_PARAM 32766U

enum level {
  LEVEL_OR = 1,
  LEVEL_AND,
  LEVEL_NOT,
  LEVEL_EQUAL,
  LEVEL_COMPARE,
  LEVEL_BITS,
  LEVEL_SUM,
  LEVEL_PRODUCT,
  LEVEL_CONCAT,
  LEVEL_COLLATE,
  LEVEL_PREFIX
};

/* What an expression is, as far as anyone needs to know. */
typedef enum shape { SHAPE_OTHER = 0, SHAPE_COLUMN, SHAPE_PARAM, SHAPE_NULL } shape_t;

typedef struct operand {
  shape_t shape;
  uint32_t index; /* of refs or params */
} operand_t;

/* What comes next in an expression: its first operand, an operator, or the end
 * of an expression inside it. */
typedef enum state {
  STATE_OPERAND = 0,
  STATE_OPERATOR,
  STATE_GROUP,    /* ( ... ) */
  STATE_CAST,     /* CAST(... AS type) */
  STATE_ARGUMENT, /* of a function */
  STATE_RIGHT,    /* right side of an operator that is of no interest */
  STATE_EQUAL,    /* right side of = or <> */
  STATE_IS,       /* right side of IS */
  STATE_LIST,     /* item in the list of IN */
  STATE_LOW,      /* lower bound of BETWEEN */
  STATE_PATTERN   /* right side of LIKE and its relatives */
} state_t;

typedef struct expression {
  state_t state;
  int level;      /* its operators bind at least as tightly */
  int has_sign;   /* the first operand has a prefix operator */
  operand_t left; /* what has been read so far */
  /* List of IN. */
  uint32_t first_param;
  uint32_t items;
  int exact; /* a column and only parameters */
} expression_t;

typedef struct parser {
  plung_sql_lexer_t lexer; /* behind `token` */
  plung_sql_token_t token; /* the one to look at */
  plung_sql_t *out;
  size_t names_len;
  size_t names_cap;
  uint32_t refs_cap;
  uint32_t params_cap;
  uint32_t targets_cap;
  uint32_t results_cap;
  uint32_t last_param; /* highest parameter number so far */
  uint32_t depth;      /* used entries of `stack` */
  expression_t stack[PLUNG_SQL_MAX_DEPTH];
  uint32_t alias;         /* of the table */
  uint32_t qualifiers[2]; /* different names seen before a dot */
  uint32_t qualifier_count;
  plung_sql_clause_t clause;
  int sort_term; /* inside GROUP BY or ORDER BY, where a number means a result column */
  int rc;
} parser_t;

static const operand_t other = {SHAPE_OTHER, 0U};

/* ------------------------------------------------------------------ */
/* Tokens                                                              */
/* ------------------------------------------------------------------ */

static void fail(parser_t *p, int rc) {
  if (p->rc == PLUNG_OK) {
    p->rc = rc;
  }
}

static void unsupported(parser_t *p) { fail(p, PLUNG_ERR_UNSUPPORTED); }

/* After a failure everything looks like the end, so all loops stop. */
static void advance(parser_t *p) {
  p->token = plung_sql_next(&p->lexer);
  if (p->token.type == PLUNG_SQL_BAD) {
    unsupported(p);
  }
  if (p->rc != PLUNG_OK) {
    p->token.type = PLUNG_SQL_END;
    p->token.text.len = 0U;
  }
}

static int at_word(const parser_t *p, const char *keyword) {
  return plung_sql_is_word(&p->token, keyword);
}

static int at_operator(const parser_t *p, const char *text) {
  return plung_sql_is_operator(&p->token, text);
}

static int accept_word(parser_t *p, const char *keyword) {
  if (!at_word(p, keyword)) {
    return 0;
  }
  advance(p);
  return 1;
}

static int accept_operator(parser_t *p, const char *text) {
  if (!at_operator(p, text)) {
    return 0;
  }
  advance(p);
  return 1;
}

static void expect_word(parser_t *p, const char *keyword) {
  if (!accept_word(p, keyword)) {
    unsupported(p);
  }
}

static void expect_operator(parser_t *p, const char *text) {
  if (!accept_operator(p, text)) {
    unsupported(p);
  }
}

static plung_sql_token_t lookahead(const parser_t *p) {
  plung_sql_lexer_t copy = p->lexer;
  return plung_sql_next(&copy);
}

/* Keywords SQLite never takes for a name, and those that start something this
 * parser does not support. */
static int is_reserved(const plung_sql_token_t *token) {
  static const char *const words[] = {
      "ADD",     "ALL",     "ALTER",      "AND",         "AS",       "AUTOINCREMENT",
      "BETWEEN", "CASE",    "CHECK",      "COLLATE",     "COMMIT",   "CONSTRAINT",
      "CREATE",  "DEFAULT", "DEFERRABLE", "DELETE",      "DISTINCT", "DROP",
      "ELSE",    "ESCAPE",  "EXCEPT",     "EXISTS",      "FOREIGN",  "FROM",
      "GROUP",   "HAVING",  "IN",         "INDEX",       "INSERT",   "INTERSECT",
      "INTO",    "IS",      "ISNULL",     "JOIN",        "LIMIT",    "NOT",
      "NOTHING", "NOTNULL", "NULL",       "ON",          "OR",       "ORDER",
      "PRIMARY", "RAISE",   "REFERENCES", "RETURNING",   "SELECT",   "SET",
      "TABLE",   "THEN",    "TO",         "TRANSACTION", "UNION",    "UNIQUE",
      "UPDATE",  "USING",   "VALUES",     "WHEN",        "WHERE",    "WINDOW",
      "WITH"};
  size_t i;

  for (i = 0U; i < sizeof(words) / sizeof(words[0]); i++) {
    if (plung_sql_is_word(token, words[i])) {
      return 1;
    }
  }
  return 0;
}

static int at_name(const parser_t *p) {
  return p->token.type == PLUNG_SQL_NAME ||
         (p->token.type == PLUNG_SQL_WORD && !is_reserved(&p->token));
}

/* ------------------------------------------------------------------ */
/* Results                                                             */
/* ------------------------------------------------------------------ */

/* Make room for one more item. Returns the items, moved if necessary, or NULL
 * after a failure; `items` stays valid then. */
static void *grow(parser_t *p, void *items, uint32_t count, uint32_t *cap, size_t size) {
  size_t old_bytes = 0U;
  size_t bytes = 0U;
  uint32_t wanted;
  void *bigger;

  if (count < *cap) {
    return items;
  }
  wanted = (*cap == 0U) ? 8U : *cap * 2U; /* one item per token at most, far below 2^31 */
  if (plung_size_mul(*cap, size, &old_bytes) != 0 || plung_size_mul(wanted, size, &bytes) != 0) {
    fail(p, PLUNG_ERR_NOMEM);
    return NULL;
  }
  bigger = plung_malloc(bytes);
  if (bigger == NULL) {
    fail(p, PLUNG_ERR_NOMEM);
    return NULL;
  }
  if (old_bytes > 0U) {
    memcpy(bigger, items, old_bytes);
  }
  plung_free(items);
  *cap = wanted;
  return bigger;
}

/* Take the current token as a name. SQLite allows an empty one in quotes; no
 * rule of a policy can have it. */
static uint32_t take_name(parser_t *p) {
  uint32_t start = (uint32_t)p->names_len;

  if (!at_name(p) ||
      plung_sql_name(&p->token, p->out->names + start, p->names_cap - p->names_len) != PLUNG_OK ||
      p->out->names[start] == '\0') {
    unsupported(p);
    return PLUNG_SQL_NO_COLUMN;
  }
  p->names_len += strlen(p->out->names + start) + 1U;
  advance(p);
  return start;
}

static int same_name(const parser_t *p, uint32_t a, uint32_t b) {
  return a != PLUNG_SQL_NO_COLUMN && b != PLUNG_SQL_NO_COLUMN &&
         strcmp(p->out->names + a, p->out->names + b) == 0;
}

/* The table is known only later in a SELECT, so the names before dots are
 * collected and checked at the end. */
static void note_qualifier(parser_t *p, uint32_t name) {
  uint32_t i;

  for (i = 0U; i < p->qualifier_count; i++) {
    if (same_name(p, p->qualifiers[i], name)) {
      return;
    }
  }
  if (p->qualifier_count == 2U) {
    unsupported(p); /* there are only the table and its alias */
    return;
  }
  p->qualifiers[p->qualifier_count] = name;
  p->qualifier_count++;
}

static operand_t add_ref(parser_t *p, uint32_t name) {
  plung_sql_t *out = p->out;
  void *items = grow(p, out->refs, out->ref_count, &p->refs_cap, sizeof(*out->refs));
  operand_t result = {SHAPE_COLUMN, out->ref_count};

  if (items == NULL) {
    return other;
  }
  out->refs = (plung_sql_ref_t *)items;
  out->refs[out->ref_count].name = name;
  out->refs[out->ref_count].clause = p->clause;
  out->refs[out->ref_count].use = PLUNG_SQL_USE_OTHER;
  out->ref_count++;
  return result;
}

/* "?" is one more than the highest number so far, as in SQLite. */
static operand_t take_param(parser_t *p) {
  plung_sql_t *out = p->out;
  operand_t result = {SHAPE_PARAM, out->param_count};
  uint32_t number = 0U;
  void *items;
  size_t i;

  if (p->token.text.ptr[0] != '?') {
    unsupported(p); /* named parameters */
    return other;
  }
  for (i = 1U; i < p->token.text.len && number <= MAX_PARAM; i++) {
    number = number * 10U + (uint32_t)(p->token.text.ptr[i] - '0');
  }
  if (p->token.text.len == 1U) {
    number = p->last_param + 1U;
  }
  if (number == 0U || number > MAX_PARAM) {
    unsupported(p);
    return other;
  }
  items = grow(p, out->params, out->param_count, &p->params_cap, sizeof(*out->params));
  if (items == NULL) {
    return other;
  }
  if (number > p->last_param) {
    p->last_param = number;
  }
  out->params = (plung_sql_param_t *)items;
  out->params[out->param_count].index = number;
  out->params[out->param_count].column = PLUNG_SQL_NO_COLUMN;
  out->params[out->param_count].target = 0;
  out->param_count++;
  advance(p);
  return result;
}

static uint32_t add_target(parser_t *p, uint32_t name) {
  plung_sql_t *out = p->out;
  void *items = grow(p, out->targets, out->target_count, &p->targets_cap, sizeof(*out->targets));

  if (items == NULL) {
    return 0U;
  }
  out->targets = (plung_sql_target_t *)items;
  out->targets[out->target_count].name = name;
  out->targets[out->target_count].computed = 0;
  out->target_count++;
  return out->target_count - 1U;
}

/* ------------------------------------------------------------------ */
/* Expressions                                                         */
/* ------------------------------------------------------------------ */

/* Begin an expression of operators that bind at least as tightly as `level`. */
static void open_expression(parser_t *p, int level) {
  if (p->depth >= PLUNG_SQL_MAX_DEPTH) {
    unsupported(p);
    return;
  }
  memset(&p->stack[p->depth], 0, sizeof(p->stack[p->depth]));
  p->stack[p->depth].state = STATE_OPERAND;
  p->stack[p->depth].level = level;
  p->depth++;
}

/* Read an expression inside `e`; `state` says what to do with it then. */
static void read_nested(parser_t *p, state_t state, expression_t *e, int level) {
  e->state = state;
  open_expression(p, level);
}

/* `e` now consists of `operand`, and an operator may follow. */
static void set_operand(expression_t *e, operand_t operand) {
  e->left = e->has_sign ? other : operand;
  e->state = STATE_OPERATOR;
}

static void mark_equal(parser_t *p, operand_t column, operand_t param) {
  p->out->refs[column.index].use = PLUNG_SQL_USE_EQUAL;
  p->out->params[param.index].column = column.index;
}

static void compare_equal(parser_t *p, operand_t left, operand_t right) {
  if (left.shape == SHAPE_COLUMN && right.shape == SHAPE_PARAM) {
    mark_equal(p, left, right);
  } else if (left.shape == SHAPE_PARAM && right.shape == SHAPE_COLUMN) {
    mark_equal(p, right, left);
  }
}

static void test_null(parser_t *p, operand_t operand) {
  if (operand.shape == SHAPE_COLUMN) {
    p->out->refs[operand.index].use = PLUNG_SQL_USE_NULL_TEST;
  }
}

/* ---- operands ---- */

/* The expression in a CAST has been read. */
static void finish_cast(parser_t *p) {
  uint32_t nested = 0U;

  expect_word(p, "AS");
  while (p->token.type != PLUNG_SQL_END && (nested > 0U || !at_operator(p, ")"))) {
    if (at_operator(p, "(")) {
      nested++;
    } else if (at_operator(p, ")")) {
      nested--;
    } else if (p->token.type != PLUNG_SQL_WORD && p->token.type != PLUNG_SQL_INTEGER &&
               !at_operator(p, ",")) {
      unsupported(p);
    }
    advance(p);
  }
  expect_operator(p, ")");
}

/* All arguments have been read. */
static void finish_call(parser_t *p) {
  expect_operator(p, ")");
  if (at_word(p, "OVER") || at_word(p, "FILTER")) {
    unsupported(p);
  }
}

/* The token is a name with "(" behind it. */
static void read_call(parser_t *p, expression_t *e) {
  if (accept_word(p, "CAST")) {
    advance(p);
    read_nested(p, STATE_CAST, e, LEVEL_OR);
    return;
  }
  if (!at_name(p)) {
    unsupported(p);
    return;
  }
  advance(p);
  advance(p);
  if (accept_operator(p, "*") || at_operator(p, ")")) {
    finish_call(p);
    set_operand(e, other);
  } else {
    (void)accept_word(p, "DISTINCT");
    read_nested(p, STATE_ARGUMENT, e, LEVEL_OR);
  }
}

static operand_t take_column(parser_t *p) {
  uint32_t name = take_name(p);

  if (accept_operator(p, ".")) {
    note_qualifier(p, name);
    name = take_name(p);
    if (at_operator(p, ".")) {
      unsupported(p); /* schema.table.column */
    }
  }
  return (p->rc == PLUNG_OK) ? add_ref(p, name) : other;
}

static void read_word(parser_t *p, expression_t *e) {
  static const operand_t null = {SHAPE_NULL, 0U};
  plung_sql_token_t next = lookahead(p);

  if (accept_word(p, "NULL")) {
    set_operand(e, null);
  } else if (accept_word(p, "CURRENT_DATE") || accept_word(p, "CURRENT_TIME") ||
             accept_word(p, "CURRENT_TIMESTAMP")) {
    set_operand(e, other);
  } else if (plung_sql_is_operator(&next, "(")) {
    read_call(p, e);
  } else {
    set_operand(e, take_column(p));
  }
}

static void read_operand(parser_t *p, expression_t *e) {
  if (at_word(p, "NOT")) {
    if (e->level > LEVEL_NOT) {
      unsupported(p);
    }
    advance(p);
    read_nested(p, STATE_RIGHT, e, LEVEL_NOT);
    return;
  }
  while (accept_operator(p, "-") || accept_operator(p, "+") || accept_operator(p, "~")) {
    e->has_sign = 1;
  }
  switch (p->token.type) {
  case PLUNG_SQL_INTEGER:
    if (p->sort_term) {
      p->out->ordinal = 1;
    }
    advance(p);
    set_operand(e, other);
    break;
  case PLUNG_SQL_STRING:
  case PLUNG_SQL_BLOB:
  case PLUNG_SQL_FLOAT:
    advance(p);
    set_operand(e, other);
    break;
  case PLUNG_SQL_PARAM:
    set_operand(e, take_param(p));
    break;
  case PLUNG_SQL_WORD:
  case PLUNG_SQL_NAME:
    read_word(p, e);
    break;
  default:
    expect_operator(p, "(");
    read_nested(p, STATE_GROUP, e, LEVEL_OR);
    break;
  }
}

/* ---- operators ---- */

/* Only a list of parameters keeps the comparison exact. */
static void finish_list(parser_t *p, const expression_t *e) {
  uint32_t i;

  expect_operator(p, ")");
  if (!e->exact || p->rc != PLUNG_OK) {
    return;
  }
  p->out->refs[e->left.index].use = PLUNG_SQL_USE_EQUAL;
  for (i = 0U; i < e->items; i++) {
    p->out->params[e->first_param + i].column = e->left.index;
  }
}

/* "IN" has been read. */
static void read_list(parser_t *p, expression_t *e) {
  expect_operator(p, "(");
  e->first_param = p->out->param_count;
  e->items = 0U;
  e->exact = e->left.shape == SHAPE_COLUMN;
  if (at_operator(p, ")")) {
    finish_list(p, e);
    e->left = other;
  } else {
    read_nested(p, STATE_LIST, e, LEVEL_OR);
  }
}

/* The operators that may have NOT in front. Returns 0 if there is none. */
static int read_negatable(parser_t *p, expression_t *e) {
  if (accept_word(p, "IN")) {
    read_list(p, e);
  } else if (accept_word(p, "BETWEEN")) {
    read_nested(p, STATE_LOW, e, LEVEL_COMPARE);
  } else if (accept_word(p, "LIKE") || accept_word(p, "GLOB") || accept_word(p, "REGEXP") ||
             accept_word(p, "MATCH")) {
    read_nested(p, STATE_PATTERN, e, LEVEL_COMPARE);
  } else {
    return 0;
  }
  return 1;
}

/* An operator of the equality group. Returns 0 if there is none. */
static int read_equality(parser_t *p, expression_t *e) {
  if (accept_operator(p, "=") || accept_operator(p, "==") || accept_operator(p, "<>") ||
      accept_operator(p, "!=")) {
    read_nested(p, STATE_EQUAL, e, LEVEL_COMPARE);
  } else if (accept_word(p, "IS")) {
    (void)accept_word(p, "NOT");
    read_nested(p, STATE_IS, e, LEVEL_COMPARE); /* DISTINCT FROM ends here */
  } else if (accept_word(p, "ISNULL") || accept_word(p, "NOTNULL")) {
    test_null(p, e->left);
    e->left = other;
  } else if (accept_word(p, "NOT")) {
    if (accept_word(p, "NULL")) {
      test_null(p, e->left);
      e->left = other;
    } else if (!read_negatable(p, e)) {
      unsupported(p);
    }
  } else {
    return read_negatable(p, e);
  }
  return 1;
}

/* Level of the plain binary operator at the token, or 0. */
static int binary_level(const parser_t *p) {
  static const struct {
    const char *text;
    int level;
  } operators[] = {
      {"<", LEVEL_COMPARE}, {"<=", LEVEL_COMPARE}, {">", LEVEL_COMPARE}, {">=", LEVEL_COMPARE},
      {"&", LEVEL_BITS},    {"|", LEVEL_BITS},     {"<<", LEVEL_BITS},   {">>", LEVEL_BITS},
      {"+", LEVEL_SUM},     {"-", LEVEL_SUM},      {"*", LEVEL_PRODUCT}, {"/", LEVEL_PRODUCT},
      {"%", LEVEL_PRODUCT}, {"||", LEVEL_CONCAT},  {"->", LEVEL_CONCAT}, {"->>", LEVEL_CONCAT}};
  size_t i;

  if (at_word(p, "OR")) {
    return LEVEL_OR;
  }
  if (at_word(p, "AND")) {
    return LEVEL_AND;
  }
  if (p->token.type != PLUNG_SQL_OPERATOR) {
    return 0;
  }
  for (i = 0U; i < sizeof(operators) / sizeof(operators[0]); i++) {
    if (at_operator(p, operators[i].text)) {
      return operators[i].level;
    }
  }
  return 0;
}

/* Returns 0 at the end of the expression. */
static int read_operator(parser_t *p, expression_t *e) {
  int binary = binary_level(p);

  if (binary != 0 && binary >= e->level) {
    advance(p);
    read_nested(p, STATE_RIGHT, e, binary + 1);
    return 1;
  }
  if (e->level <= LEVEL_COLLATE && accept_word(p, "COLLATE")) {
    (void)take_name(p);
    e->left = other;
    return 1;
  }
  return e->level <= LEVEL_EQUAL && read_equality(p, e);
}

/* ---- the machine ---- */

/* The expression inside `e` has been read and is `value`. */
static void resume(parser_t *p, expression_t *e, operand_t value) {
  switch (e->state) {
  case STATE_GROUP:
    expect_operator(p, ")");
    set_operand(e, value);
    return;
  case STATE_ARGUMENT:
    if (accept_operator(p, ",")) {
      open_expression(p, LEVEL_OR);
      return;
    }
    finish_call(p);
    break;
  case STATE_LIST:
    e->exact = e->exact && value.shape == SHAPE_PARAM;
    e->items++;
    if (accept_operator(p, ",")) {
      open_expression(p, LEVEL_OR);
      return;
    }
    finish_list(p, e);
    break;
  case STATE_CAST:
    finish_cast(p);
    break;
  case STATE_LOW:
    expect_word(p, "AND");
    read_nested(p, STATE_RIGHT, e, LEVEL_COMPARE);
    return;
  case STATE_PATTERN:
    if (accept_word(p, "ESCAPE")) {
      read_nested(p, STATE_RIGHT, e, LEVEL_COMPARE);
      return;
    }
    break;
  case STATE_IS:
    if (value.shape == SHAPE_NULL) {
      test_null(p, e->left);
      break;
    }
    compare_equal(p, e->left, value);
    break;
  case STATE_EQUAL:
    compare_equal(p, e->left, value);
    break;
  default: /* STATE_RIGHT: the operator says nothing about a column */
    break;
  }
  set_operand(e, other);
}

/* Expressions inside others are kept on a stack of limited size. */
static operand_t parse_expr(parser_t *p) {
  operand_t value = other;

  p->depth = 0U;
  open_expression(p, LEVEL_OR);
  while (p->depth > 0U && p->rc == PLUNG_OK) {
    expression_t *e = &p->stack[p->depth - 1U];

    if (e->state == STATE_OPERAND) {
      read_operand(p, e);
    } else if (!read_operator(p, e)) {
      value = e->left;
      p->depth--;
      if (p->depth > 0U) {
        resume(p, &p->stack[p->depth - 1U], value);
      }
    }
  }
  return (p->rc == PLUNG_OK) ? value : other;
}

/* ------------------------------------------------------------------ */
/* Clauses                                                             */
/* ------------------------------------------------------------------ */

static void parse_table(parser_t *p) {
  uint32_t name = take_name(p);

  if (accept_operator(p, ".")) {
    if (name == PLUNG_SQL_NO_COLUMN || strcmp(p->out->names + name, "main") != 0) {
      unsupported(p);
    }
    name = take_name(p);
  }
  p->out->table = name;
}

static void parse_table_alias(parser_t *p) {
  if (accept_word(p, "AS") || at_name(p)) {
    p->alias = take_name(p);
  }
}

static int parse_star(parser_t *p) {
  plung_sql_lexer_t behind = p->lexer;
  plung_sql_token_t dot;
  plung_sql_token_t star;

  if (accept_operator(p, "*")) {
    return 1;
  }
  dot = plung_sql_next(&behind);
  star = plung_sql_next(&behind);
  if (!at_name(p) || !plung_sql_is_operator(&dot, ".") || !plung_sql_is_operator(&star, "*")) {
    return 0;
  }
  note_qualifier(p, take_name(p));
  advance(p);
  advance(p);
  return 1;
}

static void parse_result(parser_t *p) {
  plung_sql_result_t result = {0, PLUNG_SQL_NO_COLUMN, PLUNG_SQL_NO_COLUMN};
  plung_sql_t *out = p->out;
  void *items;

  if (parse_star(p)) {
    result.star = 1;
  } else {
    operand_t value = parse_expr(p);

    if (value.shape == SHAPE_COLUMN && p->rc == PLUNG_OK) {
      result.ref = value.index;
      out->refs[value.index].use = PLUNG_SQL_USE_RESULT;
    }
    if (accept_word(p, "AS") || at_name(p)) {
      result.alias = take_name(p);
    }
  }
  items = grow(p, out->results, out->result_count, &p->results_cap, sizeof(*out->results));
  if (items == NULL) {
    return;
  }
  out->results = (plung_sql_result_t *)items;
  out->results[out->result_count] = result;
  out->result_count++;
}

static void parse_results(parser_t *p) {
  p->clause = PLUNG_SQL_IN_RESULT;
  do {
    parse_result(p);
  } while (accept_operator(p, ","));
}

static void parse_where(parser_t *p) {
  if (accept_word(p, "WHERE")) {
    p->clause = PLUNG_SQL_IN_WHERE;
    (void)parse_expr(p);
  }
}

static void parse_returning(parser_t *p) {
  if (accept_word(p, "RETURNING")) {
    parse_results(p);
  }
}

static void parse_sort_terms(parser_t *p, plung_sql_clause_t clause) {
  expect_word(p, "BY");
  p->clause = clause;
  p->sort_term = 1;
  do {
    (void)parse_expr(p);
    if (clause == PLUNG_SQL_IN_ORDER) {
      if (!accept_word(p, "ASC")) {
        (void)accept_word(p, "DESC");
      }
      if (accept_word(p, "NULLS") && !accept_word(p, "FIRST")) {
        expect_word(p, "LAST");
      }
    }
  } while (accept_operator(p, ","));
  p->sort_term = 0;
}

static void parse_select(parser_t *p) {
  p->out->kind = PLUNG_SQL_SELECT;
  if (accept_word(p, "DISTINCT")) {
    p->out->distinct = 1;
  } else {
    (void)accept_word(p, "ALL");
  }
  parse_results(p);
  expect_word(p, "FROM");
  parse_table(p);
  parse_table_alias(p);
  parse_where(p);
  if (accept_word(p, "GROUP")) {
    parse_sort_terms(p, PLUNG_SQL_IN_GROUP);
  }
  if (accept_word(p, "HAVING")) {
    p->clause = PLUNG_SQL_IN_GROUP;
    (void)parse_expr(p);
  }
  if (accept_word(p, "ORDER")) {
    parse_sort_terms(p, PLUNG_SQL_IN_ORDER);
  }
  if (accept_word(p, "LIMIT")) {
    p->clause = PLUNG_SQL_IN_VALUE;
    (void)parse_expr(p);
    if (accept_word(p, "OFFSET") || accept_operator(p, ",")) {
      (void)parse_expr(p);
    }
  }
}

/* The value of one target column. */
static void parse_value(parser_t *p, uint32_t target) {
  operand_t value;

  p->clause = PLUNG_SQL_IN_VALUE;
  value = parse_expr(p);
  if (p->rc != PLUNG_OK) {
    return;
  }
  if (value.shape == SHAPE_PARAM) {
    p->out->params[value.index].column = target;
    p->out->params[value.index].target = 1;
  } else if (value.shape != SHAPE_NULL) {
    p->out->targets[target].computed = 1;
  }
}

static void parse_row(parser_t *p, int named, int first) {
  uint32_t width = 0U;

  expect_operator(p, "(");
  do {
    if (!named && first) {
      (void)add_target(p, PLUNG_SQL_NO_COLUMN);
    }
    if (width >= p->out->target_count) {
      unsupported(p);
    }
    if (p->rc == PLUNG_OK) {
      parse_value(p, width);
    }
    width++;
  } while (accept_operator(p, ","));
  expect_operator(p, ")");
  if (width != p->out->target_count) {
    unsupported(p);
  }
}

/* OR ROLLBACK, OR ABORT, ... after INSERT or UPDATE. */
static void parse_conflict(parser_t *p) {
  if (accept_word(p, "OR") && !accept_word(p, "ROLLBACK") && !accept_word(p, "ABORT") &&
      !accept_word(p, "FAIL") && !accept_word(p, "IGNORE")) {
    expect_word(p, "REPLACE");
  }
}

static void parse_insert(parser_t *p) {
  int named = 0;
  int first = 1;

  p->out->kind = PLUNG_SQL_INSERT;
  expect_word(p, "INTO");
  parse_table(p);
  if (accept_operator(p, "(")) {
    named = 1;
    do {
      (void)add_target(p, take_name(p));
    } while (accept_operator(p, ","));
    expect_operator(p, ")");
  }
  if (!named && accept_word(p, "DEFAULT")) {
    expect_word(p, "VALUES");
  } else {
    expect_word(p, "VALUES");
    do {
      parse_row(p, named, first);
      first = 0;
    } while (accept_operator(p, ","));
  }
  p->out->row_width = p->out->target_count;
  parse_returning(p); /* ON CONFLICT ends here */
}

static void parse_update(parser_t *p) {
  p->out->kind = PLUNG_SQL_UPDATE;
  parse_conflict(p);
  parse_table(p);
  parse_table_alias(p);
  expect_word(p, "SET");
  do {
    uint32_t target = add_target(p, take_name(p));

    expect_operator(p, "=");
    if (p->rc == PLUNG_OK) {
      parse_value(p, target);
    }
  } while (accept_operator(p, ","));
  parse_where(p);
  parse_returning(p);
}

static void parse_delete(parser_t *p) {
  p->out->kind = PLUNG_SQL_DELETE;
  expect_word(p, "FROM");
  parse_table(p);
  parse_table_alias(p);
  parse_where(p);
  parse_returning(p);
}

static void parse_statement(parser_t *p) {
  uint32_t i;

  if (accept_word(p, "SELECT")) {
    parse_select(p);
  } else if (accept_word(p, "INSERT")) {
    parse_conflict(p);
    parse_insert(p);
  } else if (accept_word(p, "REPLACE")) {
    parse_insert(p);
  } else if (accept_word(p, "UPDATE")) {
    parse_update(p);
  } else if (accept_word(p, "DELETE")) {
    parse_delete(p);
  } else {
    unsupported(p);
  }
  while (accept_operator(p, ";")) {
  }
  if (p->token.type != PLUNG_SQL_END) {
    unsupported(p);
  }
  for (i = 0U; i < p->qualifier_count; i++) {
    if (!same_name(p, p->qualifiers[i], p->out->table) &&
        !same_name(p, p->qualifiers[i], p->alias)) {
      unsupported(p);
    }
  }
}

int plung_sql_parse(plung_bytes_t sql, plung_sql_t *out) {
  parser_t p;

  memset(out, 0, sizeof(*out));
  out->table = PLUNG_SQL_NO_COLUMN;
  memset(&p, 0, sizeof(p));
  p.out = out;
  p.alias = PLUNG_SQL_NO_COLUMN;
  p.lexer.sql = sql;
  /* A name is no longer than its token. With the NUL that is at most two bytes
   * per character of the statement. */
  if (sql.len > UINT32_MAX / 4U || plung_size_mul(sql.len + 1U, 2U, &p.names_cap) != 0) {
    return PLUNG_ERR_UNSUPPORTED;
  }
  out->names = (char *)plung_malloc(p.names_cap);
  if (out->names == NULL) {
    return PLUNG_ERR_NOMEM;
  }
  out->names_cap = p.names_cap;
  advance(&p);
  parse_statement(&p);
  return p.rc;
}

void plung_sql_free(plung_sql_t *sql) {
  plung_free(sql->refs);
  plung_free(sql->params);
  plung_free(sql->targets);
  plung_free(sql->results);
  if (sql->names != NULL) {
    plung_memzero(sql->names, sql->names_cap);
  }
  plung_free(sql->names);
  memset(sql, 0, sizeof(*sql));
  sql->table = PLUNG_SQL_NO_COLUMN;
}

const char *plung_sql_text(const plung_sql_t *sql, uint32_t name) { return sql->names + name; }
