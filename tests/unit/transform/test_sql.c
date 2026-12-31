/*
 * The SQL lexer and parser: what they read, what they refuse, and that they
 * never accept something SQLite would read differently.
 */
#include <plung/plung_bytes.h>
#include <plung/plung_sql.h>
#include <plung/plung_status.h>

#include "plung_test.h"
#include "test_support.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int parse(const char *sql, plung_sql_t *out) {
  return plung_sql_parse(plung_bytes(sql, strlen(sql)), out);
}

/* ---- tokens ---- */

static void check_tokens(const char *sql, const plung_sql_token_type_t *types, size_t count) {
  plung_sql_lexer_t lexer = {plung_bytes(sql, strlen(sql)), 0U};
  size_t i;

  for (i = 0U; i < count; i++) {
    plung_sql_token_t token = plung_sql_next(&lexer);
    if (token.type != types[i]) {
      (void)fprintf(stderr, "in: %s, token %u\n", sql, (unsigned int)i);
    }
    PT_CHECK_EQ_INT(types[i], token.type);
  }
}

static void test_tokens(void) {
  static const plung_sql_token_type_t all[] = {
      PLUNG_SQL_WORD,  PLUNG_SQL_NAME,    PLUNG_SQL_NAME,    PLUNG_SQL_NAME,     PLUNG_SQL_STRING,
      PLUNG_SQL_BLOB,  PLUNG_SQL_INTEGER, PLUNG_SQL_INTEGER, PLUNG_SQL_FLOAT,    PLUNG_SQL_FLOAT,
      PLUNG_SQL_PARAM, PLUNG_SQL_PARAM,   PLUNG_SQL_PARAM,   PLUNG_SQL_OPERATOR, PLUNG_SQL_END};
  static const plung_sql_token_type_t comments[] = {PLUNG_SQL_WORD, PLUNG_SQL_WORD, PLUNG_SQL_END};
  static const plung_sql_token_type_t minus[] = {PLUNG_SQL_INTEGER, PLUNG_SQL_OPERATOR,
                                                 PLUNG_SQL_INTEGER, PLUNG_SQL_END};
  static const char *const bad[] = {"'open", "\"open", "[open", "`open",       "x'0",
                                    "x'0g'", "1_000",  "12ab",  "!",           "\\",
                                    "#",     "$a::b",  "@",     "\xef\xbb\xbf"};
  size_t i;

  check_tokens("a_1$ \"q\" [b c] `d` 'it''s' X'00ff' 12 0xAb 1.5 .5e-3 ? ?12 :name ->>", all,
               sizeof(all) / sizeof(all[0]));
  check_tokens("a --x\n b /* c ' \" */ -- end", comments, 3U);
  check_tokens("1-1", minus, 4U);
  for (i = 0U; i < sizeof(bad) / sizeof(bad[0]); i++) {
    static const plung_sql_token_type_t only_bad[] = {PLUNG_SQL_BAD};
    check_tokens(bad[i], only_bad, 1U);
  }
}

static void test_names(void) {
  static const struct {
    const char *text;
    const char *name;
  } cases[] = {{"UserS", "users"}, {"\"A\"\"B\"", "a\"b"}, {"[A]", "a"},
               {"`x``Y`", "x`y"},  {"'it''S'", "it's"},    {"\"\xc3\x84\"", "\xc3\x84"}};
  char out[16];
  size_t i;

  for (i = 0U; i < sizeof(cases) / sizeof(cases[0]); i++) {
    plung_sql_lexer_t lexer = {plung_bytes(cases[i].text, strlen(cases[i].text)), 0U};
    plung_sql_token_t token = plung_sql_next(&lexer);

    PT_CHECK_EQ_INT(PLUNG_OK, plung_sql_name(&token, out, sizeof(out)));
    PT_CHECK_STR_EQ(cases[i].name, out);
    PT_CHECK_EQ_INT(PLUNG_ERR_RANGE, plung_sql_name(&token, out, strlen(cases[i].name)));
  }
}

/* ---- statements ---- */

/* One line for each reference, parameter, target and result. */
static void describe(const plung_sql_t *sql, char *out, size_t cap) {
  static const char *const clauses[] = {"result", "where", "group", "order", "value"};
  static const char *const uses[] = {"other", "result", "null", "equal"};
  size_t len;
  uint32_t i;

  len = (size_t)snprintf(out, cap, "%d %s%s%s;", (int)sql->kind, plung_sql_text(sql, sql->table),
                         sql->distinct ? " distinct" : "", sql->ordinal ? " ordinal" : "");
  for (i = 0U; i < sql->ref_count && len < cap; i++) {
    len += (size_t)snprintf(out + len, cap - len, " ref %s %s %s;",
                            plung_sql_text(sql, sql->refs[i].name), clauses[sql->refs[i].clause],
                            uses[sql->refs[i].use]);
  }
  for (i = 0U; i < sql->param_count && len < cap; i++) {
    const plung_sql_param_t *param = &sql->params[i];
    const char *name = "-";

    if (param->column != PLUNG_SQL_NO_COLUMN) {
      uint32_t text =
          param->target ? sql->targets[param->column].name : sql->refs[param->column].name;
      name = (text != PLUNG_SQL_NO_COLUMN) ? plung_sql_text(sql, text) : "#";
    }
    len += (size_t)snprintf(out + len, cap - len, " ?%u%s%s;", (unsigned int)param->index,
                            param->target ? ">" : "=", name);
  }
  for (i = 0U; i < sql->target_count && len < cap; i++) {
    if (sql->targets[i].computed) {
      len += (size_t)snprintf(out + len, cap - len, " computed %u;", (unsigned int)i);
    }
  }
  for (i = 0U; i < sql->result_count && len < cap; i++) {
    const plung_sql_result_t *result = &sql->results[i];
    len += (size_t)snprintf(
        out + len, cap - len, " %s%s%s;",
        result->star                           ? "*"
        : (result->ref == PLUNG_SQL_NO_COLUMN) ? "expr"
                                               : plung_sql_text(sql, sql->refs[result->ref].name),
        (result->alias != PLUNG_SQL_NO_COLUMN) ? " as " : "",
        (result->alias != PLUNG_SQL_NO_COLUMN) ? plung_sql_text(sql, result->alias) : "");
  }
}

static void test_accepted(void) {
  static const struct {
    const char *sql;
    const char *meaning;
  } cases[] = {
      {"SELECT ssn, u.Name AS n FROM Users u WHERE id = ?",
       "0 users; ref ssn result result; ref name result result; ref id where equal; ?1=id; ssn; "
       "name as n;"},
      {"select * from main.\"users\" where ssn = ?2 and ?1 = email;",
       "0 users; ref ssn where equal; ref email where equal; ?2=ssn; ?1=email; *;"},
      {"SELECT DISTINCT users.* FROM users ORDER BY 1 DESC NULLS LAST LIMIT ? OFFSET 2",
       "0 users distinct ordinal; ?1=-; *;"},
      {"SELECT count(*), max(a) m FROM t WHERE a IS NOT NULL AND b ISNULL AND c NOT NULL",
       "0 t; ref a result other; ref a where null; ref b where null; ref c where null; expr; "
       "expr as m;"},
      {"SELECT a FROM t WHERE a IN (?, ?) OR a NOT IN (?, 1) OR a IS NOT ?",
       "0 t; ref a result result; ref a where equal; ref a where other; ref a where equal; ?1=a; "
       "?2=a; ?3=-; ?4=a; a;"},
      /* The result of a comparison is not the column any more. */
      {"SELECT a FROM t WHERE a = ? = ?",
       "0 t; ref a result result; ref a where equal; ?1=a; ?2=-; a;"},
      {"SELECT a FROM t WHERE a COLLATE nocase = ? OR a || 'x' = ? OR -a = ? OR a < ?",
       "0 t; ref a result result; ref a where other; ref a where other; ref a where other; ref a "
       "where other; ?1=-; ?2=-; ?3=-; ?4=-; a;"},
      {"SELECT a FROM t WHERE (a) = (?) AND NOT b = ?",
       "0 t; ref a result result; ref a where equal; ref b where equal; ?1=a; ?2=b; a;"},
      {"SELECT a FROM t WHERE b BETWEEN ? AND ? AND a = ?",
       "0 t; ref a result result; ref b where other; ref a where equal; ?1=-; ?2=-; ?3=a; a;"},
      {"SELECT a FROM t WHERE b LIKE ? ESCAPE '\\' AND a = ?",
       "0 t; ref a result result; ref b where other; ref a where equal; ?1=-; ?2=a; a;"},
      {"SELECT a FROM t GROUP BY a, 2 HAVING a = ? ORDER BY lower(a), b",
       "0 t ordinal; ref a result result; ref a group other; ref a group equal; ref a order "
       "other; ref b order other; ?1=a; a;"},
      {"SELECT CAST(a AS TEXT), 1 one, x'00' FROM t WHERE CURRENT_DATE > b",
       "0 t; ref a result other; ref b where other; expr; expr as one; expr;"},
      {"INSERT INTO t(a, b) VALUES (?, NULL), (?, 2) RETURNING a, *",
       "1 t; ref a result result; ?1>a; ?2>a; computed 1; a; *;"},
      {"INSERT OR IGNORE INTO t VALUES (?, ?)", "1 t; ?1>#; ?2>#;"},
      {"REPLACE INTO t(a) VALUES (?1)", "1 t; ?1>a;"},
      {"INSERT INTO t DEFAULT VALUES", "1 t;"},
      {"UPDATE t SET a = ?, b = b + ? WHERE a = ? RETURNING b",
       "2 t; ref b value other; ref a where equal; ref b result result; ?1>a; ?2=-; ?3=a; "
       "computed 1; b;"},
      {"UPDATE OR FAIL t AS x SET a = ? WHERE x.id = 1", "2 t; ref id where other; ?1>a;"},
      {"DELETE FROM t WHERE a = ?", "3 t; ref a where equal; ?1=a;"},
      {"DELETE FROM t", "3 t;"}};
  size_t i;

  for (i = 0U; i < sizeof(cases) / sizeof(cases[0]); i++) {
    char text[1024];
    plung_sql_t sql;

    PT_CHECK_EQ_INT(PLUNG_OK, parse(cases[i].sql, &sql));
    if (sql.table != PLUNG_SQL_NO_COLUMN) {
      describe(&sql, text, sizeof(text));
      PT_CHECK_STR_EQ(cases[i].meaning, text);
    }
    plung_sql_free(&sql);
  }
}

static void test_refused(void) {
  static const char *const cases[] = {"",
                                      ";",
                                      "SELECT 1",
                                      "SELECT a FROM t, u",
                                      "SELECT a FROM t JOIN u ON t.a = u.a",
                                      "SELECT a FROM (SELECT a FROM t)",
                                      "SELECT a FROM t WHERE a = (SELECT 1)",
                                      "SELECT a FROM t WHERE EXISTS (SELECT 1)",
                                      "SELECT a FROM t WHERE a IN (SELECT 1)",
                                      "SELECT a FROM t WHERE a IN u",
                                      "SELECT a FROM t UNION SELECT a FROM t",
                                      "WITH x AS (SELECT 1) SELECT a FROM t",
                                      "VALUES (1)",
                                      "SELECT CASE WHEN a THEN 1 END FROM t",
                                      "SELECT count(*) OVER () FROM t",
                                      "SELECT count(*) FILTER (WHERE a) FROM t",
                                      "SELECT a FROM t INDEXED BY i",
                                      "SELECT a FROM other.t",
                                      "SELECT x.a FROM t",
                                      "SELECT x.a, y.a, t.a FROM t",
                                      "SELECT main.t.a FROM t",
                                      "SELECT a FROM t WHERE (a, b) = (1, 2)",
                                      "SELECT a FROM t WHERE a = :name",
                                      "SELECT a FROM t WHERE a = ?0",
                                      "SELECT a FROM t WHERE a = ?32767",
                                      "SELECT a FROM t WHERE a = ?99999999999999999999",
                                      "SELECT a FROM t; SELECT a FROM t",
                                      "SELECT a FROM t WHERE a = 'open",
                                      "SELECT a FROM t WHERE a IS DISTINCT FROM ?",
                                      "SELECT a FROM t WHERE raise(ABORT, 'x')",
                                      "SELECT a FROM t WHERE",
                                      "SELECT FROM t",
                                      "SELECT a FROM t(1)",
                                      "SELECT a FROM ``",
                                      "SELECT \"\" FROM t",
                                      "SELECT a FROM t AS []",
                                      "INSERT INTO t(a, b) VALUES (1)",
                                      "INSERT INTO t(a) VALUES (1, 2)",
                                      "INSERT INTO t VALUES (1), (1, 2)",
                                      "INSERT INTO t SELECT * FROM u",
                                      "INSERT INTO t(a) VALUES (?) ON CONFLICT DO NOTHING",
                                      "INSERT INTO t AS x VALUES (1)",
                                      "UPDATE t SET (a, b) = (1, 2)",
                                      "UPDATE t SET a = 1 FROM u",
                                      "UPDATE t SET a = 1 ORDER BY a LIMIT 1",
                                      "DELETE FROM t WHERE a = 1 LIMIT 1",
                                      "EXPLAIN SELECT a FROM t",
                                      "CREATE TABLE t(a)",
                                      "PRAGMA user_version"};
  size_t i;

  for (i = 0U; i < sizeof(cases) / sizeof(cases[0]); i++) {
    plung_sql_t sql;
    int rc = parse(cases[i], &sql);

    if (rc != PLUNG_ERR_UNSUPPORTED) {
      (void)fprintf(stderr, "accepted: %s\n", cases[i]);
    }
    PT_CHECK_EQ_INT(PLUNG_ERR_UNSUPPORTED, rc);
    plung_sql_free(&sql);
  }
}

/* Deep nesting ends with an error, not with the stack. */
static void test_depth(void) {
  static char sql[200000];
  static const char *const openers[] = {"(", "-", "~", "NOT ", "f(", "+("};
  size_t i;

  for (i = 0U; i < sizeof(openers) / sizeof(openers[0]); i++) {
    size_t len = (size_t)snprintf(sql, sizeof(sql), "SELECT a FROM t WHERE ");
    plung_sql_t parsed;

    while (len + 16U < sizeof(sql)) {
      len += (size_t)snprintf(sql + len, sizeof(sql) - len, "%s", openers[i]);
    }
    PT_CHECK_EQ_INT(PLUNG_ERR_UNSUPPORTED, parse(sql, &parsed));
    plung_sql_free(&parsed);
  }
  {
    plung_sql_t parsed;
    PT_CHECK_EQ_INT(PLUNG_OK, parse("SELECT a FROM t WHERE ((((((((a = ?))))))))", &parsed));
    plung_sql_free(&parsed);
  }
}

/* Every prefix and every single-byte change is handled without a fault, which
 * the sanitizers check. */
static void test_mutations(void) {
  static const char text[] =
      "SELECT u.a AS \"b\", * FROM t u WHERE a = ?1 AND b IN (?, 'x''y') ORDER BY 1 LIMIT 2;";
  char copy[sizeof(text)];
  size_t i;
  unsigned int c;

  for (i = 0U; i < sizeof(text); i++) {
    plung_sql_t sql;
    char *exact = copy + sizeof(copy) - i; /* ends at the end of the array */

    memcpy(exact, text, i);
    (void)plung_sql_parse(plung_bytes(exact, i), &sql);
    plung_sql_free(&sql);
  }
  for (i = 0U; i < sizeof(text) - 1U; i++) {
    for (c = 0U; c < 256U; c++) {
      plung_sql_t sql;

      memcpy(copy, text, sizeof(text));
      copy[i] = (char)c;
      (void)plung_sql_parse(plung_bytes(copy, sizeof(text) - 1U), &sql);
      plung_sql_free(&sql);
    }
  }
  PT_CHECK(1);
}

/* A name in double quotes may be a value that a client has quoted wrongly. */
static void test_names_are_wiped(void) {
  static const char name[] = "a value in double quotes that is long enough to outlast the "
                             "bookkeeping of the allocator in freed memory";
  const plung_bytes_t part = plung_bytes(name + 60, 32U);
  char text[256];
  plung_sql_t sql;
  uintptr_t at;
  size_t size;

  (void)snprintf(text, sizeof(text), "SELECT \"%s\" FROM t", name);
  PT_CHECK_EQ_INT(PLUNG_OK, parse(text, &sql));
  at = (uintptr_t)sql.names;
  size = sql.names_cap;
  PT_CHECK_EQ_INT(1, pt_memory_contains(at, part, size));
  plung_sql_free(&sql);
  PT_CHECK(pt_memory_contains(at, part, size) != 1);
}

int main(void) {
  PT_RUN(test_tokens);
  PT_RUN(test_names);
  PT_RUN(test_accepted);
  PT_RUN(test_refused);
  PT_RUN(test_depth);
  PT_RUN(test_mutations);
  PT_RUN(test_names_are_wiped);
  return pt_report();
}
