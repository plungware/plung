/* SQL tokens as SQLite reads them, see include/plung/plung_sql.h. */
#include <plung/plung_bytes.h>
#include <plung/plung_sql.h>
#include <plung/plung_status.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>

static int is_digit(uint8_t c) { return c >= '0' && c <= '9'; }

static int is_hex(uint8_t c) {
  return is_digit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

/* Bytes of multi-byte UTF-8 characters count as letters, as in SQLite. */
static int is_name_start(uint8_t c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c >= 0x80U;
}

static int is_name_char(uint8_t c) { return is_name_start(c) || is_digit(c) || c == '$'; }

static uint8_t lower(uint8_t c) { return (c >= 'A' && c <= 'Z') ? (uint8_t)(c + 32U) : c; }

/* Character at an offset, or 0 beyond the end. */
static uint8_t peek(const plung_sql_lexer_t *lexer, size_t offset) {
  size_t left = lexer->sql.len - lexer->at;
  return (offset < left) ? lexer->sql.ptr[lexer->at + offset] : 0U;
}

static void skip_line(plung_sql_lexer_t *lexer) {
  while (lexer->at < lexer->sql.len && lexer->sql.ptr[lexer->at] != '\n') {
    lexer->at++;
  }
}

/* An unfinished comment ends with the text, which SQLite accepts too. */
static void skip_comment(plung_sql_lexer_t *lexer) {
  lexer->at += 2U;
  while (lexer->at < lexer->sql.len) {
    if (peek(lexer, 0U) == '*' && peek(lexer, 1U) == '/') {
      lexer->at += 2U;
      return;
    }
    lexer->at++;
  }
}

static void skip_space(plung_sql_lexer_t *lexer) {
  while (lexer->at < lexer->sql.len) {
    uint8_t c = peek(lexer, 0U);

    if (c == ' ' || (c >= '\t' && c <= '\r' && c != '\v')) {
      lexer->at++;
    } else if (c == '-' && peek(lexer, 1U) == '-') {
      skip_line(lexer);
    } else if (c == '/' && peek(lexer, 1U) == '*') {
      skip_comment(lexer);
    } else {
      return;
    }
  }
}

/* Length of the quoted token here, which ends with `quote`; doubling it escapes it,
 * except for the bracket. 0 if it is not closed. */
static size_t quoted_length(const plung_sql_lexer_t *lexer, uint8_t quote) {
  size_t left = lexer->sql.len - lexer->at;
  size_t i = 1U;

  while (i < left) {
    if (peek(lexer, i) == quote) {
      if (quote == ']' || peek(lexer, i + 1U) != quote) {
        return i + 1U;
      }
      i++;
    }
    i++;
  }
  return 0U;
}

static size_t digits(const plung_sql_lexer_t *lexer, size_t i) {
  while (is_digit(peek(lexer, i))) {
    i++;
  }
  return i;
}

/* Digit separators ("1_000") are left out: they end up as a bad token. */
static size_t number_length(const plung_sql_lexer_t *lexer, plung_sql_token_type_t *type) {
  size_t i = 0U;

  *type = PLUNG_SQL_INTEGER;
  if (peek(lexer, 0U) == '0' && lower(peek(lexer, 1U)) == 'x' && is_hex(peek(lexer, 2U))) {
    i = 2U;
    while (is_hex(peek(lexer, i))) {
      i++;
    }
  } else {
    i = digits(lexer, 0U);
    if (peek(lexer, i) == '.') {
      *type = PLUNG_SQL_FLOAT;
      i = digits(lexer, i + 1U);
    }
    if (lower(peek(lexer, i)) == 'e') {
      size_t sign = (peek(lexer, i + 1U) == '+' || peek(lexer, i + 1U) == '-') ? 1U : 0U;
      if (is_digit(peek(lexer, i + 1U + sign))) {
        *type = PLUNG_SQL_FLOAT;
        i = digits(lexer, i + 1U + sign);
      }
    }
  }
  if (is_name_char(peek(lexer, i))) {
    *type = PLUNG_SQL_BAD;
  }
  return i;
}

/* "::" and "(...)" in Tcl-style parameters are left out on purpose. */
static size_t param_length(const plung_sql_lexer_t *lexer, plung_sql_token_type_t *type) {
  size_t i = 1U;

  *type = PLUNG_SQL_PARAM;
  if (peek(lexer, 0U) == '?') {
    return digits(lexer, 1U);
  }
  while (is_name_char(peek(lexer, i))) {
    i++;
  }
  if (i == 1U || peek(lexer, i) == ':' || peek(lexer, i) == '(') {
    *type = PLUNG_SQL_BAD;
  }
  return i;
}

static size_t operator_length(const plung_sql_lexer_t *lexer, plung_sql_token_type_t *type) {
  static const char *const long_first[] = {
      "->>", "->", "||", "<=", "<>", "<<", ">=", ">>", "==", "!=", "(", ")", ",",
      ".",   ";",  "+",  "-",  "*",  "/",  "%",  "=",  "<",  ">",  "&", "|", "~"};
  size_t left = lexer->sql.len - lexer->at;
  size_t i;

  *type = PLUNG_SQL_OPERATOR;
  for (i = 0U; i < sizeof(long_first) / sizeof(long_first[0]); i++) {
    size_t len = strlen(long_first[i]);
    if (len <= left && memcmp(lexer->sql.ptr + lexer->at, long_first[i], len) == 0) {
      return len;
    }
  }
  *type = PLUNG_SQL_BAD;
  return 1U;
}

static size_t blob_length(const plung_sql_lexer_t *lexer, plung_sql_token_type_t *type) {
  size_t i = 2U;

  while (is_hex(peek(lexer, i))) {
    i++;
  }
  if (peek(lexer, i) != '\'' || i % 2U != 0U) {
    *type = PLUNG_SQL_BAD;
    return i;
  }
  *type = PLUNG_SQL_BLOB;
  return i + 1U;
}

static size_t quoted(const plung_sql_lexer_t *lexer, uint8_t c, plung_sql_token_type_t *type) {
  size_t len = quoted_length(lexer, (c == '[') ? (uint8_t)']' : c);

  *type = (c == '\'') ? PLUNG_SQL_STRING : PLUNG_SQL_NAME;
  if (len == 0U) {
    *type = PLUNG_SQL_BAD;
    return 1U;
  }
  return len;
}

plung_sql_token_t plung_sql_next(plung_sql_lexer_t *lexer) {
  plung_sql_token_t token = {PLUNG_SQL_END, {NULL, 0U}};
  size_t len = 0U;
  uint8_t c;

  skip_space(lexer);
  if (lexer->at >= lexer->sql.len) {
    return token;
  }
  c = peek(lexer, 0U);
  if (c == 0xEFU && peek(lexer, 1U) == 0xBBU && peek(lexer, 2U) == 0xBFU) {
    token.type = PLUNG_SQL_BAD; /* SQLite skips a byte order mark, other readers do not */
    len = 3U;
  } else if (c == '\'' || c == '"' || c == '`' || c == '[') {
    len = quoted(lexer, c, &token.type);
  } else if (lower(c) == 'x' && peek(lexer, 1U) == '\'') {
    len = blob_length(lexer, &token.type);
  } else if (is_name_start(c)) {
    token.type = PLUNG_SQL_WORD;
    while (is_name_char(peek(lexer, len))) {
      len++;
    }
  } else if (is_digit(c) || (c == '.' && is_digit(peek(lexer, 1U)))) {
    len = number_length(lexer, &token.type);
  } else if (c == '?' || c == ':' || c == '@' || c == '$') {
    len = param_length(lexer, &token.type);
  } else {
    len = operator_length(lexer, &token.type);
  }
  token.text = plung_bytes(lexer->sql.ptr + lexer->at, len);
  lexer->at += len;
  return token;
}

int plung_sql_is_word(const plung_sql_token_t *token, const char *keyword) {
  size_t i;

  if (token->type != PLUNG_SQL_WORD || strlen(keyword) != token->text.len) {
    return 0;
  }
  for (i = 0U; i < token->text.len; i++) {
    if (lower(token->text.ptr[i]) != lower((uint8_t)keyword[i])) {
      return 0;
    }
  }
  return 1;
}

int plung_sql_is_operator(const plung_sql_token_t *token, const char *text) {
  return token->type == PLUNG_SQL_OPERATOR && strlen(text) == token->text.len &&
         memcmp(text, token->text.ptr, token->text.len) == 0;
}

int plung_sql_name(const plung_sql_token_t *token, char *out, size_t cap) {
  const uint8_t *text = token->text.ptr;
  size_t end = token->text.len;
  size_t used = 0U;
  size_t i = 0U;
  uint8_t quote = 0U;

  if (cap == 0U) {
    return PLUNG_ERR_RANGE;
  }
  out[0] = '\0';
  if (token->type == PLUNG_SQL_NAME || token->type == PLUNG_SQL_STRING) {
    quote = text[0];
    i = 1U;
    end--;
  } else if (token->type != PLUNG_SQL_WORD) {
    return PLUNG_ERR_ARG;
  }
  while (i < end) {
    if (used + 1U >= cap) {
      out[0] = '\0';
      return PLUNG_ERR_RANGE;
    }
    if (quote != 0U && quote != '[' && text[i] == quote) {
      i++; /* the first of two */
    }
    out[used++] = (char)lower(text[i]);
    i++;
  }
  out[used] = '\0';
  return PLUNG_OK;
}
