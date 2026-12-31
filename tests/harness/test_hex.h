/* Test vectors are written in hex; this turns them into bytes. */
#ifndef PLUNG_TEST_HEX_H
#define PLUNG_TEST_HEX_H

#include <plung/plung_bytes.h>

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static inline unsigned int pt_hex_digit(char c) {
  const char *digits = "0123456789abcdef";
  const char *found = (c != '\0') ? strchr(digits, c) : NULL;

  if (found == NULL) {
    (void)fputs("FAIL: malformed test vector\n", stderr);
    abort();
  }
  return (unsigned int)(found - digits);
}

/* Decode `text` into `out`; a vector that is malformed or does not fit is a
 * bug in the test and ends it. */
static inline plung_bytes_t pt_unhex(const char *text, plung_buf_t out) {
  size_t len = strlen(text) / 2U;
  size_t i;

  if (strlen(text) % 2U != 0U || len > out.cap) {
    (void)fputs("FAIL: test vector does not fit\n", stderr);
    abort();
  }
  for (i = 0U; i < len; i++) {
    out.ptr[i] = (uint8_t)(pt_hex_digit(text[2U * i]) * 16U + pt_hex_digit(text[2U * i + 1U]));
  }
  return plung_bytes(out.ptr, len);
}

#endif /* PLUNG_TEST_HEX_H */
