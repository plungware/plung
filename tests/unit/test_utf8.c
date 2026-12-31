/* UTF-8 validation: every boundary of the encoding (Unicode table 3-7). */
#include <plung/plung_utf8.h>

#include "plung_test.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

static int utf8(const char *text) { return plung_utf8_valid((const uint8_t *)text, strlen(text)); }

static void test_utf8(void) {
  static const char *const valid[] = {
      "",
      "plain",
      "\xC2\x80",         /* U+0080 */
      "\xDF\xBF",         /* U+07FF */
      "\xE0\xA0\x80",     /* U+0800 */
      "\xED\x9F\xBF",     /* U+D7FF, just below the surrogates */
      "\xEE\x80\x80",     /* U+E000, just above them */
      "\xF0\x90\x80\x80", /* U+10000 */
      "\xF4\x8F\xBF\xBF", /* U+10FFFF */
  };
  static const char *const invalid[] = {
      "\x80",             /* lone continuation */
      "\xC0\x80",         /* overlong NUL */
      "\xC1\xBF",         /* overlong */
      "\xE0\x9F\xBF",     /* overlong */
      "\xF0\x8F\xBF\xBF", /* overlong */
      "\xED\xA0\x80",     /* U+D800 */
      "\xED\xBF\xBF",     /* U+DFFF */
      "\xF4\x90\x80\x80", /* above U+10FFFF */
      "\xF5\x80\x80\x80",
      "\xFF",
      "\xC2",               /* truncated */
      "\xE1\x80",           /* truncated */
      "\xF1\x80\x80",       /* truncated */
      "\xC2x",              /* bad continuation */
      "\xE1\x80x",          /* bad third byte */
      "\xF1\x80\x80x",      /* bad fourth byte */
      "ok\xE1\x80\x80\xBF", /* error after valid text */
  };
  size_t i;

  for (i = 0U; i < sizeof(valid) / sizeof(valid[0]); i++) {
    PT_CHECK_EQ_INT(1, utf8(valid[i]));
  }
  for (i = 0U; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
    PT_CHECK_EQ_INT(0, utf8(invalid[i]));
  }
  PT_CHECK_EQ_INT(1, plung_utf8_valid(NULL, 0U));
  PT_CHECK_EQ_INT(0, plung_utf8_valid(NULL, 1U));
}

int main(void) {
  PT_RUN(test_utf8);
  return pt_report();
}
