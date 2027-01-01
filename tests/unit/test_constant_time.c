/* The time of plung_auth_verify does not depend on the token. Valgrind reports
 * every branch and every address that depends on undefined memory, so with the
 * token marked as undefined it reports a comparison that stops early. Without
 * valgrind, and on Windows, this only checks the results. */
#include <plung/plung_auth.h>

#include "plung_test.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#if defined(__linux__) && defined(__has_include)
#if __has_include(<valgrind/memcheck.h>)
#include <valgrind/memcheck.h>
#include <valgrind/valgrind.h>
#endif
#endif

#ifdef VALGRIND_MAKE_MEM_UNDEFINED
static void make_secret(void *mem, size_t len) { (void)VALGRIND_MAKE_MEM_UNDEFINED(mem, len); }
static void make_public(void *mem, size_t len) { (void)VALGRIND_MAKE_MEM_DEFINED(mem, len); }
static unsigned long found(void) { return VALGRIND_COUNT_ERRORS; }
#else
static void make_secret(const void *mem, size_t len) {
  (void)mem;
  (void)len;
}
static void make_public(const void *mem, size_t len) {
  (void)mem;
  (void)len;
}
static unsigned long found(void) { return 0UL; }
#endif

/* Compare with a token that differs in the byte `wrong`, or in none. */
static void check_compare(size_t wrong) {
  const int expected = wrong >= (size_t)PLUNG_TOKEN_BYTES;
  plung_auth_t auth;
  uint8_t presented[PLUNG_TOKEN_BYTES];
  unsigned long before;
  int result;

  memset(&auth, 0x5A, sizeof(auth));
  memset(presented, 0x5A, sizeof(presented));
  if (wrong < sizeof(presented)) {
    presented[wrong] = 0xA5U;
  }
  before = found();
  make_secret(auth.token, sizeof(auth.token));
  result = plung_auth_verify(&auth, presented, sizeof(presented));
  make_public(&result, sizeof(result)); /* the answer itself is no secret */
  PT_CHECK_EQ_INT(expected, result);
  PT_CHECK(found() == before);
  make_public(auth.token, sizeof(auth.token));
  plung_auth_destroy(&auth);
}

static void test_token_comparison(void) {
  check_compare(0U);
  check_compare((size_t)PLUNG_TOKEN_BYTES / 2U);
  check_compare((size_t)PLUNG_TOKEN_BYTES - 1U);
  check_compare((size_t)PLUNG_TOKEN_BYTES);
}

int main(void) {
  PT_RUN(test_token_comparison);
  return pt_report();
}
