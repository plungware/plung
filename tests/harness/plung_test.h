/*
 * Thin unit-test harness (framework seam).
 *
 * roadmap/phase-0-foundation.md locks CTest as the runner and requires a
 * thin wrapper header so the underlying framework can be swapped without
 * touching test bodies. Phase 0 decision (recorded in
 * tests/unit/third_party/README.md): a minimal assert-based harness, zero
 * dependencies — Unity (or similar) is adopted only if fixtures/mocks are
 * ever needed.
 *
 * Usage:
 *   #include "plung_test.h"
 *   static void test_foo(void) { PT_CHECK(1 + 1 == 2); }
 *   int main(void) { PT_RUN(test_foo); return pt_report(); }
 *
 * pt_report() returns 0 when every check passed, non-zero otherwise, which
 * CTest interprets as pass/fail.
 */
#ifndef PLUNG_TEST_H
#define PLUNG_TEST_H

#include <stdio.h>
#include <string.h>

static int pt_check_count;
static int pt_failure_count;

/* Helpers are static inline so an unused one never trips -Wunused-* under
 * -Werror; the counters are referenced by every PT_* macro. */
static inline void pt_record_(int ok, const char *expr, const char *file, int line) {
  pt_check_count++;
  if (!ok) {
    fprintf(stderr, "FAIL %s:%d: %s\n", file, line, expr);
    pt_failure_count++;
  }
}

static inline void pt_record_eq_(long long expected, long long actual, const char *expr,
                                 const char *file, int line) {
  pt_check_count++;
  if (expected != actual) {
    fprintf(stderr, "FAIL %s:%d: %s (expected %lld, got %lld)\n", file, line, expr, expected,
            actual);
    pt_failure_count++;
  }
}

static inline void pt_record_str_eq_(const char *expected, const char *actual, const char *expr,
                                     const char *file, int line) {
  pt_check_count++;
  if (expected == NULL || actual == NULL || strcmp(expected, actual) != 0) {
    fprintf(stderr, "FAIL %s:%d: %s (expected \"%s\", got \"%s\")\n", file, line, expr,
            (expected != NULL) ? expected : "(null)", (actual != NULL) ? actual : "(null)");
    pt_failure_count++;
  }
}

/* Print the summary and return the process exit code (0 = all passed). */
static inline int pt_report(void) {
  printf("%d checks, %d failure(s)\n", pt_check_count, pt_failure_count);
  return (pt_failure_count == 0) ? 0 : 1;
}

/* Boolean check. */
#define PT_CHECK(cond) pt_record_((cond) ? 1 : 0, #cond, __FILE__, __LINE__)

/* Integer equality with value printing. */
#define PT_CHECK_EQ_INT(expected, actual)                                                          \
  pt_record_eq_((long long)(expected), (long long)(actual), #expected " == " #actual, __FILE__,    \
                __LINE__)

/* NUL-safe string equality (NULL never equals NULL here: compare content). */
#define PT_CHECK_STR_EQ(expected, actual)                                                          \
  pt_record_str_eq_((expected), (actual), #expected " == " #actual, __FILE__, __LINE__)

/* Run one test function. */
#define PT_RUN(fn) (fn())

#endif /* PLUNG_TEST_H */
