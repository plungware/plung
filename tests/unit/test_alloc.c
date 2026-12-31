/*
 * Tests for the checked-allocation helpers (include/plung/plung_alloc.h) —
 * the hardening-relevant foundation of the safe-C subset
 * (docs/v1/decisions.md §14): overflow must fail closed, never wrap.
 */
#include <plung/plung_alloc.h>

#include "plung_test.h"

#include <stdint.h>
#include <string.h>

static void test_malloc_basics(void) {
  unsigned char *p = (unsigned char *)plung_malloc(64U);

  PT_CHECK(p != NULL);
  if (p != NULL) {
    memset(p, 0xA5, 64U);
    PT_CHECK_EQ_INT(0xA5, p[0]);
    PT_CHECK_EQ_INT(0xA5, p[63]);
    plung_free(p);
  }

  /* Zero-sized requests fail closed. */
  PT_CHECK(plung_malloc(0U) == NULL);
}

static void test_calloc_zeroes_and_fails_closed(void) {
  unsigned char *p = (unsigned char *)plung_calloc(16U, 4U);
  size_t i;
  int all_zero = 1;

  PT_CHECK(p != NULL);
  if (p != NULL) {
    for (i = 0; i < 64U; i++) {
      if (p[i] != 0U) {
        all_zero = 0;
      }
    }
    PT_CHECK(all_zero != 0);
    plung_free(p);
  }

  /* Overflowing count * size returns NULL without allocating. */
  PT_CHECK(plung_calloc(SIZE_MAX, 2U) == NULL);
  PT_CHECK(plung_calloc((SIZE_MAX / 4U) + 1U, 4U) == NULL);

  /* Zero-sized inputs fail closed. */
  PT_CHECK(plung_calloc(0U, 8U) == NULL);
  PT_CHECK(plung_calloc(8U, 0U) == NULL);
}

static void test_checked_size_math(void) {
  size_t out = 0;

  PT_CHECK_EQ_INT(0, plung_size_mul(1000U, 1000U, &out));
  PT_CHECK(out == 1000000U);

  PT_CHECK_EQ_INT(0, plung_size_mul(0U, SIZE_MAX, &out));
  PT_CHECK_EQ_INT(0, (int)out);

  /* Overflow in every operand order fails, leaving *out untouched. */
  PT_CHECK_EQ_INT(-1, plung_size_mul(SIZE_MAX, 2U, &out));
  PT_CHECK_EQ_INT(-1, plung_size_mul(2U, SIZE_MAX, &out));
  PT_CHECK_EQ_INT(-1, plung_size_mul(SIZE_MAX, SIZE_MAX, &out));
  PT_CHECK_EQ_INT(-1, plung_size_mul(1U, 1U, NULL));

  PT_CHECK_EQ_INT(-1, plung_size_add(SIZE_MAX, 1U, &out));
  PT_CHECK_EQ_INT(0, plung_size_add(SIZE_MAX - 1U, 1U, &out));
  PT_CHECK(out == SIZE_MAX);
  PT_CHECK_EQ_INT(-1, plung_size_add(1U, 2U, NULL));
}

static void test_free_accepts_null(void) {
  plung_free(NULL); /* must be a no-op */
  PT_CHECK(1);
}

int main(void) {
  PT_RUN(test_malloc_basics);
  PT_RUN(test_calloc_zeroes_and_fails_closed);
  PT_RUN(test_checked_size_math);
  PT_RUN(test_free_accepts_null);
  return pt_report();
}
