/* Memory for keys: zeroed, in pages of its own, and out of reach of the swap
 * file as far as the system allows. */
#include <plung/plung_mem.h>

#include "plung_test.h"
#include "test_support.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define PAGE 4096U /* the smallest there is */

static void test_secret_memory(void) {
  static const size_t sizes[] = {1U, 32U, PAGE, PAGE + 1U, 5U * PAGE - 1U};
  size_t i;

  for (i = 0U; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
    uint8_t *first = (uint8_t *)plung_secret_alloc(sizes[i]);
    uint8_t *second = (uint8_t *)plung_secret_alloc(sizes[i]);
    size_t at;

    PT_CHECK(first != NULL && second != NULL);
    if (first == NULL || second == NULL) {
      return;
    }
    for (at = 0U; at < sizes[i]; at++) {
      PT_CHECK_EQ_INT(0, first[at]);
    }
    memset(first, 0xA5, sizes[i]);
    memset(second, 0x5A, sizes[i]);
    PT_CHECK_EQ_INT(0xA5, first[sizes[i] - 1U]);
    PT_CHECK(((uintptr_t)first / PAGE) != ((uintptr_t)second / PAGE));
#ifndef PLUNG_SANITIZED
    /* The runtime of a sanitizer reports mlock as successful without locking
     * (cmake/PlungCompilerFlags.cmake), so there the flag and /proc disagree
     * on purpose. Every other build has to make them agree. */
    PT_CHECK_EQ_INT(plung_secret_all_locked(), pt_is_kept_in_memory(first));
    PT_CHECK_EQ_INT(plung_secret_all_locked(), pt_is_kept_in_memory(first + sizes[i] - 1U));
#endif
    /* Freeing one does not end the lock of another. */
    plung_secret_free(first, sizes[i]);
    PT_CHECK_EQ_INT(0x5A, second[0]);
#ifndef PLUNG_SANITIZED
    PT_CHECK_EQ_INT(plung_secret_all_locked(), pt_is_kept_in_memory(second));
#endif
    plung_secret_free(second, sizes[i]);
  }
}

static void test_limits(void) {
  uint8_t ordinary[32] = {1U};

  PT_CHECK(plung_secret_alloc(0U) == NULL);
  PT_CHECK(plung_secret_alloc(SIZE_MAX) == NULL);
  PT_CHECK(plung_secret_alloc(SIZE_MAX / 2U) == NULL);
  plung_secret_free(NULL, 32U);
  PT_CHECK_EQ_INT(0, pt_is_kept_in_memory(ordinary)); /* the check can say no */
  plung_memzero(ordinary, sizeof(ordinary));
  PT_CHECK_EQ_INT(0, ordinary[0]);
}

int main(void) {
  PT_RUN(test_secret_memory);
  PT_RUN(test_limits);
  return pt_report();
}
