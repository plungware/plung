/*
 * Checked allocation helpers — see include/plung/plung_alloc.h.
 *
 * Safe-C subset (docs/v1/decisions.md §14): all size arithmetic is
 * overflow-checked before it can reach an allocator; failures return NULL.
 */
#include <plung/plung_alloc.h>

#include <stdint.h>
#include <stdlib.h>

int plung_size_mul(size_t a, size_t b, size_t *out) {
  if (out == NULL) {
    return -1;
  }
  if (a != 0U && b > (SIZE_MAX / a)) {
    return -1;
  }
  *out = a * b;
  return 0;
}

int plung_size_add(size_t a, size_t b, size_t *out) {
  if (out == NULL) {
    return -1;
  }
  if (a > (SIZE_MAX - b)) {
    return -1;
  }
  *out = a + b;
  return 0;
}

void *plung_malloc(size_t size) {
  if (size == 0U) {
    return NULL;
  }
  return malloc(size);
}

void *plung_calloc(size_t count, size_t size) {
  size_t total;

  if (count == 0U || size == 0U) {
    return NULL;
  }
  /* Fail closed on overflow before any allocator is reached. */
  if (plung_size_mul(count, size, &total) != 0) {
    return NULL;
  }
  (void)total; /* checked above; calloc re-validates internally as well */
  return calloc(count, size);
}

void plung_free(void *ptr) { free(ptr); }
