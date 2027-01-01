/* See counting_alloc.h. The linker takes these functions and then does not look
 * for src/core/alloc.c any more. Each block has its size in front of it. */
#include "counting_alloc.h"

#include <plung/plung_alloc.h>

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* Room for the size that keeps the block aligned for any type. */
#define HEAD 16U

static atomic_size_t used;
static atomic_size_t peak;

size_t pf_alloc_used(void) { return atomic_load(&used); }

void pf_alloc_reset_peak(void) { atomic_store(&peak, atomic_load(&used)); }

size_t pf_alloc_peak(void) { return atomic_load(&peak); }

static void count(size_t size) {
  const size_t now = atomic_fetch_add(&used, size) + size;
  size_t highest = atomic_load(&peak);

  while (now > highest && !atomic_compare_exchange_weak(&peak, &highest, now)) {
    /* `highest` has the current value now. */
  }
}

int plung_size_mul(size_t a, size_t b, size_t *out) {
  if (out == NULL || (a != 0U && b > SIZE_MAX / a)) {
    return -1;
  }
  *out = a * b;
  return 0;
}

int plung_size_add(size_t a, size_t b, size_t *out) {
  if (out == NULL || a > SIZE_MAX - b) {
    return -1;
  }
  *out = a + b;
  return 0;
}

void *plung_malloc(size_t size) {
  unsigned char *block;

  if (size == 0U || size > SIZE_MAX - HEAD) {
    return NULL;
  }
  block = (unsigned char *)malloc(HEAD + size);
  if (block == NULL) {
    return NULL;
  }
  memcpy(block, &size, sizeof(size));
  count(size);
  return block + HEAD;
}

void *plung_calloc(size_t count_of, size_t size) {
  size_t total = 0U;
  void *block;

  if (plung_size_mul(count_of, size, &total) != 0) {
    return NULL;
  }
  block = plung_malloc(total);
  if (block != NULL) {
    memset(block, 0, total);
  }
  return block;
}

void plung_free(void *ptr) {
  unsigned char *block = (unsigned char *)ptr;
  size_t size = 0U;

  if (block == NULL) {
    return;
  }
  block -= HEAD;
  memcpy(&size, block, sizeof(size));
  atomic_fetch_sub(&used, size);
  free(block);
}
