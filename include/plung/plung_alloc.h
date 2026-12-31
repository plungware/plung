/**
 * @file
 * Checked allocation helpers — mandatory allocation path under the safe-C
 * subset (docs/v1/decisions.md §14, docs/v1/security.md §8.1).
 *
 * Contract: every helper FAILS CLOSED. Overflowing or zero-sized requests
 * return NULL instead of wrapping around to a small allocation; nothing here
 * aborts, sets errno-visible state, or partially succeeds.
 */
#ifndef PLUNG_ALLOC_H
#define PLUNG_ALLOC_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Overflow-checked malloc. Returns NULL if size == 0 (a zero-sized request
 * is a caller bug — fail closed) or on allocation failure.
 */
void *plung_malloc(size_t size);

/**
 * calloc with an explicit count * size overflow check performed BEFORE the
 * allocation. Returns NULL on overflow, on count == 0 or size == 0, or on
 * allocation failure. On success the block is zeroed (calloc semantics).
 */
void *plung_calloc(size_t count, size_t size);

/** free() wrapper; accepts NULL (no-op). */
void plung_free(void *ptr);

/**
 * Checked size multiplication: stores a * b in *out. Returns 0 on success,
 * -1 if the multiplication would overflow or out is NULL (*out untouched).
 * Route every size computation that feeds an allocation through this.
 */
int plung_size_mul(size_t a, size_t b, size_t *out);

/**
 * Checked size addition: stores a + b in *out. Same contract as
 * plung_size_mul.
 */
int plung_size_add(size_t a, size_t b, size_t *out);

#ifdef __cplusplus
}
#endif

#endif /* PLUNG_ALLOC_H */
