/**
 * @file
 * Explicit zeroization of secret material (docs/v1/decisions.md #14,
 * security.md §8.5): a plain memset() may be optimized away once the
 * buffer is dead — this one may not be.
 *
 * Use it for every key, DEK, KEK, and master-key buffer on release
 * (keyring snapshot teardown, key-source unload, test scratch keys).
 */
#ifndef PLUNG_MEM_H
#define PLUNG_MEM_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Zero `len` bytes at `p` with a barrier the optimizer cannot remove.
 * Accepts p == NULL only when len == 0 (no-op). */
void plung_memzero(void *p, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* PLUNG_MEM_H */
