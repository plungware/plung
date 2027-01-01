/**
 * @file
 * Bounded byte ring — the per-connection output buffer (security.md §8.5).
 *
 * Storage is allocated on demand, grows geometrically up to a fixed maximum
 * and never past it. It can carry application plaintext, so bytes are zeroized
 * as soon as they are dropped.
 */
#ifndef PLUNG_RING_H
#define PLUNG_RING_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Ring state; treat the fields as private. */
typedef struct plung_ring {
  uint8_t *buf; /**< storage, NULL until first needed */
  size_t cap;   /**< allocated bytes */
  size_t max;   /**< hard bound on cap */
  size_t head;  /**< index of the oldest byte */
  size_t len;   /**< bytes stored */
} plung_ring_t;

/** Start empty, without storage, bounded to max bytes. */
void plung_ring_init(plung_ring_t *ring, size_t max);
/** Zeroize and free the storage; the ring stays usable (empty, same max). */
void plung_ring_free(plung_ring_t *ring);

/** Bytes that can still be written before the hard bound. */
size_t plung_ring_free_space(const plung_ring_t *ring);

/** Make sure `len` more bytes can be written without allocating. Returns 0,
 * or -1 if they exceed the bound or allocation fails (ring unchanged). */
int plung_ring_reserve(plung_ring_t *ring, size_t len);

/** Append all of data or nothing. Returns 0 or -1. */
int plung_ring_write(plung_ring_t *ring, const uint8_t *data, size_t len);

/** Longest contiguous run of the oldest bytes; returns its length (0 when
 * empty). *span is borrowed until the next non-const call. */
size_t plung_ring_peek(const plung_ring_t *ring, const uint8_t **span);

/** Zeroize and drop `len` bytes from the front (clamped to what is stored). */
void plung_ring_consume(plung_ring_t *ring, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* PLUNG_RING_H */
