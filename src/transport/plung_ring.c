/* Bounded byte ring — see include/plung/plung_ring.h. */
#include <plung/plung_alloc.h>
#include <plung/plung_mem.h>
#include <plung/plung_ring.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define PLUNG_RING_MIN_CAP 4096U
/* An empty ring larger than this gives its memory back, so one large reply
 * does not pin a megabyte for the rest of an idle connection's life. */
#define PLUNG_RING_KEEP_CAP (64U * 1024U)

void plung_ring_init(plung_ring_t *ring, size_t max) {
  if (ring == NULL) {
    return;
  }
  ring->buf = NULL;
  ring->cap = 0U;
  ring->max = max;
  ring->head = 0U;
  ring->len = 0U;
}

void plung_ring_free(plung_ring_t *ring) {
  if (ring == NULL) {
    return;
  }
  if (ring->buf != NULL) {
    plung_memzero(ring->buf, ring->cap);
    plung_free(ring->buf);
  }
  plung_ring_init(ring, ring->max);
}

size_t plung_ring_free_space(const plung_ring_t *ring) {
  return (ring != NULL) ? ring->max - ring->len : 0U;
}

size_t plung_ring_peek(const plung_ring_t *ring, const uint8_t **span) {
  size_t to_end;

  if (ring == NULL || span == NULL || ring->len == 0U) {
    return 0U;
  }
  *span = ring->buf + ring->head;
  to_end = ring->cap - ring->head;
  return (ring->len < to_end) ? ring->len : to_end;
}

int plung_ring_reserve(plung_ring_t *ring, size_t len) {
  const uint8_t *span = NULL;
  size_t needed = 0U;
  size_t new_cap;
  size_t first;
  uint8_t *fresh;

  if (ring == NULL || len > plung_ring_free_space(ring) ||
      plung_size_add(ring->len, len, &needed) != 0) {
    return -1;
  }
  if (needed <= ring->cap) {
    return 0;
  }
  new_cap = (ring->cap == 0U) ? (size_t)PLUNG_RING_MIN_CAP : ring->cap;
  while (new_cap < needed) {
    if (plung_size_mul(new_cap, 2U, &new_cap) != 0) {
      return -1;
    }
  }
  if (new_cap > ring->max) {
    new_cap = ring->max;
  }
  fresh = (uint8_t *)plung_malloc(new_cap);
  if (fresh == NULL) {
    return -1;
  }
  /* Unwrap the stored bytes to the start of the new storage. */
  first = plung_ring_peek(ring, &span);
  if (first > 0U) {
    memcpy(fresh, span, first);
    if (ring->len > first) {
      memcpy(fresh + first, ring->buf, ring->len - first);
    }
  }
  if (ring->buf != NULL) {
    plung_memzero(ring->buf, ring->cap);
    plung_free(ring->buf);
  }
  ring->buf = fresh;
  ring->cap = new_cap;
  ring->head = 0U;
  return 0;
}

int plung_ring_write(plung_ring_t *ring, const uint8_t *data, size_t len) {
  size_t tail;
  size_t first;

  if (data == NULL && len != 0U) {
    return -1;
  }
  if (plung_ring_reserve(ring, len) != 0) {
    return -1;
  }
  if (len == 0U) {
    return 0;
  }
  tail = ring->head + ring->len; /* both <= cap <= max: cannot wrap */
  if (tail >= ring->cap) {
    tail -= ring->cap;
  }
  first = ring->cap - tail;
  if (first > len) {
    first = len;
  }
  memcpy(ring->buf + tail, data, first);
  if (len > first) {
    memcpy(ring->buf, data + first, len - first);
  }
  ring->len += len;
  return 0;
}

void plung_ring_consume(plung_ring_t *ring, size_t len) {
  size_t to_end;

  if (ring == NULL || ring->len == 0U) {
    return;
  }
  if (len > ring->len) {
    len = ring->len;
  }
  to_end = ring->cap - ring->head;
  if (len > to_end) {
    plung_memzero(ring->buf + ring->head, to_end);
    plung_memzero(ring->buf, len - to_end);
  } else {
    plung_memzero(ring->buf + ring->head, len);
  }
  if (len == ring->len) {
    ring->head = 0U;
    ring->len = 0U;
    if (ring->cap > (size_t)PLUNG_RING_KEEP_CAP) {
      plung_ring_free(ring);
    }
    return;
  }
  ring->head += len;
  if (ring->head >= ring->cap) {
    ring->head -= ring->cap;
  }
  ring->len -= len;
}
