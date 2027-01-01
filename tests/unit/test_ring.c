/* Bounded byte ring: contents against a simple model, bounds, release. */
#include <plung/plung_ring.h>

#include "plung_test.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define RING_MAX 10000U

/* Deterministic pseudo-random sequence (xorshift32). */
static uint32_t next_random(uint32_t *state) {
  *state ^= *state << 13;
  *state ^= *state >> 17;
  *state ^= *state << 5;
  return *state;
}

/* The byte at every stream position is known, so the ring content can be
 * checked from the two positions alone. */
static uint8_t byte_at(size_t position) { return (uint8_t)(position * 7U + position / 251U); }

static void test_against_model(void) {
  uint8_t data[4096];
  plung_ring_t ring;
  uint32_t random = 0x1234567U;
  size_t written = 0U;
  size_t read = 0U;
  int turn;
  int ok = 1;

  plung_ring_init(&ring, RING_MAX);
  for (turn = 0; turn < 20000 && ok; turn++) {
    size_t len = next_random(&random) % sizeof(data);
    size_t i;

    if ((next_random(&random) & 1U) == 0U) {
      size_t before = plung_ring_free_space(&ring);
      for (i = 0U; i < len; i++) {
        data[i] = byte_at(written + i);
      }
      if (plung_ring_write(&ring, data, len) == 0) {
        ok = ok && len <= before;
        written += len;
      } else {
        ok = ok && len > before; /* refused only when it does not fit */
      }
    } else {
      const uint8_t *span = NULL;
      size_t have = plung_ring_peek(&ring, &span);
      ok = ok && (have > 0U) == (written > read);
      for (i = 0U; i < have; i++) {
        ok = ok && span[i] == byte_at(read + i);
      }
      have = (len < have) ? len : have;
      plung_ring_consume(&ring, have);
      read += have;
    }
    ok = ok && plung_ring_free_space(&ring) == RING_MAX - (written - read) && ring.cap <= RING_MAX;
  }
  PT_CHECK(ok);
  PT_CHECK(written > (size_t)50U * RING_MAX); /* it wrapped many times */
  plung_ring_free(&ring);
}

static void test_bounds(void) {
  static uint8_t data[RING_MAX];
  const uint8_t *span = NULL;
  plung_ring_t ring;

  plung_ring_init(&ring, RING_MAX);
  PT_CHECK_EQ_INT(0, plung_ring_peek(&ring, &span));
  plung_ring_consume(&ring, 5U); /* empty: no effect */
  PT_CHECK_EQ_INT(0, plung_ring_write(&ring, NULL, 0U));
  PT_CHECK_EQ_INT(-1, plung_ring_write(&ring, NULL, 1U));
  PT_CHECK_EQ_INT(-1, plung_ring_reserve(&ring, RING_MAX + 1U));
  PT_CHECK_EQ_INT(-1, plung_ring_reserve(&ring, SIZE_MAX));
  PT_CHECK_EQ_INT(0, plung_ring_write(&ring, data, RING_MAX));
  PT_CHECK_EQ_INT(0, plung_ring_free_space(&ring));
  PT_CHECK_EQ_INT(-1, plung_ring_write(&ring, data, 1U));
  PT_CHECK_EQ_INT(RING_MAX, plung_ring_peek(&ring, &span));
  plung_ring_consume(&ring, SIZE_MAX); /* clamped */
  PT_CHECK_EQ_INT(RING_MAX, plung_ring_free_space(&ring));
  plung_ring_free(&ring);
  plung_ring_free(&ring);
  PT_CHECK_EQ_INT(0, plung_ring_write(&ring, data, 3U)); /* usable after free */
  plung_ring_free(&ring);
}

/* What was sent may be plaintext and does not stay, wherever the ring wraps. */
static void test_dropped_bytes_are_erased(void) {
  uint8_t data[3000];
  plung_ring_t ring;
  size_t turn;
  size_t i;
  size_t left = 0U;

  memset(data, 0xA5, sizeof(data));
  plung_ring_init(&ring, RING_MAX);
  PT_CHECK_EQ_INT(0, plung_ring_write(&ring, data, 1U)); /* makes the storage */
  plung_ring_consume(&ring, 1U);
  memset(ring.buf, 0, ring.cap);
  PT_CHECK_EQ_INT(0, plung_ring_write(&ring, data, sizeof(data)));
  for (turn = 0U; turn < 50U; turn++) {
    PT_CHECK_EQ_INT(0, plung_ring_write(&ring, data, 1000U));
    plung_ring_consume(&ring, 1000U);
    left = 0U;
    for (i = 0U; i < ring.cap; i++) {
      left += (ring.buf[i] != 0U) ? 1U : 0U;
    }
    PT_CHECK_EQ_INT(sizeof(data), left); /* what is stored and nothing else */
  }
  plung_ring_consume(&ring, SIZE_MAX);
  PT_CHECK(ring.buf != NULL);
  for (i = 0U; i < ring.cap; i++) {
    PT_CHECK_EQ_INT(0, ring.buf[i]);
  }
  plung_ring_free(&ring);
}

static void test_large_storage_is_released(void) {
  static uint8_t data[100U * 1024U];
  plung_ring_t ring;

  plung_ring_init(&ring, sizeof(data));
  PT_CHECK_EQ_INT(0, plung_ring_write(&ring, data, 100U));
  plung_ring_consume(&ring, 100U);
  PT_CHECK(ring.buf != NULL); /* small storage is kept for reuse */
  PT_CHECK_EQ_INT(0, plung_ring_write(&ring, data, sizeof(data)));
  plung_ring_consume(&ring, sizeof(data));
  PT_CHECK(ring.buf == NULL && ring.cap == 0U);
  plung_ring_free(&ring);
}

int main(void) {
  PT_RUN(test_against_model);
  PT_RUN(test_bounds);
  PT_RUN(test_dropped_bytes_are_erased);
  PT_RUN(test_large_storage_is_released);
  return pt_report();
}
