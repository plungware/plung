/*
 * Snapshot swap: readers see the old or the new keyring, never a mixture.
 * The rings are filled by hand, so this needs no crypto backend. ThreadSanitizer
 * checks the memory ordering.
 */
#include <plung/plung_keyring.h>

#include "plung_test.h"
#include "test_support.h"

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>

#define RINGS 4U
#define READERS 3U
#define SWAPS 20000U

static plung_keyring_t rings[RINGS];
static plung_keyring_snapshot_t snapshot;
static atomic_int stop;
static atomic_uint running;
static atomic_uint torn;

/* All fields of ring n say n. */
static void fill(plung_keyring_t *ring, uint32_t n) {
  ring->dek_count = n;
  ring->generation = n;
  ring->primary_key_id = n;
  ring->deks[PLUNG_KEYRING_MAX_DEKS - 1U].key_id = n;
}

static void read_until_stopped(void *arg) {
  (void)arg;
  atomic_fetch_add(&running, 1U);
  do {
    const plung_keyring_t *ring = plung_keyring_snapshot_read(&snapshot);
    uint32_t n = ring->generation;

    if (n < 1U || n > RINGS || ring != &rings[n - 1U] || ring->dek_count != n ||
        ring->primary_key_id != n || ring->deks[PLUNG_KEYRING_MAX_DEKS - 1U].key_id != n) {
      atomic_fetch_add(&torn, 1U);
    }
  } while (!atomic_load(&stop));
}

static void test_swap_under_readers(void) {
  pt_thread_t *readers[READERS];
  unsigned int started = 0U;
  uint32_t current = 0U;
  size_t i;

  fill(&rings[0], 1U);
  plung_keyring_snapshot_init(&snapshot, &rings[0]);
  for (i = 0U; i < READERS; i++) {
    readers[i] = pt_thread_start(read_until_stopped, NULL);
    PT_CHECK(readers[i] != NULL);
    started += (readers[i] != NULL) ? 1U : 0U;
  }
  while (atomic_load(&running) < started) {
  }
  /* Filled only now, so the readers depend on the swap for seeing it. */
  for (i = 1U; i < RINGS; i++) {
    fill(&rings[i], (uint32_t)i + 1U);
  }
  for (i = 0U; i < SWAPS; i++) {
    uint32_t next = (current + 1U) % RINGS;

    PT_CHECK(plung_keyring_snapshot_swap(&snapshot, &rings[next]) == &rings[current]);
    current = next;
  }
  atomic_store(&stop, 1);
  for (i = 0U; i < READERS; i++) {
    pt_thread_join(readers[i]);
  }
  PT_CHECK_EQ_INT(0, atomic_load(&torn));
  PT_CHECK(plung_keyring_snapshot_read(&snapshot) == &rings[current]);
}

static void test_null(void) {
  plung_keyring_snapshot_t empty;

  plung_keyring_snapshot_init(NULL, &rings[0]);
  PT_CHECK(plung_keyring_snapshot_read(NULL) == NULL);
  PT_CHECK(plung_keyring_snapshot_swap(NULL, &rings[0]) == NULL);
  plung_keyring_snapshot_init(&empty, NULL);
  PT_CHECK(plung_keyring_snapshot_read(&empty) == NULL);
  PT_CHECK(plung_keyring_snapshot_swap(&empty, &rings[0]) == NULL);
  PT_CHECK(plung_keyring_snapshot_read(&empty) == &rings[0]);
}

int main(void) {
  PT_RUN(test_null);
  PT_RUN(test_swap_under_readers);
  return pt_report();
}
