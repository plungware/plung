/*
 * Snapshot swap: readers see the old or the new policy, never a mixture; a
 * replaced one stays as long as somebody uses it and is wiped afterwards. The
 * policies are filled by hand. ThreadSanitizer checks the memory ordering and
 * AddressSanitizer that nobody uses a freed one.
 */
#include <plung/plung_bytes.h>
#include <plung/plung_crypto.h>
#include <plung/plung_keyring.h>
#include <plung/plung_policy.h>
#include <plung/plung_registry.h>
#include <plung/plung_status.h>

#include "plung_test.h"
#include "test_db.h"
#include "test_support.h"
#include "toy_crypto.h"

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define READERS 4U
#define SWAPS 3000U

static plung_registry_t registry;
static atomic_int stop;
static atomic_uint running;
static atomic_uint torn;

/* All fields of policy n say n. */
static plung_policy_t *make(uint64_t n) {
  plung_policy_t *policy = NULL;

  if (plung_policy_create(pt_master_key, &policy) != PLUNG_OK) {
    pt_give_up();
  }
  policy->version = n;
  policy->count = (uint32_t)(n % PLUNG_POLICY_MAX_ENTRIES);
  policy->entries[0].key_id = n;
  policy->entries[PLUNG_POLICY_MAX_ENTRIES - 1U].key_id = n;
  policy->keyring->generation = (uint32_t)n;
  policy->keyring->deks[PLUNG_KEYRING_MAX_DEKS - 1U].key_id = n;
  return policy;
}

static int is_whole(const plung_policy_t *policy) {
  uint64_t n = policy->version;

  return policy->count == n % PLUNG_POLICY_MAX_ENTRIES && policy->entries[0].key_id == n &&
         policy->entries[PLUNG_POLICY_MAX_ENTRIES - 1U].key_id == n &&
         policy->keyring->generation == (uint32_t)n &&
         policy->keyring->deks[PLUNG_KEYRING_MAX_DEKS - 1U].key_id == n;
}

static void read_until_stopped(void *arg) {
  uint32_t self = *(const uint32_t *)arg;
  uint64_t last = 0U;

  atomic_fetch_add(&running, 1U);
  do {
    const plung_policy_t *policy = plung_registry_acquire(&registry, self);
    uint64_t version = policy->version;

    /* Look twice: it must not change or go away in between. */
    if (!is_whole(policy) || version < last || !is_whole(policy) || policy->version != version) {
      atomic_fetch_add(&torn, 1U);
    }
    last = version;
    (void)plung_registry_release(&registry, self);
  } while (!atomic_load(&stop));
}

static void test_swap_under_readers(void) {
  pt_thread_t *threads[READERS];
  uint32_t numbers[READERS];
  unsigned int started = 0U;
  uint32_t i;

  plung_registry_init(&registry, make(1U));
  for (i = 0U; i < READERS; i++) {
    numbers[i] = i;
    threads[i] = pt_thread_start(read_until_stopped, &numbers[i]);
    PT_CHECK(threads[i] != NULL);
    started += (threads[i] != NULL) ? 1U : 0U;
  }
  while (atomic_load(&running) < started) {
  }
  for (i = 0U; i < SWAPS; i++) {
    plung_registry_publish(&registry, make((uint64_t)i + 2U));
    PT_CHECK(atomic_load(&registry.retired_count) <= READERS);
  }
  atomic_store(&stop, 1);
  for (i = 0U; i < READERS; i++) {
    if (threads[i] != NULL) {
      pt_thread_join(threads[i]);
    }
  }
  PT_CHECK_EQ_INT(0, atomic_load(&torn));
  PT_CHECK_EQ_INT(0, plung_registry_reclaim(&registry));
  PT_CHECK_EQ_INT(SWAPS + 1U, plung_registry_acquire(&registry, 0U)->version);
  (void)plung_registry_release(&registry, 0U);
  plung_registry_destroy(&registry);
}

/* The snapshot a reader holds survives any number of swaps. */
static void test_held(void) {
  const plung_policy_t *first;
  const plung_policy_t *second;
  uint32_t i;

  plung_registry_init(&registry, make(1U));
  first = plung_registry_acquire(&registry, 3U);
  PT_CHECK_EQ_INT(1, first->version);
  plung_registry_publish(&registry, make(2U));
  second = plung_registry_acquire(&registry, 15U);
  PT_CHECK_EQ_INT(2, second->version);
  for (i = 3U; i < 50U; i++) {
    plung_registry_publish(&registry, make(i));
  }
  PT_CHECK_EQ_INT(2, atomic_load(&registry.retired_count));
  PT_CHECK(is_whole(first) && first->version == 1U);
  PT_CHECK(is_whole(second) && second->version == 2U);
  PT_CHECK_EQ_INT(1, plung_registry_release(&registry, 3U));
  PT_CHECK_EQ_INT(1, plung_registry_reclaim(&registry));
  PT_CHECK(is_whole(second));
  PT_CHECK_EQ_INT(1, plung_registry_release(&registry, 15U));
  PT_CHECK_EQ_INT(0, plung_registry_reclaim(&registry));
  PT_CHECK_EQ_INT(0, plung_registry_release(&registry, 15U));
  plung_registry_destroy(&registry);
}

/* Freed snapshots leave no key behind. */
static void test_wiped(void) {
  static uint8_t kek[PLUNG_KEY_LEN];
  plung_policy_t *old = make(1U);
  uintptr_t address = (uintptr_t)old->keyring->kek.bytes;
  plung_bytes_t half;
  int found;

  memcpy(kek, old->keyring->kek.bytes, sizeof(kek));
  /* An allocator writes its own notes to the start of a free block, so look at
   * both halves. */
  half = plung_bytes(kek, sizeof(kek) / 2U);
  plung_registry_init(&registry, old);
  PT_CHECK_EQ_INT(1, pt_memory_contains(address, half, sizeof(kek)));
  (void)plung_registry_acquire(&registry, 0U);
  plung_registry_publish(&registry, make(2U));
  PT_CHECK_EQ_INT(1, pt_memory_contains(address, half, sizeof(kek)));
  (void)plung_registry_release(&registry, 0U);
  PT_CHECK_EQ_INT(0, plung_registry_reclaim(&registry));
  found = pt_memory_contains(address, half, sizeof(kek));
  PT_CHECK(found == 0 || found == -1); /* wiped, or not even mapped any more */
  half.ptr += half.len;
  found = pt_memory_contains(address, half, sizeof(kek));
  PT_CHECK(found == 0 || found == -1);
  plung_registry_destroy(&registry);
}

int main(void) {
  PT_CHECK_EQ_INT(PLUNG_OK, pt_register_toy_crypto());
  PT_RUN(test_held);
  PT_RUN(test_wiped);
  PT_RUN(test_swap_under_readers);
  plung_crypto_fini();
  return pt_report();
}
