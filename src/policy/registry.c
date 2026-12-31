/* Policy snapshots, see include/plung/plung_registry.h. */
#include <plung/plung_policy.h>
#include <plung/plung_registry.h>

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>

void plung_registry_init(plung_registry_t *registry, plung_policy_t *first) {
  uint32_t i;

  atomic_init(&registry->current, first);
  for (i = 0U; i < PLUNG_REGISTRY_READERS; i++) {
    atomic_init(&registry->held[i], NULL);
  }
  for (i = 0U; i <= PLUNG_REGISTRY_READERS; i++) {
    registry->retired[i] = NULL;
  }
  atomic_init(&registry->retired_count, 0U);
}

void plung_registry_destroy(plung_registry_t *registry) {
  uint32_t count = atomic_load(&registry->retired_count);
  uint32_t i;

  for (i = 0U; i < count; i++) {
    plung_policy_destroy(registry->retired[i]);
    registry->retired[i] = NULL;
  }
  atomic_store(&registry->retired_count, 0U);
  plung_policy_destroy(atomic_exchange(&registry->current, NULL));
}

const plung_policy_t *plung_registry_acquire(plung_registry_t *registry, uint32_t reader) {
  plung_policy_t *policy = atomic_load(&registry->current);

  /* The publisher looks at the slots after it has replaced `current`. If
   * `current` is unchanged after the announcement, that look comes later and
   * sees it. All of this is sequentially consistent. */
  for (;;) {
    plung_policy_t *now;

    atomic_store(&registry->held[reader], policy);
    now = atomic_load(&registry->current);
    if (now == policy) {
      return policy;
    }
    policy = now;
  }
}

int plung_registry_release(plung_registry_t *registry, uint32_t reader) {
  atomic_store(&registry->held[reader], NULL);
  return atomic_load(&registry->retired_count) > 0U;
}

static int is_held(plung_registry_t *registry, const plung_policy_t *policy) {
  uint32_t i;

  for (i = 0U; i < PLUNG_REGISTRY_READERS; i++) {
    if (atomic_load(&registry->held[i]) == policy) {
      return 1;
    }
  }
  return 0;
}

uint32_t plung_registry_reclaim(plung_registry_t *registry) {
  uint32_t count = atomic_load(&registry->retired_count);
  uint32_t kept = 0U;
  uint32_t i;

  for (i = 0U; i < count; i++) {
    plung_policy_t *policy = registry->retired[i];

    registry->retired[i] = NULL;
    if (is_held(registry, policy)) {
      registry->retired[kept] = policy;
      kept++;
    } else {
      plung_policy_destroy(policy);
    }
  }
  atomic_store(&registry->retired_count, kept);
  return kept;
}

void plung_registry_publish(plung_registry_t *registry, plung_policy_t *next) {
  /* Each reader holds at most one policy, so after a reclaim at most
   * PLUNG_REGISTRY_READERS are left and there is room for one more. */
  uint32_t count = plung_registry_reclaim(registry);

  registry->retired[count] = atomic_exchange(&registry->current, next);
  atomic_store(&registry->retired_count, count + 1U);
  (void)plung_registry_reclaim(registry);
}
