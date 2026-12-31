/**
 * @file
 * Publishes the current policy to the threads that execute statements
 * (docs/v1/architecture.md §3.4).
 *
 * Readers take the current snapshot without a lock and never wait. There is
 * one publishing thread. A replaced snapshot contains key material, so it is
 * wiped and freed as soon as no reader uses it any more.
 *
 * Each reader owns a slot in which it announces the snapshot it uses (a
 * "hazard pointer"); the publisher frees only what no slot names.
 */
#ifndef PLUNG_REGISTRY_H
#define PLUNG_REGISTRY_H

#include <plung/plung_policy.h>

#include <stdatomic.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Most reader slots. */
#define PLUNG_REGISTRY_READERS 16u

/** Holder of the current policy; treat the fields as private. */
typedef struct plung_registry {
  _Atomic(plung_policy_t *) current;                      /**< what new readers get */
  _Atomic(plung_policy_t *) held[PLUNG_REGISTRY_READERS]; /**< what each reader uses, or NULL */
  plung_policy_t *retired[PLUNG_REGISTRY_READERS + 1u];   /**< replaced, still in use somewhere */
  atomic_uint retired_count;                              /**< used entries of `retired` */
} plung_registry_t;

/** Start with this policy, before any reader exists. The registry owns it. */
void plung_registry_init(plung_registry_t *registry, plung_policy_t *first);
/** Free everything. No reader may be left. */
void plung_registry_destroy(plung_registry_t *registry);

/** The current policy. It stays valid until the same reader calls
 * plung_registry_release(). `reader` is below PLUNG_REGISTRY_READERS, and only
 * one thread at a time uses it. */
const plung_policy_t *plung_registry_acquire(plung_registry_t *registry, uint32_t reader);
/** Give the snapshot back. Returns 1 if replaced ones are waiting to be freed,
 * so that the caller can wake the publisher. */
int plung_registry_release(plung_registry_t *registry, uint32_t reader);

/** Replace the current policy; the registry takes ownership of `next`.
 * Publishing thread only. */
void plung_registry_publish(plung_registry_t *registry, plung_policy_t *next);
/** Wipe and free replaced policies that nobody uses. Returns how many are
 * still in use. Publishing thread only. */
uint32_t plung_registry_reclaim(plung_registry_t *registry);

#ifdef __cplusplus
}
#endif

#endif /* PLUNG_REGISTRY_H */
