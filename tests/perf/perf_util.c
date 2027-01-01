/* See perf_util.h. */
#include "perf_util.h"

#include <plung/plung_crypto.h>
#include <plung/plung_io.h>
#include <plung/plung_policy.h>
#include <plung/plung_status.h>
#include <plung/plung_store.h>
#include <plung/plung_thread.h>

#include "test_db.h"
#include "test_native.h"
#include "test_support.h"

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

#ifndef _WIN32
#include <time.h>
#endif

#ifdef _WIN32
uint64_t pf_now_us(void) {
  LARGE_INTEGER frequency;
  LARGE_INTEGER now;

  (void)QueryPerformanceFrequency(&frequency);
  (void)QueryPerformanceCounter(&now);
  return (uint64_t)now.QuadPart / (uint64_t)frequency.QuadPart * 1000000U +
         (uint64_t)now.QuadPart % (uint64_t)frequency.QuadPart * 1000000U /
             (uint64_t)frequency.QuadPart;
}
#else
uint64_t pf_now_us(void) {
  const struct timespec now = native_monotonic_now();

  return (uint64_t)now.tv_sec * 1000000U + (uint64_t)now.tv_nsec / 1000U;
}
#endif

static uint32_t sample_at(const void *at) { return *(const uint32_t *)at; }

static int compare(const void *a, const void *b) {
  return (sample_at(a) > sample_at(b)) - (sample_at(a) < sample_at(b));
}

void pf_sort(uint32_t *samples, size_t count) { qsort(samples, count, sizeof(*samples), compare); }

uint32_t pf_percentile(const uint32_t *samples, size_t count, uint32_t percent) {
  const size_t rank = (count * percent + 99U) / 100U;

  return samples[(rank > 0U) ? rank - 1U : 0U];
}

void pf_counter_init(pf_counter_t *counter) {
  counter->value = 0U;
  if (plung_mutex_init(&counter->mutex) != PLUNG_OK ||
      plung_cond_init(&counter->changed) != PLUNG_OK) {
    pt_give_up();
  }
}

void pf_counter_destroy(pf_counter_t *counter) {
  plung_cond_destroy(&counter->changed);
  plung_mutex_destroy(&counter->mutex);
}

void pf_counter_add(pf_counter_t *counter, uint64_t more) {
  plung_mutex_lock(&counter->mutex);
  counter->value += more;
  plung_cond_broadcast(&counter->changed);
  plung_mutex_unlock(&counter->mutex);
}

uint64_t pf_counter_value(pf_counter_t *counter) {
  uint64_t value;

  plung_mutex_lock(&counter->mutex);
  value = counter->value;
  plung_mutex_unlock(&counter->mutex);
  return value;
}

int pf_counter_wait(pf_counter_t *counter, uint64_t value) {
  const uint64_t give_up_ms = plung_now_ms() + PT_WAIT_LIMIT_MS;
  int reached;

  plung_mutex_lock(&counter->mutex);
  while (counter->value < value && plung_now_ms() < give_up_ms) {
    plung_cond_wait_ms(&counter->changed, &counter->mutex, 1000U);
  }
  reached = counter->value >= value;
  plung_mutex_unlock(&counter->mutex);
  return reached ? 0 : -1;
}

int pf_setup(const char *path) {
  plung_policy_entry_t rules[2];
  int rc;

  pt_db_remove(path);
  plung_crypto_set_det_enabled(1);
  rc = plung_store_create(path, pt_master_key);
  if (rc != PLUNG_OK || pt_db_run(path, "CREATE TABLE people(id INTEGER PRIMARY KEY, ssn, note);"
                                        "CREATE INDEX people_ssn ON people(ssn);"
                                        "CREATE TABLE plain(a, b);"
                                        "CREATE TABLE taken(a UNIQUE);"
                                        "INSERT INTO taken VALUES (1)") != 0) {
    return -1;
  }
  rules[0] = pt_rule("people.ssn", PLUNG_MODE_DETERMINISTIC);
  rules[1] = pt_rule("people.note", PLUNG_MODE_RANDOM);
  return (pt_db_protect(path, rules, 2U) == PLUNG_OK) ? 0 : -1;
}
