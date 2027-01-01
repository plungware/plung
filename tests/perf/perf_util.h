/*
 * Shared by the tests in this directory: a clock for measuring, percentiles, a
 * place where threads meet, and a database with a protected table.
 */
#ifndef PLUNG_PERF_UTIL_H
#define PLUNG_PERF_UTIL_H

#include <plung/plung_thread.h>

#include <stddef.h>
#include <stdint.h>

/* Microseconds of a clock that never jumps. */
uint64_t pf_now_us(void);

/* Sorts the samples. */
void pf_sort(uint32_t *samples, size_t count);
/* The smallest sample that `percent` of them do not exceed; they are sorted and
 * there is at least one. */
uint32_t pf_percentile(const uint32_t *samples, size_t count, uint32_t percent);

/* Lets threads wait for a number that another one counts up. */
typedef struct pf_counter {
  plung_mutex_t mutex;
  plung_cond_t changed;
  uint64_t value;
} pf_counter_t;

void pf_counter_init(pf_counter_t *counter);
void pf_counter_destroy(pf_counter_t *counter);
void pf_counter_add(pf_counter_t *counter, uint64_t more);
uint64_t pf_counter_value(pf_counter_t *counter);
/* Returns 0 when the value is reached, -1 after PT_WAIT_LIMIT_MS. */
int pf_counter_wait(pf_counter_t *counter, uint64_t value);

/* A new database: table people(id INTEGER PRIMARY KEY, ssn, note) with ssn
 * deterministic and note random, table plain(a, b), and table taken(a UNIQUE)
 * with the value 1. Returns 0 or -1. */
int pf_setup(const char *path);

/* Counts the numbers from 1, for queries of any size without a table. */
#define PF_NUMBERS(limit)                                                                          \
  "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < " limit ") "
/* A result that nobody ever reads to its end: one MiB for each 1000 rows. */
#define PF_ENDLESS_ROWS PF_NUMBERS("100000000000") "SELECT zeroblob(1000) FROM n"

#endif /* PLUNG_PERF_UTIL_H */
