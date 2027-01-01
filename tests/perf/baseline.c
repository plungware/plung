/*
 * Measures the daemon without an SDK: throughput and latency of typical
 * statements for one client and for several at once, and what preparing costs.
 *
 *   plung_baseline [REQUESTS]
 *
 * README.md explains the numbers and has those of earlier runs. CTest runs it
 * with few requests, only to see that it works; it compares nothing, because the
 * machine decides about the numbers.
 */
#include <plung/plung_crypto.h>
#include <plung/plung_io.h>
#include <plung/plung_serialize.h>
#include <plung/plung_status.h>

#include "perf_util.h"
#include "test_db.h"
#include "test_server.h"
#include "test_support.h"
#include "toy_crypto.h"

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DB "baseline.db"
#define CLIENTS_MAX 16U
#define REQUESTS_MAX 1000000U
#define PEOPLE 1000U

typedef enum kind {
  READ_PLAIN = 0,
  READ_PROTECTED,
  READ_1000_ROWS,
  WRITE_PLAIN,
  WRITE_PROTECTED,
  WRITE_IN_TRANSACTION,
  PREPARE_SAME,
  PREPARE_NEW,
  KINDS
} kind_t;

static const struct {
  const char *name;
  const char *sql;
  uint32_t share; /* one of so many requests, for the slow ones */
} work[KINDS] = {
    {"read one row, plain columns", "SELECT a, b FROM plain WHERE rowid = ?", 1U},
    {"read one row, search and decrypt", "SELECT note FROM people WHERE ssn = ?", 1U},
    {"read 1000 rows, decrypt 1000 values", "SELECT id, note FROM people WHERE id > ?", 50U},
    {"write one row, plain columns", "INSERT INTO plain(a) VALUES (?)", 5U},
    {"write one row, two encrypted values", "INSERT INTO people(ssn, note) VALUES (?, ?)", 5U},
    {"the same in one transaction", "INSERT INTO people(ssn, note) VALUES (?, ?)", 1U},
    {"prepare a known statement", "SELECT note FROM people WHERE ssn = ?", 1U},
    {"prepare a new statement", "SELECT note, %u FROM people WHERE ssn = ?", 1U},
};

typedef struct job {
  kind_t kind;
  uint32_t requests;
  pf_counter_t *ready;
  pf_counter_t *go;
  uint32_t *samples;
  uint32_t id; /* of the statement, where it is prepared only once */
  int failed;
} job_t;

static pt_server_t server;

static int request(const job_t *job, pt_client_t *client, uint32_t number) {
  plung_value_t params[2];
  const int writes_two = job->kind == WRITE_PROTECTED || job->kind == WRITE_IN_TRANSACTION;
  pt_result_t result;
  char sql[96];

  params[0] = pt_int((int64_t)(number % PEOPLE) + 1);
  params[1] = params[0];
  switch (job->kind) {
  case PREPARE_SAME:
    return pt_prepare(client, work[job->kind].sql, "", &result) != 0U ? 0 : -1;
  case PREPARE_NEW:
    (void)snprintf(sql, sizeof(sql), "SELECT note, %u FROM people WHERE ssn = ?",
                   (unsigned int)number);
    return pt_prepare(client, sql, "", &result) != 0U ? 0 : -1;
  case READ_1000_ROWS:
    params[0] = pt_int(0);
    pt_exec(client, job->id, params, 1U, &result);
    return (result.error == 0 && result.rows >= PEOPLE) ? 0 : -1;
  default:
    pt_exec(client, job->id, params, writes_two ? 2U : 1U, &result);
    return result.error;
  }
}

static void run_job(void *arg) {
  job_t *job = (job_t *)arg;
  pt_client_t client;
  pt_result_t result;
  uint32_t i;

  job->failed = pt_server_connect(&server, &client) != 0;
  if (!job->failed && job->kind != PREPARE_NEW) {
    job->id = pt_prepare(&client, work[job->kind].sql, "", &result);
    job->failed = job->id == 0U;
  }
  if (!job->failed && job->kind == WRITE_IN_TRANSACTION) {
    job->failed = pt_run(&client, "BEGIN", &result) != 0;
  }
  pf_counter_add(job->ready, 1U);
  (void)pf_counter_wait(job->go, 1U);
  for (i = 0U; !job->failed && i < job->requests; i++) {
    const uint64_t began = pf_now_us();

    job->failed = request(job, &client, i) != 0;
    job->samples[i] = (uint32_t)(pf_now_us() - began);
  }
  if (!job->failed && job->kind == WRITE_IN_TRANSACTION) {
    job->failed = pt_run(&client, "ROLLBACK", &result) != 0;
  }
  pt_client_close(&client);
}

static int measure(kind_t kind, uint32_t clients, uint32_t requests) {
  job_t jobs[CLIENTS_MAX];
  pt_thread_t *threads[CLIENTS_MAX];
  uint32_t each = requests / work[kind].share / clients;
  uint32_t *samples;
  uint64_t took;
  pf_counter_t ready;
  pf_counter_t go;
  size_t total;
  uint32_t i;
  int failed = 0;

  each = (each > 0U) ? each : 1U;
  total = (size_t)each * clients;
  samples = (uint32_t *)calloc(total, sizeof(*samples));
  if (samples == NULL) {
    return -1;
  }
  pf_counter_init(&ready);
  pf_counter_init(&go);
  for (i = 0U; i < clients; i++) {
    const job_t job = {kind, each, &ready, &go, samples + (size_t)i * each, 0U, 0};

    jobs[i] = job;
    threads[i] = pt_thread_start(run_job, &jobs[i]);
    if (threads[i] == NULL) {
      pt_give_up();
    }
  }
  (void)pf_counter_wait(&ready, clients);
  took = pf_now_us();
  pf_counter_add(&go, 1U);
  for (i = 0U; i < clients; i++) {
    pt_thread_join(threads[i]);
    failed |= jobs[i].failed;
  }
  took = pf_now_us() - took;
  pf_sort(samples, total);
  (void)printf("| %-36s | %7u | %10u | %8u | %8u |%s\n", work[kind].name, (unsigned int)clients,
               (unsigned int)((uint64_t)total * 1000000U / (took + 1U)),
               (unsigned int)pf_percentile(samples, total, 50U),
               (unsigned int)pf_percentile(samples, total, 99U), failed ? " FAILED" : "");
  pf_counter_destroy(&ready);
  pf_counter_destroy(&go);
  free(samples);
  return failed ? -1 : 0;
}

static int fill(void) {
  pt_client_t client;
  pt_result_t result;
  uint32_t i;
  uint32_t ids[2];
  int failed = pt_server_connect(&server, &client) != 0;

  failed |= pt_run(&client, "BEGIN", &result) != 0;
  ids[0] = pt_prepare(&client, "INSERT INTO people(ssn, note) VALUES (?, ?)", "", &result);
  ids[1] = pt_prepare(&client, "INSERT INTO plain(a, b) VALUES (?, ?)", "", &result);
  for (i = 1U; i <= PEOPLE && !failed; i++) {
    const plung_value_t params[2] = {pt_int((int64_t)i), pt_int((int64_t)i)};

    pt_exec(&client, ids[0], params, 2U, &result);
    failed |= result.error != 0;
    pt_exec(&client, ids[1], params, 2U, &result);
    failed |= result.error != 0;
  }
  failed |= pt_run(&client, "COMMIT", &result) != 0;
  pt_client_close(&client);
  return failed ? -1 : 0;
}

int main(int argc, char **argv) {
  const unsigned long wanted = (argc > 1) ? strtoul(argv[1], NULL, 10) : 20000UL;
  const uint32_t requests = (wanted > REQUESTS_MAX) ? REQUESTS_MAX : (uint32_t)wanted;
  int failed = 0;
  int kind;

  if (plung_io_init() != 0 || pt_register_crypto() != PLUNG_OK || pf_setup(DB) != 0 ||
      pt_server_start(&server, DB, NULL, 0U) != PLUNG_OK || fill() != 0) {
    (void)fputs("cannot set up\n", stderr);
    return 1;
  }
  (void)printf("| %-36s | %7s | %10s | %8s | %8s |\n", "", "clients", "per second", "p50 us",
               "p99 us");
  for (kind = 0; kind < (int)KINDS; kind++) {
    failed |= measure((kind_t)kind, 1U, requests);
    if (kind != (int)WRITE_IN_TRANSACTION) { /* that one has the writer to itself */
      failed |= measure((kind_t)kind, CLIENTS_MAX, requests);
    }
  }
  pt_server_stop(&server);
  pt_db_remove(DB);
  plung_crypto_fini();
  plung_io_cleanup();
  return failed ? 1 : 0;
}
