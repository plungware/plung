/*
 * Clients next to a re-encryption (release gate 5 of docs/v1.1.0/README.md).
 *
 *     test_rotation [ROWS]
 *
 * Writes one row at a time, first without the job and then while it runs, and
 * prints how long that took. With more rows the numbers get better; README.md
 * has some. The limit that is checked is far above any normal number. What it
 * would notice is a client that has to wait for the job instead of for a batch.
 */
#include <plung/plung_change.h>
#include <plung/plung_control.h>
#include <plung/plung_crypto.h>
#include <plung/plung_engine.h>
#include <plung/plung_io.h>
#include <plung/plung_policy.h>
#include <plung/plung_serialize.h>
#include <plung/plung_status.h>

#include "perf_util.h"
#include "plung_test.h"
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

#define DB "test_rotation.db"
#define ROWS 5000
/* A transaction has a time limit. */
#define ROWS_PER_TRANSACTION 500
#define SAMPLES_MAX 200000U
#define CLIENTS_MAX 16U
/* For 99 of 100 answers, in microseconds. */
#define LATENCY_LIMIT_US 5000000U

static pt_server_t server;
static atomic_int stop_clients;
static pf_counter_t ready; /* clients that have written something */

static void fill(long rows) {
  plung_value_t params[2];
  pt_client_t client;
  pt_result_t result;
  uint32_t id;
  long i;

  PT_CHECK_EQ_INT(0, pt_server_connect(&server, &client));
  id = pt_prepare(&client, "INSERT INTO people(ssn, note) VALUES (?, ?)", "", &result);
  params[1] = pt_text("a note of some length, as people write them");
  for (i = 0; i < rows; i++) {
    if (i % ROWS_PER_TRANSACTION == 0) {
      PT_CHECK_EQ_INT(0, pt_run(&client, "BEGIN", &result));
    }
    params[0] = pt_int(i);
    pt_exec(&client, id, params, 2U, &result);
    PT_CHECK_EQ_INT(0, result.error);
    if ((i + 1) % ROWS_PER_TRANSACTION == 0 || i + 1 == rows) {
      PT_CHECK_EQ_INT(0, pt_run(&client, "COMMIT", &result));
    }
  }
  pt_client_close(&client);
}

typedef struct writer {
  uint32_t *samples;
  size_t count;
  int failed;
  int64_t row;
} writer_t;

static void write_until_stopped(void *arg) {
  writer_t *writer = (writer_t *)arg;
  plung_value_t params[2];
  pt_client_t client;
  pt_result_t result;
  uint32_t id;

  if (pt_server_connect(&server, &client) != 0) {
    writer->failed = 1;
    return;
  }
  id = pt_prepare(&client, "UPDATE people SET note = ? WHERE id = ?", "", &result);
  params[0] = pt_text("a new note");
  params[1] = pt_int(writer->row);
  pt_exec(&client, id, params, 2U, &result);
  pf_counter_add(&ready, 1U);
  while (!atomic_load(&stop_clients) && writer->count < SAMPLES_MAX / CLIENTS_MAX) {
    const uint64_t began = pf_now_us();

    params[1] = pt_int(writer->row++);
    pt_exec(&client, id, params, 2U, &result);
    if (result.error != 0) {
      writer->failed = 1;
      break;
    }
    writer->samples[writer->count] = (uint32_t)(pf_now_us() - began);
    writer->count++;
  }
  pt_client_close(&client);
}

static void rotate(void) {
  plung_policy_entry_t rule = pt_rule("people.note", PLUNG_MODE_RANDOM);
  const plung_policy_change_t change = {&rule, 1U, NULL};

  PT_CHECK_EQ_INT(PLUNG_OK, plung_engine_change_policy(server.engine, &change));
}

/* Returns the values per second of the job. */
static uint64_t run_job(pt_client_t *control) {
  plung_control_request_t request;
  const uint64_t began = pf_now_us();
  pt_job_t job;

  memset(&request, 0, sizeof(request));
  request.op = (uint8_t)PLUNG_CONTROL_START;
  PT_CHECK_EQ_INT(PLUNG_CONTROL_OK, pt_control(control, &request, &job));
  PT_CHECK_EQ_INT(0, pt_job_wait(control, &job));
  PT_CHECK_EQ_INT(PLUNG_JOB_DONE, job.answer.state);
  PT_CHECK(job.columns[0].values > 0U);
  return job.columns[0].values * 1000000U / (pf_now_us() - began + 1U);
}

/* Measure with this many clients, next to the job or for half a second. */
static void measure(pt_client_t *control, size_t clients, int with_job) {
  static uint32_t samples[SAMPLES_MAX];
  pt_thread_t *threads[CLIENTS_MAX];
  writer_t writers[CLIENTS_MAX];
  const uint64_t ready_before = pf_counter_value(&ready);
  uint64_t began;
  uint64_t rate = 0U;
  size_t count = 0U;
  uint32_t p99;
  size_t i;

  atomic_store(&stop_clients, 0);
  for (i = 0U; i < clients; i++) {
    writers[i] =
        (writer_t){samples + i * (SAMPLES_MAX / CLIENTS_MAX), 0U, 0, (int64_t)(i * 1000000U) + 1};
    threads[i] = pt_thread_start(write_until_stopped, &writers[i]);
    if (threads[i] == NULL) {
      pt_give_up();
    }
  }
  PT_CHECK_EQ_INT(0, pf_counter_wait(&ready, ready_before + clients));
  began = pf_now_us();
  if (with_job) {
    rate = run_job(control);
  } else {
    pt_job_t job;
    while (pf_now_us() - began < 500000U) {
      PT_CHECK_EQ_INT(0, pt_job_status(control, &job)); /* as next to the job */
    }
  }
  atomic_store(&stop_clients, 1);
  for (i = 0U; i < clients; i++) {
    pt_thread_join(threads[i]);
    PT_CHECK_EQ_INT(0, writers[i].failed);
    memmove(samples + count, writers[i].samples, writers[i].count * sizeof(samples[0]));
    count += writers[i].count;
  }
  PT_CHECK(count > 0U);
  if (count == 0U) {
    return;
  }
  pf_sort(samples, count);
  p99 = pf_percentile(samples, count, 99U);
  (void)printf("write one row, %2u clients, %s: %7u per second, p50 %6u us, p99 %6u us, max %6u us",
               (unsigned int)clients, with_job ? "job   " : "no job",
               (unsigned int)(count * 1000000U / (pf_now_us() - began + 1U)),
               (unsigned int)pf_percentile(samples, count, 50U), (unsigned int)p99,
               (unsigned int)samples[count - 1U]);
  if (with_job) {
    (void)printf(", job: %u values per second", (unsigned int)rate);
  }
  (void)printf("\n");
  PT_CHECK(p99 < LATENCY_LIMIT_US);
}

int main(int argc, char **argv) {
  const long rows = (argc > 1) ? strtol(argv[1], NULL, 10) : ROWS;
  static const size_t clients[] = {1U, CLIENTS_MAX};
  pt_client_t control;
  size_t i;

  PT_CHECK_EQ_INT(0, plung_io_init());
  PT_CHECK_EQ_INT(PLUNG_OK, pt_register_crypto());
  pf_counter_init(&ready);
  if (pf_setup(DB) != 0 || pt_server_start(&server, DB, NULL, 0U) != PLUNG_OK ||
      pt_server_connect_newest(&server, &control) != 0) {
    pt_give_up();
  }
  fill(rows);
  rotate();
  (void)printf("%ld rows, job alone: %u values per second\n", rows,
               (unsigned int)run_job(&control));
  for (i = 0U; i < sizeof(clients) / sizeof(clients[0]); i++) {
    measure(&control, clients[i], 0);
    rotate();
    measure(&control, clients[i], 1);
  }
  pt_client_close(&control);
  PT_CHECK_EQ_INT(0, server.fatal);
  pt_server_stop(&server);
  pt_db_remove(DB);
  pf_counter_destroy(&ready);
  plung_crypto_fini();
  plung_io_cleanup();
  return pt_report();
}
