/*
 * A large result belongs to one worker, and the other clients do not notice it
 * (release gate 6, docs/v1/architecture.md §3.5).
 *
 * No check waits for time to pass. A stream is known to run because its rows
 * arrive, and to have been running all the time because more of them arrive
 * afterwards. The only number that depends on the machine is the limit for the
 * slowest answers, and it is far above any normal one: a client that has to wait
 * for the stream would wait for ever, because the stream has no end.
 */
#include <plung/plung_crypto.h>
#include <plung/plung_engine.h>
#include <plung/plung_io.h>
#include <plung/plung_serialize.h>
#include <plung/plung_status.h>
#include <plung/plung_wire.h>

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
#include <string.h>

#define DB "test_isolation.db"
#define PEOPLE 20
#define REQUESTS 200U
/* For 99 of 100 answers, in microseconds. */
#define LATENCY_LIMIT_US 5000000U
/* More than fits into the buffers between a worker and a client that does not
 * read, in frames of up to 64 KiB. */
#define BUFFERED_FRAMES_MAX 1000U

/* The stream must not be stopped for any other reason. */
static const plung_engine_limits_t patient = {600000U, 0U, 0U, 0U, 600000U};

static pt_server_t server;

static void start(const plung_engine_limits_t *limits, uint32_t workers) {
  int i;

  if (pf_setup(DB) != 0 || pt_server_start(&server, DB, limits, workers) != PLUNG_OK) {
    pt_give_up();
  }
  for (i = 0; i < PEOPLE; i++) {
    plung_value_t params[2];
    pt_result_t result;
    pt_client_t client;

    params[0] = pt_int(i);
    params[1] = pt_text("a note");
    PT_CHECK_EQ_INT(0, pt_server_connect(&server, &client));
    PT_CHECK_EQ_INT(0, pt_query(&client, "INSERT INTO people(ssn, note) VALUES (?, ?)", "", params,
                                2U, &result));
    pt_client_close(&client);
  }
}

static void stop(void) {
  PT_CHECK_EQ_INT(0, server.fatal);
  pt_server_stop(&server);
}

/* Start a result without an end. Returns once its first rows are here, so a
 * worker is busy with it. */
static void start_stream(pt_client_t *client) {
  plung_frame_view_t frame;
  pt_result_t result;
  uint32_t id;

  PT_CHECK_EQ_INT(0, pt_server_connect(&server, client));
  id = pt_prepare(client, PF_ENDLESS_ROWS, "", &result);
  PT_CHECK(id != 0U);
  PT_CHECK_EQ_INT(0, pt_send_exec(client, id, NULL, 0U));
  PT_CHECK_EQ_INT(1, pt_client_recv(client, &frame));
  PT_CHECK_EQ_INT(PLUNG_MSG_ROWS, frame.type);
}

static void check_person(pt_client_t *client, uint32_t id, plung_value_t ssn) {
  pt_result_t result;

  pt_exec(client, id, &ssn, 1U, &result);
  PT_CHECK_EQ_INT(0, result.error);
  PT_CHECK_EQ_INT(1, result.rows);
  PT_CHECK_STR_EQ("a note", result.text);
}

/* ---- one worker for each stream ---- */

/* Whether the daemon has given this stream up. */
static int was_stopped(pt_client_t *client) {
  plung_frame_view_t frame;
  uint32_t i;

  for (i = 0U; i < BUFFERED_FRAMES_MAX; i++) {
    if (pt_client_recv(client, &frame) != 1) {
      return -1;
    }
    if (frame.type != (uint8_t)PLUNG_MSG_ROWS) {
      return frame.type == (uint8_t)PLUNG_MSG_ERR;
    }
  }
  return 0;
}

/* With one stream less than there are workers, everybody else is served and
 * every stream goes on. */
static void test_a_stream_takes_one_worker(uint32_t workers) {
  pt_client_t streams[PLUNG_ENGINE_MAX_WORKERS];
  pt_client_t other;
  pt_result_t result;
  uint32_t id;
  uint32_t i;

  start(&patient, workers);
  for (i = 0U; i + 1U < workers; i++) {
    start_stream(&streams[i]);
  }
  PT_CHECK_EQ_INT(0, pt_server_connect(&server, &other));
  id = pt_prepare(&other, "SELECT note FROM people WHERE ssn = ?", "", &result);
  for (i = 0U; i < 50U; i++) {
    check_person(&other, id, pt_int((int64_t)(i % PEOPLE)));
    PT_CHECK_EQ_INT(0, pt_run(&other, "INSERT INTO plain(b) VALUES (1)", &result));
  }
  for (i = 0U; i + 1U < workers; i++) {
    PT_CHECK_EQ_INT(0, was_stopped(&streams[i]));
    pt_client_close(&streams[i]);
  }
  pt_client_close(&other);
  stop();
}

/* With as many streams as workers nobody is free, so a stream has to end before
 * anything else is read. */
static void test_as_many_streams_as_workers(uint32_t workers) {
  plung_engine_limits_t limits = patient;
  pt_client_t streams[PLUNG_ENGINE_MAX_WORKERS];
  pt_client_t other;
  pt_result_t result;
  int stopped = 0;
  uint32_t i;

  limits.slow_client_ms = 200U;
  start(&limits, workers);
  for (i = 0U; i < workers; i++) {
    start_stream(&streams[i]);
  }
  PT_CHECK_EQ_INT(0, pt_server_connect(&server, &other));
  PT_CHECK_EQ_INT(0, pt_run(&other, "SELECT count(*) FROM people", &result));
  PT_CHECK_EQ_INT(PEOPLE, result.number);
  for (i = 0U; i < workers; i++) {
    stopped += was_stopped(&streams[i]);
    pt_client_close(&streams[i]);
  }
  PT_CHECK(stopped >= 1);
  pt_client_close(&other);
  stop();
}

/* ---- latency next to a stream ---- */

typedef struct reader {
  pt_client_t client;
  pf_counter_t frames;
  atomic_int stop;
  int failed;
} reader_t;

/* Takes the rows as fast as they come. */
static void read_stream(void *arg) {
  reader_t *reader = (reader_t *)arg;
  plung_frame_view_t frame;

  while (!atomic_load(&reader->stop)) {
    if (pt_client_recv(&reader->client, &frame) != 1 || frame.type != (uint8_t)PLUNG_MSG_ROWS) {
      reader->failed = 1;
      return;
    }
    pf_counter_add(&reader->frames, 1U);
  }
}

static void check_latency(const char *what, uint32_t *samples, size_t count) {
  uint32_t p99;

  pf_sort(samples, count);
  p99 = pf_percentile(samples, count, 99U);
  (void)printf("%s next to a stream: p50 %u us, p99 %u us\n", what,
               (unsigned int)pf_percentile(samples, count, 50U), (unsigned int)p99);
  PT_CHECK(p99 < LATENCY_LIMIT_US);
}

static void test_latency_next_to_a_stream(void) {
  static uint32_t reads[REQUESTS];
  static uint32_t writes[REQUESTS];
  reader_t reader;
  pt_thread_t *thread;
  pt_client_t other;
  pt_result_t result;
  uint64_t before;
  uint32_t id;
  uint32_t i;

  memset(&reader, 0, sizeof(reader));
  atomic_init(&reader.stop, 0);
  pf_counter_init(&reader.frames);
  start(&patient, PLUNG_ENGINE_MIN_WORKERS);
  start_stream(&reader.client);
  thread = pt_thread_start(read_stream, &reader);
  if (thread == NULL) {
    pt_give_up();
  }
  PT_CHECK_EQ_INT(0, pt_server_connect(&server, &other));
  id = pt_prepare(&other, "SELECT note FROM people WHERE ssn = ?", "", &result);
  PT_CHECK_EQ_INT(0, pf_counter_wait(&reader.frames, 1U));
  before = pf_counter_value(&reader.frames);
  for (i = 0U; i < REQUESTS; i++) {
    uint64_t began = pf_now_us();

    check_person(&other, id, pt_int((int64_t)(i % PEOPLE)));
    reads[i] = (uint32_t)(pf_now_us() - began);
    began = pf_now_us();
    PT_CHECK_EQ_INT(0, pt_run(&other, "INSERT INTO plain(b) VALUES (1)", &result));
    writes[i] = (uint32_t)(pf_now_us() - began);
  }
  (void)printf("frames of the stream meanwhile: %llu\n",
               (unsigned long long)(pf_counter_value(&reader.frames) - before));
  /* It is still running. */
  PT_CHECK_EQ_INT(0, pf_counter_wait(&reader.frames, pf_counter_value(&reader.frames) + 1U));
  atomic_store(&reader.stop, 1);
  pt_thread_join(thread);
  PT_CHECK_EQ_INT(0, reader.failed);
  check_latency("read", reads, REQUESTS);
  check_latency("write", writes, REQUESTS);
  pt_client_close(&reader.client);
  pt_client_close(&other);
  stop();
  pf_counter_destroy(&reader.frames);
}

int main(void) {
  PT_CHECK_EQ_INT(0, plung_io_init());
  PT_CHECK_EQ_INT(PLUNG_OK, pt_register_crypto());
  test_a_stream_takes_one_worker(PLUNG_ENGINE_MIN_WORKERS);
  test_a_stream_takes_one_worker(PLUNG_ENGINE_MAX_WORKERS);
  test_as_many_streams_as_workers(PLUNG_ENGINE_MIN_WORKERS);
  test_as_many_streams_as_workers(PLUNG_ENGINE_MAX_WORKERS);
  PT_RUN(test_latency_next_to_a_stream);
  pt_db_remove(DB);
  plung_crypto_fini();
  plung_io_cleanup();
  return pt_report();
}
