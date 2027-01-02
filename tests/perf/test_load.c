/*
 * The pool of workers under load: every request gets its own answer, memory
 * stays within a limit that depends on the number of connections only, and a
 * daemon with no room left says so and recovers.
 *
 * Clients start together at a barrier, and every check is about what was
 * answered, never about how fast.
 */
#include <plung/plung_address.h>
#include <plung/plung_auth.h>
#include <plung/plung_crypto.h>
#include <plung/plung_engine.h>
#include <plung/plung_err.h>
#include <plung/plung_event.h>
#include <plung/plung_io.h>
#include <plung/plung_reactor.h>
#include <plung/plung_serialize.h>
#include <plung/plung_status.h>
#include <plung/plung_wire.h>

#include "counting_alloc.h"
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

#define DB "test_load.db"
#define KIB ((size_t)1024U)
#define MIB (KIB * KIB)

/* What one connection may take: four chunks of 64 KiB that wait for the reactor
 * and one that it is sending, a request, and the statements with what belongs to
 * them. The client is in this process, too, with its own buffer. */
#define CONNECTION_MAX (KIB * 384U)
/* Both ends of a named pipe have two buffers of 64 KiB. Those of a socket belong to
 * the system. */
#define PIPE_ENDS_MAX (KIB * 256U)
/* The threads with the rows they are working on, whatever the number of
 * connections. */
#define ENGINE_MAX (4U * MIB)

static pt_server_t server;

static void start(const plung_engine_limits_t *limits, uint32_t workers) {
  if (pf_setup(DB) != 0 || pt_server_start(&server, DB, limits, workers) != PLUNG_OK) {
    pt_give_up();
  }
}

static void stop(void) {
  PT_CHECK_EQ_INT(0, server.fatal);
  pt_server_stop(&server);
}

/* `idle` is what the daemon had without connections. */
static void check_memory(size_t idle, const char *what, size_t connections) {
  const size_t peak = pf_alloc_peak() - idle;
  const size_t each =
      CONNECTION_MAX + ((pt_transport() == PLUNG_TRANSPORT_PIPE) ? PIPE_ENDS_MAX : 0U);

  (void)printf("%s: %u KiB at most for %u connections\n", what, (unsigned int)(peak / KIB),
               (unsigned int)connections);
  PT_CHECK(peak < ENGINE_MAX + connections * each);
}

/* ---- many clients ---- */

#define CLIENTS 32U
#define ROUNDS 30U
#define ROWS_PER_ROUND 200

typedef struct load {
  pf_counter_t ready;
  pf_counter_t go;
  atomic_uint answers;
  atomic_uint wrong;
  atomic_uint number; /* for the next client */
} load_t;

static void count_answer(load_t *load, int right) {
  atomic_fetch_add(&load->answers, 1U);
  if (!right) {
    atomic_fetch_add(&load->wrong, 1U);
  }
}

/* Writes a value that nobody else writes and looks it up again, which fails if
 * one client ever got the answer of another. */
static void one_round(load_t *load, pt_client_t *client, const uint32_t ids[4], const char *mine) {
  plung_value_t params[2];
  pt_result_t result;

  params[0] = pt_text(mine);
  params[1] = pt_text(mine);
  pt_exec(client, ids[0], params, 2U, &result);
  count_answer(load, result.error == 0 && result.row_count == 1U);
  pt_exec(client, ids[1], params, 1U, &result);
  count_answer(load, result.error == 0 && result.rows == 1U && strcmp(result.text, mine) == 0);
  params[0] = pt_int(ROWS_PER_ROUND);
  pt_exec(client, ids[2], params, 1U, &result);
  count_answer(load, result.error == 0 && result.rows == (size_t)ROWS_PER_ROUND &&
                         result.row_count == (uint64_t)ROWS_PER_ROUND);
  /* An error for one is not an error for another. */
  params[0] = pt_int(1);
  pt_exec(client, ids[3], params, 1U, &result);
  count_answer(load, result.error == PLUNG_ERR_CONSTRAINT_FAILED);
}

static void run_client(void *arg) {
  load_t *load = (load_t *)arg;
  const unsigned int number = atomic_fetch_add(&load->number, 1U);
  pt_client_t client;
  pt_result_t result;
  uint32_t ids[4] = {0U, 0U, 0U, 0U};
  uint32_t i;
  int connected = pt_server_connect(&server, &client) == 0;

  if (connected) {
    ids[0] = pt_prepare(&client, "INSERT INTO people(ssn, note) VALUES (?, ?)", "", &result);
    ids[1] = pt_prepare(&client, "SELECT note FROM people WHERE ssn = ?", "", &result);
    ids[2] = pt_prepare(&client,
                        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE "
                        "i < ?) SELECT i, zeroblob(500) FROM n",
                        "", &result);
    ids[3] = pt_prepare(&client, "INSERT INTO taken VALUES (?)", "", &result);
  }
  pf_counter_add(&load->ready, 1U);
  (void)pf_counter_wait(&load->go, 1U);
  for (i = 0U; connected && i < ROUNDS; i++) {
    char mine[32];

    (void)snprintf(mine, sizeof(mine), "client %u round %u", number, (unsigned int)i);
    one_round(load, &client, ids, mine);
  }
  pt_client_close(&client);
}

static void test_many_clients(uint32_t workers) {
  pt_thread_t *threads[CLIENTS];
  size_t at_start = pf_alloc_used();
  size_t idle;
  load_t load;
  uint64_t began;
  uint64_t took;
  uint32_t i;

  pf_counter_init(&load.ready);
  pf_counter_init(&load.go);
  atomic_init(&load.answers, 0U);
  atomic_init(&load.wrong, 0U);
  atomic_init(&load.number, 0U);
  start(NULL, workers);
  idle = pf_alloc_used();
  pf_alloc_reset_peak();
  for (i = 0U; i < CLIENTS; i++) {
    threads[i] = pt_thread_start(run_client, &load);
    if (threads[i] == NULL) {
      pt_give_up();
    }
  }
  PT_CHECK_EQ_INT(0, pf_counter_wait(&load.ready, CLIENTS));
  began = pf_now_us();
  pf_counter_add(&load.go, 1U);
  for (i = 0U; i < CLIENTS; i++) {
    pt_thread_join(threads[i]);
  }
  took = pf_now_us() - began;
  PT_CHECK_EQ_INT(4U * CLIENTS * ROUNDS, atomic_load(&load.answers));
  PT_CHECK_EQ_INT(0, atomic_load(&load.wrong));
  (void)printf("%u workers, %u clients: %u requests per second\n", (unsigned int)workers, CLIENTS,
               (unsigned int)(1000000ULL * 4U * CLIENTS * ROUNDS / (took + 1U)));
  check_memory(idle, "load", CLIENTS);
  stop();
  PT_CHECK_EQ_INT(CLIENTS * ROUNDS, pt_db_int(DB, "SELECT count(*) FROM people"));
  PT_CHECK_EQ_INT(CLIENTS * ROUNDS, pt_db_int(DB, "SELECT count(DISTINCT ssn) FROM people"));
  PT_CHECK_EQ_INT(at_start, pf_alloc_used());
  pf_counter_destroy(&load.ready);
  pf_counter_destroy(&load.go);
}

/* ---- a client that sends without reading ---- */

#define PIPELINED 20000U
#define PIECE 1000U

typedef struct sender {
  pt_client_t client;
  uint32_t id;
  uint32_t sent; /* whole requests */
  uint8_t frame[PIECE + 64U];
  size_t len;
  size_t off;
} sender_t;

static void next_request(sender_t *sender) {
  char text[PIECE + 1U];
  plung_value_t params[2];

  memset(text, 'x', sizeof(text));
  text[PIECE] = '\0';
  params[0] = pt_int((int64_t)sender->sent);
  params[1] = pt_text(text);
  sender->len = pt_make_exec(sender->id, params, 2U, sender->frame, sizeof(sender->frame));
  sender->off = 0U;
  if (sender->len == 0U) {
    pt_give_up();
  }
}

static void request_sent(sender_t *sender) {
  sender->sent++;
  sender->len = 0U;
  sender->off = 0U;
}

/* Send what goes out without waiting. */
static void send_more(sender_t *sender) {
  while (sender->sent < PIPELINED) {
    size_t taken;

    if (sender->len == 0U) {
      next_request(sender);
    }
    taken = pt_client_send_some(&sender->client, sender->frame + sender->off,
                                sender->len - sender->off);
    if (taken == 0U) {
      return;
    }
    sender->off += taken;
    if (sender->off == sender->len) {
      request_sent(sender);
    }
  }
}

/* All requests together are far more than all buffers hold, in both directions. A
 * stream belongs to one thread, so the same thread sends and receives. */
static void test_pipelining(void) {
  const size_t at_start = pf_alloc_used();
  size_t idle;
  sender_t sender;
  pt_client_t other;
  pt_result_t result;
  uint32_t wrong = 0U;
  uint32_t i;

  memset(&sender, 0, sizeof(sender));
  start(NULL, 0U);
  idle = pf_alloc_used();
  pf_alloc_reset_peak();
  PT_CHECK_EQ_INT(0, pt_server_connect(&server, &sender.client));
  PT_CHECK_EQ_INT(0, pt_server_connect(&server, &other));
  sender.id = pt_prepare(&sender.client, "SELECT ?, ?", "", &result);
  /* While this client does not read, the others are served. */
  for (i = 0U; i < 200U; i++) {
    send_more(&sender);
    PT_CHECK_EQ_INT(0, pt_run(&other, "SELECT 1", &result));
  }
  PT_CHECK(sender.sent < PIPELINED);
  /* Every answer, in the order of the requests. */
  for (i = 0U; i < PIPELINED; i++) {
    send_more(&sender);
    if (sender.sent == i) {
      /* No request is on its way, so wait until this one is. */
      PT_CHECK_EQ_INT(
          0, pt_client_send(&sender.client, sender.frame + sender.off, sender.len - sender.off));
      request_sent(&sender);
    }
    pt_receive(&sender.client, &result);
    wrong += (result.error != 0 || result.number != (int64_t)i) ? 1U : 0U;
  }
  PT_CHECK_EQ_INT(0, wrong);
  check_memory(idle, "requests without reading", 2U);
  pt_client_close(&sender.client);
  pt_client_close(&other);
  stop();
  PT_CHECK_EQ_INT(at_start, pf_alloc_used());
}

/* ---- results that nobody reads ---- */

static void test_unread_results(void) {
  const plung_engine_limits_t limits = {600000U, 0U, 0U, 100U, 100U};
  const size_t at_start = pf_alloc_used();
  size_t idle;
  pt_client_t clients[CLIENTS];
  pt_result_t result;
  uint32_t i;

  start(&limits, 0U);
  idle = pf_alloc_used();
  pf_alloc_reset_peak();
  for (i = 0U; i < CLIENTS; i++) {
    uint32_t id;

    PT_CHECK_EQ_INT(0, pt_server_connect(&server, &clients[i]));
    id = pt_prepare(&clients[i], PF_ENDLESS_ROWS, "", &result);
    /* A daemon whose workers are all busy may refuse even that, for a while. */
    while (id == 0U && result.error == PLUNG_ERR_DB_ERROR) {
      id = pt_prepare(&clients[i], PF_ENDLESS_ROWS, "", &result);
    }
    PT_CHECK(id != 0U);
    PT_CHECK_EQ_INT(0, pt_send_exec(&clients[i], id, NULL, 0U));
  }
  check_memory(idle, "unread results", CLIENTS);
  for (i = 0U; i < CLIENTS; i++) {
    pt_client_close(&clients[i]);
  }
  stop();
  PT_CHECK_EQ_INT(at_start, pf_alloc_used());
}

/* ---- no room ---- */

/* One client keeps the writer. The others are told to come back, and nothing of
 * what they wanted to write is stored until they do. */
static void test_busy_writer(void) {
  const plung_engine_limits_t limits = {0U, 600000U, 600000U, 200U, 0U};
  pt_client_t clients[CLIENTS];
  pt_client_t holder;
  pt_result_t result;
  uint32_t ids[CLIENTS];
  uint32_t i;

  start(&limits, 0U);
  PT_CHECK_EQ_INT(0, pt_server_connect(&server, &holder));
  for (i = 0U; i < CLIENTS; i++) {
    PT_CHECK_EQ_INT(0, pt_server_connect(&server, &clients[i]));
    ids[i] = pt_prepare(&clients[i], "INSERT INTO plain(a) VALUES (1)", "", &result);
  }
  PT_CHECK_EQ_INT(0, pt_run(&holder, "BEGIN", &result));
  for (i = 0U; i < CLIENTS; i++) {
    PT_CHECK_EQ_INT(0, pt_send_exec(&clients[i], ids[i], NULL, 0U));
  }
  for (i = 0U; i < CLIENTS; i++) {
    pt_receive(&clients[i], &result);
    PT_CHECK_EQ_INT(PLUNG_ERR_DB_ERROR, result.error);
    PT_CHECK_EQ_INT(PLUNG_ERR_FLAG_RETRYABLE, result.flags);
    PT_CHECK_EQ_INT(0, pt_run(&clients[i], "SELECT count(*) FROM plain", &result));
    PT_CHECK_EQ_INT(0, result.number);
  }
  PT_CHECK_EQ_INT(0, pt_run(&holder, "COMMIT", &result));
  for (i = 0U; i < CLIENTS; i++) {
    do { /* on a slow machine the others may take longer than the limit */
      pt_exec(&clients[i], ids[i], NULL, 0U, &result);
    } while (result.error == PLUNG_ERR_DB_ERROR);
    PT_CHECK_EQ_INT(0, result.error);
    pt_client_close(&clients[i]);
  }
  pt_client_close(&holder);
  stop();
  PT_CHECK_EQ_INT(CLIENTS, pt_db_int(DB, "SELECT count(*) FROM plain"));
}

/* All connections are taken: the next client waits until one leaves, and those
 * that are there go on. */
static void test_all_connections_taken(void) {
  enum { MOST = PLUNG_REACTOR_DEFAULT_CONNECTIONS };
  static const uint8_t range[4] = {1, 0, 1, 0};
  /* Over TLS nothing can be sent before the daemon has taken the connection. */
  const int sends_early = pt_transport() != PLUNG_TRANSPORT_TLS;
  pt_client_t clients[MOST];
  pt_client_t late;
  plung_frame_view_t frame;
  plung_event_t event;
  pt_result_t result;
  int i;

  start(NULL, 0U);
  for (i = 0; i < MOST; i++) {
    PT_CHECK_EQ_INT(0, pt_server_connect(&server, &clients[i]));
  }
  PT_CHECK_EQ_INT(0, pt_client_connect(&late, &server.address, NULL, NULL));
  if (sends_early) {
    PT_CHECK_EQ_INT(0, pt_client_send_frame(&late, PLUNG_MSG_HELLO, range, sizeof(range)));
  }
  for (i = 0; i < MOST; i++) {
    PT_CHECK_EQ_INT(0, pt_run(&clients[i], "SELECT 1", &result));
  }
  PT_CHECK_EQ_INT(MOST, pt_server_events(&server, PLUNG_EVENT_AUTH_OK, &event));
  pt_client_close(&clients[0]);
  if (!sends_early) {
    PT_CHECK_EQ_INT(0, pt_client_send_frame(&late, PLUNG_MSG_HELLO, range, sizeof(range)));
  }
  PT_CHECK_EQ_INT(1, pt_client_recv(&late, &frame));
  PT_CHECK_EQ_INT(PLUNG_MSG_HELLO, frame.type);
  pt_client_close(&late);
  PT_CHECK_EQ_INT(0, pt_server_connect(&server, &late));
  PT_CHECK_EQ_INT(0, pt_run(&late, "SELECT 1", &result));
  pt_client_close(&late);
  for (i = 1; i < MOST; i++) {
    pt_client_close(&clients[i]);
  }
  stop();
}

/* Somebody without the token keeps guessing. Nobody can log in for a moment, but
 * those who have logged in do not notice. */
static void test_guessing_next_to_clients(void) {
  static const uint8_t wrong[PLUNG_TOKEN_BYTES] = {0U};
  plung_error_frame_t error;
  plung_frame_view_t frame;
  plung_event_t event;
  pt_client_t client;
  pt_client_t guesser;
  pt_result_t result;
  int limited = 0;

  start(NULL, 0U);
  PT_CHECK_EQ_INT(0, pt_server_connect(&server, &client));
  while (!limited) {
    static const uint8_t range[4] = {1, 0, 1, 0};

    PT_CHECK_EQ_INT(0, pt_client_connect(&guesser, &server.address, NULL, NULL));
    PT_CHECK_EQ_INT(0, pt_client_send_frame(&guesser, PLUNG_MSG_HELLO, range, sizeof(range)));
    PT_CHECK_EQ_INT(1, pt_client_recv(&guesser, &frame));
    PT_CHECK_EQ_INT(0, pt_client_send_frame(&guesser, PLUNG_MSG_AUTH, wrong, sizeof(wrong)));
    PT_CHECK_EQ_INT(1, pt_client_recv(&guesser, &frame));
    PT_CHECK_EQ_INT(0, plung_error_frame_decode(frame.payload, frame.payload_len, &error));
    limited = error.code == PLUNG_ERR_RATE_LIMITED;
    PT_CHECK(limited || error.code == PLUNG_ERR_AUTH_FAILED);
    PT_CHECK(!limited || error.flags == PLUNG_ERR_FLAG_RETRYABLE);
    pt_client_close(&guesser);
    PT_CHECK_EQ_INT(0, pt_run(&client, "SELECT 1", &result));
  }
  PT_CHECK(pt_server_events(&server, PLUNG_EVENT_RATE_LIMITED, &event) >= 1U);
  PT_CHECK_EQ_INT(0, pt_run(&client, "INSERT INTO plain(a) VALUES (1)", &result));
  while (pt_server_connect(&server, &guesser) != 0) { /* until the block is over */
    pt_client_close(&guesser);
  }
  pt_client_close(&guesser);
  pt_client_close(&client);
  stop();
}

int main(int argc, char **argv) {
  pt_use_transport(argc, argv);
  PT_CHECK_EQ_INT(0, plung_io_init());
  PT_CHECK_EQ_INT(PLUNG_OK, pt_register_crypto());
  test_many_clients(PLUNG_ENGINE_MIN_WORKERS);
  test_many_clients(6U);
  test_many_clients(PLUNG_ENGINE_MAX_WORKERS);
  PT_RUN(test_pipelining);
  PT_RUN(test_unread_results);
  PT_RUN(test_busy_writer);
  PT_RUN(test_all_connections_taken);
  PT_RUN(test_guessing_next_to_clients);
  pt_db_remove(DB);
  plung_crypto_fini();
  plung_io_cleanup();
  return pt_report();
}
