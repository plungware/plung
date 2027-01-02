/*
 * Echo server end to end: token file, reactor on its own thread, clients on
 * others, clean stop. Exit criteria 1, 2 and 6 of roadmap phase 1.
 */
#include <plung/plung_alloc.h>
#include <plung/plung_auth.h>
#include <plung/plung_conn.h>
#include <plung/plung_io.h>
#include <plung/plung_reactor.h>
#include <plung/plung_stream.h>
#include <plung/plung_wire.h>

#include "plung_test.h"
#include "test_support.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define SECRET_PATH "test_echo_secret.tmp"

static uint8_t token[PLUNG_TOKEN_BYTES];

typedef struct server {
  plung_wakeup_t wakeup;
  plung_reactor_t *reactor;
  pt_thread_t *thread;
  int rc;
} server_t;

static int echo(void *user, plung_conn_t *conn, const plung_frame_view_t *frame) {
  (void)user;
  return plung_conn_send_frame(conn, frame->type, frame->payload, frame->payload_len);
}

static void serve(void *arg) {
  server_t *server = (server_t *)arg;
  server->rc = plung_reactor_run(server->reactor);
}

static void start(server_t *server) {
  plung_listener_t *listener;
  plung_reactor_opts_t opts;
  plung_auth_t auth;
  char text[45];
  size_t i;

  for (i = 0U; i < sizeof(token); i++) {
    token[i] = (uint8_t)(255U - i);
  }
  pt_base64_32(token, text);
  PT_CHECK_EQ_INT(0, pt_write_secret(SECRET_PATH, PT_ACCESS_OWNER_ONLY, text, 44U));
  PT_CHECK_EQ_INT(0, plung_auth_load(&auth, SECRET_PATH));
  pt_remove_file(SECRET_PATH);
  memset(&opts, 0, sizeof(opts));
  opts.auth = &auth;
  opts.ready_handler = echo;
  PT_CHECK_EQ_INT(0, plung_wakeup_open(&server->wakeup));
  listener = pt_listen(&server->wakeup);
  PT_CHECK(listener != NULL);
  opts.listeners = &listener;
  opts.listener_count = 1U;
  opts.wakeup = &server->wakeup;
  server->rc = -1;
  server->reactor = plung_reactor_create(&opts);
  plung_auth_destroy(&auth);
  PT_CHECK(server->reactor != NULL);
  server->thread = pt_thread_start(serve, server);
  PT_CHECK(server->thread != NULL);
}

static void stop(server_t *server) {
  plung_reactor_request_stop(server->reactor);
  pt_thread_join(server->thread);
  PT_CHECK_EQ_INT(0, server->rc);
  plung_reactor_destroy(server->reactor);
  plung_wakeup_close(&server->wakeup);
}

static void login_client(const server_t *server, pt_client_t *client) {
  PT_CHECK_EQ_INT(
      0, pt_client_connect(client, plung_reactor_address(server->reactor, 0U), NULL, NULL));
  PT_CHECK_EQ_INT(0, pt_client_login(client, token));
}

/* One request and its answer; returns 1 if the payload came back unchanged. */
static int round_trip(pt_client_t *client, const uint8_t *payload, size_t len) {
  plung_frame_view_t frame;

  return pt_client_send_frame(client, (uint8_t)PLUNG_MSG_EXEC, payload, len) == 0 &&
         pt_client_recv(client, &frame) == 1 && frame.type == (uint8_t)PLUNG_MSG_EXEC &&
         frame.payload_len == len && (len == 0U || memcmp(frame.payload, payload, len) == 0);
}

static void test_echo(void) {
  static const size_t sizes[] = {
      0U,
      1U,
      4095U,
      4096U,
      16384U,
      65536U,
      1000000U,
      (size_t)PLUNG_MAX_PAYLOAD - 1U,
      (size_t)PLUNG_MAX_PAYLOAD, /* the largest that fits the 1 MiB frame cap */
  };
  uint8_t *payload = (uint8_t *)plung_malloc((size_t)PLUNG_MAX_PAYLOAD + 1U);
  plung_frame_view_t frame;
  pt_client_t client;
  server_t server;
  size_t i;

  PT_CHECK(payload != NULL);
  if (payload == NULL) {
    return;
  }
  for (i = 0U; i < (size_t)PLUNG_MAX_PAYLOAD + 1U; i++) {
    payload[i] = (uint8_t)(i * 7U + i / 256U);
  }
  start(&server);
  login_client(&server, &client);
  for (i = 0U; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
    PT_CHECK_EQ_INT(1, round_trip(&client, payload, sizes[i]));
  }
  /* 1 MiB of data does not fit one frame; it takes two. */
  PT_CHECK_EQ_INT(1, round_trip(&client, payload, (size_t)PLUNG_MAX_PAYLOAD));
  PT_CHECK_EQ_INT(1, round_trip(&client, payload, 2U));
  for (i = 0U; i < 200U; i++) {
    PT_CHECK_EQ_INT(1, round_trip(&client, payload + i, i));
  }
  /* CLOSE without a statement: the server hangs up without an error. */
  PT_CHECK_EQ_INT(0, pt_client_send_frame(&client, (uint8_t)PLUNG_MSG_CLOSE,
                                          (const uint8_t *)"\xFF\xFF\xFF\xFF", 4U));
  PT_CHECK_EQ_INT(0, pt_client_recv(&client, &frame));
  pt_client_close(&client);
  stop(&server);
  plung_free(payload);
}

/* One byte above the cap: exact answer on the wire, then the connection ends. */
static void test_oversize_frame(void) {
  static const uint8_t header[] = {0x00, 0x10, 0x00, 0x01, 0x01, 0x06};
  /* FRAME_TOO_LARGE, FATAL_CONN; the message is free text and compared by
   * its declared length only. */
  static const uint8_t want_head[] = {0x00, 0x03, 0x01, 0x00};
  static const uint8_t want_tail[] = {0xFF, 0xFF, 0xFF, 0xFF};
  plung_frame_view_t frame;
  pt_client_t client;
  server_t server;

  start(&server);
  login_client(&server, &client);
  PT_CHECK_EQ_INT(0, pt_client_send(&client, header, sizeof(header)));
  PT_CHECK_EQ_INT(1, pt_client_recv(&client, &frame));
  PT_CHECK_EQ_INT(1, frame.version);
  PT_CHECK_EQ_INT(0x0A, frame.type);
  PT_CHECK(frame.payload_len >= 9U);
  if (frame.payload_len >= 9U) {
    PT_CHECK(memcmp(frame.payload, want_head, sizeof(want_head)) == 0);
    PT_CHECK_EQ_INT(frame.payload_len - 9U, frame.payload[4]);
    PT_CHECK(memcmp(frame.payload + frame.payload_len - 4U, want_tail, sizeof(want_tail)) == 0);
  }
  PT_CHECK_EQ_INT(0, pt_client_recv(&client, &frame)); /* and it is over */
  pt_client_close(&client);
  stop(&server);
}

typedef struct worker {
  const server_t *server;
  pt_thread_t *thread;
  uint8_t seed;
  int good;
} worker_t;

/* Runs beside other clients, so it records instead of using PT_CHECK. */
static void work(void *arg) {
  worker_t *worker = (worker_t *)arg;
  uint8_t payload[3000];
  pt_client_t client;
  size_t i;

  memset(payload, worker->seed, sizeof(payload));
  if (pt_client_connect(&client, plung_reactor_address(worker->server->reactor, 0U), NULL, NULL) ==
      0) {
    if (pt_client_login(&client, token) == 0) {
      for (i = 0U; i < 100U; i++) {
        worker->good += round_trip(&client, payload, i * 30U);
      }
    }
    pt_client_close(&client);
  }
}

static void test_concurrent_clients(void) {
  worker_t workers[4];
  server_t server;
  size_t i;

  start(&server);
  for (i = 0U; i < 4U; i++) {
    workers[i].server = &server;
    workers[i].seed = (uint8_t)(i + 1U);
    workers[i].good = 0;
    workers[i].thread = pt_thread_start(work, &workers[i]);
    PT_CHECK(workers[i].thread != NULL);
  }
  for (i = 0U; i < 4U; i++) {
    pt_thread_join(workers[i].thread);
    PT_CHECK_EQ_INT(100, workers[i].good);
  }
  stop(&server);
}

int main(int argc, char **argv) {
  pt_use_transport(argc, argv);
  PT_CHECK_EQ_INT(0, plung_io_init());
  PT_RUN(test_echo);
  PT_RUN(test_oversize_frame);
  PT_RUN(test_concurrent_clients);
  plung_io_cleanup();
  return pt_report();
}
