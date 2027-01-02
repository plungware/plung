/* One reactor with several listeners of different kinds (docs/v1.2.0/transport.md §2). */
#include <plung/plung_address.h>
#include <plung/plung_auth.h>
#include <plung/plung_conn.h>
#include <plung/plung_io.h>
#include <plung/plung_reactor.h>
#include <plung/plung_stream.h>
#include <plung/plung_tls.h>
#include <plung/plung_wire.h>

#include "plung_test.h"
#include "test_support.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define MAX_FAILURES 3

static uint8_t token[PLUNG_TOKEN_BYTES] = {1U, 2U, 3U};
static plung_wakeup_t wakeup;
static plung_reactor_t *reactor;

static void step(void *user) {
  (void)user;
  PT_CHECK_EQ_INT(0, plung_reactor_run_once(reactor, 1));
}

static int echo(void *user, plung_conn_t *conn, const plung_frame_view_t *frame) {
  (void)user;
  return plung_conn_send_frame(conn, frame->type, frame->payload, frame->payload_len);
}

/* One listener of every kind that this build has. Returns their number. */
static size_t open_all(plung_listener_t **out) {
  static const char *const kinds[] = {"tcp", "local", "tls"};
  size_t count = 0U;
  size_t i;

  for (i = 0U; i < sizeof(kinds) / sizeof(kinds[0]); i++) {
    char kind[8];
    char *arguments[] = {NULL, kind};

    (void)memcpy(kind, kinds[i], strlen(kinds[i]) + 1U);
    pt_use_transport(2, arguments);
    if (pt_transport() == PLUNG_TRANSPORT_TLS && pt_tls_context(PLUNG_TLS_SERVER) == NULL) {
      continue;
    }
    out[count] = pt_listen(&wakeup);
    PT_CHECK(out[count] != NULL);
    count++;
  }
  return count;
}

static plung_reactor_t *make_reactor(plung_listener_t **listeners, size_t count) {
  plung_reactor_opts_t opts;
  plung_auth_t auth;

  memcpy(auth.token, token, sizeof(token));
  memset(&opts, 0, sizeof(opts));
  opts.auth = &auth;
  opts.ready_handler = echo;
  opts.wakeup = &wakeup;
  opts.listeners = listeners;
  opts.listener_count = count;
  opts.auth_limits.max_failures = MAX_FAILURES;
  opts.auth_limits.backoff_ms = 1000000;
  return plung_reactor_create(&opts);
}

static void check_echo(pt_client_t *client) {
  plung_frame_view_t frame;

  PT_CHECK_EQ_INT(
      0, pt_client_send_frame(client, (uint8_t)PLUNG_MSG_EXEC, (const uint8_t *)"hello", 5U));
  PT_CHECK_EQ_INT(1, pt_client_recv(client, &frame));
  PT_CHECK(frame.payload_len == 5U && memcmp(frame.payload, "hello", 5U) == 0);
}

static void connect_client(pt_client_t *client, size_t listener) {
  PT_CHECK_EQ_INT(0,
                  pt_client_connect(client, plung_reactor_address(reactor, listener), step, NULL));
}

static void test_all_kinds_at_once(void) {
  plung_listener_t *listeners[PLUNG_REACTOR_MAX_LISTENERS] = {NULL};
  const size_t count = open_all(listeners);
  pt_client_t clients[PLUNG_REACTOR_MAX_LISTENERS];
  size_t i;

  PT_CHECK(count >= 2U);
  reactor = make_reactor(listeners, count);
  PT_CHECK(reactor != NULL);
  for (i = 0U; i < count; i++) {
    connect_client(&clients[i], i);
  }
  for (i = count; i > 0U; i--) {
    PT_CHECK_EQ_INT(0, pt_client_login(&clients[i - 1U], token));
  }
  for (i = 0U; i < count; i++) {
    check_echo(&clients[i]);
  }
  PT_CHECK_EQ_INT(count, plung_reactor_connection_count(reactor));
  PT_CHECK(plung_reactor_address(reactor, count) == NULL);
  for (i = 0U; i < count; i++) {
    pt_client_close(&clients[i]);
  }
  plung_reactor_destroy(reactor);
}

/* Failed logins at one listener do not close the others. */
static void test_limits_are_apart(void) {
  plung_listener_t *listeners[PLUNG_REACTOR_MAX_LISTENERS] = {NULL};
  const size_t count = open_all(listeners);
  uint8_t wrong[PLUNG_TOKEN_BYTES] = {0U};
  pt_client_t client;
  size_t i;

  reactor = make_reactor(listeners, count);
  PT_CHECK(reactor != NULL);
  for (i = 0U; i < MAX_FAILURES; i++) {
    connect_client(&client, 0U);
    PT_CHECK_EQ_INT(-1, pt_client_login(&client, wrong));
    pt_client_close(&client);
  }
  for (i = 0U; i < count; i++) {
    connect_client(&client, i);
    PT_CHECK_EQ_INT((i == 0U) ? -1 : 0, pt_client_login(&client, token));
    pt_client_close(&client);
  }
  plung_reactor_destroy(reactor);
}

/* The reactor closes what it was given, also if it cannot be made. */
static void test_listeners_belong_to_the_reactor(void) {
  plung_listener_t *listeners[PLUNG_REACTOR_MAX_LISTENERS] = {NULL};
  const size_t count = open_all(listeners);
  plung_reactor_opts_t opts;
  plung_address_t address;
  plung_listen_opts_t again;
  plung_listener_t *listener = NULL;

  address = *plung_listener_address(listeners[0]);
  memset(&opts, 0, sizeof(opts)); /* without a token */
  opts.wakeup = &wakeup;
  opts.listeners = listeners;
  opts.listener_count = count;
  PT_CHECK(plung_reactor_create(&opts) == NULL);
  memset(&again, 0, sizeof(again));
  again.address = &address;
  again.wakeup = &wakeup;
  PT_CHECK_EQ_INT(PLUNG_OPEN_OK, plung_listener_open(&again, &listener)); /* free again */
  PT_CHECK_EQ_INT(address.port, plung_listener_address(listener)->port);
  plung_listener_close(listener);
}

int main(void) {
  PT_CHECK_EQ_INT(0, plung_io_init());
  PT_CHECK_EQ_INT(0, plung_wakeup_open(&wakeup));
  PT_RUN(test_all_kinds_at_once);
  PT_RUN(test_limits_are_apart);
  PT_RUN(test_listeners_belong_to_the_reactor);
  plung_wakeup_close(&wakeup);
  plung_io_cleanup();
  return pt_report();
}
