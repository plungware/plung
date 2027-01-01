/*
 * Reactor behavior over real loopback sockets. Client and reactor run on one
 * thread and the reactor's clock is a variable, so every timeout is reached
 * by assignment and nothing here depends on real time.
 */
#include <plung/plung_alloc.h>
#include <plung/plung_auth.h>
#include <plung/plung_conn.h>
#include <plung/plung_err.h>
#include <plung/plung_io.h>
#include <plung/plung_reactor.h>
#include <plung/plung_wire.h>

#include "plung_test.h"
#include "test_support.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define IDLE_MS 5000
#define BACKOFF_MS 700
#define TABLE_SIZE 8
#define LINGER_MS 1000U

typedef struct server {
  plung_reactor_t *reactor;
  uint64_t now_ms;
  int fatal; /* run_once reported a broken listener */
} server_t;

static uint8_t token[PLUNG_TOKEN_BYTES];

static uint64_t test_clock(void *user) { return ((const server_t *)user)->now_ms; }

static int echo(void *user, plung_conn_t *conn, const plung_frame_view_t *frame) {
  (void)user;
  return plung_conn_send_frame(conn, frame->type, frame->payload, frame->payload_len);
}

static void step(void *user) {
  server_t *server = (server_t *)user;
  if (plung_reactor_run_once(server->reactor, 1) != 0) {
    server->fatal = 1;
  }
}

static void start(server_t *server) {
  plung_reactor_opts_t opts;
  plung_auth_t auth;
  size_t i;

  for (i = 0U; i < sizeof(token); i++) {
    token[i] = (uint8_t)(i + 1U);
  }
  memcpy(auth.token, token, sizeof(token));
  memset(&opts, 0, sizeof(opts));
  opts.auth = &auth;
  opts.max_connections = TABLE_SIZE;
  opts.idle_timeout_ms = IDLE_MS;
  opts.auth_limits.max_failures = 3;
  opts.auth_limits.backoff_ms = BACKOFF_MS;
  opts.ready_handler = echo;
  opts.now_ms = test_clock;
  opts.now_user = server;
  server->now_ms = 1000000U;
  server->fatal = 0;
  server->reactor = plung_reactor_create(&opts);
  plung_auth_destroy(&auth); /* the reactor must hold its own copy */
  PT_CHECK(server->reactor != NULL);
}

static void stop(server_t *server) {
  PT_CHECK_EQ_INT(0, server->fatal);
  plung_reactor_destroy(server->reactor);
}

static int open_connections(const server_t *server) {
  return plung_reactor_connection_count(server->reactor);
}

/* Run the reactor until it holds `count` connections. */
static void settle(server_t *server, int count) {
  uint64_t give_up_ms = plung_now_ms() + PT_WAIT_LIMIT_MS;

  while (open_connections(server) != count && plung_now_ms() < give_up_ms) {
    step(server);
  }
  PT_CHECK_EQ_INT(count, open_connections(server));
}

/* Let the reactor see everything that is already in flight. */
static void run_some(server_t *server) {
  int i;
  for (i = 0; i < 20; i++) {
    step(server);
  }
}

static void connect_client(server_t *server, pt_client_t *client) {
  PT_CHECK_EQ_INT(0, pt_client_connect(client, plung_reactor_port(server->reactor), step, server));
}

static void login_client(server_t *server, pt_client_t *client) {
  connect_client(server, client);
  PT_CHECK_EQ_INT(0, pt_client_login(client, token));
}

static void check_echo(pt_client_t *client, const char *text) {
  plung_frame_view_t frame;

  PT_CHECK_EQ_INT(0, pt_client_send_frame(client, (uint8_t)PLUNG_MSG_EXEC, (const uint8_t *)text,
                                          strlen(text)));
  PT_CHECK_EQ_INT(1, pt_client_recv(client, &frame));
  PT_CHECK_EQ_INT(strlen(text), frame.payload_len);
  PT_CHECK(frame.payload_len == strlen(text) && memcmp(frame.payload, text, strlen(text)) == 0);
}

/* The server's next frame is an error with this code; -1 if anything else. */
static int recv_error(pt_client_t *client) {
  plung_frame_view_t frame;
  plung_error_frame_t error;

  if (pt_client_recv(client, &frame) != 1 || frame.type != (uint8_t)PLUNG_MSG_ERR ||
      plung_error_frame_decode(frame.payload, frame.payload_len, &error) != 0) {
    return -1;
  }
  return (int)error.code;
}

static void check_closed(pt_client_t *client) {
  plung_frame_view_t frame;
  PT_CHECK_EQ_INT(0, pt_client_recv(client, &frame));
}

/* Exit criterion 6: interleaved requests of two clients, one thread. */
static void test_two_clients(void) {
  server_t server;
  pt_client_t a;
  pt_client_t b;
  plung_frame_view_t frame;

  start(&server);
  connect_client(&server, &a);
  connect_client(&server, &b);
  settle(&server, 2);
  PT_CHECK_EQ_INT(0, pt_client_login(&b, token));
  PT_CHECK_EQ_INT(0, pt_client_login(&a, token));
  /* a has half a frame on the way while b is served. */
  PT_CHECK_EQ_INT(0, pt_client_send(&a, (const uint8_t *)"\0\0\0\4\1\6h", 7U));
  check_echo(&b, "from b");
  check_echo(&b, "again b");
  PT_CHECK_EQ_INT(0, pt_client_send(&a, (const uint8_t *)"i", 1U));
  PT_CHECK_EQ_INT(1, pt_client_recv(&a, &frame));
  PT_CHECK(frame.payload_len == 2U && memcmp(frame.payload, "hi", 2U) == 0);
  PT_CHECK_EQ_INT(2, open_connections(&server));
  pt_client_close(&a);
  settle(&server, 1);
  check_echo(&b, "still here");
  pt_client_close(&b);
  settle(&server, 0);
  stop(&server);
}

/* Wait until the server has closed all of these connections but one, and return
 * the index of that one. None of the clients has been sent anything. */
static int find_open(server_t *server, const pt_client_t *clients, int count) {
  uint64_t give_up_ms = plung_now_ms() + PT_WAIT_LIMIT_MS;
  int open_count = count;
  int found = 0;

  while (open_count != 1 && plung_now_ms() < give_up_ms) {
    int i;

    step(server);
    open_count = 0;
    for (i = 0; i < count; i++) {
      plung_pollfd_t fd = {clients[i].sock, PLUNG_POLLIN, 0U};

      if (plung_poll(&fd, 1U, 0) == 0) {
        found = i;
        open_count++;
      }
    }
  }
  PT_CHECK_EQ_INT(1, open_count);
  return found;
}

/* Slowloris: a table full of clients that never say anything. */
static void test_idle_connections_fill_the_table(void) {
  server_t server;
  pt_client_t clients[TABLE_SIZE + 1];
  int waiting;
  int i;

  start(&server);
  /* One too many: it stays in the kernel's backlog. Under load that is not
   * always the last one, because the kernel finishes connections in any order. */
  for (i = 0; i <= TABLE_SIZE; i++) {
    connect_client(&server, &clients[i]);
  }
  settle(&server, TABLE_SIZE);
  run_some(&server);
  PT_CHECK_EQ_INT(TABLE_SIZE, open_connections(&server));

  server.now_ms += (uint64_t)IDLE_MS - 1U;
  run_some(&server);
  PT_CHECK_EQ_INT(TABLE_SIZE, open_connections(&server)); /* not yet */
  server.now_ms += 1U;
  settle(&server, 1); /* all idle ones are gone, the waiting one got a slot */
  waiting = find_open(&server, clients, TABLE_SIZE + 1);
  PT_CHECK_EQ_INT(0, pt_client_login(&clients[waiting], token));
  check_echo(&clients[waiting], "served");
  for (i = 0; i <= TABLE_SIZE; i++) {
    if (i != waiting) {
      check_closed(&clients[i]);
    }
    pt_client_close(&clients[i]);
  }
  settle(&server, 0);
  stop(&server);
}

static void test_idle_timeout_rules(void) {
  server_t server;
  pt_client_t busy;
  pt_client_t dribble;
  pt_client_t handshake;
  int i;

  start(&server);
  login_client(&server, &busy);
  login_client(&server, &dribble);
  connect_client(&server, &handshake);
  settle(&server, 3);
  PT_CHECK_EQ_INT(0, pt_client_send(&dribble, (const uint8_t *)"\0\0\0\x40\1\6", 6U));
  /* Four steps of a quarter of the timeout: whole frames keep a connection
   * alive, single bytes do not, and the handshake has a fixed deadline. */
  for (i = 0; i < 4; i++) {
    PT_CHECK_EQ_INT(3, open_connections(&server));
    server.now_ms += (uint64_t)IDLE_MS / 4U;
    if (i < 3) {
      static const uint8_t half_hello[] = {0, 0, 0};
      check_echo(&busy, "tick");
      PT_CHECK_EQ_INT(0, pt_client_send(&dribble, (const uint8_t *)"x", 1U));
      PT_CHECK_EQ_INT(0, pt_client_send(&handshake, half_hello + i, 1U));
    }
    run_some(&server);
  }
  PT_CHECK_EQ_INT(1, open_connections(&server));
  check_echo(&busy, "alive");
  check_closed(&dribble);
  check_closed(&handshake);
  pt_client_close(&dribble);
  pt_client_close(&handshake);
  pt_client_close(&busy);
  settle(&server, 0);
  stop(&server);
}

/* Not even a completed HELLO moves the handshake deadline. */
static void test_handshake_deadline_is_fixed(void) {
  static const uint8_t range[4] = {1, 0, 1, 0};
  server_t server;
  pt_client_t client;
  plung_frame_view_t frame;

  start(&server);
  connect_client(&server, &client);
  settle(&server, 1);
  server.now_ms += (uint64_t)IDLE_MS - 1U;
  PT_CHECK_EQ_INT(0, pt_client_send_frame(&client, (uint8_t)PLUNG_MSG_HELLO, range, sizeof(range)));
  PT_CHECK_EQ_INT(1, pt_client_recv(&client, &frame));
  PT_CHECK_EQ_INT(1, open_connections(&server));
  server.now_ms += 1U;
  run_some(&server);
  PT_CHECK_EQ_INT(0, open_connections(&server));
  check_closed(&client);
  pt_client_close(&client);
  stop(&server);
}

/* Send echo requests without reading until the reactor stops taking them.
 * The stream continues after its first `total` bytes; returns the new total. */
static size_t send_until_refused(server_t *server, pt_client_t *client, const uint8_t *frame,
                                 size_t frame_len, size_t total) {
  size_t limit = total + (size_t)256U * 1024U * 1024U;
  int refused = 0;

  while (refused < 50 && total < limit) {
    size_t at = total % frame_len;
    size_t sent = 0U;

    if (plung_socket_write(client->sock, frame + at, frame_len - at, &sent) == PLUNG_IO_OK) {
      total += sent;
      refused = 0;
    } else {
      refused++; /* give the reactor another chance to make room */
      step(server);
    }
  }
  PT_CHECK(total < limit);
  return total;
}

static void test_peer_that_does_not_read(void) {
  size_t frame_len = (size_t)256U * 1024U;
  uint8_t *frame = (uint8_t *)plung_malloc(frame_len);
  server_t server;
  pt_client_t slow;
  pt_client_t other;
  size_t total;
  size_t whole;
  size_t i;
  int intact = 1;

  PT_CHECK(frame != NULL);
  if (frame == NULL) {
    return;
  }
  for (i = 0U; i < frame_len; i++) {
    frame[i] = (uint8_t)(i * 13U);
  }
  plung_frame_put_head((uint8_t)PLUNG_MSG_EXEC, frame, frame_len - PLUNG_FRAME_OVERHEAD);
  start(&server);
  login_client(&server, &slow);
  login_client(&server, &other);
  total = send_until_refused(&server, &slow, frame, frame_len, 0U);
  check_echo(&other, "not affected"); /* the reactor is not blocked */

  /* The peer starts reading: every request is answered, in order, unharmed. */
  whole = total / frame_len;
  PT_CHECK(whole > 0U);
  for (i = 0U; i < whole; i++) {
    plung_frame_view_t reply;
    intact = intact && pt_client_recv(&slow, &reply) == 1 &&
             reply.payload_len == frame_len - PLUNG_FRAME_OVERHEAD &&
             memcmp(reply.payload, frame + PLUNG_FRAME_OVERHEAD, reply.payload_len) == 0;
  }
  PT_CHECK(intact);

  /* A peer that stops reading for good is dropped by the idle timeout, which
   * starts again if the kernel takes some more output late. */
  (void)send_until_refused(&server, &slow, frame, frame_len, total);
  server.now_ms += (uint64_t)IDLE_MS - 1U;
  check_echo(&other, "keeps going");
  PT_CHECK_EQ_INT(2, open_connections(&server));
  server.now_ms += 1U;
  check_echo(&other, "and going");
  for (i = 0U; i < 20U && open_connections(&server) != 1; i++) {
    server.now_ms += (uint64_t)IDLE_MS / 2U;
    check_echo(&other, "still going");
  }
  PT_CHECK_EQ_INT(1, open_connections(&server));
  pt_client_close(&slow);
  pt_client_close(&other);
  settle(&server, 0);
  stop(&server);
  plung_free(frame);
}

/* A peer that sends requests, closes its sending side and still wants the
 * answers gets all of them, then the close. */
static void test_half_closed_peer_gets_its_answers(void) {
  server_t server;
  pt_client_t client;
  plung_frame_view_t frame;
  int i;

  start(&server);
  login_client(&server, &client);
  for (i = 0; i < 3; i++) {
    PT_CHECK_EQ_INT(
        0, pt_client_send_frame(&client, (uint8_t)PLUNG_MSG_EXEC, (const uint8_t *)"last", 4U));
  }
  plung_socket_shutdown_write(client.sock);
  for (i = 0; i < 3; i++) {
    PT_CHECK_EQ_INT(1, pt_client_recv(&client, &frame));
    PT_CHECK_EQ_INT(4, frame.payload_len);
  }
  check_closed(&client);
  pt_client_close(&client);
  settle(&server, 0);
  stop(&server);
}

static void test_peer_reset(void) {
  size_t frame_len = (size_t)64U * 1024U;
  uint8_t *frame = (uint8_t *)plung_calloc(1U, frame_len);
  server_t server;
  pt_client_t victim;
  pt_client_t other;

  PT_CHECK(frame != NULL);
  if (frame == NULL) {
    return;
  }
  plung_frame_put_head((uint8_t)PLUNG_MSG_EXEC, frame, frame_len - PLUNG_FRAME_OVERHEAD);
  start(&server);
  login_client(&server, &other);

  connect_client(&server, &victim); /* during the handshake */
  settle(&server, 2);
  pt_client_reset(&victim);
  settle(&server, 1);

  login_client(&server, &victim); /* with half a frame received */
  PT_CHECK_EQ_INT(0, pt_client_send(&victim, frame, 100U));
  run_some(&server);
  pt_client_reset(&victim);
  settle(&server, 1);

  login_client(&server, &victim); /* with output pending and input held back */
  (void)send_until_refused(&server, &victim, frame, frame_len, 0U);
  pt_client_reset(&victim);
  settle(&server, 1);

  connect_client(&server, &victim); /* before the reactor even accepted it */
  pt_client_reset(&victim);
  run_some(&server);
  settle(&server, 1);
  check_echo(&other, "unharmed");
  pt_client_close(&other);
  settle(&server, 0);
  stop(&server);
  plung_free(frame);
}

/* Too many failures block every new login, also with the right token, but not
 * a client that has already logged in. */
static void test_rate_limit_and_recovery(void) {
  static const uint8_t range[4] = {1, 0, 1, 0};
  uint8_t wrong[PLUNG_TOKEN_BYTES];
  server_t server;
  pt_client_t client;
  pt_client_t established;
  plung_frame_view_t frame;
  int i;

  start(&server);
  login_client(&server, &established);
  memcpy(wrong, token, sizeof(wrong));
  wrong[31] ^= 1U;
  for (i = 0; i < 3; i++) { /* each attempt costs a connection */
    connect_client(&server, &client);
    PT_CHECK_EQ_INT(-1, pt_client_login(&client, wrong));
    check_closed(&client);
    pt_client_close(&client);
  }
  settle(&server, 1);

  connect_client(&server, &client);
  PT_CHECK_EQ_INT(0, pt_client_send_frame(&client, 0x01U, range, sizeof(range)));
  PT_CHECK_EQ_INT(1, pt_client_recv(&client, &frame));
  PT_CHECK_EQ_INT(0, pt_client_send_frame(&client, 0x02U, token, sizeof(token)));
  PT_CHECK_EQ_INT(PLUNG_ERR_RATE_LIMITED, recv_error(&client));
  check_echo(&established, "not affected");
  server.now_ms += (uint64_t)BACKOFF_MS - 1U;
  PT_CHECK_EQ_INT(0, pt_client_send_frame(&client, 0x02U, token, sizeof(token)));
  PT_CHECK_EQ_INT(PLUNG_ERR_RATE_LIMITED, recv_error(&client));
  server.now_ms += 1U;
  PT_CHECK_EQ_INT(0, pt_client_send_frame(&client, 0x02U, token, sizeof(token)));
  PT_CHECK_EQ_INT(1, pt_client_recv(&client, &frame));
  PT_CHECK_EQ_INT(PLUNG_MSG_AUTH_OK, frame.type);
  check_echo(&client, "recovered");
  check_echo(&established, "still there");
  pt_client_close(&client);
  pt_client_close(&established);
  settle(&server, 0);
  stop(&server);
}

/* The client learns why it is disconnected even if it is still sending, and a
 * client that ignores the close is dropped when the linger time is over. */
static void test_error_survives_unread_input(void) {
  static uint8_t garbage[200U * 1024U] = {0x00, 0x10, 0x00, 0x01, 0x01, 0x06}; /* cap + 1 */
  server_t server;
  pt_client_t client;

  start(&server);
  login_client(&server, &client);
  PT_CHECK_EQ_INT(0, pt_client_send(&client, garbage, sizeof(garbage)));
  PT_CHECK_EQ_INT(PLUNG_ERR_FRAME_TOO_LARGE, recv_error(&client));
  check_closed(&client);
  run_some(&server);
  PT_CHECK_EQ_INT(1, open_connections(&server)); /* our side is still open */
  server.now_ms += LINGER_MS;
  settle(&server, 0);
  pt_client_close(&client);

  login_client(&server, &client); /* the polite version needs no timeout */
  PT_CHECK_EQ_INT(0, pt_client_send(&client, garbage, 6U));
  PT_CHECK_EQ_INT(PLUNG_ERR_FRAME_TOO_LARGE, recv_error(&client));
  check_closed(&client);
  pt_client_close(&client);
  settle(&server, 0);
  stop(&server);
}

static void test_create_refuses_bad_options(void) {
  plung_auth_t auth;
  plung_reactor_opts_t opts;
  plung_reactor_t *first;
  plung_reactor_opts_t good;

  memset(&auth, 7, sizeof(auth));
  memset(&good, 0, sizeof(good));
  good.auth = &auth;
  PT_CHECK(plung_reactor_create(NULL) == NULL);
  opts = good;
  opts.auth = NULL;
  PT_CHECK(plung_reactor_create(&opts) == NULL);
  opts = good;
  opts.max_connections = PLUNG_REACTOR_MAX_CONNECTIONS + 1;
  PT_CHECK(plung_reactor_create(&opts) == NULL);
  opts.max_connections = -1;
  PT_CHECK(plung_reactor_create(&opts) == NULL);
  opts = good;
  opts.idle_timeout_ms = -1; /* cannot be switched off */
  PT_CHECK(plung_reactor_create(&opts) == NULL);
  opts = good;
  opts.proto_max = PLUNG_VER(2, 0);
  PT_CHECK(plung_reactor_create(&opts) == NULL);
  opts = good;
  memset(&opts.bind_family, 9, sizeof(opts.bind_family)); /* no such family */
  PT_CHECK(plung_reactor_create(&opts) == NULL);

  first = plung_reactor_create(&good);
  PT_CHECK(first != NULL);
  opts = good;
  opts.bind_port = plung_reactor_port(first); /* already taken */
  PT_CHECK(plung_reactor_create(&opts) == NULL);
  plung_reactor_destroy(first);
  plung_reactor_destroy(NULL);
}

/* Destroying a reactor in the middle of everything releases every socket and
 * tells the clients. */
static void cycle(void) {
  server_t server;
  pt_client_t ready;
  pt_client_t handshake;
  pt_client_t pending;
  plung_frame_view_t frame;

  start(&server);
  login_client(&server, &ready);
  connect_client(&server, &handshake);
  settle(&server, 2);
  connect_client(&server, &pending); /* still in the listen backlog */
  PT_CHECK_EQ_INT(0, pt_client_send(&ready, (const uint8_t *)"\0\0\0\x40\1\6xyz", 9U));
  run_some(&server);
  stop(&server);
  ready.pump = NULL;
  handshake.pump = NULL;
  /* EOF or reset, depending on what was unread; never another frame. */
  PT_CHECK(pt_client_recv(&ready, &frame) != 1);
  check_closed(&handshake);
  pt_client_close(&ready);
  pt_client_close(&handshake);
  pt_client_close(&pending);
}

static void test_no_handle_leak(void) {
  enum { CYCLES = 25 };
  long before;
  long after;
  int i;

  cycle(); /* let the platform load whatever it keeps for good */
  before = pt_open_handles();
  for (i = 0; i < CYCLES; i++) {
    cycle();
  }
  after = pt_open_handles();
  PT_CHECK(before > 0);
#ifdef _WIN32
  /* The count includes handles the system opens on its own, so only growth
   * per cycle means a leak. */
  PT_CHECK(after - before < CYCLES);
#else
  PT_CHECK_EQ_INT(before, after);
#endif
}

int main(void) {
  PT_CHECK_EQ_INT(0, plung_io_init());
  PT_RUN(test_two_clients);
  PT_RUN(test_idle_connections_fill_the_table);
  PT_RUN(test_idle_timeout_rules);
  PT_RUN(test_handshake_deadline_is_fixed);
  PT_RUN(test_peer_that_does_not_read);
  PT_RUN(test_half_closed_peer_gets_its_answers);
  PT_RUN(test_peer_reset);
  PT_RUN(test_rate_limit_and_recovery);
  PT_RUN(test_error_survives_unread_input);
  PT_RUN(test_create_refuses_bad_options);
  PT_RUN(test_no_handle_leak);
  plung_io_cleanup();
  return pt_report();
}
