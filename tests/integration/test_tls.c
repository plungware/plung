/*
 * TLS handshakes that arrive in pieces, stop halfway or come all at once, and
 * what the files of TLS have to be like (docs/v1.2.0/transport.md §4). What a
 * client gets that TLS refuses, such as one without a certificate, is in
 * tests/python/sdk/test_transports.py, which has another implementation of TLS.
 */
#include <plung/plung_auth.h>
#include <plung/plung_bytes.h>
#include <plung/plung_conn.h>
#include <plung/plung_io.h>
#include <plung/plung_reactor.h>
#include <plung/plung_status.h>
#include <plung/plung_stream.h>
#include <plung/plung_tls.h>
#include <plung/plung_wire.h>

#include "plung_test.h"
#include "test_certs.h"
#include "test_support.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define DAY_S ((int64_t)86400)
#define IDLE_MS 5000U
/* More than the daemon works on at the same time. */
#define STOPPED 24U

static uint8_t token[PLUNG_TOKEN_BYTES] = {1U, 2U, 3U};
static plung_wakeup_t wakeup;
static plung_reactor_t *reactor;
static uint64_t clock_ms = 1000000U;

static uint64_t test_clock(void *user) {
  (void)user;
  return clock_ms;
}

static void step(void *user) {
  (void)user;
  PT_CHECK_EQ_INT(0, plung_reactor_run_once(reactor, 1));
}

static int echo(void *user, plung_conn_t *conn, const plung_frame_view_t *frame) {
  (void)user;
  return plung_conn_send_frame(conn, frame->type, frame->payload, frame->payload_len);
}

static void start(void) {
  plung_listener_t *listener = pt_listen(&wakeup);
  plung_reactor_opts_t opts;
  plung_auth_t auth;

  memcpy(auth.token, token, sizeof(token));
  memset(&opts, 0, sizeof(opts));
  opts.auth = &auth;
  opts.ready_handler = echo;
  opts.wakeup = &wakeup;
  opts.listeners = &listener;
  opts.listener_count = 1U;
  opts.idle_timeout_ms = (int)IDLE_MS;
  opts.now_ms = test_clock;
  reactor = plung_reactor_create(&opts);
  PT_CHECK(reactor != NULL);
}

/* ------------------------------------------------------------------ */
/* A client that decides what goes out when                            */
/* ------------------------------------------------------------------ */

typedef struct raw_client {
  const plung_tls_ops_t *ops;
  plung_tls_session_t *session;
  plung_sock_t sock;
} raw_client_t;

static void raw_open(raw_client_t *raw) {
  const plung_tls_context_t *context = pt_tls_context(PLUNG_TLS_CLIENT);

  raw->ops = context->ops;
  raw->session = raw->ops->begin(context, "127.0.0.1");
  PT_CHECK(raw->session != NULL);
  PT_CHECK_EQ_INT(
      0, plung_socket_connect_loopback(PLUNG_LOOPBACK_V4, &raw->sock, plung_reactor_port(reactor)));
}

static void raw_close(raw_client_t *raw) {
  plung_socket_close(raw->sock);
  raw->ops->end(raw->session);
}

static void send_bytes(const raw_client_t *raw, const uint8_t *data, size_t len) {
  while (len > 0U) {
    size_t sent = 0U;
    const int rc = plung_socket_write(raw->sock, data, len, &sent);

    if (rc != PLUNG_IO_OK && rc != PLUNG_IO_WOULDBLOCK) {
      PT_CHECK_EQ_INT(PLUNG_IO_OK, rc);
      return;
    }
    data += sent;
    len -= sent;
  }
}

/* How the encrypted bytes are cut: a first part of `first` bytes, then pieces of
 * `rest` bytes, with a turn of the reactor after each. */
typedef struct cut {
  size_t first;
  size_t rest;
} cut_t;

static void send_cut(const raw_client_t *raw, const uint8_t *data, size_t len, const cut_t *cut) {
  size_t piece = cut->first;

  while (len > 0U) {
    const size_t count = (piece < len) ? piece : len;

    send_bytes(raw, data, count);
    step(NULL);
    data += count;
    len -= count;
    piece = cut->rest;
  }
}

/* Finish the handshake, log in and get an answer. Returns the longest flight. */
static size_t run_cut(const cut_t *cut) {
  static const uint8_t range[4] = {1U, 0U, 1U, 0U};
  const uint64_t give_up_ms = plung_now_ms() + PT_WAIT_LIMIT_MS;
  uint8_t hello[PLUNG_FRAME_OVERHEAD + sizeof(range)];
  uint8_t bytes[4096];
  uint8_t plain[256];
  size_t longest = 0U;
  size_t received = 0U;
  int asked = 0;
  raw_client_t raw;

  raw_open(&raw);
  plung_frame_put_head((uint8_t)PLUNG_MSG_HELLO, hello, sizeof(range));
  memcpy(hello + PLUNG_FRAME_OVERHEAD, range, sizeof(range));
  while (received < sizeof(hello) && plung_now_ms() < give_up_ms) {
    size_t count = 0U;
    plung_tls_result_t result = raw.ops->handshake(raw.session);

    if (result == PLUNG_TLS_FAILED) {
      break;
    }
    if (result == PLUNG_TLS_OK && !asked) {
      asked = 1;
      PT_CHECK_EQ_INT(PLUNG_TLS_OK,
                      raw.ops->write(raw.session, plung_bytes(hello, sizeof(hello)), &count));
      PT_CHECK_EQ_INT(sizeof(hello), count);
    }
    count = raw.ops->take(raw.session, bytes, sizeof(bytes));
    longest = (count > longest) ? count : longest;
    send_cut(&raw, bytes, count, cut);
    step(NULL);
    if (plung_socket_read(raw.sock, bytes, sizeof(bytes), &count) == PLUNG_IO_OK) {
      PT_CHECK_EQ_INT(count, raw.ops->give(raw.session, bytes, count));
    }
    count = sizeof(plain);
    if (asked && raw.ops->read(raw.session, plain, &count) == PLUNG_TLS_OK) {
      received += count;
    }
  }
  PT_CHECK_EQ_INT(sizeof(hello), received); /* the answer is a HELLO of the same size */
  raw_close(&raw);
  return longest;
}

/* ------------------------------------------------------------------ */
/* Handshakes                                                          */
/* ------------------------------------------------------------------ */

static void test_split_at_every_byte(void) {
  cut_t cut = {1U, 1U}; /* every byte on its own */
  size_t longest;

  start();
  longest = run_cut(&cut);
  PT_CHECK(longest > 200U);
  cut.rest = sizeof(uint8_t[4096]);
  for (cut.first = 1U; cut.first < longest; cut.first += 7U) { /* in two parts */
    (void)run_cut(&cut);
  }
  plung_reactor_destroy(reactor);
}

/* Clients that stop after half a handshake. They take no place from a connection
 * that is there, and only for a while from a new one. */
static void test_stopped_halfway(void) {
  raw_client_t stopped[STOPPED];
  uint8_t bytes[4096];
  pt_client_t client;
  pt_client_t late;
  plung_frame_view_t frame;
  uint64_t slowest_ms = 0U;
  size_t i;

  start();
  PT_CHECK_EQ_INT(0, pt_client_connect(&client, plung_reactor_address(reactor, 0U), step, NULL));
  PT_CHECK_EQ_INT(0, pt_client_login(&client, token));
  for (i = 0U; i < STOPPED; i++) {
    size_t count;

    raw_open(&stopped[i]);
    (void)stopped[i].ops->handshake(stopped[i].session);
    count = stopped[i].ops->take(stopped[i].session, bytes, sizeof(bytes));
    send_bytes(&stopped[i], bytes, (i % 2U == 0U) ? count : count / 2U);
  }
  for (i = 0U; i < 200U; i++) {
    const uint64_t before_ms = plung_now_ms();
    uint64_t took_ms;

    PT_CHECK_EQ_INT(
        0, pt_client_send_frame(&client, (uint8_t)PLUNG_MSG_EXEC, (const uint8_t *)"x", 1U));
    PT_CHECK_EQ_INT(1, pt_client_recv(&client, &frame));
    took_ms = plung_now_ms() - before_ms;
    slowest_ms = (took_ms > slowest_ms) ? took_ms : slowest_ms;
  }
  PT_CHECK(slowest_ms < 1000U);
  PT_CHECK(plung_reactor_connection_count(reactor) <= 17); /* the others have to wait */

  /* The deadline of the login covers TLS as well. Then there is room again. */
  for (i = 0U; i < 3U; i++) {
    int turn;

    clock_ms += IDLE_MS / 2U;
    PT_CHECK_EQ_INT(
        0, pt_client_send_frame(&client, (uint8_t)PLUNG_MSG_EXEC, (const uint8_t *)"x", 1U));
    PT_CHECK_EQ_INT(1, pt_client_recv(&client, &frame));
    for (turn = 0; turn < 100; turn++) {
      step(NULL);
    }
  }
  clock_ms += IDLE_MS / 2U;
  PT_CHECK_EQ_INT(0, pt_client_connect(&late, plung_reactor_address(reactor, 0U), step, NULL));
  PT_CHECK_EQ_INT(0, pt_client_login(&late, token));
  for (i = 0U; i < STOPPED; i++) {
    raw_close(&stopped[i]);
  }
  pt_client_close(&late);
  pt_client_close(&client);
  plung_reactor_destroy(reactor);
}

/* Everything ends at once, in the middle of the work of the other threads. */
static void test_many_then_stop(void) {
  raw_client_t clients[STOPPED];
  uint8_t bytes[4096];
  size_t round;
  size_t i;

  for (round = 0U; round < 10U; round++) {
    start();
    for (i = 0U; i < STOPPED; i++) {
      raw_open(&clients[i]);
      (void)clients[i].ops->handshake(clients[i].session);
      send_bytes(&clients[i], bytes,
                 clients[i].ops->take(clients[i].session, bytes, sizeof(bytes)));
    }
    for (i = 0U; i < round; i++) {
      step(NULL);
    }
    for (i = 0U; i < STOPPED / 2U; i++) {
      raw_close(&clients[i]); /* some leave first, the others find the daemon gone */
    }
    step(NULL);
    plung_reactor_destroy(reactor);
    for (i = STOPPED / 2U; i < STOPPED; i++) {
      raw_close(&clients[i]);
    }
  }
}

/* ------------------------------------------------------------------ */
/* Who is at the other end                                             */
/* ------------------------------------------------------------------ */

static plung_bytes_t text(const char *pem) { return plung_bytes(pem, strlen(pem)); }

static int make_context(plung_tls_role_t role, const pt_identity_t *own, const char *authority,
                        plung_tls_context_t **out) {
  const plung_tls_files_t files = {text(own->certificate), text(own->key), text(authority)};
  return plung_tls_context_create(role, &files, out);
}

/* Returns what pt_client_login() does for a client with this context. */
static int try_login(const plung_tls_context_t *context, const char *server_name) {
  pt_client_t client;
  plung_connect_opts_t opts;
  int rc;

  memset(&client, 0, sizeof(client));
  client.pump = step;
  plung_frame_reader_init(&client.reader);
  PT_CHECK_EQ_INT(0, plung_wakeup_open(&client.wakeup));
  memset(&opts, 0, sizeof(opts));
  opts.address = plung_reactor_address(reactor, 0U);
  opts.tls = context;
  opts.server_name = server_name;
  opts.wakeup = &client.wakeup;
  PT_CHECK_EQ_INT(PLUNG_OPEN_OK, plung_stream_connect(&opts, &client.stream));
  rc = pt_client_login(&client, token);
  pt_client_close(&client);
  return rc;
}

static void test_certificates_of_others(void) {
  static const pt_cert_spec_t other = {"another authority", NULL, 1, -DAY_S, DAY_S};
  static const pt_cert_spec_t person = {"plung test client", NULL, 0, -DAY_S, DAY_S};
  static pt_identity_t authority;
  static pt_identity_t client;
  plung_tls_context_t *context = NULL;

  start();
  PT_CHECK_EQ_INT(0, try_login(pt_tls_context(PLUNG_TLS_CLIENT), NULL));
  PT_CHECK_EQ_INT(0, try_login(pt_tls_context(PLUNG_TLS_CLIENT), "localhost"));
  /* The client checks the name of the daemon and who has issued its certificate. */
  PT_CHECK_EQ_INT(-1, try_login(pt_tls_context(PLUNG_TLS_CLIENT), "elsewhere.example"));
  PT_CHECK_EQ_INT(-1, try_login(pt_tls_context(PLUNG_TLS_CLIENT), "::2"));
  PT_CHECK_EQ_INT(0, pt_make_identity(&other, NULL, &authority));
  PT_CHECK_EQ_INT(0, pt_make_identity(&person, &authority, &client));
  PT_CHECK_EQ_INT(PLUNG_OK,
                  make_context(PLUNG_TLS_CLIENT, &client, authority.certificate, &context));
  PT_CHECK_EQ_INT(-1, try_login(context, NULL));
  plung_tls_context_destroy(context);
  PT_CHECK_EQ_INT(0, try_login(pt_tls_context(PLUNG_TLS_CLIENT), NULL)); /* still fine */
  plung_reactor_destroy(reactor);
}

static void check_context(int expected, const pt_identity_t *own, const char *authority) {
  plung_tls_context_t *context = NULL;

  PT_CHECK_EQ_INT(expected, make_context(PLUNG_TLS_SERVER, own, authority, &context));
  PT_CHECK_EQ_INT(expected == PLUNG_OK, context != NULL);
  plung_tls_context_destroy(context);
}

static void test_files_that_do_not_fit(void) {
  static const pt_cert_spec_t old = {"old", NULL, 0, -2 * DAY_S, -DAY_S};
  static const pt_cert_spec_t future = {"future", NULL, 0, DAY_S, 2 * DAY_S};
  static pt_pki_t pki;
  static pt_identity_t identity;

  PT_CHECK_EQ_INT(0, pt_make_pki(&pki));
  check_context(PLUNG_OK, &pki.server, pki.authority.certificate);
  PT_CHECK_EQ_INT(0, pt_make_identity(&old, &pki.authority, &identity));
  check_context(PLUNG_ERR_STATE, &identity, pki.authority.certificate);
  PT_CHECK_EQ_INT(0, pt_make_identity(&future, &pki.authority, &identity));
  check_context(PLUNG_ERR_STATE, &identity, pki.authority.certificate);

  identity = pki.server;
  memcpy(identity.key, pki.client.key, sizeof(identity.key)); /* the key of another one */
  check_context(PLUNG_ERR_KEY, &identity, pki.authority.certificate);
  identity = pki.server;
  identity.key[0] = '\0';
  check_context(PLUNG_ERR_KEY, &identity, pki.authority.certificate);
  identity = pki.server;
  memcpy(identity.certificate, pki.server.key, sizeof(identity.key));
  check_context(PLUNG_ERR_FORMAT, &identity, pki.authority.certificate);
  identity.certificate[0] = '\0';
  check_context(PLUNG_ERR_FORMAT, &identity, pki.authority.certificate);
  check_context(PLUNG_ERR_AUTH, &pki.server, "");
  check_context(PLUNG_ERR_AUTH, &pki.server, pki.authority.key);
}

static int write_text(const char *path, pt_access_t access, const char *pem) {
  return pt_write_secret(path, access, pem, strlen(pem));
}

/* The key is a secret. The certificates are not, but whoever can change them
 * decides who may connect. */
static void test_files_that_others_can_reach(void) {
  static const plung_tls_paths_t paths = {"test_tls.pem", "test_tls.key", "test_tls_ca.pem"};
  static const plung_tls_paths_t missing = {"test_tls.pem", "test_tls.key", "test_tls_none.pem"};
  static pt_pki_t pki;
  plung_tls_context_t *context = NULL;
  const char *problem = NULL;

  PT_CHECK_EQ_INT(0, pt_make_pki(&pki));
  PT_CHECK_EQ_INT(0,
                  write_text(paths.certificate, PT_ACCESS_EVERYONE_READS, pki.server.certificate));
  PT_CHECK_EQ_INT(0, write_text(paths.authority, PT_ACCESS_OWNER_ONLY, pki.authority.certificate));
  PT_CHECK_EQ_INT(0, write_text(paths.key, PT_ACCESS_OWNER_ONLY, pki.server.key));
  PT_CHECK_EQ_INT(PLUNG_OK, plung_tls_context_load(PLUNG_TLS_SERVER, &paths, &context, &problem));
  PT_CHECK(context != NULL);
  plung_tls_context_destroy(context);
  PT_CHECK_EQ_INT(PLUNG_ERR_PERM,
                  plung_tls_context_load(PLUNG_TLS_SERVER, &missing, &context, &problem));
  PT_CHECK(context == NULL && problem != NULL);
  PT_CHECK_EQ_INT(0, write_text(paths.key, PT_ACCESS_EVERYONE, pki.server.key));
  PT_CHECK_EQ_INT(PLUNG_ERR_PERM,
                  plung_tls_context_load(PLUNG_TLS_SERVER, &paths, &context, &problem));
  PT_CHECK_EQ_INT(0, write_text(paths.key, PT_ACCESS_OWNER_ONLY, pki.server.key));
  PT_CHECK_EQ_INT(
      0, write_text(paths.authority, PT_ACCESS_EVERYONE_WRITES, pki.authority.certificate));
  PT_CHECK_EQ_INT(PLUNG_ERR_PERM,
                  plung_tls_context_load(PLUNG_TLS_SERVER, &paths, &context, &problem));
  PT_CHECK(context == NULL);
  pt_remove_file(paths.key);
  pt_remove_file(paths.certificate);
  pt_remove_file(paths.authority);
}

int main(void) {
  char kind[] = "tls";
  char *arguments[] = {NULL, kind};

  pt_use_transport(2, arguments);
  PT_CHECK_EQ_INT(0, plung_io_init());
  PT_CHECK_EQ_INT(0, plung_wakeup_open(&wakeup));
  PT_RUN(test_split_at_every_byte);
  PT_RUN(test_stopped_halfway);
  PT_RUN(test_many_then_stop);
  PT_RUN(test_certificates_of_others);
  PT_RUN(test_files_that_do_not_fit);
  PT_RUN(test_files_that_others_can_reach);
  plung_wakeup_close(&wakeup);
  plung_io_cleanup();
  return pt_report();
}
