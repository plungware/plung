/*
 * Platform I/O shim over real loopback sockets. The same script runs on
 * every platform and must see the same results (poll()/WSAPoll() deltas are
 * described in plung_io.h).
 */
#include <plung/plung_io.h>

#include "plung_test.h"
#include "test_support.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifndef _WIN32
#include <netinet/in.h>
#include <sys/socket.h>
#endif

#define WAIT_MS 10000

typedef struct pair {
  plung_sock_t listener;
  plung_sock_t client;
  plung_sock_t server;
  uint16_t port;
} pair_t;

/* Wait until one of `events` (or an error) is reported. Returns revents. */
static unsigned int wait_for(const plung_sock_t *sock, uint16_t events) {
  plung_pollfd_t fd;

  fd.fd = *sock;
  fd.events = events;
  fd.revents = 0U;
  return (plung_poll(&fd, 1U, WAIT_MS) == 1) ? fd.revents : 0U;
}

static void open_pair(pair_t *pair) {
  pair->port = 0U;
  pair->client = PLUNG_INVALID_SOCK;
  pair->server = PLUNG_INVALID_SOCK;
  PT_CHECK_EQ_INT(0, plung_socket_listen_loopback(PLUNG_LOOPBACK_V4, &pair->listener, &pair->port));
  PT_CHECK(pair->port != 0U);
  PT_CHECK_EQ_INT(PLUNG_IO_WOULDBLOCK, plung_socket_accept(pair->listener, &pair->server));
  PT_CHECK_EQ_INT(0, plung_socket_connect_loopback(PLUNG_LOOPBACK_V4, &pair->client, pair->port));
  PT_CHECK((wait_for(&pair->listener, PLUNG_POLLIN) & PLUNG_POLLIN) != 0U);
  PT_CHECK_EQ_INT(PLUNG_IO_OK, plung_socket_accept(pair->listener, &pair->server));
}

static void close_pair(pair_t *pair) {
  plung_socket_close(pair->client);
  plung_socket_close(pair->server);
  plung_socket_close(pair->listener);
}

static void test_exchange_and_eof(void) {
  pair_t pair;
  char buf[8];
  size_t n = 99U;
  plung_pollfd_t fd;

  open_pair(&pair);
  /* Non-blocking on both ends: nothing to read yet. */
  PT_CHECK_EQ_INT(PLUNG_IO_WOULDBLOCK, plung_socket_read(pair.server, buf, sizeof(buf), &n));
  PT_CHECK_EQ_INT(0, n);
  PT_CHECK_EQ_INT(PLUNG_IO_WOULDBLOCK, plung_socket_read(pair.client, buf, sizeof(buf), &n));
  fd.fd = pair.server;
  fd.events = PLUNG_POLLIN;
  PT_CHECK_EQ_INT(0, plung_poll(&fd, 1U, 0)); /* not readable */
  PT_CHECK_EQ_INT(0, fd.revents);
  PT_CHECK_EQ_INT(PLUNG_POLLOUT, wait_for(&pair.server, PLUNG_POLLOUT));

  PT_CHECK_EQ_INT(PLUNG_IO_OK, plung_socket_write(pair.client, "ping", 4U, &n));
  PT_CHECK_EQ_INT(4, n);
  PT_CHECK_EQ_INT(PLUNG_POLLIN, wait_for(&pair.server, PLUNG_POLLIN));
  PT_CHECK_EQ_INT(PLUNG_IO_OK, plung_socket_read(pair.server, buf, sizeof(buf), &n));
  PT_CHECK_EQ_INT(4, n);
  PT_CHECK(memcmp(buf, "ping", 4U) == 0);

  /* Half-close: the peer reads EOF and can still answer. */
  plung_socket_shutdown_write(pair.client);
  PT_CHECK((wait_for(&pair.server, PLUNG_POLLIN) & PLUNG_POLLIN) != 0U);
  PT_CHECK_EQ_INT(PLUNG_IO_EOF, plung_socket_read(pair.server, buf, sizeof(buf), &n));
  PT_CHECK_EQ_INT(PLUNG_IO_OK, plung_socket_write(pair.server, "bye", 3U, &n));
  PT_CHECK((wait_for(&pair.client, PLUNG_POLLIN) & PLUNG_POLLIN) != 0U);
  PT_CHECK_EQ_INT(PLUNG_IO_OK, plung_socket_read(pair.client, buf, sizeof(buf), &n));
  PT_CHECK_EQ_INT(3, n);
  close_pair(&pair);
}

/* A reset is reported like a close, and writing afterwards neither raises a
 * signal nor returns anything but "peer gone". */
static void test_reset(void) {
  pair_t pair;
  pt_client_t client;
  char buf[8];
  size_t n = 0U;
  int rc = PLUNG_IO_OK;
  int i;

  open_pair(&pair);
  memset(&client, 0, sizeof(client));
  client.sock = pair.client;
  pt_client_reset(&client);
  pair.client = PLUNG_INVALID_SOCK;
  PT_CHECK((wait_for(&pair.server, PLUNG_POLLIN) & PLUNG_POLLIN) != 0U);
  PT_CHECK_EQ_INT(PLUNG_IO_EOF, plung_socket_read(pair.server, buf, sizeof(buf), &n));
  for (i = 0; i < 3; i++) {
    rc = plung_socket_write(pair.server, "x", 1U, &n);
    PT_CHECK_EQ_INT(PLUNG_IO_EOF, rc);
  }
  close_pair(&pair);
}

static void test_full_socket_would_block(void) {
  static uint8_t block[65536];
  pair_t pair;
  size_t total = 0U;
  size_t drained = 0U;
  size_t n = 0U;
  int rc;

  open_pair(&pair);
  /* The kernel buffers are finite: some write has to be refused. */
  while ((rc = plung_socket_write(pair.server, block, sizeof(block), &n)) == PLUNG_IO_OK) {
    total += n;
  }
  PT_CHECK_EQ_INT(PLUNG_IO_WOULDBLOCK, rc);
  PT_CHECK_EQ_INT(0, n);
  while (drained < total && (wait_for(&pair.client, PLUNG_POLLIN) & PLUNG_POLLIN) != 0U &&
         plung_socket_read(pair.client, block, sizeof(block), &n) == PLUNG_IO_OK) {
    drained += n;
  }
  PT_CHECK_EQ_INT(total, drained);
  PT_CHECK_EQ_INT(PLUNG_POLLOUT, wait_for(&pair.server, PLUNG_POLLOUT));
  close_pair(&pair);
}

static void test_listener_is_loopback_and_exclusive(void) {
  struct sockaddr_in addr;
#ifdef _WIN32
  int len = (int)sizeof(addr);
#else
  socklen_t len = (socklen_t)sizeof(addr);
#endif
  plung_sock_t listener;
  plung_sock_t second;
  plung_loopback_t family;
  uint16_t port = 0U;

  PT_CHECK_EQ_INT(0, plung_socket_listen_loopback(PLUNG_LOOPBACK_V4, &listener, &port));
  memset(&addr, 0, sizeof(addr));
  PT_CHECK_EQ_INT(0, getsockname(listener, (struct sockaddr *)&addr, &len));
  PT_CHECK(ntohl(addr.sin_addr.s_addr) == 0x7F000001U);
  PT_CHECK_EQ_INT(port, ntohs(addr.sin_port));
  /* Nobody else can take the port while it is in use. */
  PT_CHECK_EQ_INT(-1, plung_socket_listen_loopback(PLUNG_LOOPBACK_V4, &second, &port));
  PT_CHECK(second == PLUNG_INVALID_SOCK);
  plung_socket_close(listener);
  /* Nothing listens there any more. */
  PT_CHECK_EQ_INT(-1, plung_socket_connect_loopback(PLUNG_LOOPBACK_V4, &second, port));
  /* No other address can be expressed. */
  memset(&family, 0, sizeof(family));
  PT_CHECK_EQ_INT(-1, plung_socket_listen_loopback(family, &listener, &port));
  PT_CHECK_EQ_INT(-1, plung_socket_listen_loopback(PLUNG_LOOPBACK_V4, NULL, &port));
}

static void test_ipv6(void) {
  plung_sock_t listener;
  plung_sock_t client;
  uint16_t port = 0U;

  if (plung_socket_listen_loopback(PLUNG_LOOPBACK_V6, &listener, &port) != 0) {
    printf("note: no IPv6 loopback on this machine, IPv6 checks not run\n");
    return;
  }
  PT_CHECK(port != 0U);
  PT_CHECK_EQ_INT(0, plung_socket_connect_loopback(PLUNG_LOOPBACK_V6, &client, port));
  plung_socket_close(client);
  plung_socket_close(listener);
}

static void test_poll_arguments(void) {
  plung_pollfd_t fds[PLUNG_POLL_MAX_FDS + 1U];

  memset(fds, 0, sizeof(fds));
  PT_CHECK_EQ_INT(-1, plung_poll(NULL, 0U, -1)); /* would never return */
  PT_CHECK_EQ_INT(0, plung_poll(NULL, 0U, 0));
  PT_CHECK_EQ_INT(-1, plung_poll(NULL, 1U, 0));
  PT_CHECK_EQ_INT(-1, plung_poll(fds, PLUNG_POLL_MAX_FDS + 1U, 0));
  PT_CHECK(plung_now_ms() <= plung_now_ms());
}

/* ---- wake-up ---- */

static void signal_it(void *arg) { plung_wakeup_signal((const plung_wakeup_t *)arg); }

static void test_wakeup(void) {
  plung_wakeup_t wakeup;
  pt_thread_t *thread;
  int i;

  PT_CHECK_EQ_INT(0, plung_wakeup_open(&wakeup));
  thread = pt_thread_start(signal_it, &wakeup);
  PT_CHECK_EQ_INT(PLUNG_POLLIN, wait_for(&wakeup.watched, PLUNG_POLLIN));
  if (thread != NULL) {
    pt_thread_join(thread);
  }
  plung_wakeup_clear(&wakeup);
  /* Far more than the buffers hold: it neither blocks nor gets lost. */
  for (i = 0; i < 300000; i++) {
    plung_wakeup_signal(&wakeup);
  }
  for (i = 0; i < 10000 && wait_for(&wakeup.watched, PLUNG_POLLIN) != 0U; i++) {
    plung_pollfd_t fd;

    plung_wakeup_clear(&wakeup);
    fd.fd = wakeup.watched;
    fd.events = PLUNG_POLLIN;
    if (plung_poll(&fd, 1U, 50) == 0) {
      break; /* empty */
    }
  }
  PT_CHECK(i < 10000);
  plung_wakeup_signal(&wakeup);
  PT_CHECK_EQ_INT(PLUNG_POLLIN, wait_for(&wakeup.watched, PLUNG_POLLIN));
  plung_wakeup_close(&wakeup);
}

int main(void) {
  PT_CHECK_EQ_INT(0, plung_io_init());
  PT_CHECK_EQ_INT(0, plung_io_init()); /* counted: one cleanup is not enough */
  plung_io_cleanup();
  PT_RUN(test_exchange_and_eof);
  PT_RUN(test_reset);
  PT_RUN(test_full_socket_would_block);
  PT_RUN(test_listener_is_loopback_and_exclusive);
  PT_RUN(test_ipv6);
  PT_RUN(test_poll_arguments);
  PT_RUN(test_wakeup);
  plung_io_cleanup();
  return pt_report();
}
