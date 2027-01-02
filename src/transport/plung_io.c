/*
 * Platform I/O shim — see include/plung/plung_io.h for the contract and the
 * platform differences it hides, plung_native.h for the raw calls.
 */
#include <plung/plung_io.h>

#include "plung_native.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifndef _WIN32
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#endif

/* Backlog for the loopback listener (bounded accept queue). */
#define PLUNG_ACCEPT_BACKLOG 128

#ifdef _WIN32
static unsigned int g_wsa_refcount;
#endif

int plung_io_init(void) {
#ifdef _WIN32
  if (g_wsa_refcount == 0U) {
    WSADATA data;
    if (WSAStartup(MAKEWORD(2, 2), &data) != 0) {
      return -1;
    }
  }
  g_wsa_refcount++;
#endif
  return 0;
}

void plung_io_cleanup(void) {
#ifdef _WIN32
  if (g_wsa_refcount > 0U) {
    g_wsa_refcount--;
    if (g_wsa_refcount == 0U) {
      (void)WSACleanup();
    }
  }
#endif
}

int plung_socket_set_nonblocking(plung_sock_t sock) { return native_set_nonblocking(sock); }

/* Settings every connected socket gets: non-blocking, plus the platform's own. Over
 * TCP also no Nagle delay, because the protocol is request and response. */
static int prepare_stream(plung_sock_t sock) {
  if (native_set_nonblocking(sock) != 0 || native_prepare_stream(sock) != 0) {
    return -1;
  }
  return 0;
}

static int prepare_tcp(plung_sock_t sock) {
  return (prepare_stream(sock) == 0) ? native_set_flag(sock, (int)IPPROTO_TCP, TCP_NODELAY) : -1;
}

/* Fill in the loopback address of `family`; returns its length, 0 if the
 * family is not one of the two loopback families. */
static native_socklen_t loopback_address(plung_loopback_t family, struct sockaddr_storage *addr,
                                         uint16_t port) {
  memset(addr, 0, sizeof(*addr));
  if (family == PLUNG_LOOPBACK_V4) {
    struct sockaddr_in v4;
    memset(&v4, 0, sizeof(v4));
    v4.sin_family = AF_INET;
    v4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    v4.sin_port = htons(port);
    memcpy(addr, &v4, sizeof(v4));
    return (native_socklen_t)sizeof(v4);
  }
  if (family == PLUNG_LOOPBACK_V6) {
    struct sockaddr_in6 v6;
    memset(&v6, 0, sizeof(v6));
    v6.sin6_family = AF_INET6;
    v6.sin6_addr = in6addr_loopback;
    v6.sin6_port = htons(port);
    memcpy(addr, &v6, sizeof(v6));
    return (native_socklen_t)sizeof(v6);
  }
  return 0;
}

static int bound_port(plung_sock_t sock, uint16_t *port) {
  struct sockaddr_storage actual;
  native_socklen_t len = (native_socklen_t)sizeof(actual);

  memset(&actual, 0, sizeof(actual));
  if (getsockname(sock, (struct sockaddr *)&actual, &len) != 0) {
    return -1;
  }
  if (actual.ss_family == AF_INET6) {
    struct sockaddr_in6 v6;
    memcpy(&v6, &actual, sizeof(v6));
    *port = ntohs(v6.sin6_port);
  } else {
    struct sockaddr_in v4;
    memcpy(&v4, &actual, sizeof(v4));
    *port = ntohs(v4.sin_port);
  }
  return 0;
}

static int prepare_listener(plung_sock_t sock, plung_loopback_t family) {
  if (native_prepare_listener(sock) != 0) {
    return -1;
  }
  if (family == PLUNG_LOOPBACK_V6 && native_set_flag(sock, (int)IPPROTO_IPV6, IPV6_V6ONLY) != 0) {
    return -1;
  }
  return native_set_nonblocking(sock);
}

int plung_socket_listen_loopback(plung_loopback_t family, plung_sock_t *out_sock, uint16_t *port) {
  struct sockaddr_storage addr;
  native_socklen_t addr_len;
  plung_sock_t sock;

  if (out_sock == NULL || port == NULL) {
    return -1;
  }
  *out_sock = PLUNG_INVALID_SOCK;
  addr_len = loopback_address(family, &addr, *port);
  if (addr_len == 0) {
    return -1;
  }
  sock = socket(addr.ss_family, SOCK_STREAM, IPPROTO_TCP);
  if (sock == PLUNG_INVALID_SOCK) {
    return -1;
  }
  if (prepare_listener(sock, family) != 0 ||
      bind(sock, (const struct sockaddr *)&addr, addr_len) != 0 ||
      listen(sock, PLUNG_ACCEPT_BACKLOG) != 0 || bound_port(sock, port) != 0) {
    plung_socket_close(sock);
    return -1;
  }
  *out_sock = sock;
  return 0;
}

int plung_socket_connect_loopback(plung_loopback_t family, plung_sock_t *out_sock, uint16_t port) {
  struct sockaddr_storage addr;
  native_socklen_t addr_len;
  plung_sock_t sock;

  if (out_sock == NULL) {
    return -1;
  }
  *out_sock = PLUNG_INVALID_SOCK;
  addr_len = loopback_address(family, &addr, port);
  if (addr_len == 0) {
    return -1;
  }
  sock = socket(addr.ss_family, SOCK_STREAM, IPPROTO_TCP);
  if (sock == PLUNG_INVALID_SOCK) {
    return -1;
  }
  if (connect(sock, (const struct sockaddr *)&addr, addr_len) != 0 || prepare_tcp(sock) != 0) {
    plung_socket_close(sock);
    return -1;
  }
  *out_sock = sock;
  return 0;
}

int plung_socket_accept(plung_sock_t listener, plung_sock_t *out) {
  struct sockaddr_storage addr;
  native_socklen_t len = (native_socklen_t)sizeof(addr);
  plung_sock_t conn;

  if (out == NULL) {
    return PLUNG_IO_ERROR;
  }
  *out = PLUNG_INVALID_SOCK;
  memset(&addr, 0, sizeof(addr));
  conn = accept(listener, (struct sockaddr *)&addr, &len);
  if (conn == PLUNG_INVALID_SOCK) {
    return native_accept_failure();
  }
  if (((addr.ss_family == AF_UNIX) ? prepare_stream(conn) : prepare_tcp(conn)) != 0) {
    plung_socket_close(conn); /* that peer already left; the listener is fine */
    return PLUNG_IO_WOULDBLOCK;
  }
  *out = conn;
  return PLUNG_IO_OK;
}

int plung_socket_read(plung_sock_t sock, void *buf, size_t len, size_t *nread) {
  int result = PLUNG_IO_ERROR;

  if (nread == NULL || (buf == NULL && len != 0U)) {
    return PLUNG_IO_ERROR;
  }
  *nread = 0U;
  if (len == 0U) {
    return PLUNG_IO_OK;
  }
  do {
    native_ssize_t got = native_recv(sock, buf, len);
    if (got > 0) {
      *nread = (size_t)got;
      return PLUNG_IO_OK;
    }
    if (got == 0) {
      return PLUNG_IO_EOF;
    }
  } while (native_stream_failure(&result));
  return result;
}

int plung_socket_write(plung_sock_t sock, const void *buf, size_t len, size_t *nsent) {
  int result = PLUNG_IO_ERROR;

  if (nsent == NULL || (buf == NULL && len != 0U)) {
    return PLUNG_IO_ERROR;
  }
  *nsent = 0U;
  if (len == 0U) {
    return PLUNG_IO_OK;
  }
  do {
    native_ssize_t sent = native_send(sock, buf, len);
    if (sent > 0) {
      *nsent = (size_t)sent;
      return PLUNG_IO_OK;
    }
    if (sent == 0) {
      return PLUNG_IO_WOULDBLOCK; /* no buffer space for a non-empty write */
    }
  } while (native_stream_failure(&result));
  return result;
}

void plung_socket_shutdown_write(plung_sock_t sock) { native_shutdown_write(sock); }

void plung_socket_close(plung_sock_t sock) {
  if (sock != PLUNG_INVALID_SOCK) {
    native_close(sock);
  }
}

int plung_poll(plung_pollfd_t *fds, size_t nfds, int timeout_ms) {
  native_pollfd_t native[PLUNG_POLL_MAX_FDS];
  size_t i;
  int ready = 0;

  if (nfds == 0U) {
    if (timeout_ms < 0) {
      return -1; /* would sleep forever with nothing to wake it */
    }
    native_sleep_ms(timeout_ms);
    return 0;
  }
  if (fds == NULL || nfds > PLUNG_POLL_MAX_FDS) {
    return -1;
  }
  for (i = 0U; i < nfds; i++) {
    int events = NATIVE_POLL_HALF;
    if ((fds[i].events & PLUNG_POLLIN) != 0U) {
      events |= NATIVE_POLL_IN;
    }
    if ((fds[i].events & PLUNG_POLLOUT) != 0U) {
      events |= NATIVE_POLL_OUT;
    }
    native[i].fd = fds[i].fd;
    native[i].events = (short)events;
    native[i].revents = 0;
    fds[i].revents = 0U;
  }
  if (native_poll(native, nfds, timeout_ms) != 0) {
    return -1;
  }
  for (i = 0U; i < nfds; i++) {
    unsigned int mapped = 0U;
    if ((native[i].revents & NATIVE_POLL_ERR) != 0) {
      mapped |= PLUNG_POLLERR | PLUNG_POLLIN;
    }
    if ((native[i].revents & NATIVE_POLL_IN) != 0) {
      mapped |= PLUNG_POLLIN;
    }
    if ((native[i].revents & NATIVE_POLL_OUT) != 0) {
      mapped |= PLUNG_POLLOUT;
    }
    fds[i].revents = (uint16_t)mapped;
    if (mapped != 0U) {
      ready++;
    }
  }
  return ready;
}

int plung_wakeup_open(plung_wakeup_t *wakeup) {
  plung_sock_t pair[2] = {PLUNG_INVALID_SOCK, PLUNG_INVALID_SOCK};
  int rc = native_socket_pair(pair);
  int i;

  for (i = 0; rc == 0 && i < 2; i++) {
    if (native_set_nonblocking(pair[i]) != 0 || native_prepare_stream(pair[i]) != 0) {
      rc = -1;
    }
  }
  wakeup->watched = pair[0];
  wakeup->sender = pair[1];
  if (rc != 0) {
    plung_wakeup_close(wakeup);
  }
  return rc;
}

void plung_wakeup_close(plung_wakeup_t *wakeup) {
  plung_socket_close(wakeup->watched);
  plung_socket_close(wakeup->sender);
  wakeup->watched = PLUNG_INVALID_SOCK;
  wakeup->sender = PLUNG_INVALID_SOCK;
}

void plung_wakeup_signal(const plung_wakeup_t *wakeup) {
  static const uint8_t byte = 1U;
  size_t sent = 0U;

  /* If the buffer is full, enough signals are waiting already. */
  (void)plung_socket_write(wakeup->sender, &byte, 1U, &sent);
}

void plung_wakeup_clear(const plung_wakeup_t *wakeup) {
  uint8_t bytes[256];
  size_t got = sizeof(bytes);

  while (got == sizeof(bytes) &&
         plung_socket_read(wakeup->watched, bytes, sizeof(bytes), &got) == PLUNG_IO_OK) {
  }
}

uint64_t plung_now_ms(void) { return native_monotonic_ms(); }
