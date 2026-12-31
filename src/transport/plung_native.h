/*
 * Raw platform layer under the I/O shim: everything that is spelled
 * differently on POSIX and WinSock, reduced to one set of static helpers.
 * Private to plung_io.c; no other file may include it.
 *
 * native_accept_failure() sorts a failed accept() into the PLUNG_IO_* codes.
 * Only errors that say the listener itself is unusable are fatal; everything
 * else concerns one connection attempt or a temporary shortage and must not
 * stop the daemon.
 *
 * native_stream_failure() sorts a failed recv()/send(): returns 1 if the call
 * should be retried, otherwise 0 with *result set to a PLUNG_IO_* code.
 */
#ifndef PLUNG_NATIVE_H
#define PLUNG_NATIVE_H

#include <plung/plung_io.h>

#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32

#include <limits.h>
#include <windows.h>
#include <ws2tcpip.h>

typedef int native_socklen_t;
typedef int native_ssize_t;
typedef WSAPOLLFD native_pollfd_t;

#define NATIVE_POLL_IN (POLLRDNORM | POLLRDBAND) /* what POLLIN means on Windows */
#define NATIVE_POLL_OUT POLLWRNORM
#define NATIVE_POLL_HALF 0 /* POLLHUP covers it, and it cannot be requested */

static inline int native_clamp(size_t len) { return (len > (size_t)INT_MAX) ? INT_MAX : (int)len; }

static inline native_ssize_t native_recv(plung_sock_t sock, void *buf, size_t len) {
  return recv(sock, (char *)buf, native_clamp(len), 0);
}

static inline native_ssize_t native_send(plung_sock_t sock, const void *buf, size_t len) {
  return send(sock, (const char *)buf, native_clamp(len), 0);
}

static inline int native_set_nonblocking(plung_sock_t sock) {
  u_long mode = 1UL;
  return (ioctlsocket(sock, FIONBIO, &mode) == 0) ? 0 : -1;
}

static inline int native_set_flag(plung_sock_t sock, int level, int name) {
  BOOL on = TRUE;
  return (setsockopt(sock, level, name, (const char *)&on, (int)sizeof(on)) == 0) ? 0 : -1;
}

/* Without exclusive use, another local process could bind the same port and
 * receive clients' tokens. */
static inline int native_prepare_listener(plung_sock_t sock) {
  return native_set_flag(sock, SOL_SOCKET, SO_EXCLUSIVEADDRUSE);
}

static inline int native_prepare_stream(plung_sock_t sock) {
  (void)sock;
  return 0;
}

static inline void native_shutdown_write(plung_sock_t sock) { (void)shutdown(sock, SD_SEND); }

static inline void native_close(plung_sock_t sock) { (void)closesocket(sock); }

/* Returns 0 on success, -1 on error. */
static inline int native_poll(native_pollfd_t *fds, size_t nfds, int timeout_ms) {
  return (WSAPoll(fds, (ULONG)nfds, timeout_ms) == SOCKET_ERROR) ? -1 : 0;
}

static inline void native_sleep_ms(int ms) { Sleep((DWORD)ms); }

static inline uint64_t native_monotonic_ms(void) { return (uint64_t)GetTickCount64(); }

static inline int native_accept_failure(void) {
  switch (WSAGetLastError()) {
  case WSAEMFILE:
  case WSAENOBUFS:
    return PLUNG_IO_EXHAUSTED;
  case WSAENOTSOCK:
  case WSAEINVAL:
  case WSAEFAULT:
  case WSAEOPNOTSUPP:
  case WSANOTINITIALISED:
    return PLUNG_IO_ERROR;
  default:
    return PLUNG_IO_WOULDBLOCK;
  }
}

static inline int native_stream_failure(int *result) {
  switch (WSAGetLastError()) {
  case WSAEINTR:
    return 1;
  case WSAEWOULDBLOCK:
    *result = PLUNG_IO_WOULDBLOCK;
    return 0;
  case WSAECONNRESET:
  case WSAECONNABORTED:
  case WSAESHUTDOWN:
    *result = PLUNG_IO_EOF;
    return 0;
  default:
    *result = PLUNG_IO_ERROR;
    return 0;
  }
}

/* Two connected sockets. WinSock has no socketpair(), so they meet on an
 * ephemeral loopback port. Another local process could connect to it first;
 * only the connection from our own end is taken. */
static inline int native_is_from(plung_sock_t accepted, plung_sock_t client) {
  struct sockaddr_in peer;
  struct sockaddr_in own;
  int peer_len = (int)sizeof(peer);
  int own_len = (int)sizeof(own);

  return getpeername(accepted, (struct sockaddr *)&peer, &peer_len) == 0 &&
         getsockname(client, (struct sockaddr *)&own, &own_len) == 0 &&
         peer.sin_addr.s_addr == own.sin_addr.s_addr && peer.sin_port == own.sin_port;
}

static inline int native_socket_pair(plung_sock_t pair[2]) {
  struct sockaddr_in addr = {0};
  int len = (int)sizeof(addr);
  plung_sock_t listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  int tries = 0;

  pair[0] = INVALID_SOCKET;
  pair[1] = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (listener != INVALID_SOCKET && pair[1] != INVALID_SOCKET &&
      native_prepare_listener(listener) == 0 &&
      bind(listener, (const struct sockaddr *)&addr, len) == 0 && listen(listener, 8) == 0 &&
      getsockname(listener, (struct sockaddr *)&addr, &len) == 0 &&
      connect(pair[1], (const struct sockaddr *)&addr, len) == 0) {
    /* Our connection is in the queue already, so this does not wait. */
    for (tries = 0; tries < 8 && pair[0] == INVALID_SOCKET; tries++) {
      pair[0] = accept(listener, NULL, NULL);
      if (pair[0] != INVALID_SOCKET && !native_is_from(pair[0], pair[1])) {
        native_close(pair[0]);
        pair[0] = INVALID_SOCKET;
      }
    }
  }
  if (listener != INVALID_SOCKET) {
    native_close(listener);
  }
  return (pair[0] != INVALID_SOCKET) ? 0 : -1;
}

#else /* POSIX */

#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

typedef socklen_t native_socklen_t;
typedef ssize_t native_ssize_t;
typedef struct pollfd native_pollfd_t;

#define NATIVE_POLL_IN POLLIN
#define NATIVE_POLL_OUT POLLOUT
#ifdef POLLRDHUP
#define NATIVE_POLL_HALF POLLRDHUP /* the peer finished sending; must be requested */
#else
#define NATIVE_POLL_HALF 0
#endif

static inline native_ssize_t native_recv(plung_sock_t sock, void *buf, size_t len) {
  return recv(sock, buf, len, 0);
}

/* A write to a closed peer must come back as an error, not as SIGPIPE.
 * Platforms without MSG_NOSIGNAL set SO_NOSIGPIPE in native_prepare_stream. */
static inline native_ssize_t native_send(plung_sock_t sock, const void *buf, size_t len) {
#ifdef MSG_NOSIGNAL
  return send(sock, buf, len, MSG_NOSIGNAL);
#else
  return send(sock, buf, len, 0);
#endif
}

static inline int native_set_nonblocking(plung_sock_t sock) {
  int flags = fcntl(sock, F_GETFL, 0);
  if (flags < 0) {
    return -1;
  }
  return (fcntl(sock, F_SETFL, flags | O_NONBLOCK) == 0) ? 0 : -1;
}

static inline int native_set_flag(plung_sock_t sock, int level, int name) {
  int on = 1;
  return (setsockopt(sock, level, name, &on, (socklen_t)sizeof(on)) == 0) ? 0 : -1;
}

static inline int native_prepare_stream(plung_sock_t sock) {
#ifdef SO_NOSIGPIPE
  if (native_set_flag(sock, SOL_SOCKET, SO_NOSIGPIPE) != 0) {
    return -1;
  }
#endif
  return (fcntl(sock, F_SETFD, FD_CLOEXEC) == 0) ? 0 : -1;
}

/* SO_REUSEADDR allows a restart while old connections sit in TIME_WAIT; on
 * POSIX it does not let two live listeners share the port. */
static inline int native_prepare_listener(plung_sock_t sock) {
  if (native_set_flag(sock, SOL_SOCKET, SO_REUSEADDR) != 0) {
    return -1;
  }
  return (fcntl(sock, F_SETFD, FD_CLOEXEC) == 0) ? 0 : -1;
}

static inline void native_shutdown_write(plung_sock_t sock) { (void)shutdown(sock, SHUT_WR); }

static inline void native_close(plung_sock_t sock) { (void)close(sock); }

static inline int native_socket_pair(plung_sock_t pair[2]) {
  return socketpair(AF_UNIX, SOCK_STREAM, 0, pair);
}

/* Returns 0 on success (including interruption by a signal), -1 on error. */
static inline int native_poll(native_pollfd_t *fds, size_t nfds, int timeout_ms) {
  return (poll(fds, (nfds_t)nfds, timeout_ms) < 0 && errno != EINTR) ? -1 : 0;
}

static inline void native_sleep_ms(int ms) { (void)poll(NULL, 0, ms); }

static inline uint64_t native_monotonic_ms(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
    return 0U; /* callers only compare differences */
  }
  return (uint64_t)ts.tv_sec * 1000U + (uint64_t)ts.tv_nsec / 1000000U;
}

static inline int native_accept_failure(void) {
  switch (errno) {
  case EMFILE:
  case ENFILE:
  case ENOBUFS:
  case ENOMEM:
    return PLUNG_IO_EXHAUSTED;
  case EBADF:
  case ENOTSOCK:
  case EINVAL:
  case EFAULT:
    return PLUNG_IO_ERROR;
  default:
    return PLUNG_IO_WOULDBLOCK;
  }
}

static inline int native_stream_failure(int *result) {
  if (errno == EINTR) {
    return 1;
  }
  if (errno == EAGAIN) {
    *result = PLUNG_IO_WOULDBLOCK;
  } else if (errno == ECONNRESET || errno == EPIPE) {
    *result = PLUNG_IO_EOF;
  } else {
    *result = PLUNG_IO_ERROR;
  }
  return 0;
}

#endif /* _WIN32 */

#define NATIVE_POLL_ERR (POLLERR | POLLHUP | POLLNVAL | NATIVE_POLL_HALF)

#endif /* PLUNG_NATIVE_H */
