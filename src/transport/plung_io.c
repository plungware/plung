/*
 * Platform I/O shim implementation — POSIX (poll, BSD sockets) and
 * Windows (WSAPoll, WinSock2) isolated behind include/plung/plung_io.h
 * (docs/v1/architecture.md §2; roadmap phase-1 risk table: WSAPoll deltas
 * are mapped here and documented in the header).
 */
#include <plung/plung_io.h>

#include <limits.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#endif

/* Hard bound on one poll() call: the reactor's table is bounded at 64
 * connections + listener (fail closed above this instead of allocating). */
#define PLUNG_POLL_MAX_FDS 128u

/* Backlog for the loopback listener (bounded accept queue). */
#define PLUNG_ACCEPT_BACKLOG 128

#ifdef _WIN32
typedef int plung_socklen_t;
static unsigned int g_wsa_refcount;
#else
typedef socklen_t plung_socklen_t;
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

int plung_socket_set_nonblocking(plung_sock_t sock) {
#ifdef _WIN32
  u_long mode = 1UL;
  return (ioctlsocket(sock, FIONBIO, &mode) == 0) ? 0 : -1;
#else
  int flags = fcntl(sock, F_GETFL, 0);
  if (flags < 0) {
    return -1;
  }
  return (fcntl(sock, F_SETFL, flags | O_NONBLOCK) == 0) ? 0 : -1;
#endif
}

int plung_socket_listen_loopback(plung_sock_t *out_sock, uint16_t port, uint16_t *bound_port) {
  plung_sock_t sock;
  struct sockaddr_in addr;
  struct sockaddr_in actual;
  plung_socklen_t actual_len;

  if (out_sock == NULL || bound_port == NULL) {
    return -1;
  }
  *out_sock = PLUNG_INVALID_SOCK;
  *bound_port = 0;

  sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (sock == PLUNG_INVALID_SOCK) {
    return -1;
  }

  (void)memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  /* Loopback only — any other bind address is a configuration error
   * (wire-spec §1); there is no code path that binds anything else. */
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = htons(port);

  if (bind(sock, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
    goto fail;
  }
  if (listen(sock, PLUNG_ACCEPT_BACKLOG) != 0) {
    goto fail;
  }
  if (plung_socket_set_nonblocking(sock) != 0) {
    goto fail;
  }

  actual_len = (plung_socklen_t)sizeof(actual);
  (void)memset(&actual, 0, sizeof(actual));
  if (getsockname(sock, (struct sockaddr *)&actual, &actual_len) != 0) {
    goto fail;
  }

  *out_sock = sock;
  *bound_port = ntohs(actual.sin_port);
  return 0;

fail:
  plung_socket_close(sock);
  return -1;
}

int plung_socket_accept(plung_sock_t listener, plung_sock_t *out) {
  plung_sock_t conn;

  if (out == NULL) {
    return PLUNG_IO_ERROR;
  }
  *out = PLUNG_INVALID_SOCK;

  conn = accept(listener, NULL, NULL);
  if (conn == PLUNG_INVALID_SOCK) {
#ifdef _WIN32
    int err = WSAGetLastError();
    if (err == WSAEWOULDBLOCK || err == WSAEINTR) {
      return PLUNG_IO_WOULDBLOCK;
    }
#else
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
      return PLUNG_IO_WOULDBLOCK;
    }
#endif
    return PLUNG_IO_ERROR;
  }
  if (plung_socket_set_nonblocking(conn) != 0) {
    plung_socket_close(conn);
    return PLUNG_IO_ERROR;
  }
  *out = conn;
  return PLUNG_IO_OK;
}

int plung_socket_read(plung_sock_t sock, void *buf, size_t len, size_t *nread) {
  size_t to_read;
  int rc;

  if (nread == NULL) {
    return PLUNG_IO_ERROR;
  }
  *nread = 0;
  if (len == 0U) {
    return PLUNG_IO_OK;
  }
  to_read = (len > (size_t)INT_MAX) ? (size_t)INT_MAX : len;

  for (;;) {
    rc = recv(sock, (char *)buf, (int)to_read, 0);
    if (rc > 0) {
      *nread = (size_t)rc;
      return PLUNG_IO_OK;
    }
    if (rc == 0) {
      return PLUNG_IO_EOF;
    }
#ifdef _WIN32
    {
      int err = WSAGetLastError();
      if (err == WSAEWOULDBLOCK) {
        return PLUNG_IO_WOULDBLOCK;
      }
      if (err == WSAEINTR) {
        continue;
      }
      /* Reset vs orderly close is indistinguishable to the protocol:
       * either way the peer is gone (see header note). */
      if (err == WSAECONNRESET) {
        return PLUNG_IO_EOF;
      }
    }
    return PLUNG_IO_ERROR;
#else
    if (errno == EAGAIN || errno == EWOULDBLOCK) {
      return PLUNG_IO_WOULDBLOCK;
    }
    if (errno == EINTR) {
      continue;
    }
    if (errno == ECONNRESET) {
      return PLUNG_IO_EOF;
    }
    return PLUNG_IO_ERROR;
#endif
  }
}

int plung_socket_write(plung_sock_t sock, const void *buf, size_t len, size_t *nsent) {
  size_t to_write;
  int rc;

  if (nsent == NULL) {
    return PLUNG_IO_ERROR;
  }
  *nsent = 0;
  if (len == 0U) {
    return PLUNG_IO_OK;
  }
  to_write = (len > (size_t)INT_MAX) ? (size_t)INT_MAX : len;

  for (;;) {
    rc = send(sock, (const char *)buf, (int)to_write, 0);
    if (rc > 0) {
      *nsent = (size_t)rc;
      return PLUNG_IO_OK;
    }
    if (rc == 0) {
      /* Zero-length send of a non-empty buffer: no buffer space. */
      return PLUNG_IO_WOULDBLOCK;
    }
#ifdef _WIN32
    {
      int err = WSAGetLastError();
      if (err == WSAEWOULDBLOCK) {
        return PLUNG_IO_WOULDBLOCK;
      }
      if (err == WSAEINTR) {
        continue;
      }
      if (err == WSAECONNRESET) {
        return PLUNG_IO_EOF;
      }
    }
    return PLUNG_IO_ERROR;
#else
    if (errno == EAGAIN || errno == EWOULDBLOCK) {
      return PLUNG_IO_WOULDBLOCK;
    }
    if (errno == EINTR) {
      continue;
    }
    if (errno == ECONNRESET) {
      return PLUNG_IO_EOF;
    }
    return PLUNG_IO_ERROR;
#endif
  }
}

void plung_socket_close(plung_sock_t sock) {
  if (sock == PLUNG_INVALID_SOCK) {
    return;
  }
#ifdef _WIN32
  (void)closesocket(sock);
#else
  (void)close(sock);
#endif
}

int plung_poll(plung_pollfd_t *fds, size_t nfds, int timeout_ms) {
  size_t i;
  int rc;

  if (nfds == 0U) {
    /* Nothing to wait on: honor the timeout as a sleep. */
    if (timeout_ms <= 0) {
      return 0;
    }
#ifdef _WIN32
    Sleep((DWORD)timeout_ms);
#else
    {
      struct timespec req;
      req.tv_sec = timeout_ms / 1000;
      req.tv_nsec = (long)(timeout_ms % 1000) * 1000000L;
      while (nanosleep(&req, &req) != 0 && errno == EINTR) {
        /* retry with the remaining interval */
      }
    }
#endif
    return 0;
  }
  if (fds == NULL || nfds > PLUNG_POLL_MAX_FDS) {
    return -1;
  }

#ifdef _WIN32
  {
    WSAPOLLFD pf[PLUNG_POLL_MAX_FDS];
    ULONG count = (ULONG)nfds;
    int ready;

    for (i = 0; i < nfds; i++) {
      pf[i].fd = fds[i].fd;
      pf[i].events = 0;
      pf[i].revents = 0;
      if ((fds[i].events & PLUNG_POLLIN) != 0U) {
        /* POLLRDNORM|POLLRDBAND == POLLIN on Windows. */
        pf[i].events = (SHORT)(pf[i].events | POLLRDNORM | POLLRDBAND);
      }
      if ((fds[i].events & PLUNG_POLLOUT) != 0U) {
        pf[i].events = (SHORT)(pf[i].events | POLLWRNORM);
      }
      fds[i].revents = 0;
    }

    ready = WSAPoll(pf, count, timeout_ms);
    if (ready == SOCKET_ERROR) {
      return -1;
    }
    for (i = 0; i < nfds; i++) {
      SHORT rev = pf[i].revents;
      uint16_t mapped = 0;
      /* Known WSAPoll delta (header note): failed/reset sockets may not
       * surface here; POLLERR/POLLHUP/POLLNVAL are folded into readable
       * so the read path runs recv() and observes the real condition. */
      if ((rev & (POLLRDNORM | POLLRDBAND | POLLERR | POLLHUP | POLLNVAL)) != 0) {
        mapped = (uint16_t)(mapped | PLUNG_POLLIN);
      }
      if ((rev & POLLWRNORM) != 0) {
        mapped = (uint16_t)(mapped | PLUNG_POLLOUT);
      }
      fds[i].revents = mapped;
    }
    return ready;
  }
#else
  {
    struct pollfd pf[PLUNG_POLL_MAX_FDS];
    int ready;
    int counted = 0;

    for (i = 0; i < nfds; i++) {
      short events = 0;
      pf[i].fd = fds[i].fd;
      if ((fds[i].events & PLUNG_POLLIN) != 0U) {
        events = (short)(events | POLLIN);
      }
      if ((fds[i].events & PLUNG_POLLOUT) != 0U) {
        events = (short)(events | POLLOUT);
      }
      pf[i].events = events;
      pf[i].revents = 0;
      fds[i].revents = 0;
    }

    ready = poll(pf, (nfds_t)nfds, timeout_ms);
    if (ready < 0) {
      if (errno == EINTR) {
        return 0;
      }
      return -1;
    }
    for (i = 0; i < nfds; i++) {
      uint16_t mapped = 0;
      short rev = pf[i].revents;
      if ((rev & (POLLIN | POLLERR | POLLHUP | POLLNVAL)) != 0) {
        mapped = (uint16_t)(mapped | PLUNG_POLLIN);
      }
      if ((rev & POLLOUT) != 0) {
        mapped = (uint16_t)(mapped | PLUNG_POLLOUT);
      }
      fds[i].revents = mapped;
      if (mapped != 0U) {
        counted++;
      }
    }
    return counted;
  }
#endif
}

uint64_t plung_now_ms(void) {
#ifdef _WIN32
  return (uint64_t)GetTickCount64();
#else
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
    return 0; /* fail closed: callers only use deltas */
  }
  return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
#endif
}
