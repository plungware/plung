/* Streams and listeners, see include/plung/plung_stream.h: the choice between the
 * kinds, and the kind over an ordinary socket. */
#include <plung/plung_address.h>
#include <plung/plung_alloc.h>
#include <plung/plung_auth.h>
#include <plung/plung_io.h>
#include <plung/plung_stream.h>

#include "stream_impl.h"

#include <limits.h>
#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32
#define LOCAL_TRANSPORT PLUNG_TRANSPORT_PIPE
#else
#define LOCAL_TRANSPORT PLUNG_TRANSPORT_UNIX
#endif

/* ------------------------------------------------------------------ */
/* Calls                                                               */
/* ------------------------------------------------------------------ */

int plung_stream_read(plung_stream_t *stream, void *buf, size_t len, size_t *nread) {
  return stream->ops->read(stream, buf, len, nread);
}

int plung_stream_write(plung_stream_t *stream, const void *buf, size_t len, size_t *nsent) {
  return stream->ops->write(stream, buf, len, nsent);
}

int plung_stream_flush(plung_stream_t *stream) { return stream->ops->flush(stream); }

int plung_stream_unsent(const plung_stream_t *stream) { return stream->ops->unsent(stream); }

void plung_stream_finish(plung_stream_t *stream) { stream->ops->finish(stream); }

void plung_stream_close(plung_stream_t *stream) {
  if (stream != NULL) {
    stream->ops->close(stream);
  }
}

int plung_stream_watch(plung_stream_t *stream, unsigned int want, plung_pollfd_t *fd) {
  fd->fd = PLUNG_INVALID_SOCK;
  fd->events = 0U;
  fd->revents = 0U;
  return stream->ops->watch(stream, want, fd);
}

unsigned int plung_stream_ready(plung_stream_t *stream, unsigned int want, unsigned int revents) {
  const stream_poll_t poll = {want, revents};
  return stream->ops->ready(stream, &poll);
}

const plung_peer_t *plung_stream_peer(const plung_stream_t *stream) { return &stream->peer; }

void plung_listener_close(plung_listener_t *listener) {
  if (listener != NULL) {
    listener->ops->close(listener);
  }
}

const plung_address_t *plung_listener_address(const plung_listener_t *listener) {
  return &listener->address;
}

int plung_listener_watch(plung_listener_t *listener, plung_pollfd_t *fd) {
  fd->fd = PLUNG_INVALID_SOCK;
  fd->events = 0U;
  fd->revents = 0U;
  return listener->ops->watch(listener, fd);
}

int plung_listener_ready(plung_listener_t *listener, unsigned int revents) {
  return listener->ops->ready(listener, revents);
}

int plung_listener_accept(plung_listener_t *listener, plung_stream_t **out) {
  *out = NULL;
  return listener->ops->accept(listener, out);
}

/* ------------------------------------------------------------------ */
/* Opening                                                             */
/* ------------------------------------------------------------------ */

const char *plung_open_problem(plung_open_result_t result) {
  switch (result) {
  case PLUNG_OPEN_OK:
    return "no problem";
  case PLUNG_OPEN_UNSUPPORTED:
    return "this system does not have this kind of address";
  case PLUNG_OPEN_ACCOUNT:
    return "there is no such user or group";
  case PLUNG_OPEN_DIRECTORY:
    return "the directory of the socket is missing, or other users can change it";
  case PLUNG_OPEN_OCCUPIED:
    return "something else than an old socket of plung is at the path of the socket";
  case PLUNG_OPEN_IN_USE:
    return "the address is in use or not available";
  case PLUNG_OPEN_ABSENT:
    return "nothing accepts connections at this address, or not from this user";
  case PLUNG_OPEN_STRANGER:
    return "the address belongs to another user than the one of the daemon";
  default:
    return "out of memory or of other resources";
  }
}

plung_open_result_t plung_listener_open(const plung_listen_opts_t *opts, plung_listener_t **out) {
  *out = NULL;
  switch (opts->address->transport) {
  case PLUNG_TRANSPORT_TCP:
    return tcp_listen(opts, out);
  case PLUNG_TRANSPORT_TLS:
    return tls_listen(opts, out);
  case LOCAL_TRANSPORT:
    return local_listen(opts, out);
  default:
    return PLUNG_OPEN_UNSUPPORTED;
  }
}

plung_open_result_t plung_stream_connect(const plung_connect_opts_t *opts, plung_stream_t **out) {
  *out = NULL;
  switch (opts->address->transport) {
  case PLUNG_TRANSPORT_TCP:
    return tcp_connect(opts, out);
  case PLUNG_TRANSPORT_TLS:
    return tls_connect(opts, out);
  case LOCAL_TRANSPORT:
    return local_connect(opts, out);
  default:
    return PLUNG_OPEN_UNSUPPORTED;
  }
}

static int time_left(uint64_t until_ms) {
  const uint64_t now = plung_now_ms();
  const uint64_t left = (until_ms > now) ? until_ms - now : 0U;
  return (left > (uint64_t)INT_MAX) ? INT_MAX : (int)left;
}

int plung_stream_wait(plung_stream_t *stream, unsigned int want, const plung_wakeup_t *wakeup,
                      uint64_t until_ms) {
  for (;;) {
    plung_pollfd_t fds[2] = {{wakeup->watched, PLUNG_POLLIN, 0U}, {PLUNG_INVALID_SOCK, 0U, 0U}};
    const int left = time_left(until_ms);
    unsigned int asked = want;
    unsigned int bits;
    int now;

    (void)plung_stream_flush(stream); /* a failure shows when reading */
    if (plung_stream_unsent(stream)) {
      asked |= PLUNG_POLLOUT;
    }
    now = plung_stream_watch(stream, asked, &fds[1]);
    if (plung_poll(fds, (fds[1].fd == PLUNG_INVALID_SOCK) ? 1U : 2U, now ? 0 : left) < 0) {
      return -1;
    }
    if (fds[0].revents != 0U) {
      plung_wakeup_clear(wakeup);
    }
    bits = plung_stream_ready(stream, asked, fds[1].revents) & (want | PLUNG_POLLERR);
    if (bits != 0U || left == 0) {
      return (int)bits;
    }
  }
}

/* ------------------------------------------------------------------ */
/* Streams over a socket                                               */
/* ------------------------------------------------------------------ */

typedef struct socket_stream {
  plung_stream_t base;
  plung_sock_t sock;
} socket_stream_t;

static int socket_read(plung_stream_t *stream, void *buf, size_t len, size_t *nread) {
  return plung_socket_read(((socket_stream_t *)stream)->sock, buf, len, nread);
}

static int socket_write(plung_stream_t *stream, const void *buf, size_t len, size_t *nsent) {
  return plung_socket_write(((socket_stream_t *)stream)->sock, buf, len, nsent);
}

/* The system has all that was written. */
static int socket_flush(plung_stream_t *stream) {
  (void)stream;
  return PLUNG_IO_OK;
}

static int socket_unsent(const plung_stream_t *stream) {
  (void)stream;
  return 0;
}

static void socket_finish(plung_stream_t *stream) {
  plung_socket_shutdown_write(((socket_stream_t *)stream)->sock);
}

static void socket_close(plung_stream_t *stream) {
  plung_socket_close(((socket_stream_t *)stream)->sock);
  plung_free(stream);
}

static int socket_watch(plung_stream_t *stream, unsigned int want, plung_pollfd_t *fd) {
  fd->fd = ((socket_stream_t *)stream)->sock;
  fd->events = (uint16_t)want;
  return 0;
}

static unsigned int socket_ready(plung_stream_t *stream, const stream_poll_t *poll) {
  (void)stream;
  return poll->revents;
}

static const stream_ops_t socket_ops = {
    .read = socket_read,
    .write = socket_write,
    .flush = socket_flush,
    .unsent = socket_unsent,
    .finish = socket_finish,
    .close = socket_close,
    .watch = socket_watch,
    .ready = socket_ready,
};

plung_stream_t *stream_from_socket(plung_sock_t sock, const plung_peer_t *peer) {
  socket_stream_t *stream = (socket_stream_t *)plung_calloc(1U, sizeof(*stream));

  if (stream == NULL) {
    plung_socket_close(sock);
    return NULL;
  }
  stream->base.ops = &socket_ops;
  if (peer != NULL) {
    stream->base.peer = *peer;
  }
  stream->sock = sock;
  return &stream->base;
}

int listener_watch_socket(plung_sock_t sock, plung_pollfd_t *fd) {
  fd->fd = sock;
  fd->events = PLUNG_POLLIN;
  return 0;
}

/* ------------------------------------------------------------------ */
/* Loopback TCP                                                        */
/* ------------------------------------------------------------------ */

typedef struct tcp_listener {
  plung_listener_t base;
  plung_sock_t sock;
} tcp_listener_t;

static void tcp_close(plung_listener_t *listener) {
  plung_socket_close(((tcp_listener_t *)listener)->sock);
  plung_free(listener);
}

static int tcp_watch(plung_listener_t *listener, plung_pollfd_t *fd) {
  return listener_watch_socket(((tcp_listener_t *)listener)->sock, fd);
}

static int tcp_ready(plung_listener_t *listener, unsigned int revents) {
  (void)listener;
  return revents != 0U;
}

static int tcp_accept(plung_listener_t *listener, plung_stream_t **out) {
  plung_sock_t sock = PLUNG_INVALID_SOCK;
  const int rc = plung_socket_accept(((tcp_listener_t *)listener)->sock, &sock);

  if (rc != PLUNG_IO_OK) {
    return rc;
  }
  *out = stream_from_socket(sock, NULL);
  return (*out != NULL) ? PLUNG_IO_OK : PLUNG_IO_EXHAUSTED;
}

static const listener_ops_t tcp_ops = {
    .close = tcp_close,
    .watch = tcp_watch,
    .ready = tcp_ready,
    .accept = tcp_accept,
};

plung_open_result_t tcp_listen(const plung_listen_opts_t *opts, plung_listener_t **out) {
  tcp_listener_t *listener = (tcp_listener_t *)plung_calloc(1U, sizeof(*listener));

  if (listener == NULL) {
    return PLUNG_OPEN_FAILED;
  }
  listener->base.ops = &tcp_ops;
  listener->base.address = *opts->address;
  if (plung_socket_listen_loopback(opts->address->family, &listener->sock,
                                   &listener->base.address.port) != 0) {
    plung_free(listener);
    return PLUNG_OPEN_IN_USE;
  }
  *out = &listener->base;
  return PLUNG_OPEN_OK;
}

plung_open_result_t tcp_connect(const plung_connect_opts_t *opts, plung_stream_t **out) {
  plung_sock_t sock = PLUNG_INVALID_SOCK;

  if (plung_socket_connect_loopback(opts->address->family, &sock, opts->address->port) != 0) {
    return PLUNG_OPEN_ABSENT;
  }
  *out = stream_from_socket(sock, NULL);
  return (*out != NULL) ? PLUNG_OPEN_OK : PLUNG_OPEN_FAILED;
}
