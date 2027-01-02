/*
 * What the kinds of streams and listeners share, see
 * include/plung/plung_stream.h. Private to this directory.
 */
#ifndef PLUNG_STREAM_IMPL_H
#define PLUNG_STREAM_IMPL_H

#include <plung/plung_address.h>
#include <plung/plung_auth.h>
#include <plung/plung_io.h>
#include <plung/plung_stream.h>

#include <stddef.h>

/* The calls of plung_stream.h, for one kind. */
/* Arguments of plung_stream_ready(). */
typedef struct stream_poll {
  unsigned int want;
  unsigned int revents;
} stream_poll_t;

typedef struct stream_ops {
  int (*read)(plung_stream_t *stream, void *buf, size_t len, size_t *nread);
  int (*write)(plung_stream_t *stream, const void *buf, size_t len, size_t *nsent);
  int (*flush)(plung_stream_t *stream);
  int (*unsent)(const plung_stream_t *stream);
  void (*finish)(plung_stream_t *stream);
  void (*close)(plung_stream_t *stream);
  int (*watch)(plung_stream_t *stream, unsigned int want, plung_pollfd_t *fd);
  unsigned int (*ready)(plung_stream_t *stream, const stream_poll_t *poll);
} stream_ops_t;

/* First member of every kind of stream. */
struct plung_stream {
  const stream_ops_t *ops;
  plung_peer_t peer;
};

typedef struct listener_ops {
  void (*close)(plung_listener_t *listener);
  int (*watch)(plung_listener_t *listener, plung_pollfd_t *fd);
  int (*ready)(plung_listener_t *listener, unsigned int revents);
  int (*accept)(plung_listener_t *listener, plung_stream_t **out);
} listener_ops_t;

/* First member of every kind of listener. */
struct plung_listener {
  const listener_ops_t *ops;
  plung_address_t address;
};

/* A stream over a connected socket, which it owns from now on, also if this
 * returns NULL. */
plung_stream_t *stream_from_socket(plung_sock_t sock, const plung_peer_t *peer);

/* watch() and ready() of a listener with a socket. */
int listener_watch_socket(plung_sock_t sock, plung_pollfd_t *fd);

/* Loopback TCP. */
plung_open_result_t tcp_listen(const plung_listen_opts_t *opts, plung_listener_t **out);
plung_open_result_t tcp_connect(const plung_connect_opts_t *opts, plung_stream_t **out);

/* One of them exists on each system: local_posix.c, local_win.c. */
plung_open_result_t local_listen(const plung_listen_opts_t *opts, plung_listener_t **out);
plung_open_result_t local_connect(const plung_connect_opts_t *opts, plung_stream_t **out);

/* stream_tls.c; the streams below are those of TCP. */
plung_open_result_t tls_listen(const plung_listen_opts_t *opts, plung_listener_t **out);
plung_open_result_t tls_connect(const plung_connect_opts_t *opts, plung_stream_t **out);

#endif /* PLUNG_STREAM_IMPL_H */
