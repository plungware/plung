/**
 * @file
 * Connections of every kind behind one interface: loopback TCP, TLS, Unix
 * domain sockets and named pipes (docs/v1.2.0/transport.md).
 *
 * A stream never blocks. Whoever uses it waits with plung_poll(): it asks
 * plung_stream_watch() what to wait for, polls, and then asks
 * plung_stream_ready() what is possible now. A stream without a socket of its
 * own, such as a pipe, signals the wake-up that it was made with.
 *
 * Streams and listeners belong to one thread. What other threads do for them
 * (completing pipe operations, TLS handshakes) is hidden behind this header.
 */
#ifndef PLUNG_STREAM_H
#define PLUNG_STREAM_H

#include <plung/plung_address.h>
#include <plung/plung_auth.h>
#include <plung/plung_io.h>
#include <plung/plung_tls.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------ */
/* Streams                                                             */
/* ------------------------------------------------------------------ */

/** One connection. Opaque. */
typedef struct plung_stream plung_stream_t;

/** Read up to `len` bytes. Like plung_socket_read(). */
int plung_stream_read(plung_stream_t *stream, void *buf, size_t len, size_t *nread);
/** Take up to `len` bytes to send. Like plung_socket_write(); what was taken may
 * still wait inside the stream, see plung_stream_flush(). */
int plung_stream_write(plung_stream_t *stream, const void *buf, size_t len, size_t *nsent);
/** Send what waits inside the stream. Returns PLUNG_IO_OK if nothing is left,
 * PLUNG_IO_WOULDBLOCK, or the reason why it cannot be sent. */
int plung_stream_flush(plung_stream_t *stream);
/** Whether something waits inside the stream. */
int plung_stream_unsent(const plung_stream_t *stream);
/** Nothing more will be written: tell the peer. Call it once everything is flushed.
 * Reading goes on, so that the end of the peer can be awaited. */
void plung_stream_finish(plung_stream_t *stream);
/** Close and free. What waits inside is dropped. Accepts NULL. */
void plung_stream_close(plung_stream_t *stream);

/**
 * Before polling: what to wait for, if the caller wants `want` (PLUNG_POLLIN and
 * PLUNG_POLLOUT, or 0 to learn about a hang-up only). Fills in fd->fd and
 * fd->events; fd->fd is PLUNG_INVALID_SOCK if there is nothing to poll. Returns
 * nonzero if the answer of plung_stream_ready() will be positive already, so that
 * the poll must not wait.
 */
int plung_stream_watch(plung_stream_t *stream, unsigned int want, plung_pollfd_t *fd);
/** After polling: the PLUNG_POLL* bits that hold now. `revents` is what the poll
 * reported for the socket, 0 without one. */
unsigned int plung_stream_ready(plung_stream_t *stream, unsigned int want, unsigned int revents);

/** The user at the other end. */
const plung_peer_t *plung_stream_peer(const plung_stream_t *stream);

/* ------------------------------------------------------------------ */
/* Listeners                                                           */
/* ------------------------------------------------------------------ */

/** Something that accepts connections. Opaque. */
typedef struct plung_listener plung_listener_t;

/** Accounts that a pipe can be opened to besides the one of the daemon. */
#define PLUNG_ALLOWED_MAX 16u

/** Settings for plung_listener_open(). */
typedef struct plung_listen_opts {
  const plung_address_t *address; /**< where to listen */
  /**
   * Who may connect to a local socket besides the user of the daemon and the
   * administrator of the system. Unix domain socket: at most one group, by name or
   * number, that the socket is given to. Named pipe: users and groups, by name or
   * SID. Ignored for the others.
   */
  const char *const *allowed;
  size_t allowed_count;           /**< entries of `allowed` */
  const plung_tls_context_t *tls; /**< for PLUNG_TRANSPORT_TLS; borrowed */
  const plung_wakeup_t *wakeup;   /**< the one that the caller polls; borrowed */
} plung_listen_opts_t;

/** Why a listener or a connection could not be opened. */
typedef enum plung_open_result {
  PLUNG_OPEN_OK = 0,      /**< it is open */
  PLUNG_OPEN_UNSUPPORTED, /**< this system or build does not have it */
  PLUNG_OPEN_ACCOUNT,     /**< an account that should have access does not exist */
  PLUNG_OPEN_DIRECTORY,   /**< the directory is missing or others can change it */
  PLUNG_OPEN_OCCUPIED,    /**< something that is not a leftover socket of ours is there */
  PLUNG_OPEN_IN_USE,      /**< another daemon uses it, or nothing could be bound */
  PLUNG_OPEN_ABSENT,      /**< connecting: nobody listens there, or not for us */
  PLUNG_OPEN_STRANGER,    /**< connecting: it belongs to another user than expected */
  PLUNG_OPEN_FAILED       /**< out of memory or the like */
} plung_open_result_t;

/** A sentence about a result, for the operator. */
const char *plung_open_problem(plung_open_result_t result);

/** Start to listen. *out is NULL after a failure. */
plung_open_result_t plung_listener_open(const plung_listen_opts_t *opts, plung_listener_t **out);
/** Stop to listen and free everything. All of its streams must be closed. Accepts
 * NULL. */
void plung_listener_close(plung_listener_t *listener);
/** Where it listens, with the port that the system chose. */
const plung_address_t *plung_listener_address(const plung_listener_t *listener);
/** Like plung_stream_watch() for PLUNG_POLLIN. */
int plung_listener_watch(plung_listener_t *listener, plung_pollfd_t *fd);
/** Nonzero if plung_listener_accept() is worth a call. */
int plung_listener_ready(plung_listener_t *listener, unsigned int revents);
/** Like plung_socket_accept(). A client that is not allowed is turned away here
 * and not reported. */
int plung_listener_accept(plung_listener_t *listener, plung_stream_t **out);

/* ------------------------------------------------------------------ */
/* The side of a client                                                */
/* ------------------------------------------------------------------ */

/** Settings for plung_stream_connect(). */
typedef struct plung_connect_opts {
  const plung_address_t *address; /**< where the daemon listens */
  /** Local sockets: the user that the daemon must run as, by name or number (Linux)
   * or by name or SID (Windows). NULL: this user or the administrator of the system. */
  const char *server_user;
  const plung_tls_context_t *tls; /**< for PLUNG_TRANSPORT_TLS; borrowed */
  const char *server_name;        /**< name in the certificate; NULL = the address */
  const plung_wakeup_t *wakeup;   /**< used while waiting; borrowed */
} plung_connect_opts_t;

/** Connect to a daemon. For a local socket, the user that it belongs to is
 * checked before this returns. */
plung_open_result_t plung_stream_connect(const plung_connect_opts_t *opts, plung_stream_t **out);

/** Wait until one of `want` is possible or the clock reaches `until_ms`. Returns
 * the PLUNG_POLL* bits, 0 when the time is over, -1 after a failure. */
int plung_stream_wait(plung_stream_t *stream, unsigned int want, const plung_wakeup_t *wakeup,
                      uint64_t until_ms);

#ifdef __cplusplus
}
#endif

#endif /* PLUNG_STREAM_H */
