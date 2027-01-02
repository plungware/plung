/**
 * @file
 * Single-thread poll reactor — accept, read, dispatch and flush on one
 * thread (decisions.md #8, architecture.md §3.1). It never blocks on
 * anything but poll() and does no CPU-bound work: statements go through the
 * ready handler to other threads (plung_engine.h), which mark the connection
 * busy, and come back through the pull handler.
 *
 * Bounds: a fixed connection table (further clients wait in the listen
 * backlog), fixed per-connection buffers (plung_conn.h), and a budget per
 * iteration for reading and for finished output, so that neither a busy client
 * nor a large result can starve the others.
 */
#ifndef PLUNG_REACTOR_H
#define PLUNG_REACTOR_H

#include <plung/plung_address.h>
#include <plung/plung_conn.h>
#include <plung/plung_event.h>
#include <plung/plung_io.h>
#include <plung/plung_stream.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Some listeners and their connections. Opaque; see plung_reactor_create(). */
typedef struct plung_reactor plung_reactor_t;

/** Connection table size when none is configured. */
#define PLUNG_REACTOR_DEFAULT_CONNECTIONS 64
/** Listeners that one reactor can have. */
#define PLUNG_REACTOR_MAX_LISTENERS 8u
/** Largest connection table; the other poll slots belong to the listeners and
 * the wake-up. */
#define PLUNG_REACTOR_MAX_CONNECTIONS                                                              \
  ((int)PLUNG_POLL_MAX_FDS - 1 - (int)PLUNG_REACTOR_MAX_LISTENERS)
/** Idle timeout in milliseconds when none is configured. */
#define PLUNG_REACTOR_DEFAULT_IDLE_MS 30000

/** Moves finished output of a busy connection into it, as far as
 * plung_conn_has_room() allows, and ends the busy state after the last frame.
 * Returns the number of frames moved, or -1 to close the connection after what
 * is queued. */
typedef int (*plung_ready_pull_fn)(void *user, plung_conn_t *conn);

/** Settings for plung_reactor_create(). */
typedef struct plung_reactor_opts {
  const plung_auth_t *auth; /**< copied during create */
  /** Where to accept connections, opened with `wakeup`. They belong to the reactor
   * from now on, also if it cannot be created. */
  plung_listener_t *const *listeners;
  size_t listener_count;           /**< 0 = one TCP listener, described by: */
  plung_loopback_t bind_family;    /**< 0 = PLUNG_LOOPBACK_V4 */
  uint16_t bind_port;              /**< 0 = ephemeral */
  int max_connections;             /**< 0 = default; at most PLUNG_REACTOR_MAX_CONNECTIONS */
  plung_rate_limits_t auth_limits; /**< zero fields = defaults */
  /**
   * 0 = default; negative is rejected, the timeout cannot be disabled.
   * READY connections are closed after this long without a complete frame
   * received or output accepted by the peer, so dribbling single bytes does
   * not keep one alive. Waiting for the answer to a statement does not count,
   * unless the peer has finished sending: then the statement gets two seconds
   * more before it is abandoned. Before READY it is a
   * deadline for the whole handshake, measured from accept.
   */
  int idle_timeout_ms;
  uint16_t proto_min;                   /**< 0 = PLUNG_PROTO_MIN */
  uint16_t proto_max;                   /**< 0 = PLUNG_PROTO_MAX */
  plung_ready_handler_fn ready_handler; /**< NULL = statements fail with INTERNAL */
  plung_ready_pull_fn ready_pull;       /**< needs `wakeup`: for busy connections */
  plung_conn_closed_fn closed_handler;  /**< see plung_conn_closed_fn; may be NULL */
  void *ready_user;                     /**< passed to the three handlers unchanged */
  plung_event_fn event;                 /**< told about authentication; may be NULL */
  void *event_user;                     /**< passed to event unchanged */
  const plung_wakeup_t *wakeup;         /**< signalled when there is something to do; may be NULL */
  uint64_t (*now_ms)(void *user);       /**< NULL = plung_now_ms(); tests inject a clock */
  void *now_user;                       /**< passed to now_ms unchanged */
} plung_reactor_opts_t;

/** Take the listeners and prepare the connection table. Returns NULL on any
 * failure or invalid option (fail closed). plung_io_init() must have
 * succeeded before. */
plung_reactor_t *plung_reactor_create(const plung_reactor_opts_t *opts);

/** Where listener number `index` accepts connections, NULL if there is none. */
const plung_address_t *plung_reactor_address(const plung_reactor_t *reactor, size_t index);

/** Port of the first listener (useful with bind_port == 0). */
uint16_t plung_reactor_port(const plung_reactor_t *reactor);

/** Open connections, including ones still in the handshake or closing.
 * Reactor thread only. */
int plung_reactor_connection_count(const plung_reactor_t *reactor);

/**
 * One iteration: poll, accept, read/dispatch frames, flush output, close
 * finished and timed-out connections. timeout_ms bounds the poll (<0 = until
 * an event or the next connection deadline). Returns 0, or -1 on a fatal
 * error of a listener (the reactor must be destroyed).
 */
int plung_reactor_run_once(plung_reactor_t *reactor, int timeout_ms);

/** Run until plung_reactor_request_stop() or a fatal error; returns 0 on a
 * clean stop, -1 on a fatal error. */
int plung_reactor_run(plung_reactor_t *reactor);

/** Ask a running reactor to return from plung_reactor_run(). Callable from
 * any thread; takes effect within one poll tick. */
void plung_reactor_request_stop(plung_reactor_t *reactor);

/** Close every connection and listener, zeroize the token and all
 * buffers, free everything. Accepts NULL. */
void plung_reactor_destroy(plung_reactor_t *reactor);

#ifdef __cplusplus
}
#endif

#endif /* PLUNG_REACTOR_H */
