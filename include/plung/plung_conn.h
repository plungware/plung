/**
 * @file
 * Per-connection protocol state machine (wire-spec §1.1, §3, §9, §11).
 *
 * This layer is pure: bytes in, bytes out, time passed in by the caller. It
 * owns no socket and never blocks, so the protocol can be tested and fuzzed
 * without a network; src/core/reactor.c moves the bytes.
 *
 * States: WAIT_HELLO → WAIT_AUTH → READY → CLOSING.
 *
 * Rejections before READY always use a code that is FATAL_CONN in the
 * wire-spec §9.1 table (VERSION_MISMATCH before a version is negotiated,
 * AUTH_FAILED before authentication), and they are decided from the frame
 * header, so an unauthenticated peer can never make the daemon buffer more
 * than one read slice.
 */
#ifndef PLUNG_CONN_H
#define PLUNG_CONN_H

#include <plung/plung_auth.h>
#include <plung/plung_err.h>
#include <plung/plung_event.h>
#include <plung/plung_wire.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** One client connection. Opaque; see plung_conn_create(). */
typedef struct plung_conn plung_conn_t;

/** Protocol state of a connection. */
typedef enum plung_conn_state {
  PLUNG_CONN_WAIT_HELLO = 0, /**< no protocol version negotiated yet */
  PLUNG_CONN_WAIT_AUTH,      /**< version negotiated, token not verified yet */
  PLUNG_CONN_READY,          /**< authenticated; statements are accepted */
  PLUNG_CONN_CLOSING         /**< no more input is processed; flush output, then close */
} plung_conn_state_t;

/** Output buffer bound: one maximum-size frame plus slack for small ones. A
 * frame is only taken from the input once a maximum-size reply would fit. */
#define PLUNG_CONN_OUTPUT_SLACK (64u * 1024u)
/** Hard bound on the output bytes queued for one connection. */
#define PLUNG_CONN_OUTPUT_MAX (PLUNG_FRAME_MAX_WIRE + PLUNG_CONN_OUTPUT_SLACK)

/**
 * Handler for PREPARE, EXEC, CONTROL and statement-scoped CLOSE frames on an
 * authenticated connection. The payload is borrowed for the duration of the
 * call. Return 0 to keep the connection open; non-zero closes it after
 * already-queued frames are flushed. Must not block or do CPU-bound work
 * (reactor rule, architecture.md §3.1).
 */
typedef int (*plung_ready_handler_fn)(void *user, plung_conn_t *conn,
                                      const plung_frame_view_t *frame);
/** Called before the connection is freed, for one that has a context. */
typedef void (*plung_conn_closed_fn)(void *user, plung_conn_t *conn);

/** Settings and state shared by all connections of one listener. Everything
 * is borrowed and must outlive the connections. */
typedef struct plung_conn_shared {
  const plung_auth_t *auth;             /**< token that AUTH frames are checked against */
  plung_rate_table_t *limits;           /**< failed-attempt counters of the listener */
  uint16_t proto_min;                   /**< lowest advertised version; its major must be 1 */
  uint16_t proto_max;                   /**< highest advertised version; its major must be 1 */
  plung_ready_handler_fn ready_handler; /**< NULL = every statement fails with INTERNAL */
  plung_conn_closed_fn closed_handler;  /**< may be NULL */
  void *ready_user;                     /**< passed to both handlers unchanged */
  plung_event_fn event;                 /**< told about authentication; may be NULL */
  void *event_user;                     /**< passed to event unchanged */
} plung_conn_shared_t;

/** Returns NULL on allocation failure or an invalid shared block (fail
 * closed). Caller frees with plung_conn_destroy(). */
plung_conn_t *plung_conn_create(const plung_conn_shared_t *shared, uint32_t conn_id);
/** Say which user is at the other end, before any input is handled. Without it,
 * the connection shares its failure counter with all others that have none. */
void plung_conn_set_peer(plung_conn_t *conn, const plung_peer_t *peer);
/** Zeroize and free all connection buffers. Accepts NULL. */
void plung_conn_destroy(plung_conn_t *conn);

/* ---- driven by the reactor ---- */

/** Buffer received bytes (at most PLUNG_READER_CHUNK, and only while
 * plung_conn_wants_input()). Returns 0, or -1 if the connection must be
 * dropped. */
int plung_conn_feed(plung_conn_t *conn, const uint8_t *data, size_t len);
/** Handle every complete buffered frame that has room for its reply. Returns
 * the number of frames after which the connection was still open. */
size_t plung_conn_process(plung_conn_t *conn, uint64_t now_ms);
/** Back-pressure: 0 while the output buffer is too full to take more input or
 * a statement is being worked on, and always 0 once CLOSING. */
int plung_conn_wants_input(const plung_conn_t *conn);
/** Oldest contiguous output bytes (0 = nothing pending); see plung_ring_peek. */
size_t plung_conn_output(const plung_conn_t *conn, const uint8_t **span);
/** Drop len bytes of output that the peer has accepted. */
void plung_conn_output_sent(plung_conn_t *conn, size_t len);

/* ---- usable from a ready handler ---- */

/** Queue one frame. Returns 0, or -1 if it does not fit or the connection is
 * CLOSING; the handler must then return non-zero. Never blocks. */
int plung_conn_send_frame(plung_conn_t *conn, uint8_t type, const uint8_t *payload,
                          size_t payload_len);

/** Lets the compiler check printf-style arguments where it can. */
#if defined(__GNUC__) || defined(__clang__)
#define PLUNG_PRINTF_LIKE(fmt_index, first_arg)                                                    \
  __attribute__((format(printf, fmt_index, first_arg)))
#else
#define PLUNG_PRINTF_LIKE(fmt_index, first_arg)
#endif

/**
 * Queue an error frame with the code's default flags (wire-spec §9.1). A
 * FATAL_CONN code also moves the connection to CLOSING. msg_fmt is a literal
 * limited to integer conversions, see plung_error_format(); anything else is
 * replaced by the code's static name, so input bytes cannot reach a message.
 * Use PLUNG_ERR_STMT_NONE when not statement-scoped. Returns 0 or -1.
 */
int plung_error_send(plung_conn_t *conn, plung_err_code_t code, uint32_t stmt_id,
                     const char *msg_fmt, ...) PLUNG_PRINTF_LIKE(4, 5);

/** Whether a frame of any size could be queued now; 0 once CLOSING. */
int plung_conn_has_room(const plung_conn_t *conn);
/** While busy, the connection handles no further frames, so that answers stay
 * in the order of the requests. */
void plung_conn_set_busy(plung_conn_t *conn, int busy);
/** Whether plung_conn_set_busy() is in effect. */
int plung_conn_is_busy(const plung_conn_t *conn);
/** Close the connection once its queued output is sent. */
void plung_conn_close(plung_conn_t *conn);
/** Attach data of the ready handler to the connection; NULL detaches it. */
void plung_conn_set_context(plung_conn_t *conn, void *context);
/** What plung_conn_set_context() stored, initially NULL. */
void *plung_conn_context(const plung_conn_t *conn);

/** Identifier given to plung_conn_create(). */
uint32_t plung_conn_id(const plung_conn_t *conn);
/** Current protocol state. */
plung_conn_state_t plung_conn_state(const plung_conn_t *conn);
/** Negotiated protocol version; 0 before HELLO succeeded. */
uint16_t plung_conn_version(const plung_conn_t *conn);

#ifdef __cplusplus
}
#endif

#endif /* PLUNG_CONN_H */
