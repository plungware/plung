/*
 * Single-thread poll reactor — accept, frame parse, dispatch, flush on one
 * thread (decisions.md #8, architecture.md §3.1). The reactor never blocks
 * on SQL or crypto; Phase 1 answers frames inline, Phase 3 dispatches to
 * bounded workers through the seams declared here.
 *
 * Connection lifecycle (wire-spec §3):
 *   HELLO → AUTH → PREPARE/EXEC/CLOSE → ROWS* → DONE
 * states: WAIT_HELLO → WAIT_AUTH → READY → CLOSING.
 */
#ifndef PLUNG_REACTOR_H
#define PLUNG_REACTOR_H

#include <plung/plung_auth.h>
#include <plung/plung_io.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct plung_reactor plung_reactor_t;
typedef struct plung_conn plung_conn_t;

/*
 * READY-state frame handler. Phase 1 ships a stub handler (PREPARE →
 * PREPARED, EXEC → DB_ERROR "not implemented"); Phase 3 installs the real
 * dispatcher through this hook, or replaces the default.
 *
 * Return 0 to keep the connection open; non-zero closes it after any
 * already-queued frames are flushed. Must not block and must not do
 * CPU-bound work (reactor rule, architecture.md §3.1).
 */
typedef int (*plung_ready_handler_fn)(void *user, plung_conn_t *conn, uint8_t type,
                                      const uint8_t *payload, size_t payload_len);

typedef struct plung_reactor_opts {
  const uint8_t *token;        /* PLUNG_TOKEN_BYTES; borrowed only during create */
  uint16_t bind_port;          /* 0 = ephemeral loopback port */
  int max_connections;         /* 0 = default 64 (bounded table) */
  int auth_max_failures;       /* 0 = default 5 */
  int auth_backoff_ms;         /* 0 = default 1000 */
  int idle_timeout_ms;         /* 0 = default 30000; negative = disabled */
  plung_ready_handler_fn ready_handler; /* NULL = Phase 1 stub handler */
  void *ready_user;
} plung_reactor_opts_t;

/* Create the reactor: loads nothing, binds loopback, prepares the table.
 * Returns NULL on any failure (fail closed). opts->token must hold at
 * least PLUNG_TOKEN_BYTES bytes. */
plung_reactor_t *plung_reactor_create(const plung_reactor_opts_t *opts);

/* Actual bound loopback port (useful with bind_port == 0). */
uint16_t plung_reactor_port(const plung_reactor_t *reactor);

/*
 * One reactor iteration: poll, accept, read/dispatch frames, flush
 * outputs, run deferred posts, sweep idle connections. timeout_ms bounds
 * the poll (<0 = block until an event). Returns 0, or -1 on a fatal
 * listener error (the reactor must be destroyed).
 */
int plung_reactor_run_once(plung_reactor_t *reactor, int timeout_ms);

/* Run until plung_reactor_request_stop() (from any thread) or a fatal
 * error; returns 0 on a clean stop, -1 on a fatal error. */
int plung_reactor_run(plung_reactor_t *reactor);

/* Ask a running reactor to exit; async-signal-safe (atomic flag). */
void plung_reactor_request_stop(plung_reactor_t *reactor);

/* Close the listener, close every connection (zeroizing per-connection
 * state), free all memory. Safe on NULL and after a stopped run. */
void plung_reactor_destroy(plung_reactor_t *reactor);

/* ------------------------------------------------------------------ */
/* Connection surface — usable from a ready handler / posted callback   */
/* ------------------------------------------------------------------ */

/* Queue one frame for non-blocking flush (bounded per-connection output
 * buffer). Returns 0, or -1 if the frame does not fit — the caller must
 * treat that as fatal for the connection (fail closed, never blocks). */
int plung_conn_send_frame(plung_conn_t *conn, uint8_t type, const uint8_t *payload,
                          size_t payload_len);

/*
 * Queue an operator-safe error frame (wire-spec §9). msg must be a static
 * string built from literals + numeric codes only — NEVER input bytes,
 * SQL, or plaintext (fuzz gate, decisions.md §14). Returns 0 or -1.
 * flags are computed from the code's defaults; stmt_id is passed through
 * (use PLUNG_ERR_STMT_NONE when not statement-scoped).
 */
int plung_conn_send_error(plung_conn_t *conn, uint16_t code, uint32_t stmt_id, const char *msg);

/* Queue DONE (row_count uint64 BE, wire-spec §12). Returns 0 or -1. */
int plung_conn_send_done(plung_conn_t *conn, uint64_t row_count);

/*
 * Queue one ROWS chunk (wire-spec §6). rows/rows_len is the concatenated
 * tagged-value body AFTER the row_count header. Fails closed (-1) if
 * rows_len > 64 KiB or row_count > 64 — the caller chunks (Phase 3).
 */
int plung_conn_send_rows(plung_conn_t *conn, uint16_t row_count, const uint8_t *rows,
                         size_t rows_len);

/* Connection identity / negotiated session state. */
uint32_t plung_conn_id(const plung_conn_t *conn);
uint16_t plung_conn_version(const plung_conn_t *conn); /* negotiated version, 0 pre-AUTH */

/* ------------------------------------------------------------------ */
/* Prepared-statement cache (wire-spec §8) — per connection, LRU, 256  */
/* ------------------------------------------------------------------ */

/* Store stmt under a fresh uint32 handle (LRU eviction of the oldest when
 * full). Returns the handle, or 0 on allocation-free failure. */
uint32_t plung_conn_stmt_put(plung_conn_t *conn, void *stmt);
/* Look up + touch LRU. Returns NULL if unknown/evicted (→ INTERNAL). */
void *plung_conn_stmt_get(plung_conn_t *conn, uint32_t stmt_id);
/* Remove explicitly (CLOSE). Returns the stored pointer or NULL. */
void *plung_conn_stmt_remove(plung_conn_t *conn, uint32_t stmt_id);

/* ------------------------------------------------------------------ */
/* Deferred work seam (Phase 3: worker completions)                    */
/* ------------------------------------------------------------------ */

/*
 * Queue fn(user) to run on the reactor thread during a later iteration.
 * Reactor-thread only in Phase 1 (bounded ring, returns -1 when full).
 * Phase 3's cross-thread completion path must post from the worker into
 * a thread-safe queue and wake the reactor via a self-pipe added to the
 * poll set — do not touch conn state from worker threads directly.
 */
int plung_reactor_post(plung_reactor_t *reactor, void (*fn)(void *user), void *user);

#ifdef __cplusplus
}
#endif

#endif /* PLUNG_REACTOR_H */
