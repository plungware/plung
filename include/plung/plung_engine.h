/**
 * @file
 * Runs client statements on threads of their own
 * (docs/v1/architecture.md §3.2 to §3.4, docs/v1/decisions.md #8).
 *
 * A few workers read, each with its own database connection and with the
 * policy snapshot of the moment. One writer thread owns the only connection
 * that writes; everything that changes data, and every statement inside a
 * client's transaction, runs there one after the other.
 *
 * The reactor hands over a frame with plung_engine_submit() and marks the
 * connection busy, so there is at most one statement per connection in the
 * queues, which bounds them. Finished frames wait in a small outbox that
 * plung_engine_pull() empties; when it is full, only the thread that works for
 * this client waits. No thread but the reactor's touches a connection.
 *
 * Limits that keep one client from blocking the others:
 *   - a statement may compute for a limited time;
 *   - a client's transaction ends after a time without statements, and after a
 *     total time; its statements fail then until the client sends ROLLBACK;
 *   - a client that does not take its result loses it when others need the
 *     thread;
 *   - a statement that waited too long for its turn fails with a retryable
 *     DB_ERROR.
 *
 * As long as the engine exists, its connections keep other programs from
 * opening the database with PLUNG_DB_EXCLUSIVE, so plungctl cannot change the
 * policy or the keyring behind it.
 */
#ifndef PLUNG_ENGINE_H
#define PLUNG_ENGINE_H

#include <plung/plung_auditor.h>
#include <plung/plung_change.h>
#include <plung/plung_conn.h>
#include <plung/plung_crypto.h>
#include <plung/plung_event.h>
#include <plung/plung_policy.h>
#include <plung/plung_wire.h>

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** The threads with their queues. Opaque; see plung_engine_create(). */
typedef struct plung_engine plung_engine_t;

/** Fewest worker threads that read, when none is configured. */
#define PLUNG_ENGINE_MIN_WORKERS 4u
/** Most worker threads that read. */
#define PLUNG_ENGINE_MAX_WORKERS 8u

/** Most memory SQLite may use for all connections together, in bytes. Sorting
 * and grouping happen in memory, so that no values reach temporary files. A
 * statement that needs more fails with DB_ERROR. */
#define PLUNG_ENGINE_DB_MEMORY (INT64_C(1024) * 1024 * 1024)

/** Time limits in milliseconds; 0 stands for the default. */
typedef struct plung_engine_limits {
  uint32_t statement_ms;   /**< computing time of one statement; 30 s */
  uint32_t txn_idle_ms;    /**< between two statements of a transaction; 5 s */
  uint32_t txn_total_ms;   /**< from BEGIN to COMMIT; 30 s */
  uint32_t queue_ms;       /**< waiting for a thread; 30 s */
  uint32_t slow_client_ms; /**< waiting for a client to take rows while others wait; 30 s */
} plung_engine_limits_t;

/** Points at which a test may want to do something. */
typedef enum plung_engine_point {
  PLUNG_POINT_EXPIRED = 0, /**< the writer is about to roll back a client's old transaction */
  PLUNG_POINT_SEALED,      /**< re-encryption: a batch is encrypted and waits for the writer */
  PLUNG_POINT_UNCOMMITTED, /**< re-encryption: it is written, and the transaction is open */
  PLUNG_POINT_COMMITTED    /**< re-encryption: it is committed */
} plung_engine_point_t;

/** Settings for plung_engine_create(). */
typedef struct plung_engine_opts {
  const char *path;                   /**< database, opened before by plung_store_open() */
  const plung_crypto_key_t *auth_key; /**< policy-auth key; copied */
  plung_policy_t *policy;             /**< the loaded policy; the engine takes it on success */
  uint32_t workers;                   /**< 0 = one per processor, within the bounds above */
  plung_engine_limits_t limits;       /**< time limits */
  void (*wake)(void *user);           /**< called from any thread when there is output to pull */
  void *wake_user;                    /**< passed to wake unchanged */
  /** Receives literal texts for the operator, from any thread. */
  void (*log)(void *user, const char *text);
  void *log_user;       /**< passed to log unchanged */
  plung_event_fn event; /**< told about the policy and refused statements; may be NULL */
  void *event_user;     /**< passed to event unchanged */
  /** The audit log, or NULL. The writer thread empties its queue between the
   * statements of clients. It has to outlive the engine. */
  plung_auditor_t *auditor;
  /** For tests: called at each of these points by the thread that works. */
  void (*test_point)(void *user, plung_engine_point_t point);
  void *test_user; /**< passed to test_point unchanged */
} plung_engine_opts_t;

/** Open the connections and start the threads. If the policy has a
 * deterministic column, that mode is enabled and logged. Reports
 * PLUNG_EVENT_POLICY_LOADED on success. Returns PLUNG_ERR_STATE if the stored
 * policy is no longer the one in `opts`. */
int plung_engine_create(const plung_engine_opts_t *opts, plung_engine_t **out);
/** Stop: running statements are interrupted, open transactions rolled back.
 * Every connection must be gone. Accepts NULL. */
void plung_engine_destroy(plung_engine_t *engine);

/** Ready handler for the reactor; `user` is the engine. */
int plung_engine_submit(void *user, plung_conn_t *conn, const plung_frame_view_t *frame);
/** Pull handler for the reactor; `user` is the engine. */
int plung_engine_pull(void *user, plung_conn_t *conn);
/** Closed handler for the reactor; `user` is the engine. */
void plung_engine_closed(void *user, plung_conn_t *conn);

/**
 * Change the policy together with the data it governs, in one transaction on
 * the writer thread, then publish it: see plung_policy_change_apply(). Waits
 * for the result, so neither the reactor nor a thread of the engine may call
 * it. Returns PLUNG_ERR_BUSY if the writer was not free in time, and otherwise
 * what plung_policy_change_apply() or the commit returned.
 */
int plung_engine_change_policy(plung_engine_t *engine, const plung_policy_change_t *change);

#ifdef __cplusplus
}
#endif

#endif /* PLUNG_ENGINE_H */
