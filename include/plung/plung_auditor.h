/**
 * @file
 * Takes security events from all threads of the daemon and writes them to the
 * audit log (plung_audit.h).
 *
 * Reporting an event only puts it into a queue in memory, which gives all of
 * them one order. One thread, the writer of the engine, moves them to the
 * database in batches with plung_auditor_drain(), between the statements of
 * clients. Neither a slow disk nor a locked database can delay a reporter.
 *
 * When events are lost, it shows:
 *   - If the queue is full, the oldest event in it makes room. An
 *     AUDIT_OVERFLOW entry with the number of lost events takes their place in
 *     the log, one for each time the queue ran over.
 *   - If the log cannot be written, the events stay in memory and the operator
 *     gets a warning; writing is tried again. What cannot be written when the
 *     daemon stops is lost, with another warning.
 */
#ifndef PLUNG_AUDITOR_H
#define PLUNG_AUDITOR_H

#include <plung/plung_audit.h>
#include <plung/plung_event.h>

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Capacity of the queue (security.md §7). */
#define PLUNG_AUDIT_QUEUE_CAP 10000u
/** Most events one call of plung_auditor_drain() writes. */
#define PLUNG_AUDIT_BATCH 256u

/** The queue with its database connection. Opaque. */
typedef struct plung_auditor plung_auditor_t;

/** Settings for plung_auditor_create(). */
typedef struct plung_auditor_opts {
  const char *path;            /**< database, opened before by plung_store_open() */
  plung_audit_limits_t limits; /**< limits of the log */
  /** Receives literal texts for the operator, from any thread. */
  void (*log)(void *user, const char *text);
  void *log_user; /**< passed to log unchanged */
} plung_auditor_opts_t;

/**
 * Open the log. The connection stays open until plung_auditor_destroy(), which
 * keeps plungctl from changing the database meanwhile. Returns
 * PLUNG_ERR_TAMPERED if the log has no head hash; a log that does not end with
 * it only gives a warning.
 */
int plung_auditor_create(const plung_auditor_opts_t *opts, plung_auditor_t **out);
/** Write what is left and close the log. No thread may report events any more.
 * Accepts NULL. */
void plung_auditor_destroy(plung_auditor_t *auditor);

/** Queue an event. This is a plung_event_fn; `user` is the auditor. */
void plung_auditor_report(void *user, const plung_event_t *event);

/** Have `wake` called when an event comes into the empty queue, from the thread
 * that reports it; NULL ends that. */
void plung_auditor_set_wake(plung_auditor_t *auditor, void (*wake)(void *user), void *user);

/** Whether plung_auditor_drain() has something to do. */
int plung_auditor_pending(plung_auditor_t *auditor);
/** Write one batch without waiting for locks. Returns PLUNG_OK, or a failure
 * after which the same batch is tried again. One thread at a time. */
int plung_auditor_drain(plung_auditor_t *auditor);

#ifdef __cplusplus
}
#endif

#endif /* PLUNG_AUDITOR_H */
