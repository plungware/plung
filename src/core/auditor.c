/* The queue in front of the audit log, see include/plung/plung_auditor.h. */
#include <plung/plung_alloc.h>
#include <plung/plung_audit.h>
#include <plung/plung_auditor.h>
#include <plung/plung_db.h>
#include <plung/plung_err.h>
#include <plung/plung_event.h>
#include <plung/plung_status.h>
#include <plung/plung_thread.h>

#include <sqlite3.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>

struct plung_auditor {
  /* Guarded by the mutex, which is never held while the database works. */
  plung_mutex_t mutex;
  plung_audit_record_t *ring; /* PLUNG_AUDIT_QUEUE_CAP records */
  size_t first;
  size_t count;
  size_t batch_count; /* the records themselves belong to the drain */
  uint64_t dropped;   /* since the last AUDIT_OVERFLOW */
  int64_t dropped_ts; /* when the last of them happened */
  void (*wake)(void *user);
  void *wake_user;
  /* For the thread that drains. */
  plung_audit_record_t *batch; /* PLUNG_AUDIT_BATCH records being written */
  plung_audit_writer_t writer;
  sqlite3 *db;
  int failing;
  void (*log)(void *user, const char *text);
  void *log_user;
};

static void warn(const plung_auditor_t *auditor, const char *text) {
  if (auditor->log != NULL) {
    auditor->log(auditor->log_user, text);
  }
}

/* ------------------------------------------------------------------ */
/* Queue                                                               */
/* ------------------------------------------------------------------ */

void plung_auditor_report(void *user, const plung_event_t *event) {
  plung_auditor_t *auditor = (plung_auditor_t *)user;
  const int64_t now = plung_audit_now();
  plung_audit_record_t *slot;
  void (*wake)(void *user);
  void *wake_user;
  int first_drop = 0;
  int was_empty;

  plung_mutex_lock(&auditor->mutex);
  was_empty = auditor->count == 0U;
  if (auditor->count == PLUNG_AUDIT_QUEUE_CAP) {
    first_drop = auditor->dropped == 0U;
    auditor->dropped++;
    auditor->dropped_ts = auditor->ring[auditor->first].ts;
    auditor->first = (auditor->first + 1U) % PLUNG_AUDIT_QUEUE_CAP;
    auditor->count--;
  }
  slot = &auditor->ring[(auditor->first + auditor->count) % PLUNG_AUDIT_QUEUE_CAP];
  slot->ts = now;
  slot->event = *event;
  auditor->count++;
  wake = auditor->wake;
  wake_user = auditor->wake_user;
  plung_mutex_unlock(&auditor->mutex);
  if (first_drop) {
    warn(auditor, "the audit queue is full; its oldest events are lost");
  }
  if (was_empty && wake != NULL) {
    wake(wake_user);
  }
}

void plung_auditor_set_wake(plung_auditor_t *auditor, void (*wake)(void *user), void *user) {
  plung_mutex_lock(&auditor->mutex);
  auditor->wake = wake;
  auditor->wake_user = user;
  plung_mutex_unlock(&auditor->mutex);
}

int plung_auditor_pending(plung_auditor_t *auditor) {
  int pending;

  plung_mutex_lock(&auditor->mutex);
  pending = auditor->count > 0U || auditor->batch_count > 0U;
  plung_mutex_unlock(&auditor->mutex);
  return pending;
}

/* Take the oldest events out of the queue, unless some are still waiting to be
 * written. Lost events come before the ones that are left. */
static size_t fill_batch(plung_auditor_t *auditor) {
  size_t count;

  plung_mutex_lock(&auditor->mutex);
  count = auditor->batch_count;
  if (count == 0U && auditor->dropped > 0U) {
    plung_audit_record_t *overflow = &auditor->batch[count];

    memset(overflow, 0, sizeof(*overflow));
    overflow->ts = auditor->dropped_ts;
    overflow->event.kind = PLUNG_EVENT_AUDIT_OVERFLOW;
    overflow->event.stmt_id = PLUNG_ERR_STMT_NONE;
    overflow->event.count = auditor->dropped;
    auditor->dropped = 0U;
    count++;
  }
  if (auditor->batch_count == 0U) {
    while (count < PLUNG_AUDIT_BATCH && auditor->count > 0U) {
      auditor->batch[count] = auditor->ring[auditor->first];
      auditor->first = (auditor->first + 1U) % PLUNG_AUDIT_QUEUE_CAP;
      auditor->count--;
      count++;
    }
    auditor->batch_count = count;
  }
  plung_mutex_unlock(&auditor->mutex);
  return count;
}

/* ------------------------------------------------------------------ */
/* Database                                                            */
/* ------------------------------------------------------------------ */

static int write_batch(plung_auditor_t *auditor, size_t count) {
  int rc = plung_db_run(auditor->db, "BEGIN IMMEDIATE");

  if (rc != PLUNG_OK) {
    return rc;
  }
  rc = plung_audit_append(&auditor->writer, auditor->db, auditor->batch, count);
  if (rc == PLUNG_OK) {
    rc = plung_db_run(auditor->db, "COMMIT");
  }
  if (rc != PLUNG_OK && !sqlite3_get_autocommit(auditor->db)) {
    (void)plung_db_run(auditor->db, "ROLLBACK");
  }
  return rc;
}

int plung_auditor_drain(plung_auditor_t *auditor) {
  const size_t count = fill_batch(auditor);
  int rc;

  if (count == 0U) {
    return PLUNG_OK;
  }
  rc = write_batch(auditor, count);
  if (rc != PLUNG_OK) {
    if (!auditor->failing) {
      auditor->failing = 1;
      warn(auditor, "the audit log cannot be written; events are kept in memory");
    }
    return rc;
  }
  if (auditor->failing) {
    auditor->failing = 0;
    warn(auditor, "the audit log is being written again");
  }
  plung_mutex_lock(&auditor->mutex);
  auditor->batch_count = 0U;
  plung_mutex_unlock(&auditor->mutex);
  return PLUNG_OK;
}

/* ------------------------------------------------------------------ */
/* Lifecycle                                                           */
/* ------------------------------------------------------------------ */

static int open_log(plung_auditor_t *auditor, const char *path) {
  int off = -1;
  int rc = plung_db_open(path, PLUNG_DB_WRITER, &auditor->db);

  if (rc == PLUNG_OK) {
    /* No trigger may see the log, whoever has put it there. */
    rc = plung_db_status(sqlite3_db_config(auditor->db, SQLITE_DBCONFIG_ENABLE_TRIGGER, 0, &off));
  }
  if (rc == PLUNG_OK) {
    rc = plung_audit_check_end(auditor->db);
  }
  if (rc == PLUNG_ERR_STATE) {
    warn(auditor, "the audit log does not end with its last known entry: run plungctl audit "
                  "--verify");
    rc = PLUNG_OK;
  }
  if (rc == PLUNG_OK) {
    /* The writer of the engine must not wait here. */
    rc = plung_db_status(sqlite3_busy_timeout(auditor->db, 0));
  }
  return rc;
}

static void discard(plung_auditor_t *auditor) {
  plung_db_close(auditor->db);
  plung_mutex_destroy(&auditor->mutex);
  plung_free(auditor->ring);
  plung_free(auditor->batch);
  plung_free(auditor);
}

int plung_auditor_create(const plung_auditor_opts_t *opts, plung_auditor_t **out) {
  plung_auditor_t *auditor = (plung_auditor_t *)plung_calloc(1U, sizeof(*auditor));
  int rc;

  *out = NULL;
  if (auditor == NULL) {
    return PLUNG_ERR_NOMEM;
  }
  if (plung_mutex_init(&auditor->mutex) != PLUNG_OK) {
    plung_free(auditor);
    return PLUNG_ERR_NOMEM;
  }
  auditor->log = opts->log;
  auditor->log_user = opts->log_user;
  plung_audit_writer_init(&auditor->writer, &opts->limits);
  auditor->ring =
      (plung_audit_record_t *)plung_calloc(PLUNG_AUDIT_QUEUE_CAP, sizeof(*auditor->ring));
  auditor->batch = (plung_audit_record_t *)plung_calloc(PLUNG_AUDIT_BATCH, sizeof(*auditor->batch));
  rc = (auditor->ring != NULL && auditor->batch != NULL) ? open_log(auditor, opts->path)
                                                         : PLUNG_ERR_NOMEM;
  if (rc != PLUNG_OK) {
    discard(auditor);
    return rc;
  }
  *out = auditor;
  return PLUNG_OK;
}

void plung_auditor_destroy(plung_auditor_t *auditor) {
  int rc = PLUNG_OK;

  if (auditor == NULL) {
    return;
  }
  (void)sqlite3_busy_timeout(auditor->db, PLUNG_DB_BUSY_MS);
  while (rc == PLUNG_OK && plung_auditor_pending(auditor)) {
    rc = plung_auditor_drain(auditor);
  }
  if (rc != PLUNG_OK) {
    warn(auditor, "the last audit events could not be written and are lost");
  }
  discard(auditor);
}
