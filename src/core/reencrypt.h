/*
 * The job that gives stored values the current key of their column
 * (docs/v1.1.0/reencrypt.md). There is at most one.
 *
 * It works in batches. A worker reads the next rows, decrypts the values that
 * have another key and encrypts them again; then the writer stores the batch in
 * a transaction of its own, each value only if it is still what the worker has
 * read. So a write of a client always wins, and between two batches the writer
 * serves the clients.
 *
 * The job has one owner at a time: whoever took a step with
 * reencrypt_claim_scan() or reencrypt_claim_write() has all of it, apart from
 * `report`, until it hands the next step over under the engine's mutex.
 */
#ifndef PLUNG_REENCRYPT_H
#define PLUNG_REENCRYPT_H

#include <plung/plung_bytes.h>
#include <plung/plung_control.h>
#include <plung/plung_policy.h>

#include <sqlite3.h>

#include <stddef.h>
#include <stdint.h>

/* Most values of a batch, and the size at which it is full. */
#define REENCRYPT_BATCH_ROWS 256U
#define REENCRYPT_BATCH_BYTES ((size_t)1024U * 1024U)
/* Columns that identify a row: one, or those of the primary key of a table
 * without rowid. */
#define REENCRYPT_KEY_MAX 32U

typedef enum job_step {
  STEP_NONE = 0, /* no job */
  STEP_SCAN,     /* a worker may take it */
  STEP_WRITE,    /* the writer may take it */
  STEP_TAKEN     /* somebody is at it */
} job_step_t;

/* What identifies a row. */
typedef struct row_key {
  sqlite3_value *part[REENCRYPT_KEY_MAX];
} row_key_t;

/* A value to replace. */
typedef struct job_row {
  row_key_t key;
  plung_buf_t before;
  plung_buf_t after;
} job_row_t;

/* What a worker found, for the writer. */
typedef struct job_batch {
  job_row_t rows[REENCRYPT_BATCH_ROWS];
  size_t count;
  size_t bytes;
  uint64_t version;                          /* of the policy it was made with */
  int64_t failed_rows[REENCRYPT_BATCH_ROWS]; /* rowids of values that do not decrypt */
  size_t failed_listed;
  uint64_t failed;
  row_key_t last; /* the last row looked at */
  int has_last;
  int end;        /* the table has no more rows */
  uint8_t reason; /* plung_job_reason_t: the job cannot go on */
  char *update;   /* the statement that stores a row */
} job_batch_t;

/* The rule of a column when the job began. */
typedef struct job_target {
  plung_policy_entry_t rule;
  int begun;
} job_target_t;

typedef struct reencrypt {
  /* Guarded by the engine's mutex. */
  job_step_t step;
  int stop;               /* somebody asked for the end */
  uint64_t ready_since;   /* when the step could be taken */
  uint64_t not_before;    /* for the limits of speed and of the WAL */
  unsigned int overtaken; /* writes of clients that went first */
  struct {                /* what STATUS tells */
    uint8_t state;
    uint8_t reason;
    uint64_t began;
    uint64_t ended;
    plung_control_column_t *columns;
    uint16_t count;
    plung_control_failed_t failed[PLUNG_CONTROL_FAILED_MAX];
    uint16_t failed_count;
  } report;
  /* Belongs to the owner. */
  uint32_t rate;
  job_target_t *targets; /* as many as report.columns */
  uint16_t current;
  int pass; /* over the current column, from 1 */
  int pass_changed;
  uint16_t failed_before; /* listed for the columns before this one */
  unsigned int reported;  /* DECRYPT_FAIL events */
  row_key_t cursor;
  int has_cursor;
  job_batch_t *batch;
  /* Writer only. */
  sqlite3 *db;     /* a second connection that writes, without triggers */
  int wal_waiting; /* frames of the WAL that are not in the database yet */
} reencrypt_t;

struct plung_engine;
struct runner;

/* ---- called with the engine's mutex ---- */

/* Take the step if it is time; `busy` says that clients are waiting. */
int reencrypt_claim_scan(struct plung_engine *engine, int busy);
int reencrypt_claim_write(struct plung_engine *engine, int busy);
/* Milliseconds until the step may be taken, or UINT32_MAX if there is none. */
uint32_t reencrypt_wait_ms(const struct plung_engine *engine, job_step_t step);

/* ---- called without it ---- */

/* Do the step that was taken, and hand over the next one. */
void reencrypt_scan(struct runner *runner);
void reencrypt_write(struct runner *runner);
/* Answer a CONTROL request: `out` receives the payload, to be freed with
 * plung_free(). Returns PLUNG_ERR_FORMAT if the request is malformed. */
int reencrypt_control(struct runner *runner, plung_bytes_t payload, plung_buf_t *out);
/* Free everything, after the threads have ended. */
void reencrypt_destroy(struct plung_engine *engine);

#endif /* PLUNG_REENCRYPT_H */
