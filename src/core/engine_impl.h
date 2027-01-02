/* Shared by the files of the engine: engine.c has the queues, threads and the
 * reactor's side, engine_run.c executes a single request, session.c keeps what
 * belongs to one client. */
#ifndef PLUNG_ENGINE_IMPL_H
#define PLUNG_ENGINE_IMPL_H

#include <plung/plung_auditor.h>
#include <plung/plung_bytes.h>
#include <plung/plung_control.h>
#include <plung/plung_engine.h>
#include <plung/plung_event.h>
#include <plung/plung_registry.h>
#include <plung/plung_statement.h>
#include <plung/plung_thread.h>
#include <plung/plung_wire.h>

#include "reencrypt.h"

#include <sqlite3.h>

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>

/* ROWS frames that wait for the reactor before the producer has to. */
#define OUTBOX_FRAMES 4U
/* The same for their size; only a frame with one large row makes a difference. */
#define OUTBOX_BYTES ((size_t)PLUNG_ROWS_MAX_CHUNK * OUTBOX_FRAMES)
/* Rows a write returns are kept until it is committed, up to this size. */
#define HELD_BYTES_MAX ((size_t)1024U * 1024U)
/* Statement texts, maps and column names kept for the handles of one client. */
#define HANDLE_BYTES_MAX ((size_t)4U * 1024U * 1024U)
/* A ROWS frame stays within the chunk limit with its header, unless a single
 * row is larger. */
#define ROWS_PAYLOAD_MAX ((size_t)PLUNG_ROWS_MAX_CHUNK - PLUNG_FRAME_OVERHEAD)

/* ---- session.c ---- */

typedef struct frame {
  struct frame *next;
  size_t len;
  uint8_t type;
  uint8_t payload[];
} frame_t;

typedef struct frame_list {
  frame_t *head;
  frame_t *tail;
  size_t count;
  size_t bytes;
} frame_list_t;

/* A prepared statement of one client. Compiled statements belong to the
 * threads; this is what they can be compiled from again. */
typedef struct handle {
  uint32_t id; /* 0 = unused */
  plung_stmt_class_t kind;
  uint64_t last_use;
  uint8_t *request; /* PREPARE payload */
  size_t request_len;
  uint8_t *description; /* what PREPARED said, see plung_stmt_describe() */
  size_t description_len;
} handle_t;

typedef enum txn_state {
  TXN_NONE = 0,
  TXN_ACTIVE, /* this session has the writer to itself */
  TXN_LOST    /* rolled back; the client has not acknowledged it yet */
} txn_state_t;

typedef struct session {
  uint32_t conn_id;
  /* Guarded by the engine's mutex. */
  struct session *next; /* in a queue */
  int working;          /* a request is queued or running */
  frame_list_t out;
  int close_after;    /* close the connection after the output */
  uint64_t queued_at; /* when the request came */
  uint64_t txn_began;
  uint64_t txn_idle_since;
  /* Set once by the reactor, read anywhere. */
  atomic_int closed;
  /* Belongs to the thread that works on the request, else to the reactor. */
  txn_state_t txn;
  uint8_t type; /* PREPARE, EXEC or CONTROL */
  uint8_t *payload;
  size_t payload_len;
  uint64_t clock;
  uint32_t last_id;
  uint8_t challenge[PLUNG_CONTROL_CHALLENGE_LEN]; /* for the next CONTROL */
  int has_challenge;
  size_t handle_bytes;
  handle_t handles[PLUNG_STMT_CACHE_CAP];
} session_t;

session_t *session_create(uint32_t conn_id);
void session_destroy(session_t *session);
/* Wipe and free the request. */
void session_drop_request(session_t *session);
/* Turn the PREPARE request into a handle, evicting the least recently used
 * ones as needed. Takes over `description`. Returns its id. */
uint32_t session_add_handle(session_t *session, plung_stmt_class_t kind,
                            const plung_buf_t *description);
/* NULL if the client closed it or it was evicted. */
handle_t *session_find_handle(session_t *session, uint32_t id);
void session_drop_handle(session_t *session, uint32_t id);

/* NULL if memory is exhausted. */
frame_t *frame_create(uint8_t type, plung_bytes_t payload);
void frame_destroy(frame_t *frame);
void frame_append(frame_list_t *list, frame_t *frame);
frame_t *frame_take(frame_list_t *list);
void frame_list_clear(frame_list_t *list);
/* Move everything from one list to the end of another. */
void frame_list_move(frame_list_t *to, frame_list_t *from);

/* ---- engine.c ---- */

/* One thread with its database connection. The last one is the writer. */
typedef struct runner {
  plung_engine_t *engine;
  uint32_t index;
  plung_thread_t thread;
  int started;
  plung_dbconn_t *conn;
  sqlite3_stmt *begin;
  sqlite3_stmt *version;
  sqlite3_stmt *commit;
  /* The request being served. */
  session_t *session; /* NULL for work of the engine itself */
  uint64_t step_began;
  uint64_t step_spent;
  uint64_t waited; /* for the client to take rows */
  int hold;        /* keep rows until the commit */
  frame_list_t held;
  uint8_t *rows; /* ROWS payload being filled, ROWS_PAYLOAD_MAX bytes */
  size_t rows_len;
  uint16_t rows_count;
} runner_t;

typedef struct session_queue {
  session_t *head;
  session_t *tail;
} session_queue_t;

typedef struct change_request {
  const plung_policy_change_t *change;
  struct change_request *next;
  uint64_t queued_at;
  int done;
  int rc;
} change_request_t;

struct plung_engine {
  plung_mutex_t mutex;
  plung_cond_t read_ready;  /* workers: something to read */
  plung_cond_t write_ready; /* writer: something to do */
  plung_cond_t space;       /* producers: an outbox has room, or its client left */
  plung_cond_t changed;     /* a policy change is through */
  session_queue_t reads;
  session_queue_t writes;
  change_request_t *changes;
  session_t *lease; /* the session whose transaction is open */
  atomic_int stopping;
  /* Odd while the stored policy and the published one may differ. */
  atomic_uint policy_epoch;
  plung_registry_t registry;
  plung_crypto_key_t *auth_key; /* from plung_secret_alloc() */
  plung_engine_limits_t limits;
  void (*wake)(void *user);
  void *wake_user;
  void (*log)(void *user, const char *text);
  void *log_user;
  plung_event_fn event;
  void *event_user;
  plung_auditor_t *auditor;
  uint64_t audit_due;      /* writer only: write events even if there is other work */
  uint64_t audit_idle_due; /* writer only: write events if there is not */
  int checkpoint_due;      /* writer only */
  reencrypt_t job;
  char *path; /* of the database, for the connection of the job */
  void (*test_point)(void *user, plung_engine_point_t point);
  void *test_user;
  uint32_t worker_count;
  runner_t runners[PLUNG_ENGINE_MAX_WORKERS + 1U];
};

static inline int is_writer(const runner_t *runner) {
  return runner->index == runner->engine->worker_count;
}

/* Queue a finished ROWS frame for the client, waiting for room if necessary.
 * On failure the frame is freed and `fault` set. */
int engine_emit(runner_t *runner, frame_t *frame, plung_fault_t *fault);
/* For tests: this point is reached. */
void engine_reach(const plung_engine_t *engine, plung_engine_point_t point);

/* ---- engine_run.c ---- */

/* Whether the database still has the policy the engine was given. */
int run_check_policy(const runner_t *writer, uint64_t version);
/* Report an event that belongs to no client. */
void run_report(const plung_engine_t *engine, plung_event_kind_t kind);
/* Prepare the statements the runner itself needs. */
int run_open(runner_t *runner);
void run_close(runner_t *runner);
/* Serve the request of runner->session: `reply` receives the frames that end
 * it, DONE, PREPARED or ERR. Returns 1 if the connection has to be closed
 * after them. */
int run_request(runner_t *runner, frame_list_t *reply);
/* Answer a request without running it. */
int run_refuse(const runner_t *runner, const plung_fault_t *fault, frame_list_t *reply);
/* End the open transaction of a client without its doing. */
void run_abandon(runner_t *runner);
/* Allow deterministic encryption if one of the rules asks for it, and log it. */
void run_enable_det(const plung_engine_t *engine, const plung_policy_entry_t *entries,
                    size_t count);
/* Change the policy and publish it. */
int run_change(runner_t *runner, const plung_policy_change_t *change);
/* Open a transaction together with the policy that belongs to it, and end it. The
 * policy has to be given back in any case. */
int run_begin(runner_t *runner, const plung_policy_t **policy, plung_fault_t *fault);
void run_end(const runner_t *runner, const plung_policy_t *policy);
/* Give back what plung_registry_acquire() returned. */
void run_release(const runner_t *runner);
/* Move the WAL into the database and empty it, so that replaced plaintext does
 * not stay there. Returns 0 if a reader is in the way. */
int run_checkpoint(runner_t *runner);

#endif /* PLUNG_ENGINE_IMPL_H */
