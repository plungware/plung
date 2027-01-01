/*
 * The complete daemon in the test's process: engine and reactor over a real
 * database and loopback sockets, and the statement part of a client.
 */
#ifndef PLUNG_TEST_SERVER_H
#define PLUNG_TEST_SERVER_H

#include <plung/plung_auditor.h>
#include <plung/plung_engine.h>
#include <plung/plung_event.h>
#include <plung/plung_io.h>
#include <plung/plung_reactor.h>
#include <plung/plung_serialize.h>
#include <plung/plung_thread.h>

#include "test_support.h"

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>

#define PT_EVENT_KINDS 12U

typedef struct pt_server {
  plung_auditor_t *auditor; /* gets every event, as in the daemon */
  plung_engine_t *engine;
  plung_reactor_t *reactor;
  plung_wakeup_t wakeup;
  pt_thread_t *thread;
  uint16_t port;
  int fatal;          /* the reactor reported a broken listener */
  atomic_uint logged; /* texts for the operator */
  plung_mutex_t mutex;
  unsigned int event_counts[PT_EVENT_KINDS];
  plung_event_t events[PT_EVENT_KINDS]; /* the newest of each kind */
} pt_server_t;

/* Open the database, which exists, and serve it on a thread. `limits` may be
 * NULL and `workers` 0 for the defaults. Returns the status. */
int pt_server_start(pt_server_t *server, const char *path, const plung_engine_limits_t *limits,
                    uint32_t workers);
void pt_server_stop(pt_server_t *server);
/* How often an event was reported; `newest` receives the last one. */
unsigned int pt_server_events(pt_server_t *server, plung_event_kind_t kind, plung_event_t *newest);

/* Connect and log in. */
int pt_server_connect(const pt_server_t *server, pt_client_t *client);

#define PT_FRAMES_MAX 64U

/* Answer to one request. */
typedef struct pt_result {
  int error;          /* 0, a wire error code, or -1 if the connection ended */
  uint8_t flags;      /* of the error */
  uint32_t stmt_id;   /* of the error or PREPARED */
  uint16_t params;    /* of PREPARED */
  uint16_t columns;   /* of PREPARED */
  char names[256];    /* of the columns, with a comma after each, as far as they fit */
  char text[256];     /* of the error, or the first value if it is a string */
  int64_t number;     /* the first value if it is an integer */
  uint64_t row_count; /* of DONE */
  uint32_t frames;    /* ROWS frames */
  size_t rows;        /* rows in all of them */
  uint16_t frame_rows[PT_FRAMES_MAX];
  size_t frame_bytes[PT_FRAMES_MAX]; /* with the header */
} pt_result_t;

/* Wait for the end of the next answer: PREPARED, DONE or ERR. */
void pt_receive(pt_client_t *client, pt_result_t *result);
/* Returns the statement id, or 0 with *result saying why. `map` as for
 * pt_make_prepare(). */
uint32_t pt_prepare(pt_client_t *client, const char *sql, const char *map, pt_result_t *result);
/* Send EXEC without waiting. Returns 0 or -1. */
int pt_send_exec(pt_client_t *client, uint32_t id, const plung_value_t *params, size_t count);
void pt_exec(pt_client_t *client, uint32_t id, const plung_value_t *params, size_t count,
             pt_result_t *result);
/* Prepare, execute and close. Returns result->error. */
int pt_query(pt_client_t *client, const char *sql, const char *map, const plung_value_t *params,
             size_t count, pt_result_t *result);
/* The same without parameters and map. */
int pt_run(pt_client_t *client, const char *sql, pt_result_t *result);

#endif /* PLUNG_TEST_SERVER_H */
