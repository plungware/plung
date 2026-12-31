/*
 * Helpers shared by the auth, I/O, reactor and echo tests: secret files with
 * chosen permissions, a small loopback client, threads and handle counting.
 *
 * Waiting is bounded by PT_WAIT_LIMIT_MS so a broken test fails instead of
 * hanging. No check depends on how long anything takes.
 */
#ifndef PLUNG_TEST_SUPPORT_H
#define PLUNG_TEST_SUPPORT_H

#include <plung/plung_io.h>
#include <plung/plung_wire.h>

#include <stddef.h>
#include <stdint.h>

#define PT_WAIT_LIMIT_MS 60000U

/* ---- secret files ---- */

typedef enum pt_access {
  PT_ACCESS_OWNER_ONLY = 0, /* what the loader requires */
  PT_ACCESS_EVERYONE        /* what it must refuse */
} pt_access_t;

/* Create or replace path. Returns 0 or -1. */
int pt_write_secret(const char *path, pt_access_t access, const void *data, size_t len);
void pt_remove_file(const char *path);
/* RFC 4648 base64 of 32 bytes, NUL-terminated. */
void pt_base64_32(const uint8_t bytes[32], char out[45]);

/* ---- loopback client ---- */

/* Called while the client waits, to run a reactor on the same thread. */
typedef void (*pt_pump_fn)(void *user);

typedef struct pt_client {
  plung_sock_t sock;
  plung_frame_reader_t reader;
  pt_pump_fn pump; /* NULL: the server runs on its own thread */
  void *pump_user;
} pt_client_t;

/* Connects over IPv4. Returns 0 or -1; the client may be closed either way. */
int pt_client_connect(pt_client_t *client, uint16_t port, pt_pump_fn pump, void *pump_user);
/* Send everything. Returns 0 or -1. */
int pt_client_send(pt_client_t *client, const uint8_t *data, size_t len);
int pt_client_send_frame(pt_client_t *client, uint8_t type, const uint8_t *payload, size_t len);
/* Next frame: 1 = *out filled (valid until the next receive), 0 = the server
 * closed the connection, -1 = failure or time limit. */
int pt_client_recv(pt_client_t *client, plung_frame_view_t *out);
/* HELLO [1.0, 1.0] and AUTH. Returns 0 once AUTH_OK arrived. */
int pt_client_login(pt_client_t *client, const uint8_t token[32]);
void pt_client_close(pt_client_t *client);
/* Close with a TCP reset instead of an orderly shutdown. */
void pt_client_reset(pt_client_t *client);

/* ---- process ---- */

/* Open descriptors (POSIX) or handles (Windows) of this process, -1 on
 * failure. */
long pt_open_handles(void);

typedef struct pt_thread pt_thread_t;
/* Returns NULL on failure. */
pt_thread_t *pt_thread_start(void (*body)(void *arg), void *arg);
void pt_thread_join(pt_thread_t *thread);

#endif /* PLUNG_TEST_SUPPORT_H */
