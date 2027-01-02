/*
 * Helpers shared by several tests: secret files with chosen permissions, a
 * small client, threads, handle counting and a scan of the stack.
 *
 * Waiting is bounded by PT_WAIT_LIMIT_MS so a broken test fails instead of
 * hanging. No check depends on how long anything takes.
 */
#ifndef PLUNG_TEST_SUPPORT_H
#define PLUNG_TEST_SUPPORT_H

#include <plung/plung_address.h>
#include <plung/plung_bytes.h>
#include <plung/plung_io.h>
#include <plung/plung_stream.h>
#include <plung/plung_tls.h>
#include <plung/plung_wire.h>

#include <stddef.h>
#include <stdint.h>

#define PT_WAIT_LIMIT_MS 60000U

/* ---- secret files ---- */

typedef enum pt_access {
  PT_ACCESS_OWNER_ONLY = 0, /* what the loader of secrets requires */
  PT_ACCESS_EVERYONE,       /* what it must refuse */
  PT_ACCESS_EVERYONE_READS, /* good enough for a certificate */
  PT_ACCESS_EVERYONE_WRITES /* never good */
} pt_access_t;

/* Create or replace path. Returns 0 or -1. */
int pt_write_secret(const char *path, pt_access_t access, const void *data, size_t len);
#ifdef _WIN32
/* The same with a security descriptor in SDDL. Fails if this process may not
 * set it, which goes for most foreign owners. */
int pt_write_secret_sddl(const char *path, const char *sddl, const void *data, size_t len);
#endif
void pt_remove_file(const char *path);
/* RFC 4648 base64 of 32 bytes, NUL-terminated. */
void pt_base64_32(const uint8_t bytes[32], char out[45]);

/* ---- transports ---- */

/* The kind of connection to test with comes from the first argument of the program:
 * "tcp", which is the default, "local" or "tls". Call this first. */
void pt_use_transport(int argc, char **argv);
plung_transport_t pt_transport(void);
/* A listener of that kind at a free address. Returns NULL on failure. */
plung_listener_t *pt_listen(const plung_wakeup_t *wakeup);
/* A free address for a Unix domain socket or a named pipe. Returns 0 or -1. */
int pt_local_address(plung_address_t *out);
/* Contexts with certificates that were made for this process; NULL without
 * OpenSSL. */
const plung_tls_context_t *pt_tls_context(plung_tls_role_t role);

/* ---- client ---- */

/* Called while the client waits, to run a reactor on the same thread. */
typedef void (*pt_pump_fn)(void *user);

typedef struct pt_client {
  plung_stream_t *stream;
  plung_wakeup_t wakeup;
  plung_frame_reader_t reader;
  pt_pump_fn pump; /* NULL: the server runs on its own thread */
  void *pump_user;
} pt_client_t;

/* Returns 0 or -1; the client may be closed either way. */
int pt_client_connect(pt_client_t *client, const plung_address_t *address, pt_pump_fn pump,
                      void *pump_user);
/* Send everything. Returns 0 or -1. */
int pt_client_send(pt_client_t *client, const uint8_t *data, size_t len);
/* Send as much as is taken at once. Returns that number. */
size_t pt_client_send_some(pt_client_t *client, const uint8_t *data, size_t len);
int pt_client_send_frame(pt_client_t *client, uint8_t type, const uint8_t *payload, size_t len);
/* Next frame: 1 = *out filled (valid until the next receive), 0 = the server
 * closed the connection, -1 = failure or time limit. */
int pt_client_recv(pt_client_t *client, plung_frame_view_t *out);
/* HELLO [1.0, 1.0] and AUTH. Returns 0 once AUTH_OK arrived. */
int pt_client_login(pt_client_t *client, const uint8_t token[32]);
/* The same with HELLO [1.0, newest], such as PLUNG_VER(1, 1). */
int pt_client_login_up_to(pt_client_t *client, const uint8_t token[32], uint16_t newest);
/* Wait for input, or for the end of the connection. Returns 1, or 0 if the time is
 * over. */
int pt_client_wait(pt_client_t *client, uint32_t limit_ms);
/* Finish sending, and go on receiving. Returns 0, or -1 over a pipe, which cannot. */
int pt_client_finish(pt_client_t *client);
void pt_client_close(pt_client_t *client);
/* Close with a TCP reset instead of an orderly shutdown, where there is such a
 * thing. */
void pt_client_reset(pt_client_t *client);
/* The same for a socket. */
void pt_socket_reset(plung_sock_t sock);

/* ---- process ---- */

/* Open descriptors (POSIX) or handles (Windows) of this process, -1 on
 * failure. */
long pt_open_handles(void);

/* Whether the system keeps the page of this address out of the swap file, and on
 * Linux also out of core dumps. */
int pt_is_kept_in_memory(const void *address);

/* Whether the calling thread's stack holds these bytes, including the part
 * below the current frame, where finished calls leave what they did not wipe.
 * `pattern` must not be on the stack itself. Returns 1, 0, or -1 if the stack
 * could not be read. */
int pt_stack_contains(const void *pattern, size_t len);
/* Whether that scan finds bytes that are there. */
int pt_stack_scan_works(void);
/* Call body(arg) some kilobytes further down the stack, so that the scan that
 * follows does not itself overwrite what the call left behind. */
void pt_call_deep(void (*body)(void *arg), void *arg);

/* The same for `size` bytes (at most 4096) at `address`, which may have been
 * freed since; -1 if they are no longer mapped. */
int pt_memory_contains(uintptr_t address, plung_bytes_t pattern, size_t size);

typedef struct pt_thread pt_thread_t;
/* Returns NULL on failure. */
pt_thread_t *pt_thread_start(void (*body)(void *arg), void *arg);
void pt_thread_join(pt_thread_t *thread);

/* End the program after a failure that leaves nothing to test with. */
void pt_give_up(void);

#endif /* PLUNG_TEST_SUPPORT_H */
