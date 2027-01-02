/*
 * Helpers shared by several tests: secret files with chosen permissions, a
 * small loopback client, threads, handle counting and a scan of the stack.
 *
 * Waiting is bounded by PT_WAIT_LIMIT_MS so a broken test fails instead of
 * hanging. No check depends on how long anything takes.
 */
#ifndef PLUNG_TEST_SUPPORT_H
#define PLUNG_TEST_SUPPORT_H

#include <plung/plung_bytes.h>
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
#ifdef _WIN32
/* The same with a security descriptor in SDDL. Fails if this process may not
 * set it, which goes for most foreign owners. */
int pt_write_secret_sddl(const char *path, const char *sddl, const void *data, size_t len);
#endif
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
/* The same with HELLO [1.0, newest], such as PLUNG_VER(1, 1). */
int pt_client_login_up_to(pt_client_t *client, const uint8_t token[32], uint16_t newest);
void pt_client_close(pt_client_t *client);
/* Close with a TCP reset instead of an orderly shutdown. */
void pt_client_reset(pt_client_t *client);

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
