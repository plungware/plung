/* See test_support.h. */
#include "test_support.h"
#ifdef PLUNG_TEST_WITH_OPENSSL
#include "test_certs.h"
#endif
#include "test_native.h"

#include <plung/plung_address.h>
#include <plung/plung_alloc.h>
#include <plung/plung_bytes.h>
#include <plung/plung_io.h>
#include <plung/plung_stream.h>
#include <plung/plung_tls.h>
#include <plung/plung_wire.h>

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>

#include <process.h>
#include <psapi.h>
#include <sddl.h>
#else
#include <fcntl.h>
#include <pthread.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#endif

/* ------------------------------------------------------------------ */
/* Secret files                                                        */
/* ------------------------------------------------------------------ */

void pt_base64_32(const uint8_t bytes[32], char out[45]) {
  static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  size_t i;
  size_t o = 0U;

  for (i = 0U; i < 30U; i += 3U) {
    uint32_t group =
        ((uint32_t)bytes[i] << 16) | ((uint32_t)bytes[i + 1U] << 8) | (uint32_t)bytes[i + 2U];
    out[o++] = alphabet[(group >> 18) & 63U];
    out[o++] = alphabet[(group >> 12) & 63U];
    out[o++] = alphabet[(group >> 6) & 63U];
    out[o++] = alphabet[group & 63U];
  }
  out[o++] = alphabet[bytes[30] >> 2];
  out[o++] = alphabet[((bytes[30] & 3U) << 4) | (bytes[31] >> 4)];
  out[o++] = alphabet[(bytes[31] & 15U) << 2];
  out[o++] = '=';
  out[o] = '\0';
}

void pt_remove_file(const char *path) { (void)remove(path); }

#ifdef _WIN32

int pt_write_secret(const char *path, pt_access_t access, const void *data, size_t len) {
  /* Protected DACLs, so nothing is inherited from the test directory. */
  static const char *const sddl[] = {
      [PT_ACCESS_OWNER_ONLY] = "D:P(A;;FA;;;OW)",
      [PT_ACCESS_EVERYONE] = "D:P(A;;FA;;;WD)",
      [PT_ACCESS_EVERYONE_READS] = "D:P(A;;FA;;;OW)(A;;FR;;;WD)",
      [PT_ACCESS_EVERYONE_WRITES] = "D:P(A;;FA;;;OW)(A;;FRFW;;;WD)",
  };

  return pt_write_secret_sddl(path, sddl[access], data, len);
}

int pt_write_secret_sddl(const char *path, const char *sddl, const void *data, size_t len) {
  SECURITY_ATTRIBUTES attributes = {sizeof(attributes), NULL, FALSE};
  HANDLE file;
  DWORD written = 0U;
  BOOL ok;

  pt_remove_file(path);
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorA(
          sddl, SDDL_REVISION_1, &attributes.lpSecurityDescriptor, NULL)) {
    return -1;
  }
  file =
      CreateFileA(path, GENERIC_WRITE, 0, &attributes, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
  LocalFree(attributes.lpSecurityDescriptor);
  if (file == INVALID_HANDLE_VALUE) {
    return -1;
  }
  ok = len == 0U || (WriteFile(file, data, (DWORD)len, &written, NULL) && written == (DWORD)len);
  CloseHandle(file);
  return ok ? 0 : -1;
}

/* Reads this process's memory without touching it, so an unmapped page is an
 * error and not a crash. */
static int read_self(uintptr_t address, uint8_t *out, size_t len) {
  SIZE_T got = 0U;

  return ReadProcessMemory(GetCurrentProcess(), (LPCVOID)address, out, len, &got) && got == len;
}

long pt_open_handles(void) {
  DWORD count = 0U;
  return GetProcessHandleCount(GetCurrentProcess(), &count) ? (long)count : -1L;
}

int pt_is_kept_in_memory(const void *address) {
  PSAPI_WORKING_SET_EX_INFORMATION page;

  memset(&page, 0, sizeof(page));
  page.VirtualAddress = (PVOID)address;
  return QueryWorkingSetEx(GetCurrentProcess(), &page, (DWORD)sizeof(page)) &&
         page.VirtualAttributes.Valid && page.VirtualAttributes.Locked;
}

struct pt_thread {
  HANDLE handle;
  void (*body)(void *arg);
  void *arg;
};

static unsigned int __stdcall thread_main(void *arg) {
  pt_thread_t *thread = (pt_thread_t *)arg;
  thread->body(thread->arg);
  return 0U;
}

static int native_thread_start(pt_thread_t *thread) {
  thread->handle = (HANDLE)_beginthreadex(NULL, 0U, thread_main, thread, 0U, NULL);
  return (thread->handle != NULL) ? 0 : -1;
}

static void native_thread_join(pt_thread_t *thread) {
  (void)WaitForSingleObject(thread->handle, INFINITE);
  (void)CloseHandle(thread->handle);
}

#else /* POSIX */

int pt_write_secret(const char *path, pt_access_t access, const void *data, size_t len) {
  static const mode_t modes[] = {
      [PT_ACCESS_OWNER_ONLY] = 0600,
      [PT_ACCESS_EVERYONE] = 0644,
      [PT_ACCESS_EVERYONE_READS] = 0644,
      [PT_ACCESS_EVERYONE_WRITES] = 0666,
  };
  const mode_t mode = modes[access];
  int fd;
  int ok;

  pt_remove_file(path);
  fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
  if (fd < 0) {
    return -1;
  }
  /* fchmod, because the umask applies to the mode given to open(). */
  ok = (len == 0U || write(fd, data, len) == (ssize_t)len) && fchmod(fd, mode) == 0;
  if (close(fd) != 0) {
    ok = 0;
  }
  return ok ? 0 : -1;
}

/* Reads this process's memory without touching it, so an unmapped page is an
 * error and not a crash, and no sanitizer objects to a dead stack frame. */
static int read_self(uintptr_t address, uint8_t *out, size_t len) {
  int fd = open("/proc/self/mem", O_RDONLY | O_CLOEXEC);
  ssize_t got;

  if (fd < 0) {
    return 0;
  }
  got = pread(fd, out, len, (off_t)address);
  (void)close(fd);
  return got == (ssize_t)len;
}

long pt_open_handles(void) {
  long count = 0;
  int fd;

  for (fd = 0; fd < 1024; fd++) {
    if (fcntl(fd, F_GETFD) != -1) {
      count++;
    }
  }
  return count;
}

/* Each mapping in smaps starts with "from-to" in hex and ends with its flags:
 * "lo" for locked, "dd" for not in a core dump. */
int pt_is_kept_in_memory(const void *address) {
  const uintptr_t wanted = (uintptr_t)address;
  FILE *file = fopen("/proc/self/smaps", "r");
  char line[512];
  int here = 0;
  int found = 0;

  while (file != NULL && !found && fgets(line, (int)sizeof(line), file) != NULL) {
    char *end = NULL;
    const uintptr_t from = (uintptr_t)strtoull(line, &end, 16);

    if (end != line && *end == '-') {
      here = wanted >= from && wanted < (uintptr_t)strtoull(end + 1, NULL, 16);
    } else if (here && strncmp(line, "VmFlags:", 8U) == 0) {
      found = strstr(line, " lo") != NULL && strstr(line, " dd") != NULL;
      here = 0;
    }
  }
  if (file != NULL) {
    (void)fclose(file);
  }
  return found;
}

struct pt_thread {
  native_thread_t handle;
  void (*body)(void *arg);
  void *arg;
};

static void *thread_main(void *arg) {
  pt_thread_t *thread = (pt_thread_t *)arg;
  thread->body(thread->arg);
  return NULL;
}

static int native_thread_start(pt_thread_t *thread) {
  return (pthread_create(&thread->handle, NULL, thread_main, thread) == 0) ? 0 : -1;
}

static void native_thread_join(pt_thread_t *thread) { (void)pthread_join(thread->handle, NULL); }

#endif /* _WIN32 */

#define SCAN_PAGE 4096U
#define SCAN_PAGES 65U

/* With ASan the locals of instrumented functions may live on the heap; these
 * two are about the real stack. */
#ifdef _WIN32
#define ON_REAL_STACK
#else
#define ON_REAL_STACK __attribute__((noinline, no_sanitize_address))
#endif

ON_REAL_STACK void pt_call_deep(void (*body)(void *arg), void *arg) {
  uint8_t room[2U * SCAN_PAGE];
  uint8_t *volatile used = room; /* keeps the array in the frame */

  used[0] = 0U;
  body(arg);
  used[sizeof(room) - 1U] = 0U;
}

static int contains(plung_bytes_t data, plung_bytes_t pattern) {
  size_t i;

  for (i = 0U; i + pattern.len <= data.len; i++) {
    if (memcmp(data.ptr + i, pattern.ptr, pattern.len) == 0) {
      return 1;
    }
  }
  return 0;
}

int pt_memory_contains(uintptr_t address, plung_bytes_t pattern, size_t size) {
  static uint8_t copy[SCAN_PAGE];

  if (size > sizeof(copy) || !read_self(address, copy, size)) {
    return -1;
  }
  return contains(plung_bytes(copy, size), pattern);
}

ON_REAL_STACK int pt_stack_contains(const void *pattern, size_t len) {
  static uint8_t copy[(size_t)SCAN_PAGES * SCAN_PAGE];
  uint8_t here = 0U;
  uintptr_t top = ((uintptr_t)&here / SCAN_PAGE + 1U) * SCAN_PAGE;
  size_t start = sizeof(copy); /* filled from the end, downwards */

  if (read_self(top, copy, SCAN_PAGE)) {
    top += SCAN_PAGE; /* the callers' frames, unless the stack ends here */
  }
  while (start > 0U &&
         read_self(top - (sizeof(copy) - start) - SCAN_PAGE, copy + start - SCAN_PAGE, SCAN_PAGE)) {
    start -= SCAN_PAGE;
  }
  if (start == sizeof(copy)) {
    return -1;
  }
  return contains(plung_bytes(copy + start, sizeof(copy) - start), plung_bytes(pattern, len));
}

ON_REAL_STACK int pt_stack_scan_works(void) {
  static const uint8_t pattern[16] = {0x9A, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 0xA9};
  uint8_t planted[sizeof(pattern)];
  uint8_t *volatile target = planted; /* keeps it one array in memory */
  int before = pt_stack_contains(pattern, sizeof(pattern));

  memcpy(target, pattern, sizeof(pattern));
  return before == 0 && pt_stack_contains(pattern, sizeof(pattern)) == 1 && target[0] == 0x9AU;
}

pt_thread_t *pt_thread_start(void (*body)(void *arg), void *arg) {
  pt_thread_t *thread = (pt_thread_t *)plung_malloc(sizeof(*thread));

  if (thread == NULL) {
    return NULL;
  }
  thread->body = body;
  thread->arg = arg;
  if (native_thread_start(thread) != 0) {
    plung_free(thread);
    return NULL;
  }
  return thread;
}

void pt_thread_join(pt_thread_t *thread) {
  if (thread != NULL) {
    native_thread_join(thread);
    plung_free(thread);
  }
}

/* ------------------------------------------------------------------ */
/* Transports                                                          */
/* ------------------------------------------------------------------ */

static const char *chosen_transport;

void pt_use_transport(int argc, char **argv) {
  chosen_transport = (argc > 1) ? argv[1] : NULL;
  if (pt_transport() == PLUNG_TRANSPORT_TLS) {
    /* Now, before there are threads and before a test counts its memory. */
    (void)pt_tls_context(PLUNG_TLS_CLIENT);
  }
}

plung_transport_t pt_transport(void) {
  const char *name = chosen_transport;

  if (name == NULL || strcmp(name, "tcp") == 0) {
    return PLUNG_TRANSPORT_TCP;
  }
  if (strcmp(name, "tls") == 0) {
    return PLUNG_TRANSPORT_TLS;
  }
  if (strcmp(name, "local") != 0) {
    (void)fputs("PLUNG_TEST_TRANSPORT must be tcp, local or tls\n", stderr);
    pt_give_up();
  }
#ifdef _WIN32
  return PLUNG_TRANSPORT_PIPE;
#else
  return PLUNG_TRANSPORT_UNIX;
#endif
}

#ifdef _WIN32

int pt_local_address(plung_address_t *out) {
  static unsigned int number;

  memset(out, 0, sizeof(*out));
  out->transport = PLUNG_TRANSPORT_PIPE;
  number++;
  return (snprintf(out->name, sizeof(out->name), "plung-test-%lu-%u", GetCurrentProcessId(),
                   number) > 0)
             ? 0
             : -1;
}

#else

static char socket_directory[32];

/* The sockets are gone by now, their lock files are not. */
static void remove_directory(void) {
  char path[sizeof(socket_directory) + 16];
  unsigned int i;

  for (i = 1U; i <= 1000U; i++) {
    (void)snprintf(path, sizeof(path), "%s/%u.lock", socket_directory, i);
    if (remove(path) != 0) {
      break;
    }
  }
  (void)rmdir(socket_directory);
}

/* Not in the directory of the test: others may be able to write there, and its path
 * may be too long. */
int pt_local_address(plung_address_t *out) {
  static unsigned int number;

  memset(out, 0, sizeof(*out));
  out->transport = PLUNG_TRANSPORT_UNIX;
  if (socket_directory[0] == '\0') {
    (void)snprintf(socket_directory, sizeof(socket_directory), "/tmp/plung-test-XXXXXX");
    if (mkdtemp(socket_directory) == NULL || atexit(remove_directory) != 0) {
      return -1;
    }
  }
  number++;
  return (snprintf(out->name, sizeof(out->name), "%s/%u", socket_directory, number) > 0) ? 0 : -1;
}

#endif /* _WIN32 */

#ifdef PLUNG_TEST_WITH_OPENSSL

static plung_tls_context_t *contexts[2];

static void remove_contexts(void) {
  contexts[PLUNG_TLS_SERVER]->ops->destroy(contexts[PLUNG_TLS_SERVER]);
  contexts[PLUNG_TLS_CLIENT]->ops->destroy(contexts[PLUNG_TLS_CLIENT]);
}

const plung_tls_context_t *pt_tls_context(plung_tls_role_t role) {
  static pt_pki_t pki;

  if (contexts[0] == NULL) {
    const plung_bytes_t authority =
        (pt_make_pki(&pki) == 0)
            ? plung_bytes(pki.authority.certificate, strlen(pki.authority.certificate))
            : plung_bytes(NULL, 0U);
    const plung_tls_files_t server = {
        plung_bytes(pki.server.certificate, strlen(pki.server.certificate)),
        plung_bytes(pki.server.key, strlen(pki.server.key)), authority};
    const plung_tls_files_t client = {
        plung_bytes(pki.client.certificate, strlen(pki.client.certificate)),
        plung_bytes(pki.client.key, strlen(pki.client.key)), authority};

    if (plung_tls_context_create(PLUNG_TLS_SERVER, &server, &contexts[PLUNG_TLS_SERVER]) != 0 ||
        plung_tls_context_create(PLUNG_TLS_CLIENT, &client, &contexts[PLUNG_TLS_CLIENT]) != 0 ||
        atexit(remove_contexts) != 0) {
      (void)fputs("FAIL: cannot make certificates\n", stderr);
      pt_give_up();
    }
  }
  return contexts[role];
}

#else

const plung_tls_context_t *pt_tls_context(plung_tls_role_t role) {
  (void)role;
  return NULL;
}

#endif /* PLUNG_TEST_WITH_OPENSSL */

plung_listener_t *pt_listen(const plung_wakeup_t *wakeup) {
  plung_address_t address;
  plung_listen_opts_t opts;
  plung_listener_t *listener = NULL;
  plung_open_result_t rc;

  memset(&address, 0, sizeof(address));
  address.transport = pt_transport();
  address.family = PLUNG_LOOPBACK_V4;
  if (address.transport != PLUNG_TRANSPORT_TCP && address.transport != PLUNG_TRANSPORT_TLS &&
      pt_local_address(&address) != 0) {
    return NULL;
  }
  memset(&opts, 0, sizeof(opts));
  opts.address = &address;
  opts.wakeup = wakeup;
  if (address.transport == PLUNG_TRANSPORT_TLS) {
    opts.tls = pt_tls_context(PLUNG_TLS_SERVER);
  }
  rc = plung_listener_open(&opts, &listener);
  if (rc != PLUNG_OPEN_OK) {
    (void)fprintf(stderr, "FAIL: cannot listen: %s\n", plung_open_problem(rc));
  }
  return listener;
}

/* ------------------------------------------------------------------ */
/* Client                                                              */
/* ------------------------------------------------------------------ */

/* Give the server a chance to run, then wait briefly for the connection. */
static int client_wait(unsigned int events, pt_client_t *client, uint64_t give_up_ms) {
  if (plung_now_ms() > give_up_ms) {
    (void)fputs("FAIL: gave up waiting for the server\n", stderr);
    return -1;
  }
  if (client->pump != NULL) {
    client->pump(client->pump_user);
  }
  return (plung_stream_wait(client->stream, events, &client->wakeup,
                            (client->pump != NULL) ? 0U : plung_now_ms() + 50U) < 0)
             ? -1
             : 0;
}

int pt_client_connect(pt_client_t *client, const plung_address_t *address, pt_pump_fn pump,
                      void *pump_user) {
  plung_connect_opts_t opts;

  memset(client, 0, sizeof(*client));
  client->pump = pump;
  client->pump_user = pump_user;
  plung_frame_reader_init(&client->reader);
  if (plung_wakeup_open(&client->wakeup) != 0) {
    return -1;
  }
  memset(&opts, 0, sizeof(opts));
  opts.address = address;
  opts.wakeup = &client->wakeup;
  if (address->transport == PLUNG_TRANSPORT_TLS) {
    opts.tls = pt_tls_context(PLUNG_TLS_CLIENT);
  }
  return (plung_stream_connect(&opts, &client->stream) == PLUNG_OPEN_OK) ? 0 : -1;
}

int pt_client_send(pt_client_t *client, const uint8_t *data, size_t len) {
  uint64_t give_up_ms = plung_now_ms() + PT_WAIT_LIMIT_MS;

  while (len > 0U || plung_stream_unsent(client->stream)) {
    size_t sent = 0U;
    int rc = (len > 0U) ? plung_stream_write(client->stream, data, len, &sent)
                        : plung_stream_flush(client->stream);

    if (rc == PLUNG_IO_OK) {
      data += sent;
      len -= sent;
    } else if (rc != PLUNG_IO_WOULDBLOCK || client_wait(PLUNG_POLLOUT, client, give_up_ms) != 0) {
      return -1;
    }
  }
  return 0;
}

size_t pt_client_send_some(pt_client_t *client, const uint8_t *data, size_t len) {
  size_t sent = 0U;

  (void)plung_stream_flush(client->stream);
  return (plung_stream_write(client->stream, data, len, &sent) == PLUNG_IO_OK) ? sent : 0U;
}

int pt_client_wait(pt_client_t *client, uint32_t limit_ms) {
  return plung_stream_wait(client->stream, PLUNG_POLLIN, &client->wakeup,
                           plung_now_ms() + limit_ms) > 0;
}

int pt_client_finish(pt_client_t *client) {
  if (pt_transport() == PLUNG_TRANSPORT_PIPE) {
    return -1;
  }
  plung_stream_finish(client->stream);
  return 0;
}

int pt_client_send_frame(pt_client_t *client, uint8_t type, const uint8_t *payload, size_t len) {
  uint8_t head[PLUNG_FRAME_OVERHEAD];

  plung_frame_put_head(type, head, len);
  if (pt_client_send(client, head, sizeof(head)) != 0) {
    return -1;
  }
  return pt_client_send(client, payload, len);
}

int pt_client_recv(pt_client_t *client, plung_frame_view_t *out) {
  uint8_t chunk[PLUNG_READER_CHUNK];
  uint64_t give_up_ms = plung_now_ms() + PT_WAIT_LIMIT_MS;

  for (;;) {
    plung_frame_err_t err = PLUNG_FRAME_ERR_NONE;
    size_t got = 0U;
    int rc = plung_frame_reader_next(&client->reader, out, &err);

    if (rc != 0) {
      return rc;
    }
    rc = plung_stream_read(client->stream, chunk, sizeof(chunk), &got);
    if (rc == PLUNG_IO_EOF) {
      /* The server must never leave half a frame behind. */
      return (client->reader.off == client->reader.end) ? 0 : -1;
    }
    if (rc == PLUNG_IO_OK) {
      if (plung_frame_reader_feed(&client->reader, chunk, got) != 0) {
        return -1;
      }
    } else if (rc != PLUNG_IO_WOULDBLOCK || client_wait(PLUNG_POLLIN, client, give_up_ms) != 0) {
      return -1;
    }
  }
}

int pt_client_login(pt_client_t *client, const uint8_t token[32]) {
  return pt_client_login_up_to(client, token, PLUNG_VER(1, 0));
}

int pt_client_login_up_to(pt_client_t *client, const uint8_t token[32], uint16_t newest) {
  uint8_t range[4] = {1, 0, 0, 0};
  plung_frame_view_t frame;

  plung_wire_put_u16(range + 2, newest);
  if (pt_client_send_frame(client, (uint8_t)PLUNG_MSG_HELLO, range, sizeof(range)) != 0 ||
      pt_client_recv(client, &frame) != 1 || frame.type != (uint8_t)PLUNG_MSG_HELLO) {
    return -1;
  }
  if (pt_client_send_frame(client, (uint8_t)PLUNG_MSG_AUTH, token, 32U) != 0 ||
      pt_client_recv(client, &frame) != 1 || frame.type != (uint8_t)PLUNG_MSG_AUTH_OK) {
    return -1;
  }
  return 0;
}

void pt_client_close(pt_client_t *client) {
  plung_stream_close(client->stream);
  client->stream = NULL;
  plung_wakeup_close(&client->wakeup);
  plung_frame_reader_free(&client->reader);
}

void pt_socket_reset(plung_sock_t sock) {
  native_reset_on_close(sock);
  plung_socket_close(sock);
}

void pt_client_reset(pt_client_t *client) {
  plung_pollfd_t fd;

  (void)plung_stream_watch(client->stream, 0U, &fd);
  if (fd.fd != PLUNG_INVALID_SOCK) {
    native_reset_on_close(fd.fd);
  }
  pt_client_close(client);
}

void pt_give_up(void) {
  (void)fputs("cannot go on after this failure\n", stderr);
  abort();
}
