/*
 * Named pipes of Windows (docs/v1.2.0/transport.md §3.2).
 *
 * WSAPoll() cannot wait for a pipe, so all operations are overlapped. The
 * thread of the reactor starts them, a thread of this file waits for them on a
 * completion port, writes down the result and signals the wake-up of the
 * reactor. Everything else, such as the bytes themselves, is touched by the
 * reactor only. Each end of a pipe has at most one read and one write at a time,
 * each with a buffer of fixed size: while the other side does not read, the
 * write stays pending and nothing more is taken, and while the reactor does not
 * read, no further read is started.
 *
 * An end whose operations the system has not given back yet outlives its
 * closing; whichever of the two threads is the last one frees it.
 */
#ifdef _WIN32

#include <plung/plung_address.h>
#include <plung/plung_alloc.h>
#include <plung/plung_auth.h>
#include <plung/plung_io.h>
#include <plung/plung_mem.h>
#include <plung/plung_status.h>
#include <plung/plung_stream.h>
#include <plung/plung_thread.h>

#include "stream_impl.h"

#include <windows.h>

#include <aclapi.h> /* needs the windows.h types */
#include <sddl.h>

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Size of each buffer, here and in the system. */
#define PIPE_BUFFER (64U * 1024U)
/* Ends that wait for clients. More clients than this at the same moment find the
 * pipe busy and have to try again, which WaitNamedPipe() does for them. */
#define WAITING_ENDS 16U
/* How long a client waits for a free end. */
#define BUSY_LIMIT_MS 5000U
/* Reads that are over at once, in one go. */
#define READS_PER_UPDATE 8
#define PIPE_PREFIX "\\\\.\\pipe\\"
/* What a client needs. Not GENERIC_WRITE: that includes the right to create
 * another end of the pipe and to wait there for clients of the daemon. */
#define CLIENT_ACCESS (FILE_GENERIC_READ | FILE_WRITE_DATA)
/* This user, SYSTEM and Administrators, before the configured ones. */
#define BUILT_IN_ACCOUNTS 3U
#define ACCOUNTS_MAX (BUILT_IN_ACCOUNTS + PLUNG_ALLOWED_MAX)

typedef union sid_buf {
  SID sid; /* for alignment */
  BYTE raw[SECURITY_MAX_SID_SIZE];
} sid_buf_t;

typedef union token_user_buf {
  TOKEN_USER user;
  BYTE raw[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
} token_user_buf_t;

/* One read, write or wait for a client. */
typedef struct pipe_op {
  OVERLAPPED native; /* first member: the completion port returns its address */
  struct pipe_end *end;
  int pending;   /* the system has it; written under the mutex */
  int started;   /* its result was not looked at yet; reactor only */
  DWORD bytes;   /* result */
  DWORD failure; /* result: an error code or 0 */
} pipe_op_t;

/* The completion port with its thread. */
typedef struct pipe_port {
  HANDLE port;
  plung_thread_t thread;
  plung_mutex_t mutex;
  plung_cond_t freed;
  size_t ends; /* not freed yet */
  const plung_wakeup_t *wakeup;
} pipe_port_t;

typedef struct pipe_end {
  plung_stream_t base;
  pipe_port_t *port;
  int owns_port; /* the end of a client */
  HANDLE pipe;
  pipe_op_t in; /* also for the wait for a client */
  pipe_op_t out;
  int closed;   /* nobody uses it any more; written under the mutex */
  int finished; /* nothing more will be written */
  int ended;    /* the other side has closed the pipe, or it failed */
  size_t off;   /* input that was not read yet: in_data[off .. len) */
  size_t len;
  size_t out_len;
  uint8_t *in_data;  /* PIPE_BUFFER bytes */
  uint8_t *out_data; /* PIPE_BUFFER bytes */
} pipe_end_t;

typedef struct pipe_listener {
  plung_listener_t base;
  pipe_port_t port;
  char name[sizeof(PIPE_PREFIX) + PLUNG_ADDRESS_NAME_MAX];
  SECURITY_ATTRIBUTES attributes;
  SECURITY_DESCRIPTOR descriptor;
  PACL access;
  sid_buf_t accounts[ACCOUNTS_MAX];
  size_t account_count;
  pipe_end_t *waiting[WAITING_ENDS];
  size_t next; /* where to look first, so that every client has its turn */
} pipe_listener_t;

/* ------------------------------------------------------------------ */
/* Completion port                                                     */
/* ------------------------------------------------------------------ */

/* With the mutex held and no operation pending. */
static void free_end(pipe_end_t *end) {
  pipe_port_t *port = end->port;

  if (end->in_data != NULL) {
    plung_memzero(end->in_data, PIPE_BUFFER);
    plung_memzero(end->out_data, PIPE_BUFFER);
  }
  plung_free(end->in_data);
  plung_free(end->out_data);
  plung_free(end);
  port->ends--;
  plung_cond_signal(&port->freed);
}

static void wait_for_completions(void *arg) {
  pipe_port_t *port = (pipe_port_t *)arg;

  for (;;) {
    OVERLAPPED *native = NULL;
    ULONG_PTR key = 0U;
    DWORD bytes = 0U;
    const BOOL ok = GetQueuedCompletionStatus(port->port, &bytes, &key, &native, INFINITE);
    const DWORD failure = ok ? 0U : GetLastError();
    pipe_op_t *op = (pipe_op_t *)native;
    pipe_end_t *end;

    if (op == NULL) {
      return; /* see close_port() */
    }
    plung_mutex_lock(&port->mutex);
    end = op->end;
    op->bytes = bytes;
    op->failure = failure;
    op->pending = 0;
    if (!end->closed) {
      plung_wakeup_signal(port->wakeup);
    } else if (!end->in.pending && !end->out.pending) {
      free_end(end);
    }
    plung_mutex_unlock(&port->mutex);
  }
}

static int open_port(pipe_port_t *port, const plung_wakeup_t *wakeup) {
  port->wakeup = wakeup;
  port->port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0U, 1U);
  if (port->port == NULL) {
    return -1;
  }
  (void)plung_mutex_init(&port->mutex); /* these cannot fail on Windows */
  (void)plung_cond_init(&port->freed);
  if (plung_thread_start(&port->thread, wait_for_completions, port) != PLUNG_OK) {
    (void)CloseHandle(port->port);
    port->port = NULL;
    return -1;
  }
  return 0;
}

/* All ends are closed, but the system may still have operations of theirs. */
static void close_port(pipe_port_t *port) {
  if (port->port == NULL) {
    return;
  }
  plung_mutex_lock(&port->mutex);
  while (port->ends > 0U) {
    plung_cond_wait(&port->freed, &port->mutex);
  }
  plung_mutex_unlock(&port->mutex);
  (void)PostQueuedCompletionStatus(port->port, 0U, 0U, NULL);
  plung_thread_join(&port->thread);
  (void)CloseHandle(port->port);
  plung_cond_destroy(&port->freed);
  plung_mutex_destroy(&port->mutex);
}

/* Takes the handle over, also if this fails. */
static pipe_end_t *make_end(pipe_port_t *port, HANDLE pipe) {
  pipe_end_t *end = (pipe_end_t *)plung_calloc(1U, sizeof(*end));

  /* Most writes fit into the buffer of the system. Their results are here at
   * once, and the way through the other thread would only cost time. */
  if (end == NULL || CreateIoCompletionPort(pipe, port->port, 0U, 0U) == NULL ||
      !SetFileCompletionNotificationModes(pipe, FILE_SKIP_COMPLETION_PORT_ON_SUCCESS)) {
    (void)CloseHandle(pipe);
    plung_free(end);
    return NULL;
  }
  end->port = port;
  end->pipe = pipe;
  end->in.end = end;
  end->out.end = end;
  plung_mutex_lock(&port->mutex);
  port->ends++;
  plung_mutex_unlock(&port->mutex);
  return end;
}

/* Closing the handle makes the system give back what it still has. The other side
 * can read what was written completely. */
static void close_handle(pipe_end_t *end) {
  if (end->pipe != INVALID_HANDLE_VALUE) {
    (void)CloseHandle(end->pipe);
    end->pipe = INVALID_HANDLE_VALUE;
  }
}

static void close_end(pipe_end_t *end) {
  pipe_port_t *port = end->port;

  plung_mutex_lock(&port->mutex);
  close_handle(end);
  end->closed = 1;
  if (!end->in.pending && !end->out.pending) {
    free_end(end);
  }
  plung_mutex_unlock(&port->mutex);
}

/* ------------------------------------------------------------------ */
/* Operations, all with the mutex held                                 */
/* ------------------------------------------------------------------ */

/* To be called before an operation is started; `launched` has the result. */
static void prepare_op(pipe_op_t *op) {
  memset(&op->native, 0, sizeof(op->native));
  op->bytes = 0U;
  op->failure = 0U;
  op->pending = 1;
  op->started = 1;
}

/* An operation that is over at once, in either way, never reaches the completion
 * port (see make_end()). */
static void check_launch(pipe_op_t *op, BOOL launched) {
  const DWORD failure = launched ? 0U : GetLastError();

  if (launched) {
    op->bytes = (DWORD)op->native.InternalHigh;
    op->pending = 0;
  } else if (failure != ERROR_IO_PENDING) {
    op->failure = failure;
    op->pending = 0;
  }
}

/* Take over what the system has finished. */
static void collect(pipe_end_t *end) {
  if (end->in.started && !end->in.pending) {
    end->in.started = 0;
    if (end->in.failure != 0U) {
      end->ended = 1;
    }
    end->len += end->in.bytes;
  }
  if (end->out.started && !end->out.pending) {
    end->out.started = 0;
    plung_memzero(end->out_data, end->out_len);
    if (end->out.failure != 0U) {
      end->ended = 1;
    }
  }
  if (end->off == end->len && !end->in.started) {
    end->off = 0U;
    end->len = 0U;
  }
}

/* A read is always pending while there is room, because that is also how the end
 * of the other side is noticed. Returns 1 if one was started. */
static int start_read(pipe_end_t *end) {
  const int possible = !end->in.started && !end->ended && !end->finished && end->len < PIPE_BUFFER;

  if (possible) {
    prepare_op(&end->in);
    check_launch(&end->in, ReadFile(end->pipe, end->in_data + end->len,
                                    (DWORD)(PIPE_BUFFER - end->len), NULL, &end->in.native));
  }
  return possible;
}

/* Called first by every function of a stream. */
static void update(pipe_end_t *end) {
  int reads = 0;

  collect(end);
  while (start_read(end)) {
    collect(end); /* it may be over at once */
    if (++reads == READS_PER_UPDATE) {
      plung_wakeup_signal(end->port->wakeup); /* to go on later */
      break;
    }
  }
}

static size_t read_some(pipe_end_t *end, uint8_t *out, size_t len) {
  const size_t have = end->len - end->off;
  const size_t count = (have < len) ? have : len;

  memcpy(out, end->in_data + end->off, count);
  plung_memzero(end->in_data + end->off, count);
  end->off += count;
  return count;
}

static size_t write_some(pipe_end_t *end, const uint8_t *data, size_t len) {
  const size_t count = (len < PIPE_BUFFER) ? len : PIPE_BUFFER;

  memcpy(end->out_data, data, count);
  end->out_len = count;
  prepare_op(&end->out);
  check_launch(&end->out,
               WriteFile(end->pipe, end->out_data, (DWORD)count, NULL, &end->out.native));
  collect(end); /* a write that was over at once */
  return count;
}

/* ------------------------------------------------------------------ */
/* Stream                                                              */
/* ------------------------------------------------------------------ */

static int pipe_read(plung_stream_t *stream, void *buf, size_t len, size_t *nread) {
  pipe_end_t *end = (pipe_end_t *)stream;
  int rc = PLUNG_IO_WOULDBLOCK;

  *nread = 0U;
  plung_mutex_lock(&end->port->mutex);
  update(end);
  if (end->off < end->len) {
    *nread = read_some(end, (uint8_t *)buf, len);
    rc = PLUNG_IO_OK;
    update(end);
  } else if (end->ended || end->finished) {
    rc = PLUNG_IO_EOF;
  }
  plung_mutex_unlock(&end->port->mutex);
  return rc;
}

static int pipe_write(plung_stream_t *stream, const void *buf, size_t len, size_t *nsent) {
  pipe_end_t *end = (pipe_end_t *)stream;
  int rc = PLUNG_IO_OK;

  *nsent = 0U;
  plung_mutex_lock(&end->port->mutex);
  update(end);
  if (end->ended || end->finished) {
    rc = PLUNG_IO_EOF;
  } else if (end->out.started) {
    rc = PLUNG_IO_WOULDBLOCK;
  } else if (len > 0U) {
    *nsent = write_some(end, (const uint8_t *)buf, len);
  }
  plung_mutex_unlock(&end->port->mutex);
  return rc;
}

static int pipe_flush(plung_stream_t *stream) {
  pipe_end_t *end = (pipe_end_t *)stream;
  int rc = PLUNG_IO_OK;

  plung_mutex_lock(&end->port->mutex);
  update(end);
  if (end->ended) {
    rc = PLUNG_IO_EOF;
  } else if (end->out.started) {
    rc = PLUNG_IO_WOULDBLOCK;
  }
  plung_mutex_unlock(&end->port->mutex);
  return rc;
}

/* A write counts until its result was collected, also if it is over by now:
 * otherwise nobody would ask for the stream again after the last one. */
static int pipe_unsent(const plung_stream_t *stream) {
  const pipe_end_t *end = (const pipe_end_t *)stream;
  int unsent;

  plung_mutex_lock(&end->port->mutex);
  unsent = end->out.started && !end->ended;
  plung_mutex_unlock(&end->port->mutex);
  return unsent;
}

/* A pipe cannot be closed in one direction only. Closing it loses nothing: the
 * other side can still read all that was sent, whatever it has sent itself. */
static void pipe_finish(plung_stream_t *stream) {
  pipe_end_t *end = (pipe_end_t *)stream;

  plung_mutex_lock(&end->port->mutex);
  close_handle(end);
  end->finished = 1;
  plung_mutex_unlock(&end->port->mutex);
}

static void pipe_close(plung_stream_t *stream) {
  pipe_end_t *end = (pipe_end_t *)stream;
  pipe_port_t *port = end->owns_port ? end->port : NULL;

  close_end(end);
  if (port != NULL) {
    close_port(port);
    plung_free(port);
  }
}

static unsigned int pipe_ready(plung_stream_t *stream, const stream_poll_t *poll) {
  pipe_end_t *end = (pipe_end_t *)stream;
  unsigned int bits = 0U;
  int over;

  plung_mutex_lock(&end->port->mutex);
  update(end);
  over = end->ended || end->finished;
  if (over || end->off < end->len) {
    bits |= poll->want & PLUNG_POLLIN;
  }
  if (over || !end->out.started) {
    bits |= poll->want & PLUNG_POLLOUT;
  }
  if (over) {
    bits |= PLUNG_POLLERR | PLUNG_POLLIN;
  }
  plung_mutex_unlock(&end->port->mutex);
  return bits;
}

static int pipe_watch(plung_stream_t *stream, unsigned int want, plung_pollfd_t *fd) {
  const stream_poll_t poll = {want, 0U};

  (void)fd; /* nothing to poll: the wake-up is signalled */
  return pipe_ready(stream, &poll) != 0U;
}

static const stream_ops_t pipe_ops = {
    .read = pipe_read,
    .write = pipe_write,
    .flush = pipe_flush,
    .unsent = pipe_unsent,
    .finish = pipe_finish,
    .close = pipe_close,
    .watch = pipe_watch,
    .ready = pipe_ready,
};

/* Make a connected end usable as a stream. Returns 0 or -1. */
static int become_stream(pipe_end_t *end) {
  end->base.ops = &pipe_ops;
  end->in.started = 0;
  end->in_data = (uint8_t *)plung_malloc(PIPE_BUFFER);
  end->out_data = (uint8_t *)plung_malloc(PIPE_BUFFER);
  if (end->in_data == NULL || end->out_data == NULL) {
    plung_free(end->in_data);
    plung_free(end->out_data);
    end->in_data = NULL;
    end->out_data = NULL;
    return -1;
  }
  return 0;
}

/* ------------------------------------------------------------------ */
/* Accounts                                                            */
/* ------------------------------------------------------------------ */

static int own_account(sid_buf_t *out) {
  token_user_buf_t self;
  HANDLE token = NULL;
  DWORD len = 0U;
  BOOL ok;

  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
    return -1;
  }
  ok = GetTokenInformation(token, TokenUser, &self, (DWORD)sizeof(self), &len) &&
       CopySid((DWORD)sizeof(*out), &out->sid, self.user.User.Sid);
  (void)CloseHandle(token);
  return ok ? 0 : -1;
}

static int well_known(WELL_KNOWN_SID_TYPE type, sid_buf_t *out) {
  DWORD len = (DWORD)sizeof(*out);
  return CreateWellKnownSid(type, NULL, &out->sid, &len) ? 0 : -1;
}

/* This user, SYSTEM and Administrators. */
static int built_in_accounts(sid_buf_t out[BUILT_IN_ACCOUNTS]) {
  return (own_account(&out[0]) == 0 && well_known(WinLocalSystemSid, &out[1]) == 0 &&
          well_known(WinBuiltinAdministratorsSid, &out[2]) == 0)
             ? 0
             : -1;
}

/* By SID ("S-1-...") or by name, with or without a domain. */
static int find_account(const char *name, sid_buf_t *out) {
  char domain[256];
  DWORD domain_len = (DWORD)sizeof(domain);
  DWORD len = (DWORD)sizeof(*out);
  SID_NAME_USE use = SidTypeUnknown;
  PSID sid = NULL;
  int rc = -1;

  if (ConvertStringSidToSidA(name, &sid)) {
    rc = CopySid(len, &out->sid, sid) ? 0 : -1;
    (void)LocalFree(sid);
    return rc;
  }
  /* Names of computers and domains are found as well, and "" is one of them. */
  return (LookupAccountNameA(NULL, name, &out->sid, &len, domain, &domain_len, &use) &&
          (use == SidTypeUser || use == SidTypeGroup || use == SidTypeAlias ||
           use == SidTypeWellKnownGroup))
             ? 0
             : -1;
}

/* ------------------------------------------------------------------ */
/* Listener                                                            */
/* ------------------------------------------------------------------ */

static int build_access(pipe_listener_t *listener) {
  EXPLICIT_ACCESSA entries[ACCOUNTS_MAX];
  size_t i;

  memset(entries, 0, sizeof(entries));
  for (i = 0U; i < listener->account_count; i++) {
    entries[i].grfAccessPermissions = (i == 0U) ? FILE_ALL_ACCESS : CLIENT_ACCESS;
    entries[i].grfAccessMode = GRANT_ACCESS;
    entries[i].grfInheritance = NO_INHERITANCE;
    entries[i].Trustee.TrusteeForm = TRUSTEE_IS_SID;
    entries[i].Trustee.TrusteeType = TRUSTEE_IS_UNKNOWN;
    entries[i].Trustee.ptstrName = (LPSTR)&listener->accounts[i].sid;
  }
  /* The owner is what clients check. An elevated process would otherwise make all
   * administrators the owner. */
  if (SetEntriesInAclA((ULONG)listener->account_count, entries, NULL, &listener->access) !=
          ERROR_SUCCESS ||
      !InitializeSecurityDescriptor(&listener->descriptor, SECURITY_DESCRIPTOR_REVISION) ||
      !SetSecurityDescriptorOwner(&listener->descriptor, &listener->accounts[0].sid, FALSE) ||
      !SetSecurityDescriptorDacl(&listener->descriptor, TRUE, listener->access, FALSE) ||
      !SetSecurityDescriptorControl(&listener->descriptor, SE_DACL_PROTECTED, SE_DACL_PROTECTED)) {
    return -1;
  }
  listener->attributes.nLength = (DWORD)sizeof(listener->attributes);
  listener->attributes.lpSecurityDescriptor = &listener->descriptor;
  return 0;
}

/* A new end that waits for a client. `first` fails if the name exists already. */
static pipe_end_t *wait_for_client(pipe_listener_t *listener, int first) {
  HANDLE pipe = CreateNamedPipeA(
      listener->name,
      PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | (first ? FILE_FLAG_FIRST_PIPE_INSTANCE : 0U),
      PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_REJECT_REMOTE_CLIENTS, PIPE_UNLIMITED_INSTANCES,
      PIPE_BUFFER, PIPE_BUFFER, 0U, &listener->attributes);
  pipe_end_t *end;

  if (pipe == INVALID_HANDLE_VALUE) {
    return NULL;
  }
  end = make_end(&listener->port, pipe);
  if (end == NULL) {
    return NULL;
  }
  plung_mutex_lock(&listener->port.mutex);
  prepare_op(&end->in);
  check_launch(&end->in, ConnectNamedPipe(end->pipe, &end->in.native));
  if (end->in.failure == ERROR_PIPE_CONNECTED) {
    end->in.failure = 0U; /* a client was faster */
  }
  plung_mutex_unlock(&listener->port.mutex);
  return end;
}

static int has_client(pipe_end_t *end) {
  int arrived;

  plung_mutex_lock(&end->port->mutex);
  arrived = !end->in.pending;
  plung_mutex_unlock(&end->port->mutex);
  return arrived;
}

/* The access list has let the client in. This asks the system who it is, which the
 * list cannot tell, and looks at the list of accounts again. */
static int identify(const pipe_listener_t *listener, pipe_end_t *end) {
  token_user_buf_t user;
  HANDLE token = NULL;
  DWORD len = 0U;
  BOOL allowed = FALSE;
  BOOL opened;
  size_t i;

  if (!ImpersonateNamedPipeClient(end->pipe)) {
    return -1;
  }
  opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token);
  if (!RevertToSelf()) {
    abort(); /* going on as somebody else would be worse */
  }
  if (!opened) {
    return -1; /* an anonymous client */
  }
  if (GetTokenInformation(token, TokenUser, &user, (DWORD)sizeof(user), &len)) {
    for (i = 0U; i < listener->account_count && !allowed; i++) {
      if (!CheckTokenMembership(token, (PSID)&listener->accounts[i].sid, &allowed)) {
        allowed = FALSE;
      }
    }
  }
  (void)CloseHandle(token);
  if (!allowed) {
    return -1;
  }
  len = GetLengthSid(user.user.User.Sid);
  if (len > PLUNG_PEER_ID_MAX) {
    return -1;
  }
  end->base.peer.len = (uint8_t)len;
  memcpy(end->base.peer.id, user.user.User.Sid, len);
  return 0;
}

static void listener_close(plung_listener_t *base) {
  pipe_listener_t *listener = (pipe_listener_t *)base;
  size_t i;

  for (i = 0U; i < WAITING_ENDS; i++) {
    if (listener->waiting[i] != NULL) {
      close_end(listener->waiting[i]);
    }
  }
  close_port(&listener->port);
  if (listener->access != NULL) {
    (void)LocalFree(listener->access);
  }
  plung_free(listener);
}

static int listener_ready(plung_listener_t *base, unsigned int revents) {
  const pipe_listener_t *listener = (const pipe_listener_t *)base;
  size_t i;

  (void)revents;
  for (i = 0U; i < WAITING_ENDS; i++) {
    if (has_client(listener->waiting[i])) {
      return 1;
    }
  }
  return 0;
}

static int listener_watch(plung_listener_t *base, plung_pollfd_t *fd) {
  (void)fd; /* nothing to poll: the wake-up is signalled */
  return listener_ready(base, 0U);
}

static int listener_accept(plung_listener_t *base, plung_stream_t **out) {
  pipe_listener_t *listener = (pipe_listener_t *)base;
  size_t i;

  for (i = 0U; i < WAITING_ENDS; i++) {
    pipe_end_t **place = &listener->waiting[(listener->next + i) % WAITING_ENDS];
    pipe_end_t *end = *place;
    pipe_end_t *other;

    if (!has_client(end)) {
      continue;
    }
    /* First the next end, then this one may be closed: if the last end were gone
     * for a moment, somebody else could take the name. */
    other = wait_for_client(listener, 0);
    if (other == NULL) {
      return PLUNG_IO_EXHAUSTED;
    }
    *place = other;
    if (end->in.failure != 0U || identify(listener, end) != 0 || become_stream(end) != 0) {
      close_end(end);
      continue;
    }
    listener->next = (listener->next + i + 1U) % WAITING_ENDS;
    *out = &end->base;
    return PLUNG_IO_OK;
  }
  return PLUNG_IO_WOULDBLOCK;
}

static const listener_ops_t listener_calls = {
    .close = listener_close,
    .watch = listener_watch,
    .ready = listener_ready,
    .accept = listener_accept,
};

static plung_open_result_t collect_accounts(pipe_listener_t *listener,
                                            const plung_listen_opts_t *opts) {
  size_t i;

  if (built_in_accounts(listener->accounts) != 0) {
    return PLUNG_OPEN_FAILED;
  }
  listener->account_count = BUILT_IN_ACCOUNTS;
  if (opts->allowed_count > PLUNG_ALLOWED_MAX) {
    return PLUNG_OPEN_ACCOUNT;
  }
  for (i = 0U; i < opts->allowed_count; i++) {
    if (find_account(opts->allowed[i], &listener->accounts[listener->account_count]) != 0) {
      return PLUNG_OPEN_ACCOUNT;
    }
    listener->account_count++;
  }
  return PLUNG_OPEN_OK;
}

static void make_name(const plung_address_t *address, char *out, size_t size) {
  (void)snprintf(out, size, "%s%s", PIPE_PREFIX, address->name);
}

plung_open_result_t local_listen(const plung_listen_opts_t *opts, plung_listener_t **out) {
  pipe_listener_t *listener = (pipe_listener_t *)plung_calloc(1U, sizeof(*listener));
  plung_open_result_t rc;
  size_t i;

  if (listener == NULL) {
    return PLUNG_OPEN_FAILED;
  }
  listener->base.ops = &listener_calls;
  listener->base.address = *opts->address;
  make_name(opts->address, listener->name, sizeof(listener->name));
  rc = collect_accounts(listener, opts);
  if (rc == PLUNG_OPEN_OK &&
      (build_access(listener) != 0 || open_port(&listener->port, opts->wakeup) != 0)) {
    rc = PLUNG_OPEN_FAILED;
  }
  for (i = 0U; i < WAITING_ENDS && rc == PLUNG_OPEN_OK; i++) {
    listener->waiting[i] = wait_for_client(listener, i == 0U);
    if (listener->waiting[i] == NULL) {
      rc = (i == 0U) ? PLUNG_OPEN_IN_USE : PLUNG_OPEN_FAILED;
    }
  }
  if (rc != PLUNG_OPEN_OK) {
    listener_close(&listener->base);
    return rc;
  }
  *out = &listener->base;
  return PLUNG_OPEN_OK;
}

/* ------------------------------------------------------------------ */
/* Client                                                              */
/* ------------------------------------------------------------------ */

static HANDLE open_pipe(const char *name) {
  const uint64_t give_up_ms = plung_now_ms() + BUSY_LIMIT_MS;

  for (;;) {
    /* The server may learn who this is, but not act as this user. */
    HANDLE pipe =
        CreateFileA(name, GENERIC_READ | FILE_WRITE_DATA, 0U, NULL, OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, NULL);

    if (pipe != INVALID_HANDLE_VALUE || GetLastError() != ERROR_PIPE_BUSY ||
        plung_now_ms() >= give_up_ms) {
      return pipe;
    }
    (void)WaitNamedPipeA(name, BUSY_LIMIT_MS);
  }
}

static plung_open_result_t check_server(const char *server_user, HANDLE pipe) {
  sid_buf_t expected[BUILT_IN_ACCOUNTS];
  size_t count = BUILT_IN_ACCOUNTS;
  PSECURITY_DESCRIPTOR descriptor = NULL;
  PSID owner = NULL;
  size_t i;
  int found = 0;

  if (server_user != NULL) {
    if (find_account(server_user, &expected[0]) != 0) {
      return PLUNG_OPEN_ACCOUNT;
    }
    count = 1U;
  } else if (built_in_accounts(expected) != 0) {
    return PLUNG_OPEN_FAILED;
  }
  if (GetSecurityInfo(pipe, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION, &owner, NULL, NULL, NULL,
                      &descriptor) != ERROR_SUCCESS) {
    return PLUNG_OPEN_STRANGER;
  }
  for (i = 0U; i < count && !found; i++) {
    found = owner != NULL && IsValidSid(owner) && EqualSid(owner, &expected[i].sid);
  }
  (void)LocalFree(descriptor);
  return found ? PLUNG_OPEN_OK : PLUNG_OPEN_STRANGER;
}

/* Takes the handle over. */
static plung_stream_t *make_client(HANDLE pipe, const plung_wakeup_t *wakeup) {
  pipe_port_t *port = (pipe_port_t *)plung_calloc(1U, sizeof(*port));
  pipe_end_t *end;

  if (port == NULL || open_port(port, wakeup) != 0) {
    (void)CloseHandle(pipe);
    plung_free(port);
    return NULL;
  }
  end = make_end(port, pipe);
  if (end == NULL || become_stream(end) != 0) {
    if (end != NULL) {
      close_end(end);
    }
    close_port(port);
    plung_free(port);
    return NULL;
  }
  end->owns_port = 1;
  return &end->base;
}

plung_open_result_t local_connect(const plung_connect_opts_t *opts, plung_stream_t **out) {
  char name[sizeof(PIPE_PREFIX) + PLUNG_ADDRESS_NAME_MAX];
  plung_open_result_t rc;
  HANDLE pipe;

  make_name(opts->address, name, sizeof(name));
  pipe = open_pipe(name);
  if (pipe == INVALID_HANDLE_VALUE) {
    return PLUNG_OPEN_ABSENT;
  }
  rc = check_server(opts->server_user, pipe);
  if (rc != PLUNG_OPEN_OK) {
    (void)CloseHandle(pipe);
    return rc;
  }
  *out = make_client(pipe, opts->wakeup);
  return (*out != NULL) ? PLUNG_OPEN_OK : PLUNG_OPEN_FAILED;
}

#endif /* _WIN32 */
