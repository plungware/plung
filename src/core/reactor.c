/* Single-thread poll reactor — see include/plung/plung_reactor.h. */
#include <plung/plung_address.h>
#include <plung/plung_alloc.h>
#include <plung/plung_auth.h>
#include <plung/plung_conn.h>
#include <plung/plung_io.h>
#include <plung/plung_mem.h>
#include <plung/plung_reactor.h>
#include <plung/plung_stream.h>
#include <plung/plung_wire.h>

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Read slices handled per connection and iteration (fairness). */
#define READ_SLICES_PER_TURN 4
/* Rounds of sending and handling per connection and iteration (fairness). */
#define EXCHANGE_ROUNDS_PER_TURN 16
/* Frames of finished output per connection and iteration (fairness): a large
 * result is a stream of 64 KiB frames, and every small answer waits for it. */
#define FRAMES_PER_TURN 4
/* Connections accepted per iteration. */
#define ACCEPTS_PER_TURN 16
/* Pause before accepting again after running out of descriptors. */
#define ACCEPT_BACKOFF_MS 100U
/* How long to wait for the peer to acknowledge a close (see begin_linger). */
#define LINGER_MS 1000U
/* How long a statement may run on after its client has finished sending. Most
 * of the time that means the client is gone; one that only half-closed still
 * gets quick answers. */
#define ABANDON_MS 2000U
/* Retry interval for output to a peer whose hang-up state cannot be polled. */
#define HANGUP_RETRY_MS 10U
/* Upper bound on one poll in plung_reactor_run(): stop-request latency. */
#define RUN_TICK_MS 100

typedef struct reactor_slot {
  plung_stream_t *stream;
  plung_conn_t *conn;   /* NULL = free slot */
  uint64_t deadline_ms; /* closed when the clock reaches this */
  uint64_t progress_ms; /* last time something was received or sent */
  uint8_t peer_eof;     /* the peer finished sending */
  uint8_t peer_hung_up; /* poll reports a hang-up we are not reading off */
  uint8_t unfinished;   /* has more to do without waiting for an event */
  uint8_t served;       /* had its turn in this iteration */
  uint8_t watched;      /* was asked in this iteration what it waits for */
  uint8_t lingering;    /* our side is shut down, waiting for the peer's EOF */
} reactor_slot_t;

/* A listener with what its connections share. */
typedef struct reactor_listener {
  plung_listener_t *listener;
  plung_rate_table_t limits;
  plung_conn_shared_t shared;
} reactor_listener_t;

struct plung_reactor {
  reactor_listener_t *listeners;
  size_t listener_count;
  size_t first_listener; /* accepts first in the next iteration */
  uint16_t max_slots;
  uint16_t open_slots;
  uint32_t next_conn_id;
  uint64_t idle_timeout_ms;
  uint64_t accept_after_ms; /* listeners are ignored before this time */
  uint64_t now;             /* clock reading shared by one iteration */
  uint64_t (*now_ms)(void *user);
  void *now_user;
  atomic_int stop;
  plung_auth_t *auth; /* from plung_secret_alloc() */
  plung_ready_pull_fn pull;
  void *pull_user;
  const plung_wakeup_t *wakeup;
  plung_wakeup_t own_wakeup; /* if the caller has none */
  reactor_slot_t *slots;
  uint8_t *scratch; /* PLUNG_READER_CHUNK bytes */
};

static uint64_t default_clock(void *user) {
  (void)user;
  return plung_now_ms();
}

static void read_clock(plung_reactor_t *reactor) {
  reactor->now = reactor->now_ms(reactor->now_user);
}

/* ------------------------------------------------------------------ */
/* Connection slots                                                    */
/* ------------------------------------------------------------------ */

static void slot_close(plung_reactor_t *reactor, reactor_slot_t *slot) {
  plung_stream_close(slot->stream);
  plung_conn_destroy(slot->conn);
  slot->stream = NULL;
  slot->conn = NULL;
  reactor->open_slots--;
}

static void slot_open(plung_reactor_t *reactor, const plung_conn_shared_t *shared,
                      plung_stream_t *stream) {
  uint16_t i;

  for (i = 0U; i < reactor->max_slots; i++) {
    reactor_slot_t *slot = &reactor->slots[i];
    if (slot->conn != NULL) {
      continue;
    }
    slot->conn = plung_conn_create(shared, reactor->next_conn_id);
    if (slot->conn == NULL) {
      break; /* out of memory: refuse this client, keep serving the others */
    }
    reactor->next_conn_id++;
    if (reactor->next_conn_id == 0U) {
      reactor->next_conn_id = 1U;
    }
    plung_conn_set_peer(slot->conn, plung_stream_peer(stream));
    slot->stream = stream;
    slot->progress_ms = reactor->now;
    slot->deadline_ms = reactor->now + reactor->idle_timeout_ms;
    slot->peer_eof = 0U;
    slot->peer_hung_up = 0U;
    slot->unfinished = 0U;
    slot->lingering = 0U;
    reactor->open_slots++;
    return;
  }
  plung_stream_close(stream);
}

static int output_pending(const reactor_slot_t *slot) {
  const uint8_t *span = NULL;
  return plung_conn_output(slot->conn, &span) > 0U || plung_stream_unsent(slot->stream);
}

/* The handshake runs against one fixed deadline; only later does activity
 * push the deadline out. */
static int past_handshake(const reactor_slot_t *slot) {
  plung_conn_state_t state = plung_conn_state(slot->conn);
  return state == PLUNG_CONN_READY || state == PLUNG_CONN_CLOSING;
}

static void made_progress(const plung_reactor_t *reactor, reactor_slot_t *slot) {
  slot->progress_ms = reactor->now;
  slot->deadline_ms = reactor->now + reactor->idle_timeout_ms;
}

static int wants_read(const reactor_slot_t *slot) {
  return slot->lingering || (!slot->peer_eof && plung_conn_wants_input(slot->conn));
}

/* ------------------------------------------------------------------ */
/* I/O for one connection                                              */
/* ------------------------------------------------------------------ */

/* Handle the requests that are here. Returns their number. */
static size_t slot_process(const plung_reactor_t *reactor, reactor_slot_t *slot) {
  size_t handled = plung_conn_process(slot->conn, reactor->now);

  if (handled > 0U && past_handshake(slot)) {
    made_progress(reactor, slot);
  }
  return handled;
}

/* Read up to the per-turn budget. Returns 0, or -1 to drop the connection. */
static int slot_read(plung_reactor_t *reactor, reactor_slot_t *slot) {
  int turn;

  /* The last turn may have left whole requests behind. They come first: nothing
   * but the start of one frame may be waiting when more is read, or a client that
   * sends faster than it is answered fills the buffer. */
  (void)slot_process(reactor, slot);
  for (turn = 0; turn < READ_SLICES_PER_TURN && wants_read(slot); turn++) {
    size_t got = 0U;
    int fed;
    int rc = plung_stream_read(slot->stream, reactor->scratch, (size_t)PLUNG_READER_CHUNK, &got);

    if (rc == PLUNG_IO_WOULDBLOCK) {
      return 0;
    }
    if (rc == PLUNG_IO_EOF) {
      slot->peer_eof = 1U;
      return slot->lingering ? -1 : 0;
    }
    if (rc != PLUNG_IO_OK) {
      return -1;
    }
    if (slot->lingering) {
      continue; /* discarded: the connection is already closed for us */
    }
    fed = plung_conn_feed(slot->conn, reactor->scratch, got);
    plung_memzero(reactor->scratch, got);
    if (fed != 0) {
      return -1;
    }
    (void)slot_process(reactor, slot);
  }
  return 0;
}

/* Write until the stream takes no more or the output buffer is empty. Returns 0, or
 * -1 to drop the connection. */
static int slot_flush(plung_reactor_t *reactor, reactor_slot_t *slot) {
  const uint8_t *span = NULL;
  size_t len;
  int rc;

  while ((len = plung_conn_output(slot->conn, &span)) > 0U) {
    size_t sent = 0U;

    rc = plung_stream_write(slot->stream, span, len, &sent);

    if (rc == PLUNG_IO_WOULDBLOCK) {
      return 0;
    }
    if (rc != PLUNG_IO_OK) {
      return -1;
    }
    plung_conn_output_sent(slot->conn, sent);
    if (past_handshake(slot)) {
      made_progress(reactor, slot);
    }
  }
  rc = plung_stream_flush(slot->stream);
  return (rc == PLUNG_IO_OK || rc == PLUNG_IO_WOULDBLOCK) ? 0 : -1;
}

/*
 * Closing a socket that still has unread input makes the kernel send a reset,
 * which can destroy an ERR frame the peer has not read yet. So: stop sending,
 * then discard input until the peer closes too or LINGER_MS passes.
 */
static void begin_linger(const plung_reactor_t *reactor, reactor_slot_t *slot) {
  plung_stream_finish(slot->stream);
  slot->lingering = 1U;
  slot->deadline_ms = reactor->now + LINGER_MS;
}

/* Take over finished output. Returns the number of frames. */
static int slot_pull(const plung_reactor_t *reactor, const reactor_slot_t *slot) {
  int moved = 0;

  if (reactor->pull != NULL && plung_conn_is_busy(slot->conn) &&
      plung_conn_state(slot->conn) == PLUNG_CONN_READY) {
    moved = reactor->pull(reactor->pull_user, slot->conn);
    if (moved < 0) {
      plung_conn_close(slot->conn);
    }
  }
  return moved;
}

/* Send what there is, then look for more: frames that were held back, finished
 * output, and requests that had to wait for either. Stop when the peer is not
 * taking output (POLLOUT will wake us) or when more input is needed. Returns 0
 * if everything is sent and the connection still open. */
static int slot_exchange(plung_reactor_t *reactor, reactor_slot_t *slot) {
  int frames = 0;
  int round;

  slot->unfinished = 0U;
  for (round = 0; round < EXCHANGE_ROUNDS_PER_TURN && frames < FRAMES_PER_TURN; round++) {
    int moved;

    if (slot_flush(reactor, slot) != 0) {
      slot_close(reactor, slot);
      return -1;
    }
    if (output_pending(slot)) {
      return -1;
    }
    moved = slot_pull(reactor, slot);
    if (moved <= 0 && plung_conn_process(slot->conn, reactor->now) == 0U && !output_pending(slot)) {
      return 0;
    }
    frames += (moved > 0) ? moved : 0;
  }
  slot->unfinished = 1U; /* let the others have a turn first */
  return -1;
}

static void slot_service(plung_reactor_t *reactor, reactor_slot_t *slot, unsigned int revents) {
  slot->served = 1U;
  if (wants_read(slot)) {
    if ((revents & PLUNG_POLLIN) != 0U && slot_read(reactor, slot) != 0) {
      slot_close(reactor, slot);
      return;
    }
  } else if ((revents & PLUNG_POLLERR) != 0U) {
    slot->peer_hung_up = 1U;
  }
  if (slot->lingering) {
    return;
  }
  if (slot_exchange(reactor, slot) != 0) {
    return;
  }
  if (plung_conn_state(slot->conn) == PLUNG_CONN_CLOSING) {
    if (slot->peer_eof) {
      slot_close(reactor, slot);
    } else {
      begin_linger(reactor, slot);
    }
  } else if (slot->peer_eof && !plung_conn_is_busy(slot->conn)) {
    slot_close(reactor, slot);
  }
}

/* ------------------------------------------------------------------ */
/* Event loop                                                          */
/* ------------------------------------------------------------------ */

/* Returns 0, or -1 if the listener is broken. */
static int accept_pending(plung_reactor_t *reactor, const reactor_listener_t *from) {
  int turn;

  for (turn = 0; turn < ACCEPTS_PER_TURN && reactor->open_slots < reactor->max_slots; turn++) {
    plung_stream_t *stream = NULL;
    int rc = plung_listener_accept(from->listener, &stream);

    if (rc == PLUNG_IO_WOULDBLOCK) {
      break;
    }
    if (rc == PLUNG_IO_EXHAUSTED) {
      reactor->accept_after_ms = reactor->now + ACCEPT_BACKOFF_MS;
      break;
    }
    if (rc != PLUNG_IO_OK) {
      return -1;
    }
    slot_open(reactor, &from->shared, stream);
  }
  return 0;
}

/* Shorten a poll timeout (<0 = infinite) so it does not sleep past `when`. */
static void wake_by(const plung_reactor_t *reactor, int *timeout_ms, uint64_t when) {
  uint64_t left = (when > reactor->now) ? when - reactor->now : 0U;

  if (*timeout_ms < 0 || (uint64_t)*timeout_ms > left) {
    *timeout_ms = (left > (uint64_t)INT32_MAX) ? INT32_MAX : (int)left;
  }
}

/* Service connections whose event is not on their own socket. */
static void service_others(plung_reactor_t *reactor, int woken) {
  uint16_t i;

  for (i = 0U; i < reactor->max_slots; i++) {
    reactor_slot_t *slot = &reactor->slots[i];

    if (slot->conn != NULL && !slot->served &&
        (slot->unfinished || (slot->peer_hung_up && !wants_read(slot)) ||
         (woken && plung_conn_is_busy(slot->conn)))) {
      slot_service(reactor, slot, 0U);
    }
    if (slot->conn != NULL && reactor->now >= slot->deadline_ms) {
      slot_close(reactor, slot);
    }
  }
}

/* What is waited for in one iteration: first the listeners, then the connections. */
typedef struct watch_list {
  plung_pollfd_t fds[PLUNG_POLL_MAX_FDS]; /* the wake-up is the first one */
  size_t nfds;
  size_t listener_fd[PLUNG_REACTOR_MAX_LISTENERS]; /* index in fds, or 0 */
  size_t slot_fd[PLUNG_REACTOR_MAX_CONNECTIONS];   /* the same */
  unsigned int wanted[PLUNG_REACTOR_MAX_CONNECTIONS];
  int listening;
  int timeout_ms;
} watch_list_t;

/* `fd` was filled in by a stream or listener; `now` says that there is something to do
 * already. Returns the index for the results, 0 if there is no socket. */
static size_t add_watch(watch_list_t *list, const plung_pollfd_t *fd, int now) {
  if (now) {
    list->timeout_ms = 0;
  }
  if (fd->fd == PLUNG_INVALID_SOCK) {
    return 0U;
  }
  list->fds[list->nfds] = *fd;
  list->nfds++;
  return list->nfds - 1U;
}

static unsigned int result_of(const watch_list_t *list, size_t index) {
  return (index > 0U) ? list->fds[index].revents : 0U;
}

static void watch_listeners(plung_reactor_t *reactor, watch_list_t *list) {
  size_t i;

  list->listening =
      reactor->open_slots < reactor->max_slots && reactor->now >= reactor->accept_after_ms;
  if (!list->listening) {
    if (reactor->open_slots < reactor->max_slots) {
      wake_by(reactor, &list->timeout_ms, reactor->accept_after_ms);
    }
    return;
  }
  for (i = 0U; i < reactor->listener_count; i++) {
    plung_pollfd_t fd;
    const int now = plung_listener_watch(reactor->listeners[i].listener, &fd);

    list->listener_fd[i] = add_watch(list, &fd, now);
  }
}

static void watch_slot(const plung_reactor_t *reactor, size_t index, watch_list_t *list) {
  reactor_slot_t *slot = &reactor->slots[index];
  unsigned int want = 0U;
  plung_pollfd_t fd;
  int now;

  if (plung_conn_is_busy(slot->conn) && !output_pending(slot)) {
    /* It waits for us, if it is still there. */
    slot->deadline_ms = slot->peer_hung_up ? slot->progress_ms + ABANDON_MS
                                           : reactor->now + reactor->idle_timeout_ms;
  }
  wake_by(reactor, &list->timeout_ms, slot->unfinished ? reactor->now : slot->deadline_ms);
  if (wants_read(slot)) {
    want |= PLUNG_POLLIN;
  } else if (slot->peer_hung_up) {
    /* A hang-up is reported on every poll whether asked for or not; leave
     * the socket out and retry the output on a timer instead of spinning. */
    wake_by(reactor, &list->timeout_ms, reactor->now + HANGUP_RETRY_MS);
    return;
  }
  if (output_pending(slot)) {
    want |= PLUNG_POLLOUT;
  }
  now = plung_stream_watch(slot->stream, want, &fd);
  list->slot_fd[index] = add_watch(list, &fd, now);
  list->wanted[index] = want;
  slot->watched = 1U;
}

/* Returns 0, or -1 if a listener is broken. */
static int accept_all(plung_reactor_t *reactor, const watch_list_t *list) {
  size_t i;

  for (i = 0U; i < reactor->listener_count; i++) {
    /* Not the same one first every time, in case the places run out. */
    const size_t at = (reactor->first_listener + i) % reactor->listener_count;

    if (plung_listener_ready(reactor->listeners[at].listener,
                             result_of(list, list->listener_fd[at])) &&
        accept_pending(reactor, &reactor->listeners[at]) != 0) {
      return -1;
    }
  }
  reactor->first_listener++;
  return 0;
}

int plung_reactor_run_once(plung_reactor_t *reactor, int timeout_ms) {
  watch_list_t list;
  size_t i;
  int woken = 0;

  if (reactor == NULL) {
    return -1;
  }
  read_clock(reactor);
  memset(&list, 0, sizeof(list));
  list.timeout_ms = timeout_ms;
  list.fds[0].fd = reactor->wakeup->watched;
  list.fds[0].events = PLUNG_POLLIN;
  list.nfds = 1U;
  watch_listeners(reactor, &list);
  for (i = 0U; i < reactor->max_slots; i++) {
    reactor->slots[i].served = 0U;
    reactor->slots[i].watched = 0U;
    if (reactor->slots[i].conn != NULL) {
      watch_slot(reactor, i, &list);
    }
  }

  if (plung_poll(list.fds, list.nfds, list.timeout_ms) < 0) {
    return -1;
  }
  read_clock(reactor);

  if (list.fds[0].revents != 0U) {
    plung_wakeup_clear(reactor->wakeup); /* first, so that no later signal gets lost */
    woken = 1;
  }
  for (i = 0U; i < reactor->max_slots; i++) {
    reactor_slot_t *slot = &reactor->slots[i];

    if (slot->conn != NULL && slot->watched) {
      const unsigned int ready =
          plung_stream_ready(slot->stream, list.wanted[i], result_of(&list, list.slot_fd[i]));
      if (ready != 0U) {
        slot_service(reactor, slot, ready);
      }
    }
  }
  service_others(reactor, woken);
  return list.listening ? accept_all(reactor, &list) : 0;
}

int plung_reactor_run(plung_reactor_t *reactor) {
  if (reactor == NULL) {
    return -1;
  }
  while (atomic_load(&reactor->stop) == 0) {
    if (plung_reactor_run_once(reactor, RUN_TICK_MS) != 0) {
      return -1;
    }
  }
  return 0;
}

void plung_reactor_request_stop(plung_reactor_t *reactor) {
  if (reactor != NULL) {
    atomic_store(&reactor->stop, 1);
  }
}

/* ------------------------------------------------------------------ */
/* Lifecycle                                                           */
/* ------------------------------------------------------------------ */

/* Take the listeners of the caller over, or open the one that bind_family and
 * bind_port describe. */
static int take_listeners(plung_reactor_t *reactor, const plung_reactor_opts_t *opts) {
  const size_t count = (opts->listener_count > 0U) ? opts->listener_count : 1U;
  plung_address_t address;
  plung_listen_opts_t listen_opts;
  size_t i;

  if (count > PLUNG_REACTOR_MAX_LISTENERS) {
    return -1;
  }
  reactor->listeners = (reactor_listener_t *)plung_calloc(count, sizeof(*reactor->listeners));
  if (reactor->listeners == NULL) {
    return -1;
  }
  for (i = 0U; i < opts->listener_count; i++) {
    reactor->listeners[i].listener = opts->listeners[i];
  }
  reactor->listener_count = count;
  if (opts->listener_count > 0U) {
    return 0;
  }
  memset(&address, 0, sizeof(address));
  address.transport = PLUNG_TRANSPORT_TCP;
  address.family = ((int)opts->bind_family == 0) ? PLUNG_LOOPBACK_V4 : opts->bind_family;
  address.port = opts->bind_port;
  memset(&listen_opts, 0, sizeof(listen_opts));
  listen_opts.address = &address;
  listen_opts.wakeup = reactor->wakeup;
  return (plung_listener_open(&listen_opts, &reactor->listeners[0].listener) == PLUNG_OPEN_OK) ? 0
                                                                                               : -1;
}

static int configure_listener(const plung_reactor_t *reactor, const plung_reactor_opts_t *opts,
                              reactor_listener_t *listener) {
  plung_conn_shared_t *shared = &listener->shared;
  plung_conn_t *probe;

  plung_rate_table_init(&listener->limits, &opts->auth_limits);
  shared->auth = reactor->auth;
  shared->limits = &listener->limits;
  shared->proto_min = (opts->proto_min == 0U) ? PLUNG_PROTO_MIN : opts->proto_min;
  shared->proto_max = (opts->proto_max == 0U) ? PLUNG_PROTO_MAX : opts->proto_max;
  shared->ready_handler = opts->ready_handler;
  shared->closed_handler = opts->closed_handler;
  shared->ready_user = opts->ready_user;
  shared->event = opts->event;
  shared->event_user = opts->event_user;

  /* Reject an unusable protocol range now rather than on the first client. */
  probe = plung_conn_create(shared, 0U);
  if (probe == NULL) {
    return -1;
  }
  plung_conn_destroy(probe);
  return 0;
}

/* The listeners come first, so that plung_reactor_destroy() closes them whatever
 * goes wrong after that. */
static int configure(plung_reactor_t *reactor, const plung_reactor_opts_t *opts) {
  int max_connections =
      (opts->max_connections == 0) ? PLUNG_REACTOR_DEFAULT_CONNECTIONS : opts->max_connections;
  int idle_ms =
      (opts->idle_timeout_ms == 0) ? PLUNG_REACTOR_DEFAULT_IDLE_MS : opts->idle_timeout_ms;
  size_t i;

  reactor->wakeup = opts->wakeup;
  if (opts->wakeup == NULL) {
    if (plung_wakeup_open(&reactor->own_wakeup) != 0) {
      return -1;
    }
    reactor->wakeup = &reactor->own_wakeup;
  }
  if (take_listeners(reactor, opts) != 0) {
    return -1;
  }
  if (opts->auth == NULL || max_connections < 0 ||
      max_connections > PLUNG_REACTOR_MAX_CONNECTIONS || idle_ms < 0 ||
      (opts->ready_pull != NULL && opts->wakeup == NULL)) {
    return -1;
  }
  reactor->max_slots = (uint16_t)max_connections;
  reactor->idle_timeout_ms = (uint64_t)idle_ms;
  reactor->next_conn_id = 1U;
  reactor->now_ms = (opts->now_ms != NULL) ? opts->now_ms : default_clock;
  reactor->now_user = opts->now_user;
  reactor->pull = opts->ready_pull;
  reactor->pull_user = opts->ready_user;
  reactor->auth = (plung_auth_t *)plung_secret_alloc(sizeof(*reactor->auth));
  if (reactor->auth == NULL) {
    return -1;
  }
  *reactor->auth = *opts->auth;
  for (i = 0U; i < reactor->listener_count; i++) {
    if (configure_listener(reactor, opts, &reactor->listeners[i]) != 0) {
      return -1;
    }
  }
  reactor->scratch = (uint8_t *)plung_malloc((size_t)PLUNG_READER_CHUNK);
  reactor->slots = (reactor_slot_t *)plung_calloc(reactor->max_slots, sizeof(*reactor->slots));
  return (reactor->scratch != NULL && reactor->slots != NULL) ? 0 : -1;
}

plung_reactor_t *plung_reactor_create(const plung_reactor_opts_t *opts) {
  plung_reactor_t *reactor;
  size_t i;

  if (opts == NULL) {
    return NULL;
  }
  reactor = (plung_reactor_t *)plung_calloc(1U, sizeof(*reactor));
  if (reactor == NULL) {
    for (i = 0U; i < opts->listener_count; i++) {
      plung_listener_close(opts->listeners[i]);
    }
    return NULL;
  }
  reactor->own_wakeup.watched = PLUNG_INVALID_SOCK;
  reactor->own_wakeup.sender = PLUNG_INVALID_SOCK;
  atomic_init(&reactor->stop, 0);
  if (configure(reactor, opts) != 0) {
    plung_reactor_destroy(reactor);
    return NULL;
  }
  return reactor;
}

const plung_address_t *plung_reactor_address(const plung_reactor_t *reactor, size_t index) {
  return (reactor != NULL && index < reactor->listener_count)
             ? plung_listener_address(reactor->listeners[index].listener)
             : NULL;
}

uint16_t plung_reactor_port(const plung_reactor_t *reactor) {
  const plung_address_t *address = plung_reactor_address(reactor, 0U);
  return (address != NULL) ? address->port : 0U;
}

int plung_reactor_connection_count(const plung_reactor_t *reactor) {
  return (reactor != NULL) ? (int)reactor->open_slots : 0;
}

void plung_reactor_destroy(plung_reactor_t *reactor) {
  size_t at;
  uint16_t i;

  if (reactor == NULL) {
    return;
  }
  if (reactor->slots != NULL) { /* before the listeners that they came from */
    for (i = 0U; i < reactor->max_slots; i++) {
      if (reactor->slots[i].conn != NULL) {
        slot_close(reactor, &reactor->slots[i]);
      }
    }
    plung_free(reactor->slots);
  }
  for (at = 0U; at < reactor->listener_count; at++) {
    plung_listener_close(reactor->listeners[at].listener);
  }
  plung_free(reactor->listeners);
  plung_wakeup_close(&reactor->own_wakeup);
  plung_free(reactor->scratch);
  plung_secret_free(reactor->auth, sizeof(*reactor->auth));
  plung_free(reactor);
}
