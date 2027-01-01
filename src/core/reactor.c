/* Single-thread poll reactor — see include/plung/plung_reactor.h. */
#include <plung/plung_alloc.h>
#include <plung/plung_auth.h>
#include <plung/plung_conn.h>
#include <plung/plung_io.h>
#include <plung/plung_mem.h>
#include <plung/plung_reactor.h>
#include <plung/plung_wire.h>

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>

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
  plung_sock_t sock;
  plung_conn_t *conn;   /* NULL = free slot */
  uint64_t deadline_ms; /* closed when the clock reaches this */
  uint64_t progress_ms; /* last time something was received or sent */
  uint8_t peer_eof;     /* the peer finished sending */
  uint8_t peer_hung_up; /* poll reports a hang-up we are not reading off */
  uint8_t unfinished;   /* has more to do without waiting for an event */
  uint8_t served;       /* had its turn in this iteration */
  uint8_t lingering;    /* our side is shut down, waiting for the peer's EOF */
} reactor_slot_t;

struct plung_reactor {
  plung_sock_t listener;
  uint16_t port;
  uint16_t max_slots;
  uint16_t open_slots;
  uint32_t next_conn_id;
  uint64_t idle_timeout_ms;
  uint64_t accept_after_ms; /* listener is ignored before this time */
  uint64_t now;             /* clock reading shared by one iteration */
  uint64_t (*now_ms)(void *user);
  void *now_user;
  atomic_int stop;
  plung_auth_t *auth; /* from plung_secret_alloc() */
  plung_rate_limiter_t limiter;
  plung_conn_shared_t shared;
  plung_ready_pull_fn pull;
  const plung_wakeup_t *wakeup;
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
  plung_socket_close(slot->sock);
  plung_conn_destroy(slot->conn);
  slot->sock = PLUNG_INVALID_SOCK;
  slot->conn = NULL;
  reactor->open_slots--;
}

static void slot_open(plung_reactor_t *reactor, plung_sock_t sock) {
  uint16_t i;

  for (i = 0U; i < reactor->max_slots; i++) {
    reactor_slot_t *slot = &reactor->slots[i];
    if (slot->conn != NULL) {
      continue;
    }
    slot->conn = plung_conn_create(&reactor->shared, reactor->next_conn_id);
    if (slot->conn == NULL) {
      break; /* out of memory: refuse this client, keep serving the others */
    }
    reactor->next_conn_id++;
    if (reactor->next_conn_id == 0U) {
      reactor->next_conn_id = 1U;
    }
    slot->sock = sock;
    slot->progress_ms = reactor->now;
    slot->deadline_ms = reactor->now + reactor->idle_timeout_ms;
    slot->peer_eof = 0U;
    slot->peer_hung_up = 0U;
    slot->unfinished = 0U;
    slot->lingering = 0U;
    reactor->open_slots++;
    return;
  }
  plung_socket_close(sock);
}

static int output_pending(const reactor_slot_t *slot) {
  const uint8_t *span = NULL;
  return plung_conn_output(slot->conn, &span) > 0U;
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
/* Socket I/O for one connection                                       */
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
    int rc = plung_socket_read(slot->sock, reactor->scratch, (size_t)PLUNG_READER_CHUNK, &got);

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

/* Write until the socket or the output buffer is exhausted. Returns 0, or -1
 * to drop the connection. */
static int slot_flush(plung_reactor_t *reactor, reactor_slot_t *slot) {
  const uint8_t *span = NULL;
  size_t len;

  while ((len = plung_conn_output(slot->conn, &span)) > 0U) {
    size_t sent = 0U;
    int rc = plung_socket_write(slot->sock, span, len, &sent);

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
  return 0;
}

/*
 * Closing a socket that still has unread input makes the kernel send a reset,
 * which can destroy an ERR frame the peer has not read yet. So: stop sending,
 * then discard input until the peer closes too or LINGER_MS passes.
 */
static void begin_linger(const plung_reactor_t *reactor, reactor_slot_t *slot) {
  plung_socket_shutdown_write(slot->sock);
  slot->lingering = 1U;
  slot->deadline_ms = reactor->now + LINGER_MS;
}

/* Take over finished output. Returns the number of frames. */
static int slot_pull(const plung_reactor_t *reactor, const reactor_slot_t *slot) {
  int moved = 0;

  if (reactor->pull != NULL && plung_conn_is_busy(slot->conn) &&
      plung_conn_state(slot->conn) == PLUNG_CONN_READY) {
    moved = reactor->pull(reactor->shared.ready_user, slot->conn);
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
static int accept_pending(plung_reactor_t *reactor) {
  int turn;

  for (turn = 0; turn < ACCEPTS_PER_TURN && reactor->open_slots < reactor->max_slots; turn++) {
    plung_sock_t sock = PLUNG_INVALID_SOCK;
    int rc = plung_socket_accept(reactor->listener, &sock);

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
    slot_open(reactor, sock);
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

static size_t add_fd(plung_pollfd_t *fds, size_t nfds, plung_sock_t sock) {
  fds[nfds].fd = sock;
  fds[nfds].events = PLUNG_POLLIN;
  fds[nfds].revents = 0U;
  return nfds + 1U;
}

int plung_reactor_run_once(plung_reactor_t *reactor, int timeout_ms) {
  plung_pollfd_t fds[PLUNG_POLL_MAX_FDS];
  uint16_t slot_of[PLUNG_POLL_MAX_FDS];
  size_t nfds = 0U;
  size_t first_slot;
  size_t i;
  int listening;
  int woken;

  if (reactor == NULL) {
    return -1;
  }
  read_clock(reactor);
  listening = reactor->open_slots < reactor->max_slots && reactor->now >= reactor->accept_after_ms;
  if (listening) {
    nfds = add_fd(fds, nfds, reactor->listener);
  } else if (reactor->open_slots < reactor->max_slots) {
    wake_by(reactor, &timeout_ms, reactor->accept_after_ms);
  }
  if (reactor->wakeup != NULL) {
    nfds = add_fd(fds, nfds, reactor->wakeup->watched);
  }
  first_slot = nfds;
  for (i = 0U; i < reactor->max_slots; i++) {
    reactor_slot_t *slot = &reactor->slots[i];
    unsigned int events = 0U;

    if (slot->conn == NULL) {
      continue;
    }
    slot->served = 0U;
    if (plung_conn_is_busy(slot->conn) && !output_pending(slot)) {
      /* It waits for us, if it is still there. */
      slot->deadline_ms = slot->peer_hung_up ? slot->progress_ms + ABANDON_MS
                                             : reactor->now + reactor->idle_timeout_ms;
    }
    wake_by(reactor, &timeout_ms, slot->unfinished ? reactor->now : slot->deadline_ms);
    if (wants_read(slot)) {
      events |= PLUNG_POLLIN;
    } else if (slot->peer_hung_up) {
      /* A hang-up is reported on every poll whether asked for or not; leave
       * the socket out and retry the output on a timer instead of spinning. */
      wake_by(reactor, &timeout_ms, reactor->now + HANGUP_RETRY_MS);
      continue;
    }
    if (output_pending(slot)) {
      events |= PLUNG_POLLOUT;
    }
    fds[nfds].fd = slot->sock;
    fds[nfds].events = (uint16_t)events;
    fds[nfds].revents = 0U;
    slot_of[nfds] = (uint16_t)i;
    nfds++;
  }

  if (plung_poll(fds, nfds, timeout_ms) < 0) {
    return -1;
  }
  read_clock(reactor);

  woken = reactor->wakeup != NULL && fds[first_slot - 1U].revents != 0U;
  if (woken) {
    plung_wakeup_clear(reactor->wakeup); /* first, so that no later signal gets lost */
  }
  for (i = first_slot; i < nfds; i++) {
    if (fds[i].revents != 0U) {
      slot_service(reactor, &reactor->slots[slot_of[i]], fds[i].revents);
    }
  }
  service_others(reactor, woken);
  if (listening && fds[0].revents != 0U) {
    return accept_pending(reactor);
  }
  return 0;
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

static int configure(plung_reactor_t *reactor, const plung_reactor_opts_t *opts) {
  int max_connections =
      (opts->max_connections == 0) ? PLUNG_REACTOR_DEFAULT_CONNECTIONS : opts->max_connections;
  int idle_ms =
      (opts->idle_timeout_ms == 0) ? PLUNG_REACTOR_DEFAULT_IDLE_MS : opts->idle_timeout_ms;
  plung_conn_t *probe;
  uint16_t i;

  if (opts->auth == NULL || max_connections < 0 ||
      max_connections > PLUNG_REACTOR_MAX_CONNECTIONS || idle_ms < 0 ||
      (opts->ready_pull == NULL) != (opts->wakeup == NULL)) {
    return -1;
  }
  reactor->max_slots = (uint16_t)max_connections;
  reactor->idle_timeout_ms = (uint64_t)idle_ms;
  reactor->next_conn_id = 1U;
  reactor->now_ms = (opts->now_ms != NULL) ? opts->now_ms : default_clock;
  reactor->now_user = opts->now_user;
  reactor->auth = (plung_auth_t *)plung_secret_alloc(sizeof(*reactor->auth));
  if (reactor->auth == NULL) {
    return -1;
  }
  *reactor->auth = *opts->auth;
  plung_rate_limiter_init(&reactor->limiter, &opts->auth_limits);
  reactor->shared.auth = reactor->auth;
  reactor->shared.limiter = &reactor->limiter;
  reactor->shared.proto_min = (opts->proto_min == 0U) ? PLUNG_PROTO_MIN : opts->proto_min;
  reactor->shared.proto_max = (opts->proto_max == 0U) ? PLUNG_PROTO_MAX : opts->proto_max;
  reactor->shared.ready_handler = opts->ready_handler;
  reactor->shared.closed_handler = opts->closed_handler;
  reactor->shared.ready_user = opts->ready_user;
  reactor->shared.event = opts->event;
  reactor->shared.event_user = opts->event_user;
  reactor->pull = opts->ready_pull;
  reactor->wakeup = opts->wakeup;

  /* Reject an unusable protocol range now rather than on the first client. */
  probe = plung_conn_create(&reactor->shared, 0U);
  if (probe == NULL) {
    return -1;
  }
  plung_conn_destroy(probe);

  reactor->scratch = (uint8_t *)plung_malloc((size_t)PLUNG_READER_CHUNK);
  reactor->slots = (reactor_slot_t *)plung_calloc(reactor->max_slots, sizeof(*reactor->slots));
  if (reactor->scratch == NULL || reactor->slots == NULL) {
    return -1;
  }
  for (i = 0U; i < reactor->max_slots; i++) {
    reactor->slots[i].sock = PLUNG_INVALID_SOCK;
  }
  return 0;
}

plung_reactor_t *plung_reactor_create(const plung_reactor_opts_t *opts) {
  plung_reactor_t *reactor;
  plung_loopback_t family;

  if (opts == NULL) {
    return NULL;
  }
  reactor = (plung_reactor_t *)plung_calloc(1U, sizeof(*reactor));
  if (reactor == NULL) {
    return NULL;
  }
  reactor->listener = PLUNG_INVALID_SOCK;
  atomic_init(&reactor->stop, 0);
  reactor->port = opts->bind_port;
  family = ((int)opts->bind_family == 0) ? PLUNG_LOOPBACK_V4 : opts->bind_family;
  if (configure(reactor, opts) != 0 ||
      plung_socket_listen_loopback(family, &reactor->listener, &reactor->port) != 0) {
    plung_reactor_destroy(reactor);
    return NULL;
  }
  return reactor;
}

uint16_t plung_reactor_port(const plung_reactor_t *reactor) {
  return (reactor != NULL) ? reactor->port : 0U;
}

int plung_reactor_connection_count(const plung_reactor_t *reactor) {
  return (reactor != NULL) ? (int)reactor->open_slots : 0;
}

void plung_reactor_destroy(plung_reactor_t *reactor) {
  uint16_t i;

  if (reactor == NULL) {
    return;
  }
  plung_socket_close(reactor->listener);
  if (reactor->slots != NULL) {
    for (i = 0U; i < reactor->max_slots; i++) {
      if (reactor->slots[i].conn != NULL) {
        slot_close(reactor, &reactor->slots[i]);
      }
    }
    plung_free(reactor->slots);
  }
  plung_free(reactor->scratch);
  plung_secret_free(reactor->auth, sizeof(*reactor->auth));
  plung_free(reactor);
}
