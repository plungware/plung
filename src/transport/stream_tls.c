/*
 * TLS over loopback TCP (docs/v1.2.0/transport.md §4): a stream that encrypts and
 * decrypts around another stream.
 *
 * The public-key operations of a handshake take milliseconds, so the listener has
 * threads of its own for them. A session is used by one thread at a time: while
 * its stream is TLS_WORKING, the thread of the reactor does not touch it. The
 * number of connections that have not finished their handshake is limited; further
 * clients wait in the backlog of the socket and take no place from others.
 */
#include <plung/plung_address.h>
#include <plung/plung_alloc.h>
#include <plung/plung_bytes.h>
#include <plung/plung_io.h>
#include <plung/plung_status.h>
#include <plung/plung_stream.h>
#include <plung/plung_thread.h>
#include <plung/plung_tls.h>

#include "stream_impl.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Threads for handshakes. */
#define HANDSHAKE_THREADS 2U
/* Connections in a handshake at the same time. */
#define HANDSHAKES_MAX 16U
/* Bytes moved at a time between the session and the network. */
#define PIECE ((size_t)16U * 1024U)

typedef enum tls_state {
  TLS_HANDSHAKE = 0, /* waits for bytes of the other side */
  TLS_WORKING,       /* a thread computes the next step */
  TLS_OPEN,
  TLS_REFUSED, /* failed: an alert goes out, then the end of the peer is awaited */
  TLS_DEAD
} tls_state_t;

typedef struct tls_stream {
  plung_stream_t base;
  plung_stream_t *inner;
  const plung_tls_ops_t *ops;
  plung_tls_session_t *session;
  struct tls_listener *listener; /* NULL for a client, which has no threads */
  tls_state_t state;
  int counted;  /* in listener->handshakes */
  int drained;  /* the session has no more input to decrypt */
  int finished; /* the peer was told that nothing more will come */
  size_t out_off;
  size_t out_len;
  uint8_t out[PIECE]; /* encrypted bytes that the network has not taken yet */
  /* Under the mutex of the listener: */
  struct tls_stream *next; /* in the queue */
  int queued;
  int running;
  int orphaned; /* closed while it was running */
  plung_tls_result_t result;
} tls_stream_t;

typedef struct tls_listener {
  plung_listener_t base;
  plung_listener_t *inner;
  const plung_tls_context_t *context;
  const plung_wakeup_t *wakeup;
  unsigned int handshakes; /* reactor only */
  plung_mutex_t mutex;
  plung_cond_t work;
  tls_stream_t *first;
  tls_stream_t *last;
  int stopping;
  unsigned int threads;
  plung_thread_t thread[HANDSHAKE_THREADS];
} tls_listener_t;

/* ------------------------------------------------------------------ */
/* Handshakes on other threads                                         */
/* ------------------------------------------------------------------ */

static void free_stream(tls_stream_t *stream) {
  stream->ops->end(stream->session);
  plung_free(stream);
}

/* The next stream in the queue, or NULL when it is time to stop. */
static tls_stream_t *take_work(tls_listener_t *listener) {
  tls_stream_t *stream;

  plung_mutex_lock(&listener->mutex);
  while (listener->first == NULL && !listener->stopping) {
    plung_cond_wait(&listener->work, &listener->mutex);
  }
  stream = listener->first;
  if (stream != NULL) {
    listener->first = stream->next;
    if (listener->first == NULL) {
      listener->last = NULL;
    }
    stream->next = NULL;
    stream->queued = 0;
    stream->running = 1;
  }
  plung_mutex_unlock(&listener->mutex);
  return stream;
}

static void do_handshakes(void *arg) {
  tls_listener_t *listener = (tls_listener_t *)arg;
  tls_stream_t *stream;

  while ((stream = take_work(listener)) != NULL) {
    const plung_tls_result_t result = stream->ops->handshake(stream->session);
    int orphaned;

    plung_mutex_lock(&listener->mutex);
    stream->running = 0;
    stream->result = result;
    orphaned = stream->orphaned;
    if (!orphaned) {
      plung_wakeup_signal(listener->wakeup);
    }
    plung_mutex_unlock(&listener->mutex);
    if (orphaned) {
      free_stream(stream);
    }
  }
}

static void queue_work(tls_stream_t *stream) {
  tls_listener_t *listener = stream->listener;

  plung_mutex_lock(&listener->mutex);
  if (listener->last != NULL) {
    listener->last->next = stream;
  } else {
    listener->first = stream;
  }
  listener->last = stream;
  stream->queued = 1;
  plung_cond_signal(&listener->work);
  plung_mutex_unlock(&listener->mutex);
}

/* Take a stream out of the queue, or leave it to the thread that has it. Returns 1
 * if the caller may free it. */
static int give_up_work(tls_stream_t *stream) {
  tls_listener_t *listener = stream->listener;
  tls_stream_t *before = NULL;
  tls_stream_t *at;
  int is_ours;

  plung_mutex_lock(&listener->mutex);
  if (stream->queued) {
    for (at = listener->first; at != stream; at = at->next) {
      before = at;
    }
    if (before != NULL) {
      before->next = stream->next;
    } else {
      listener->first = stream->next;
    }
    if (listener->last == stream) {
      listener->last = before;
    }
    stream->queued = 0;
  }
  is_ours = !stream->running;
  stream->orphaned = stream->running;
  plung_mutex_unlock(&listener->mutex);
  return is_ours;
}

/* ------------------------------------------------------------------ */
/* Moving encrypted bytes                                              */
/* ------------------------------------------------------------------ */

static int tls_unsent(const plung_stream_t *base) {
  const tls_stream_t *stream = (const tls_stream_t *)base;

  if (stream->state == TLS_DEAD) {
    return 0;
  }
  return stream->out_off < stream->out_len ||
         (stream->state != TLS_WORKING && stream->ops->pending(stream->session)) ||
         plung_stream_unsent(stream->inner);
}

static int tls_flush(plung_stream_t *base) {
  tls_stream_t *stream = (tls_stream_t *)base;

  if (stream->state == TLS_DEAD) {
    return PLUNG_IO_EOF;
  }
  for (;;) {
    size_t sent = 0U;
    int rc;

    if (stream->out_off == stream->out_len) {
      stream->out_off = 0U;
      stream->out_len = (stream->state == TLS_WORKING)
                            ? 0U
                            : stream->ops->take(stream->session, stream->out, sizeof(stream->out));
      if (stream->out_len == 0U) {
        return plung_stream_flush(stream->inner);
      }
    }
    rc = plung_stream_write(stream->inner, stream->out + stream->out_off,
                            stream->out_len - stream->out_off, &sent);
    if (rc != PLUNG_IO_OK) {
      return rc;
    }
    stream->out_off += sent;
  }
}

/* Read from the network into the session. Returns PLUNG_IO_OK if there is something
 * new in it. */
static int fill(tls_stream_t *stream) {
  uint8_t piece[PIECE];
  size_t room = stream->ops->room(stream->session);
  size_t got = 0U;
  int rc;

  if (room == 0U) {
    return PLUNG_IO_WOULDBLOCK;
  }
  rc = plung_stream_read(stream->inner, piece, (room < sizeof(piece)) ? room : sizeof(piece), &got);
  if (rc == PLUNG_IO_OK && stream->ops->give(stream->session, piece, got) != got) {
    return PLUNG_IO_ERROR; /* cannot happen: there was room */
  }
  return rc;
}

/* ------------------------------------------------------------------ */
/* Handshake, on the thread of the reactor                             */
/* ------------------------------------------------------------------ */

static void leave_handshake(tls_stream_t *stream) {
  if (stream->counted && stream->listener != NULL) {
    stream->counted = 0;
    stream->listener->handshakes--;
  }
}

/* After an alert, tell the peer that nothing follows. Closing at once could make
 * the system drop the alert. */
static void finish_refusal(tls_stream_t *stream) {
  const int rc = tls_flush(&stream->base);

  if (rc == PLUNG_IO_OK && !stream->finished) {
    stream->finished = 1;
    plung_stream_finish(stream->inner);
  } else if (rc != PLUNG_IO_OK && rc != PLUNG_IO_WOULDBLOCK) {
    stream->state = TLS_DEAD;
  }
}

static void handshake_result(tls_stream_t *stream, plung_tls_result_t result) {
  switch (result) {
  case PLUNG_TLS_OK:
    stream->state = TLS_OPEN;
    leave_handshake(stream);
    break;
  case PLUNG_TLS_MORE:
    stream->state = TLS_HANDSHAKE;
    break;
  default:
    stream->state = TLS_REFUSED;
    finish_refusal(stream);
    return;
  }
  (void)tls_flush(&stream->base); /* a failure shows when reading */
}

static void next_step(tls_stream_t *stream) {
  if (stream->listener == NULL) {
    handshake_result(stream, stream->ops->handshake(stream->session));
  } else {
    stream->state = TLS_WORKING;
    queue_work(stream);
  }
}

/* Look whether the other thread is done. */
static void collect(tls_stream_t *stream) {
  tls_listener_t *listener = stream->listener;
  plung_tls_result_t result;
  int done;

  if (stream->state != TLS_WORKING) {
    return;
  }
  plung_mutex_lock(&listener->mutex);
  done = !stream->queued && !stream->running;
  result = stream->result;
  plung_mutex_unlock(&listener->mutex);
  if (done) {
    handshake_result(stream, result);
  }
}

static void go_on(tls_stream_t *stream, unsigned int revents) {
  uint8_t piece[1024];
  size_t got = 0U;
  int rc;

  if (stream->state == TLS_REFUSED) {
    finish_refusal(stream);
    do {
      rc = plung_stream_read(stream->inner, piece, sizeof(piece), &got);
    } while (rc == PLUNG_IO_OK);
    if (rc != PLUNG_IO_WOULDBLOCK) {
      stream->state = TLS_DEAD;
    }
    return;
  }
  if ((revents & PLUNG_POLLOUT) != 0U && tls_flush(&stream->base) == PLUNG_IO_OK) {
    next_step(stream); /* it may have been waiting for room */
    return;
  }
  if ((revents & (PLUNG_POLLIN | PLUNG_POLLERR)) != 0U) {
    rc = fill(stream);
    if (rc == PLUNG_IO_OK) {
      next_step(stream);
    } else if (rc != PLUNG_IO_WOULDBLOCK) {
      stream->state = TLS_DEAD;
    }
  }
}

static int is_shaking_hands(const tls_stream_t *stream) {
  return stream->state == TLS_HANDSHAKE || stream->state == TLS_REFUSED;
}

/* ------------------------------------------------------------------ */
/* Stream                                                              */
/* ------------------------------------------------------------------ */

static int tls_read(plung_stream_t *base, void *buf, size_t len, size_t *nread) {
  tls_stream_t *stream = (tls_stream_t *)base;

  *nread = 0U;
  while (stream->state == TLS_OPEN) {
    size_t count = len;
    int rc;

    switch (stream->ops->read(stream->session, (uint8_t *)buf, &count)) {
    case PLUNG_TLS_OK:
      stream->drained = 0;
      *nread = count;
      return PLUNG_IO_OK;
    case PLUNG_TLS_MORE:
      break;
    case PLUNG_TLS_EOF:
      return PLUNG_IO_EOF;
    default:
      (void)tls_flush(base); /* the alert, if the network takes it at once */
      return PLUNG_IO_ERROR;
    }
    rc = fill(stream);
    if (rc != PLUNG_IO_OK) {
      stream->drained = (rc == PLUNG_IO_WOULDBLOCK);
      return rc;
    }
  }
  return (stream->state == TLS_DEAD) ? PLUNG_IO_EOF : PLUNG_IO_WOULDBLOCK;
}

static int tls_write(plung_stream_t *base, const void *buf, size_t len, size_t *nsent) {
  tls_stream_t *stream = (tls_stream_t *)base;
  int rc;

  *nsent = 0U;
  if (stream->state != TLS_OPEN) {
    return (stream->state == TLS_DEAD) ? PLUNG_IO_EOF : PLUNG_IO_WOULDBLOCK;
  }
  rc = tls_flush(base);
  if (rc != PLUNG_IO_OK) {
    return rc; /* nothing is taken while the last piece is on its way */
  }
  switch (stream->ops->write(stream->session, plung_bytes(buf, len), nsent)) {
  case PLUNG_TLS_OK:
    break;
  case PLUNG_TLS_MORE:
    return PLUNG_IO_WOULDBLOCK;
  default:
    return PLUNG_IO_ERROR;
  }
  rc = tls_flush(base);
  return (rc == PLUNG_IO_WOULDBLOCK) ? PLUNG_IO_OK : rc;
}

static void tls_finish(plung_stream_t *base) {
  tls_stream_t *stream = (tls_stream_t *)base;

  if (stream->state == TLS_OPEN) {
    stream->ops->finish(stream->session);
    (void)tls_flush(base);
  }
  plung_stream_finish(stream->inner);
}

static void tls_close(plung_stream_t *base) {
  tls_stream_t *stream = (tls_stream_t *)base;

  leave_handshake(stream);
  plung_stream_close(stream->inner);
  stream->inner = NULL;
  if (stream->listener == NULL || give_up_work(stream)) {
    free_stream(stream);
  }
}

static unsigned int possible(const tls_stream_t *stream, unsigned int want) {
  unsigned int bits = 0U;

  if (stream->state == TLS_DEAD) {
    return want | PLUNG_POLLERR | PLUNG_POLLIN;
  }
  if (stream->state == TLS_OPEN) {
    if (!stream->drained) {
      bits |= want & PLUNG_POLLIN;
    }
    if (!tls_unsent(&stream->base)) {
      bits |= want & PLUNG_POLLOUT;
    }
  }
  return bits;
}

static int tls_watch(plung_stream_t *base, unsigned int want, plung_pollfd_t *fd) {
  tls_stream_t *stream = (tls_stream_t *)base;
  unsigned int events = 0U;

  collect(stream);
  if (possible(stream, want) != 0U) {
    return 1;
  }
  if (stream->state == TLS_WORKING) {
    return 0; /* the other thread signals the wake-up */
  }
  /* Without room, the peer has to read before anything of it is read. */
  if ((is_shaking_hands(stream) || (want & PLUNG_POLLIN) != 0U) &&
      stream->ops->room(stream->session) > 0U) {
    events |= PLUNG_POLLIN;
  }
  if (tls_unsent(base)) {
    events |= PLUNG_POLLOUT;
  }
  return plung_stream_watch(stream->inner, events, fd);
}

static unsigned int tls_ready(plung_stream_t *base, const stream_poll_t *poll) {
  tls_stream_t *stream = (tls_stream_t *)base;
  const unsigned int want = poll->want;
  unsigned int inner = PLUNG_POLLIN | PLUNG_POLLOUT;

  collect(stream);
  if (stream->state == TLS_WORKING || stream->state == TLS_DEAD) {
    return possible(stream, want);
  }
  inner = plung_stream_ready(stream->inner, inner, poll->revents);
  if (is_shaking_hands(stream)) {
    if (inner != 0U) {
      go_on(stream, inner);
    }
    return possible(stream, want);
  }
  if ((inner & PLUNG_POLLOUT) != 0U) {
    (void)tls_flush(base);
  }
  return possible(stream, want) | (inner & ((want & PLUNG_POLLIN) | PLUNG_POLLERR));
}

static const stream_ops_t tls_ops = {
    .read = tls_read,
    .write = tls_write,
    .flush = tls_flush,
    .unsent = tls_unsent,
    .finish = tls_finish,
    .close = tls_close,
    .watch = tls_watch,
    .ready = tls_ready,
};

/* Takes `inner` over, also if this fails. */
static tls_stream_t *make_stream(plung_stream_t *inner, const plung_tls_context_t *context,
                                 const char *server_name) {
  tls_stream_t *stream = (tls_stream_t *)plung_calloc(1U, sizeof(*stream));

  if (stream != NULL) {
    stream->session = context->ops->begin(context, server_name);
  }
  if (stream == NULL || stream->session == NULL) {
    plung_free(stream);
    plung_stream_close(inner);
    return NULL;
  }
  stream->base.ops = &tls_ops;
  stream->base.peer = *plung_stream_peer(inner);
  stream->inner = inner;
  stream->ops = context->ops;
  return stream;
}

/* ------------------------------------------------------------------ */
/* Listener                                                            */
/* ------------------------------------------------------------------ */

static void tls_listener_close(plung_listener_t *base) {
  tls_listener_t *listener = (tls_listener_t *)base;
  unsigned int i;

  plung_listener_close(listener->inner);
  plung_mutex_lock(&listener->mutex);
  listener->stopping = 1;
  plung_cond_broadcast(&listener->work);
  plung_mutex_unlock(&listener->mutex);
  for (i = 0U; i < listener->threads; i++) {
    plung_thread_join(&listener->thread[i]);
  }
  plung_cond_destroy(&listener->work);
  plung_mutex_destroy(&listener->mutex);
  plung_free(listener);
}

static int tls_listener_watch(plung_listener_t *base, plung_pollfd_t *fd) {
  tls_listener_t *listener = (tls_listener_t *)base;
  return (listener->handshakes < HANDSHAKES_MAX) ? plung_listener_watch(listener->inner, fd) : 0;
}

static int tls_listener_ready(plung_listener_t *base, unsigned int revents) {
  const tls_listener_t *listener = (const tls_listener_t *)base;
  return listener->handshakes < HANDSHAKES_MAX && plung_listener_ready(listener->inner, revents);
}

static int tls_listener_accept(plung_listener_t *base, plung_stream_t **out) {
  tls_listener_t *listener = (tls_listener_t *)base;
  plung_stream_t *inner = NULL;
  tls_stream_t *stream;
  int rc;

  if (listener->handshakes >= HANDSHAKES_MAX) {
    return PLUNG_IO_WOULDBLOCK;
  }
  rc = plung_listener_accept(listener->inner, &inner);
  if (rc != PLUNG_IO_OK) {
    return rc;
  }
  stream = make_stream(inner, listener->context, NULL);
  if (stream == NULL) {
    return PLUNG_IO_EXHAUSTED;
  }
  stream->listener = listener;
  stream->counted = 1;
  listener->handshakes++;
  *out = &stream->base;
  return PLUNG_IO_OK;
}

static const listener_ops_t tls_listener_calls = {
    .close = tls_listener_close,
    .watch = tls_listener_watch,
    .ready = tls_listener_ready,
    .accept = tls_listener_accept,
};

plung_open_result_t tls_listen(const plung_listen_opts_t *opts, plung_listener_t **out) {
  tls_listener_t *listener;
  plung_open_result_t rc;

  if (opts->tls == NULL || opts->wakeup == NULL) {
    return PLUNG_OPEN_UNSUPPORTED;
  }
  listener = (tls_listener_t *)plung_calloc(1U, sizeof(*listener));
  if (listener == NULL || plung_mutex_init(&listener->mutex) != PLUNG_OK) {
    plung_free(listener);
    return PLUNG_OPEN_FAILED;
  }
  if (plung_cond_init(&listener->work) != PLUNG_OK) {
    plung_mutex_destroy(&listener->mutex);
    plung_free(listener);
    return PLUNG_OPEN_FAILED;
  }
  listener->base.ops = &tls_listener_calls;
  listener->context = opts->tls;
  listener->wakeup = opts->wakeup;
  rc = tcp_listen(opts, &listener->inner);
  while (rc == PLUNG_OPEN_OK && listener->threads < HANDSHAKE_THREADS) {
    if (plung_thread_start(&listener->thread[listener->threads], do_handshakes, listener) !=
        PLUNG_OK) {
      rc = PLUNG_OPEN_FAILED;
    } else {
      listener->threads++;
    }
  }
  if (rc != PLUNG_OPEN_OK) {
    tls_listener_close(&listener->base);
    return rc;
  }
  listener->base.address = *plung_listener_address(listener->inner);
  *out = &listener->base;
  return PLUNG_OPEN_OK;
}

/* ------------------------------------------------------------------ */
/* Client                                                              */
/* ------------------------------------------------------------------ */

plung_open_result_t tls_connect(const plung_connect_opts_t *opts, plung_stream_t **out) {
  const char *name = (opts->address->family == PLUNG_LOOPBACK_V6) ? "::1" : "127.0.0.1";
  plung_stream_t *inner = NULL;
  plung_open_result_t rc;
  tls_stream_t *stream;

  if (opts->tls == NULL) {
    return PLUNG_OPEN_UNSUPPORTED;
  }
  rc = tcp_connect(opts, &inner);
  if (rc != PLUNG_OPEN_OK) {
    return rc;
  }
  stream = make_stream(inner, opts->tls, (opts->server_name != NULL) ? opts->server_name : name);
  if (stream == NULL) {
    return PLUNG_OPEN_FAILED;
  }
  next_step(stream); /* a client speaks first */
  *out = &stream->base;
  return PLUNG_OPEN_OK;
}
