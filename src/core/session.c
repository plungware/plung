/* What the engine keeps for one client, see engine_impl.h. */
#include <plung/plung_alloc.h>
#include <plung/plung_bytes.h>
#include <plung/plung_err.h>
#include <plung/plung_mem.h>
#include <plung/plung_statement.h>
#include <plung/plung_wire.h>

#include "engine_impl.h"

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* ---- frames ---- */

frame_t *frame_create(uint8_t type, plung_bytes_t payload) {
  frame_t *frame = (frame_t *)plung_malloc(sizeof(*frame) + payload.len);

  if (frame == NULL) {
    return NULL;
  }
  frame->next = NULL;
  frame->type = type;
  frame->len = payload.len;
  if (payload.len > 0U) {
    memcpy(frame->payload, payload.ptr, payload.len);
  }
  return frame;
}

void frame_destroy(frame_t *frame) {
  if (frame != NULL) {
    plung_memzero(frame->payload, frame->len);
    plung_free(frame);
  }
}

void frame_append(frame_list_t *list, frame_t *frame) {
  if (list->tail == NULL) {
    list->head = frame;
  } else {
    list->tail->next = frame;
  }
  list->tail = frame;
  list->count++;
  list->bytes += frame->len;
}

frame_t *frame_take(frame_list_t *list) {
  frame_t *frame = list->head;

  if (frame != NULL) {
    list->head = frame->next;
    if (list->head == NULL) {
      list->tail = NULL;
    }
    frame->next = NULL;
    list->count--;
    list->bytes -= frame->len;
  }
  return frame;
}

void frame_list_clear(frame_list_t *list) {
  frame_t *frame;

  while ((frame = frame_take(list)) != NULL) {
    frame_destroy(frame);
  }
}

void frame_list_move(frame_list_t *to, frame_list_t *from) {
  while (from->head != NULL) {
    frame_append(to, frame_take(from));
  }
}

/* ---- handles ---- */

static void drop(session_t *session, handle_t *handle) {
  if (handle->id == 0U) {
    return;
  }
  plung_memzero(handle->request, handle->request_len); /* SQL may contain literals */
  plung_free(handle->request);
  plung_memzero(handle->description, handle->description_len);
  plung_free(handle->description);
  session->handle_bytes -= handle->request_len + handle->description_len;
  memset(handle, 0, sizeof(*handle));
}

handle_t *session_find_handle(session_t *session, uint32_t id) {
  uint32_t i;

  for (i = 0U; id != 0U && i < PLUNG_STMT_CACHE_CAP; i++) {
    if (session->handles[i].id == id) {
      session->clock++;
      session->handles[i].last_use = session->clock;
      return &session->handles[i];
    }
  }
  return NULL;
}

void session_drop_handle(session_t *session, uint32_t id) {
  handle_t *handle = session_find_handle(session, id);

  if (handle != NULL) {
    drop(session, handle);
  }
}

/* The handle used least recently, or NULL if there is none; `unused` receives
 * a free entry, if any. */
static handle_t *find_oldest(session_t *session, handle_t **unused) {
  handle_t *oldest = NULL;
  uint32_t i;

  *unused = NULL;
  for (i = 0U; i < PLUNG_STMT_CACHE_CAP; i++) {
    handle_t *handle = &session->handles[i];
    if (handle->id == 0U) {
      *unused = handle;
    } else if (oldest == NULL || handle->last_use < oldest->last_use) {
      oldest = handle;
    }
  }
  return oldest;
}

/* Ids count up, so an evicted one does not mean another statement soon. */
static uint32_t next_id(session_t *session) {
  do {
    session->last_id++;
  } while (session->last_id == 0U || session->last_id == PLUNG_ERR_STMT_NONE ||
           session_find_handle(session, session->last_id) != NULL);
  return session->last_id;
}

uint32_t session_add_handle(session_t *session, plung_stmt_class_t kind,
                            const plung_buf_t *description) {
  size_t bytes = session->payload_len + description->len;
  uint32_t id = next_id(session);
  handle_t *unused = NULL;
  handle_t *oldest = find_oldest(session, &unused);

  while (oldest != NULL && (unused == NULL || session->handle_bytes + bytes > HANDLE_BYTES_MAX)) {
    drop(session, oldest);
    oldest = find_oldest(session, &unused);
  }
  session->clock++;
  unused->id = id;
  unused->kind = kind;
  unused->last_use = session->clock;
  unused->request = session->payload;
  unused->request_len = session->payload_len;
  unused->description = description->ptr;
  unused->description_len = description->len;
  session->handle_bytes += bytes;
  session->payload = NULL;
  session->payload_len = 0U;
  return id;
}

/* ---- sessions ---- */

session_t *session_create(uint32_t conn_id) {
  session_t *session = (session_t *)plung_calloc(1U, sizeof(*session));

  if (session != NULL) {
    atomic_init(&session->closed, 0);
    session->conn_id = conn_id;
  }
  return session;
}

void session_drop_request(session_t *session) {
  if (session->payload != NULL) {
    plung_memzero(session->payload, session->payload_len);
    plung_free(session->payload);
  }
  session->payload = NULL;
  session->payload_len = 0U;
}

void session_destroy(session_t *session) {
  uint32_t i;

  if (session == NULL) {
    return;
  }
  for (i = 0U; i < PLUNG_STMT_CACHE_CAP; i++) {
    drop(session, &session->handles[i]);
  }
  session_drop_request(session);
  frame_list_clear(&session->out);
  plung_free(session);
}
