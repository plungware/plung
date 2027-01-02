/*
 * Frame encoder and incremental frame reader (docs/v1/wire-spec.md §2).
 *
 * Every rejection is decided from the 6-byte header, before the payload is
 * buffered. The reader's buffer grows with the bytes actually received and is
 * bounded by PLUNG_READER_HARD_CAP; it is zeroized before it is released
 * because it can hold the auth token and application plaintext.
 */
#include <plung/plung_alloc.h>
#include <plung/plung_mem.h>
#include <plung/plung_wire.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Initial reader buffer; grows geometrically up to the hard cap. */
#define PLUNG_READER_MIN_CAP 4096U

void plung_frame_put_head(uint8_t type, uint8_t dst[PLUNG_FRAME_OVERHEAD], size_t payload_len) {
  plung_wire_put_u32(dst, (uint32_t)(payload_len + 2U));
  dst[4] = PLUNG_FRAME_VERSION;
  dst[5] = type;
}

int plung_frame_encode(uint8_t type, const uint8_t *payload, size_t payload_len, uint8_t *dst,
                       size_t cap, size_t *written) {
  size_t total = 0U;

  if (dst == NULL || written == NULL || (payload == NULL && payload_len != 0U)) {
    return -1;
  }
  if (payload_len > (size_t)PLUNG_MAX_PAYLOAD) {
    return -1;
  }
  if (plung_size_add(payload_len, (size_t)PLUNG_FRAME_OVERHEAD, &total) != 0 || total > cap) {
    return -1;
  }
  plung_frame_put_head(type, dst, payload_len);
  if (payload_len > 0U) {
    memcpy(dst + PLUNG_FRAME_OVERHEAD, payload, payload_len);
  }
  *written = total;
  return 0;
}

void plung_frame_reader_init(plung_frame_reader_t *reader) {
  if (reader == NULL) {
    return;
  }
  reader->buf = NULL;
  reader->cap = 0U;
  reader->end = 0U;
  reader->off = 0U;
}

void plung_frame_reader_free(plung_frame_reader_t *reader) {
  if (reader == NULL) {
    return;
  }
  if (reader->buf != NULL) {
    plung_memzero(reader->buf, reader->cap);
    plung_free(reader->buf);
  }
  plung_frame_reader_init(reader);
}

/* Move the unconsumed bytes to the front of the buffer. */
static void reader_compact(plung_frame_reader_t *reader) {
  size_t unread = reader->end - reader->off;

  if (reader->off == 0U) {
    return;
  }
  if (unread > 0U) {
    memmove(reader->buf, reader->buf + reader->off, unread);
  }
  reader->off = 0U;
  reader->end = unread;
}

/* Replace the buffer with one of at least `needed` bytes. Expects a compacted
 * reader (off == 0) and needed <= PLUNG_READER_HARD_CAP. */
static int reader_grow(plung_frame_reader_t *reader, size_t needed) {
  size_t new_cap = (reader->cap == 0U) ? (size_t)PLUNG_READER_MIN_CAP : reader->cap;
  uint8_t *fresh;

  while (new_cap < needed) {
    if (plung_size_mul(new_cap, 2U, &new_cap) != 0) {
      return -1;
    }
  }
  if (new_cap > (size_t)PLUNG_READER_HARD_CAP) {
    new_cap = (size_t)PLUNG_READER_HARD_CAP;
  }
  fresh = (uint8_t *)plung_malloc(new_cap);
  if (fresh == NULL) {
    return -1;
  }
  if (reader->buf != NULL) {
    memcpy(fresh, reader->buf, reader->end);
    plung_memzero(reader->buf, reader->cap);
    plung_free(reader->buf);
  }
  reader->buf = fresh;
  reader->cap = new_cap;
  return 0;
}

int plung_frame_reader_feed(plung_frame_reader_t *reader, const uint8_t *data, size_t len) {
  size_t needed = 0U;

  if (reader == NULL || (data == NULL && len != 0U)) {
    return -1;
  }
  if (len == 0U) {
    return 0;
  }
  if (plung_size_add(reader->end - reader->off, len, &needed) != 0 ||
      needed > (size_t)PLUNG_READER_HARD_CAP) {
    return -1; /* the caller failed to drain complete frames */
  }
  reader_compact(reader);
  if (needed > reader->cap && reader_grow(reader, needed) != 0) {
    return -1;
  }
  memcpy(reader->buf + reader->end, data, len);
  reader->end = needed;
  return 0;
}

static int msg_type_known(uint8_t type) {
  return type >= (uint8_t)PLUNG_MSG_HELLO && type <= (uint8_t)PLUNG_MSG_CONTROL_ANSWER;
}

int plung_frame_reader_peek(const plung_frame_reader_t *reader, plung_frame_head_t *out,
                            plung_frame_err_t *err) {
  const uint8_t *head;
  size_t avail;

  if (reader == NULL || out == NULL || err == NULL) {
    return -1;
  }
  *err = PLUNG_FRAME_ERR_NONE;
  avail = reader->end - reader->off;
  if (avail < (size_t)PLUNG_FRAME_PREFIX) {
    return 0;
  }
  head = reader->buf + reader->off;
  out->frame_len = plung_wire_get_u32(head);
  if (out->frame_len > (uint32_t)PLUNG_MAX_FRAME) {
    *err = PLUNG_FRAME_ERR_TOO_LARGE;
    return -1;
  }
  if (out->frame_len < 2U) {
    *err = PLUNG_FRAME_ERR_MALFORMED;
    return -1;
  }
  if (avail < (size_t)PLUNG_FRAME_OVERHEAD) {
    return 0;
  }
  out->version = head[4];
  out->type = head[5];
  if (out->version != PLUNG_FRAME_VERSION) {
    *err = PLUNG_FRAME_ERR_BAD_VERSION;
    return -1;
  }
  if (!msg_type_known(out->type)) {
    *err = PLUNG_FRAME_ERR_BAD_TYPE;
    return -1;
  }
  return 1;
}

int plung_frame_reader_next(plung_frame_reader_t *reader, plung_frame_view_t *out,
                            plung_frame_err_t *err) {
  plung_frame_head_t head;
  size_t total;
  int rc;

  if (out == NULL) {
    return -1;
  }
  rc = plung_frame_reader_peek(reader, &head, err);
  if (rc != 1) {
    return rc;
  }
  /* frame_len <= PLUNG_MAX_FRAME was just checked, so this cannot wrap. */
  total = (size_t)head.frame_len + (size_t)PLUNG_FRAME_PREFIX;
  if (reader->end - reader->off < total) {
    return 0; /* partial frame: wait for more bytes */
  }
  out->version = head.version;
  out->type = head.type;
  out->payload = reader->buf + reader->off + PLUNG_FRAME_OVERHEAD;
  out->payload_len = (size_t)head.frame_len - 2U;
  reader->off += total;
  return 1;
}

void plung_frame_reader_trim(plung_frame_reader_t *reader) {
  size_t used;

  if (reader == NULL || reader->buf == NULL) {
    return;
  }
  if (reader->off == reader->end) {
    plung_frame_reader_free(reader);
    return;
  }
  used = reader->end;
  reader_compact(reader);
  plung_memzero(reader->buf + reader->end, used - reader->end);
}
