/*
 * Wire primitives: big-endian helpers, frame encoder, incremental frame
 * reader, and the 9-type tagged value codec (docs/v1/wire-spec.md §2, §5,
 * §11). All parsing is bounds-checked safe-C (decisions.md #14): no
 * allocation happens before the 1 MiB cap is validated.
 */
#include <plung/plung_alloc.h>
#include <plung/plung_wire.h>

#include <string.h>

/* Initial reader buffer; grows geometrically up to the hard cap. */
#define PLUNG_READER_MIN_CAP 4096u
/*
 * One extra I/O chunk of headroom: a read may deliver the tail of a
 * maximum-size frame plus the start of the next one before the caller can
 * drain complete frames. Must match the reactor's read chunk size.
 */
#define PLUNG_READER_CHUNK 4096u
#define PLUNG_READER_HARD_CAP (PLUNG_FRAME_MAX_WIRE + PLUNG_READER_CHUNK)

/* ------------------------------------------------------------------ */
/* Big-endian primitives                                               */
/* ------------------------------------------------------------------ */

void plung_wire_put_u16(uint8_t *dst, uint16_t value) {
  dst[0] = (uint8_t)((value >> 8) & 0xFFu);
  dst[1] = (uint8_t)(value & 0xFFu);
}

void plung_wire_put_u32(uint8_t *dst, uint32_t value) {
  dst[0] = (uint8_t)((value >> 24) & 0xFFu);
  dst[1] = (uint8_t)((value >> 16) & 0xFFu);
  dst[2] = (uint8_t)((value >> 8) & 0xFFu);
  dst[3] = (uint8_t)(value & 0xFFu);
}

void plung_wire_put_u64(uint8_t *dst, uint64_t value) {
  dst[0] = (uint8_t)((value >> 56) & 0xFFu);
  dst[1] = (uint8_t)((value >> 48) & 0xFFu);
  dst[2] = (uint8_t)((value >> 40) & 0xFFu);
  dst[3] = (uint8_t)((value >> 32) & 0xFFu);
  dst[4] = (uint8_t)((value >> 24) & 0xFFu);
  dst[5] = (uint8_t)((value >> 16) & 0xFFu);
  dst[6] = (uint8_t)((value >> 8) & 0xFFu);
  dst[7] = (uint8_t)(value & 0xFFu);
}

uint16_t plung_wire_get_u16(const uint8_t *src) {
  return (uint16_t)(((uint16_t)src[0] << 8) | (uint16_t)src[1]);
}

uint32_t plung_wire_get_u32(const uint8_t *src) {
  return ((uint32_t)src[0] << 24) | ((uint32_t)src[1] << 16) | ((uint32_t)src[2] << 8) |
         (uint32_t)src[3];
}

uint64_t plung_wire_get_u64(const uint8_t *src) {
  return ((uint64_t)src[0] << 56) | ((uint64_t)src[1] << 48) | ((uint64_t)src[2] << 40) |
         ((uint64_t)src[3] << 32) | ((uint64_t)src[4] << 24) | ((uint64_t)src[5] << 16) |
         ((uint64_t)src[6] << 8) | (uint64_t)src[7];
}

/* ------------------------------------------------------------------ */
/* Version negotiation (wire-spec §11)                                 */
/* ------------------------------------------------------------------ */

int plung_version_negotiate(uint16_t client_min, uint16_t client_max, uint16_t daemon_min,
                            uint16_t daemon_max, uint16_t *chosen) {
  uint16_t low;
  uint16_t high;

  if (chosen == NULL) {
    return -1;
  }
  /* Inverted ranges are invalid, never silently reordered. */
  if (client_min > client_max || daemon_min > daemon_max) {
    return -1;
  }
  low = (client_min > daemon_min) ? client_min : daemon_min;
  high = (client_max < daemon_max) ? client_max : daemon_max;
  if (low > high) {
    return -1;
  }
  *chosen = high; /* highest mutually supported version */
  return 0;
}

/* ------------------------------------------------------------------ */
/* Frame encoding (wire-spec §2)                                       */
/* ------------------------------------------------------------------ */

int plung_frame_encode(uint8_t *dst, size_t cap, uint8_t type, const uint8_t *payload,
                       size_t payload_len, size_t *written) {
  size_t frame_len;
  size_t total;

  if (dst == NULL || written == NULL) {
    return -1;
  }
  if (payload == NULL && payload_len != 0U) {
    return -1;
  }
  /* frame_len covers version + type + payload. */
  if (plung_size_add(payload_len, 2U, &frame_len) != 0) {
    return -1;
  }
  if (frame_len > (size_t)PLUNG_MAX_FRAME) {
    return -1;
  }
  if (plung_size_add(frame_len, (size_t)PLUNG_FRAME_PREFIX, &total) != 0) {
    return -1;
  }
  if (total > cap) {
    return -1;
  }

  plung_wire_put_u32(dst, (uint32_t)frame_len);
  dst[4] = PLUNG_FRAME_VERSION;
  dst[5] = type;
  if (payload_len > 0U) {
    (void)memcpy(dst + PLUNG_FRAME_OVERHEAD, payload, payload_len);
  }
  *written = total;
  return 0;
}

/* ------------------------------------------------------------------ */
/* Incremental frame reader                                            */
/* ------------------------------------------------------------------ */

void plung_frame_reader_init(plung_frame_reader_t *reader) {
  if (reader == NULL) {
    return;
  }
  reader->buf = NULL;
  reader->cap = 0;
  reader->len = 0;
  reader->off = 0;
}

void plung_frame_reader_free(plung_frame_reader_t *reader) {
  if (reader == NULL) {
    return;
  }
  plung_free(reader->buf);
  plung_frame_reader_init(reader);
}

static int reader_grow(plung_frame_reader_t *reader, size_t needed) {
  size_t new_cap;
  uint8_t *fresh;

  if (needed > (size_t)PLUNG_READER_HARD_CAP) {
    return -1; /* hard cap: fail closed before allocating */
  }
  new_cap = (reader->cap == 0U) ? (size_t)PLUNG_READER_MIN_CAP : reader->cap;
  while (new_cap < needed) {
    size_t doubled;
    if (plung_size_mul(new_cap, 2U, &doubled) != 0) {
      return -1;
    }
    new_cap = doubled;
    if (new_cap > (size_t)PLUNG_READER_HARD_CAP) {
      new_cap = (size_t)PLUNG_READER_HARD_CAP;
      break;
    }
  }
  fresh = (uint8_t *)plung_malloc(new_cap);
  if (fresh == NULL) {
    return -1;
  }
  if (reader->len > 0U) {
    (void)memcpy(fresh, reader->buf + reader->off, reader->len);
  }
  plung_free(reader->buf);
  reader->buf = fresh;
  reader->cap = new_cap;
  reader->off = 0;
  return 0;
}

int plung_frame_reader_feed(plung_frame_reader_t *reader, const uint8_t *data, size_t len) {
  size_t needed;

  if (reader == NULL || (data == NULL && len != 0U)) {
    return -1;
  }
  if (len == 0U) {
    return 0;
  }
  /* Compact before growing so a drained buffer never forces a needless
   * allocation. */
  if (reader->off > 0U && reader->off == reader->len) {
    reader->off = 0;
    reader->len = 0;
  }
  if (plung_size_add(reader->len, len, &needed) != 0) {
    return -1;
  }
  if (needed > (size_t)PLUNG_READER_HARD_CAP) {
    return -1; /* caller failed to drain frames; fail closed */
  }
  if (reader->buf == NULL || needed > reader->cap) {
    /* Relocate existing unconsumed bytes into the grown buffer. */
    if (reader_grow(reader, needed) != 0) {
      return -1;
    }
  }
  (void)memcpy(reader->buf + reader->len, data, len);
  reader->len = needed;
  return 0;
}

int plung_frame_reader_next(plung_frame_reader_t *reader, plung_frame_view_t *out,
                            plung_frame_err_t *err) {
  size_t avail;
  const uint8_t *head;
  uint32_t frame_len;
  size_t total;

  if (reader == NULL || out == NULL || err == NULL) {
    return -1;
  }
  *err = PLUNG_FRAME_ERR_NONE;

  avail = reader->len - reader->off;
  if (avail < (size_t)PLUNG_FRAME_PREFIX) {
    return 0;
  }
  head = reader->buf + reader->off;
  frame_len = plung_wire_get_u32(head);

  /* Cap checked BEFORE any payload memory exists (wire-spec §2). */
  if (frame_len > (uint32_t)PLUNG_MAX_FRAME) {
    *err = PLUNG_FRAME_ERR_TOO_LARGE;
    return -1;
  }
  if (frame_len < 2U) {
    /* Cannot hold version + type: malformed length prefix. */
    *err = PLUNG_FRAME_ERR_MALFORMED;
    return -1;
  }
  if (plung_size_add((size_t)frame_len, (size_t)PLUNG_FRAME_PREFIX, &total) != 0) {
    *err = PLUNG_FRAME_ERR_MALFORMED;
    return -1;
  }
  if (avail < total) {
    return 0; /* partial frame: wait for more bytes */
  }

  out->version = head[4];
  out->type = head[5];
  out->payload = head + PLUNG_FRAME_OVERHEAD;
  out->payload_len = (size_t)frame_len - 2U;

  reader->off += total;
  if (reader->off == reader->len) {
    reader->off = 0;
    reader->len = 0;
  }
  return 1;
}

/* ------------------------------------------------------------------ */
/* UTF-8 validation (wire-spec §5: invalid UTF-8 in a string is a      */
/* protocol error). Rejects overlong forms, surrogates, and > U+10FFFF. */
/* ------------------------------------------------------------------ */

int plung_utf8_valid(const uint8_t *data, size_t len) {
  size_t i = 0;

  if (data == NULL && len != 0U) {
    return 0;
  }
  while (i < len) {
    uint8_t c = data[i];
    size_t extra;
    uint8_t second_min = 0x80u;
    uint8_t second_max = 0xBFu;
    size_t j;

    if (c <= 0x7Fu) {
      i++;
      continue;
    } else if (c >= 0xC2u && c <= 0xDFu) {
      extra = 1;
    } else if (c >= 0xE0u && c <= 0xEFu) {
      extra = 2;
      if (c == 0xE0u) {
        second_min = 0xA0u; /* no overlong 3-byte forms */
      } else if (c == 0xEDu) {
        second_max = 0x9Fu; /* no UTF-16 surrogates */
      }
    } else if (c >= 0xF0u && c <= 0xF4u) {
      extra = 3;
      if (c == 0xF0u) {
        second_min = 0x90u; /* no overlong 4-byte forms */
      } else if (c == 0xF4u) {
        second_max = 0x8Fu; /* no code points above U+10FFFF */
      }
    } else {
      return 0; /* C0/C1 continuation-byte misuse or byte > U+10FFFF */
    }

    if (len - i <= extra) {
      return 0; /* truncated sequence */
    }
    if (data[i + 1] < second_min || data[i + 1] > second_max) {
      return 0;
    }
    for (j = 2; j <= extra; j++) {
      if (data[i + j] < 0x80u || data[i + j] > 0xBFu) {
        return 0;
      }
    }
    i += extra + 1;
  }
  return 1;
}

/* ------------------------------------------------------------------ */
/* Tagged value codec (wire-spec §5)                                   */
/* ------------------------------------------------------------------ */

int plung_value_decode(const uint8_t *src, size_t len, size_t *off, plung_value_t *out) {
  size_t pos;
  uint8_t tag;
  size_t body;

  if (src == NULL || off == NULL || out == NULL) {
    return -1;
  }
  pos = *off;
  if (pos >= len) {
    return -1; /* truncated: no tag byte */
  }
  tag = src[pos];
  pos++;
  body = len - pos; /* bytes still available after the tag */

  (void)memset(out, 0, sizeof(*out));
  out->tag = tag;

  switch (tag) {
    case PLUNG_TAG_NULL:
      break;
    case PLUNG_TAG_INT64:
    case PLUNG_TAG_DATETIME:
      if (body < 8U) {
        return -1;
      }
      out->as.i64 = (int64_t)plung_wire_get_u64(src + pos);
      pos += 8;
      break;
    case PLUNG_TAG_FLOAT64: {
      uint64_t bits;
      if (body < 8U) {
        return -1;
      }
      bits = plung_wire_get_u64(src + pos);
      (void)memcpy(&out->as.f64, &bits, sizeof(bits)); /* raw IEEE-754 pattern */
      pos += 8;
      break;
    }
    case PLUNG_TAG_STRING:
    case PLUNG_TAG_BYTES: {
      uint32_t n;
      if (body < 4U) {
        return -1;
      }
      n = plung_wire_get_u32(src + pos);
      pos += 4;
      if ((uint64_t)n > (uint64_t)(len - pos)) {
        return -1; /* length prefix runs past the buffer */
      }
      out->as.buf.ptr = src + pos;
      out->as.buf.len = (size_t)n;
      if (tag == (uint8_t)PLUNG_TAG_STRING && !plung_utf8_valid(src + pos, (size_t)n)) {
        return -1; /* invalid UTF-8 is a protocol error (wire-spec §5) */
      }
      pos += (size_t)n;
      break;
    }
    case PLUNG_TAG_BOOL:
      if (body < 1U) {
        return -1;
      }
      if (src[pos] > 1U) {
        return -1; /* only 0x00 / 0x01 are defined */
      }
      out->as.boolean = src[pos];
      pos += 1;
      break;
    case PLUNG_TAG_DECIMAL:
      if (body < 9U) {
        return -1;
      }
      out->as.decimal.unscaled = (int64_t)plung_wire_get_u64(src + pos);
      pos += 8;
      out->as.decimal.scale = src[pos];
      if (out->as.decimal.scale > 18U) {
        return -1; /* scale bound 0..18 (wire-spec §5) */
      }
      pos += 1;
      break;
    case PLUNG_TAG_DATE:
      if (body < 4U) {
        return -1;
      }
      out->as.date_days = (int32_t)plung_wire_get_u32(src + pos);
      pos += 4;
      break;
    default:
      return -1; /* unknown tag */
  }

  *off = pos;
  return 0;
}

int plung_value_encode(const plung_value_t *value, uint8_t *dst, size_t cap, size_t *written) {
  size_t need = 1;

  if (value == NULL || dst == NULL || written == NULL) {
    return -1;
  }

  switch (value->tag) {
    case PLUNG_TAG_NULL:
      break;
    case PLUNG_TAG_INT64:
    case PLUNG_TAG_DATETIME:
    case PLUNG_TAG_FLOAT64:
      need += 8;
      break;
    case PLUNG_TAG_STRING:
    case PLUNG_TAG_BYTES:
      if (value->as.buf.ptr == NULL && value->as.buf.len != 0U) {
        return -1;
      }
      if (value->tag == (uint8_t)PLUNG_TAG_STRING &&
          !plung_utf8_valid(value->as.buf.ptr, value->as.buf.len)) {
        return -1;
      }
      need += 4 + value->as.buf.len;
      break;
    case PLUNG_TAG_BOOL:
      if (value->as.boolean > 1U) {
        return -1;
      }
      need += 1;
      break;
    case PLUNG_TAG_DECIMAL:
      if (value->as.decimal.scale > 18U) {
        return -1;
      }
      need += 9;
      break;
    case PLUNG_TAG_DATE:
      need += 4;
      break;
    default:
      return -1; /* unknown tag */
  }
  if (need > cap) {
    return -1;
  }

  dst[0] = value->tag;
  switch (value->tag) {
    case PLUNG_TAG_NULL:
      break;
    case PLUNG_TAG_INT64:
    case PLUNG_TAG_DATETIME:
      plung_wire_put_u64(dst + 1, (uint64_t)value->as.i64);
      break;
    case PLUNG_TAG_FLOAT64: {
      uint64_t bits;
      (void)memcpy(&bits, &value->as.f64, sizeof(bits));
      plung_wire_put_u64(dst + 1, bits);
      break;
    }
    case PLUNG_TAG_STRING:
    case PLUNG_TAG_BYTES:
      plung_wire_put_u32(dst + 1, (uint32_t)value->as.buf.len);
      if (value->as.buf.len > 0U) {
        (void)memcpy(dst + 5, value->as.buf.ptr, value->as.buf.len);
      }
      break;
    case PLUNG_TAG_BOOL:
      dst[1] = value->as.boolean;
      break;
    case PLUNG_TAG_DECIMAL:
      plung_wire_put_u64(dst + 1, (uint64_t)value->as.decimal.unscaled);
      dst[9] = value->as.decimal.scale;
      break;
    case PLUNG_TAG_DATE:
      plung_wire_put_u32(dst + 1, (uint32_t)value->as.date_days);
      break;
    default:
      return -1;
  }

  *written = need;
  return 0;
}
