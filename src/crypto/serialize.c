/*
 * Canonical type serialization — the 9-tag set of wire-spec §5
 * (decision #13). Type byte first, fixed big-endian, no padding, no
 * allocation. Round-trips are bit-exact for every tag, including
 * INT64_MIN/MAX, decimal scales 0 and 18, IEEE-754 edge bit patterns,
 * and the empty string/blob.
 */
#include <plung/plung_serialize.h>

#include "bytes_util.h"

#include <string.h>

/* Body size (excluding the tag byte) + validation of value-specific
 * invariants (scale range, bool domain, pointer/length agreement). */
static int value_body_size(const plung_value_t *v, size_t *out) {
  size_t n;

  if (v == NULL || out == NULL) {
    return PLUNG_ERR_ARG;
  }
  switch (v->tag) {
    case PLUNG_TAG_NULL:
      *out = 0U;
      return PLUNG_OK;
    case PLUNG_TAG_INT64:
    case PLUNG_TAG_FLOAT64:
    case PLUNG_TAG_DATETIME:
      *out = 8U;
      return PLUNG_OK;
    case PLUNG_TAG_DATE:
      *out = 4U;
      return PLUNG_OK;
    case PLUNG_TAG_BOOL:
      if (v->as.boolean > 1U) {
        return PLUNG_ERR_ARG;
      }
      *out = 1U;
      return PLUNG_OK;
    case PLUNG_TAG_DECIMAL:
      if (v->as.decimal.scale > PLUNG_DECIMAL_SCALE_MAX) {
        return PLUNG_ERR_ARG; /* scale is bounded 0..18 (wire-spec §10) */
      }
      *out = 9U;
      return PLUNG_OK;
    case PLUNG_TAG_STRING:
    case PLUNG_TAG_BYTES:
      if (v->as.blob.ptr == NULL && v->as.blob.len > 0U) {
        return PLUNG_ERR_ARG;
      }
      if (plung_size_add(4U, (size_t)v->as.blob.len, &n) != 0) {
        return PLUNG_ERR_RANGE;
      }
      *out = n;
      return PLUNG_OK;
    default:
      return PLUNG_ERR_ARG;
  }
}

int plung_serialized_size(const plung_value_t *v, size_t *out) {
  size_t body = 0U;
  int rc;

  if (out == NULL) {
    return PLUNG_ERR_ARG;
  }
  rc = value_body_size(v, &body);
  if (rc != PLUNG_OK) {
    return rc;
  }
  return plung_size_add(1U, body, out) == 0 ? PLUNG_OK : PLUNG_ERR_RANGE;
}

int plung_serialize_value(const plung_value_t *v, uint8_t *out, size_t cap, size_t *written) {
  size_t body = 0U;
  size_t total = 0U;
  size_t off;
  uint64_t bits;
  int rc;

  if (out == NULL || written == NULL) {
    return PLUNG_ERR_ARG;
  }
  rc = plung_serialized_size(v, &total);
  if (rc != PLUNG_OK) {
    return rc;
  }
  if (cap < total) {
    return PLUNG_ERR_RANGE;
  }
  rc = value_body_size(v, &body);
  if (rc != PLUNG_OK) {
    return rc;
  }

  out[0] = v->tag;
  off = 1U;
  switch (v->tag) {
    case PLUNG_TAG_NULL:
      break;
    case PLUNG_TAG_INT64:
    case PLUNG_TAG_DATETIME:
      plung_put_i64_be(out + off, v->as.i64);
      break;
    case PLUNG_TAG_FLOAT64:
      /* Exact IEEE-754 bit pattern — never a textual rendering. */
      memcpy(&bits, &v->as.f64, sizeof(bits));
      plung_put_u64_be(out + off, bits);
      break;
    case PLUNG_TAG_DATE:
      plung_put_i32_be(out + off, v->as.date_days);
      break;
    case PLUNG_TAG_BOOL:
      out[off] = v->as.boolean;
      break;
    case PLUNG_TAG_DECIMAL:
      plung_put_i64_be(out + off, v->as.decimal.unscaled);
      out[off + 8U] = v->as.decimal.scale;
      break;
    case PLUNG_TAG_STRING:
    case PLUNG_TAG_BYTES:
      plung_put_u32_be(out + off, v->as.blob.len);
      if (v->as.blob.len > 0U) {
        memcpy(out + off + 4U, v->as.blob.ptr, v->as.blob.len);
      }
      break;
    default:
      return PLUNG_ERR_ARG; /* unreachable: value_body_size checked */
  }
  *written = total;
  return PLUNG_OK;
}

int plung_deserialize_value(const uint8_t *buf, size_t len, plung_value_t *v,
                            size_t *consumed) {
  uint32_t n;
  size_t remaining;

  if (buf == NULL || v == NULL || consumed == NULL) {
    return PLUNG_ERR_ARG;
  }
  if (len < 1U) {
    return PLUNG_ERR_FORMAT;
  }
  memset(v, 0, sizeof(*v));
  v->tag = buf[0];
  remaining = len - 1U;

  switch (v->tag) {
    case PLUNG_TAG_NULL:
      *consumed = 1U;
      return PLUNG_OK;

    case PLUNG_TAG_INT64:
    case PLUNG_TAG_DATETIME:
      if (remaining < 8U) {
        return PLUNG_ERR_FORMAT;
      }
      v->as.i64 = plung_get_i64_be(buf + 1);
      *consumed = 9U;
      return PLUNG_OK;

    case PLUNG_TAG_FLOAT64: {
      uint64_t bits;
      if (remaining < 8U) {
        return PLUNG_ERR_FORMAT;
      }
      bits = plung_get_u64_be(buf + 1);
      memcpy(&v->as.f64, &bits, sizeof(bits));
      *consumed = 9U;
      return PLUNG_OK;
    }

    case PLUNG_TAG_DATE:
      if (remaining < 4U) {
        return PLUNG_ERR_FORMAT;
      }
      v->as.date_days = plung_get_i32_be(buf + 1);
      *consumed = 5U;
      return PLUNG_OK;

    case PLUNG_TAG_BOOL:
      if (remaining < 1U) {
        return PLUNG_ERR_FORMAT;
      }
      if (buf[1] > 1U) {
        return PLUNG_ERR_FORMAT; /* bool body is exactly 0x00/0x01 */
      }
      v->as.boolean = buf[1];
      *consumed = 2U;
      return PLUNG_OK;

    case PLUNG_TAG_DECIMAL:
      if (remaining < 9U) {
        return PLUNG_ERR_FORMAT;
      }
      v->as.decimal.unscaled = plung_get_i64_be(buf + 1);
      v->as.decimal.scale = buf[9];
      if (v->as.decimal.scale > PLUNG_DECIMAL_SCALE_MAX) {
        return PLUNG_ERR_FORMAT;
      }
      *consumed = 10U;
      return PLUNG_OK;

    case PLUNG_TAG_STRING:
    case PLUNG_TAG_BYTES:
      if (remaining < 4U) {
        return PLUNG_ERR_FORMAT;
      }
      n = plung_get_u32_be(buf + 1);
      if ((size_t)n > remaining - 4U) {
        return PLUNG_ERR_FORMAT; /* length prefix outruns the input */
      }
      v->as.blob.ptr = (n > 0U) ? (buf + 5U) : NULL;
      v->as.blob.len = n;
      *consumed = 5U + (size_t)n;
      return PLUNG_OK;

    default:
      return PLUNG_ERR_FORMAT; /* unknown tag — not one of the 9 */
  }
}
