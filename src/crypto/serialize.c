/*
 * Canonical encoding of the nine value types (wire-spec §5, decision #13):
 * tag byte, then a fixed big-endian body. No padding, no allocation, and
 * exactly one encoding per value.
 */
#include <plung/plung_alloc.h>
#include <plung/plung_bytes.h>
#include <plung/plung_serialize.h>
#include <plung/plung_status.h>
#include <plung/plung_utf8.h>

#include "bytes_util.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define BLOB_PREFIX 4U /* uint32 length of a string or bytes body */

/* Body length of a tag with a fixed size, or -1. */
static int fixed_body_len(uint8_t tag) {
  switch (tag) {
  case PLUNG_TAG_NULL:
    return 0;
  case PLUNG_TAG_BOOL:
    return 1;
  case PLUNG_TAG_DATE:
    return 4;
  case PLUNG_TAG_INT64:
  case PLUNG_TAG_FLOAT64:
  case PLUNG_TAG_DATETIME:
    return 8;
  case PLUNG_TAG_DECIMAL:
    return 9;
  default:
    return -1;
  }
}

/* The rules that go beyond the size of a body. */
static int is_legal(const plung_value_t *v) {
  switch (v->tag) {
  case PLUNG_TAG_BOOL:
    return v->as.boolean <= 1U;
  case PLUNG_TAG_DECIMAL:
    return v->as.decimal.scale <= PLUNG_DECIMAL_SCALE_MAX;
  case PLUNG_TAG_STRING:
    return plung_utf8_valid(v->as.blob.ptr, v->as.blob.len);
  case PLUNG_TAG_BYTES:
    return v->as.blob.ptr != NULL || v->as.blob.len == 0U;
  default:
    return fixed_body_len(v->tag) >= 0;
  }
}

int plung_serialized_size(const plung_value_t *v, size_t *out) {
  int fixed;

  if (v == NULL || out == NULL || !is_legal(v)) {
    return PLUNG_ERR_ARG;
  }
  fixed = fixed_body_len(v->tag);
  if (fixed >= 0) {
    *out = 1U + (size_t)fixed;
    return PLUNG_OK;
  }
  return (plung_size_add(1U + BLOB_PREFIX, v->as.blob.len, out) == 0) ? PLUNG_OK : PLUNG_ERR_RANGE;
}

int plung_serialize_value(const plung_value_t *v, plung_buf_t *out) {
  uint8_t *body;
  size_t size = 0U;
  uint64_t bits;
  int rc;

  if (out == NULL) {
    return PLUNG_ERR_ARG;
  }
  out->len = 0U;
  rc = plung_serialized_size(v, &size);
  if (rc != PLUNG_OK) {
    return rc;
  }
  if (out->ptr == NULL || out->cap < size) {
    return PLUNG_ERR_RANGE;
  }
  out->ptr[0] = v->tag;
  body = out->ptr + 1U;
  switch (v->tag) {
  case PLUNG_TAG_INT64:
  case PLUNG_TAG_DATETIME:
    plung_put_i64_be(body, v->as.i64);
    break;
  case PLUNG_TAG_FLOAT64:
    memcpy(&bits, &v->as.f64, sizeof(bits)); /* the bit pattern, even of a NaN */
    plung_put_u64_be(body, bits);
    break;
  case PLUNG_TAG_DATE:
    plung_put_i32_be(body, v->as.date_days);
    break;
  case PLUNG_TAG_BOOL:
    body[0] = v->as.boolean;
    break;
  case PLUNG_TAG_DECIMAL:
    plung_put_i64_be(body, v->as.decimal.unscaled);
    body[8] = v->as.decimal.scale;
    break;
  case PLUNG_TAG_STRING:
  case PLUNG_TAG_BYTES:
    plung_put_u32_be(body, v->as.blob.len);
    if (v->as.blob.len > 0U) {
      memcpy(body + BLOB_PREFIX, v->as.blob.ptr, v->as.blob.len);
    }
    break;
  default: /* NULL has no body; plung_serialized_size() refused unknown tags */
    break;
  }
  out->len = size;
  return PLUNG_OK;
}

/* Fill v from a body that is known to be complete. */
static void read_body(const uint8_t *body, plung_value_t *v) {
  uint64_t bits;

  switch (v->tag) {
  case PLUNG_TAG_INT64:
  case PLUNG_TAG_DATETIME:
    v->as.i64 = plung_get_i64_be(body);
    break;
  case PLUNG_TAG_FLOAT64:
    bits = plung_get_u64_be(body);
    memcpy(&v->as.f64, &bits, sizeof(bits));
    break;
  case PLUNG_TAG_DATE:
    v->as.date_days = plung_get_i32_be(body);
    break;
  case PLUNG_TAG_BOOL:
    v->as.boolean = body[0];
    break;
  case PLUNG_TAG_DECIMAL:
    v->as.decimal.unscaled = plung_get_i64_be(body);
    v->as.decimal.scale = body[8];
    break;
  case PLUNG_TAG_STRING:
  case PLUNG_TAG_BYTES:
    v->as.blob.len = plung_get_u32_be(body);
    v->as.blob.ptr = (v->as.blob.len > 0U) ? body + BLOB_PREFIX : NULL;
    break;
  default:
    break;
  }
}

/* Length of the value at the start of `in`, or 0 if it is not complete. */
static size_t value_len(plung_bytes_t in) {
  size_t rest = in.len - 1U;
  int fixed = fixed_body_len(in.ptr[0]);
  uint32_t len;

  if (fixed >= 0) {
    return (rest >= (size_t)fixed) ? 1U + (size_t)fixed : 0U;
  }
  if ((in.ptr[0] != PLUNG_TAG_STRING && in.ptr[0] != PLUNG_TAG_BYTES) || rest < BLOB_PREFIX) {
    return 0U;
  }
  len = plung_get_u32_be(in.ptr + 1U);
  return ((size_t)len <= rest - BLOB_PREFIX) ? 1U + BLOB_PREFIX + (size_t)len : 0U;
}

int plung_deserialize_value(plung_bytes_t in, plung_value_t *v, size_t *consumed) {
  size_t len;

  if ((in.ptr == NULL && in.len > 0U) || v == NULL || consumed == NULL) {
    return PLUNG_ERR_ARG;
  }
  memset(v, 0, sizeof(*v));
  len = (in.len > 0U) ? value_len(in) : 0U;
  if (len == 0U) {
    return PLUNG_ERR_FORMAT;
  }
  v->tag = in.ptr[0];
  read_body(in.ptr + 1U, v);
  if (!is_legal(v)) {
    memset(v, 0, sizeof(*v));
    return PLUNG_ERR_FORMAT;
  }
  *consumed = len;
  return PLUNG_OK;
}
