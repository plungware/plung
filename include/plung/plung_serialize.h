/**
 * @file
 * Canonical type serialization — the 9-tag set of docs/v1/wire-spec.md §5
 * (decision #13), fixed endianness, no padding, type byte first.
 *
 *   0x00 NULL      (no body — tag byte only; invariant I6: NULL is never
 *                   encrypted, it travels as this single byte)
 *   0x01 int64     8 bytes two's-complement big-endian
 *   0x02 float64   8 bytes IEEE-754 binary64 bit pattern, big-endian
 *   0x03 string    uint32 len + UTF-8 bytes
 *   0x04 bytes     uint32 len + raw bytes
 *   0x05 bool      1 byte 0x00/0x01
 *   0x06 datetime  int64 microseconds since epoch, UTC only
 *   0x07 decimal   int64 unscaled (BE) + uint8 scale 0..18
 *   0x08 date      int32 days since epoch (UTC)
 *
 * The encrypted path serializes the value first, then seals the bytes:
 * the type tag is INSIDE the AEAD payload, so decryption restores the
 * exact logical type (invariant I7).
 *
 * Deserialization borrows string/bytes payloads from the input buffer —
 * the caller keeps the buffer alive for as long as the plung_value_t is
 * used. Nothing here allocates.
 */
#ifndef PLUNG_SERIALIZE_H
#define PLUNG_SERIALIZE_H

#include <plung/plung_status.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Type tag, the first byte of every encoded value (wire-spec §5). */
typedef enum plung_tag {
  PLUNG_TAG_NULL = 0x00,     /**< NULL, no body */
  PLUNG_TAG_INT64 = 0x01,    /**< signed 64-bit integer */
  PLUNG_TAG_FLOAT64 = 0x02,  /**< IEEE-754 binary64 */
  PLUNG_TAG_STRING = 0x03,   /**< length-prefixed UTF-8 */
  PLUNG_TAG_BYTES = 0x04,    /**< length-prefixed raw bytes */
  PLUNG_TAG_BOOL = 0x05,     /**< one byte, 0 or 1 */
  PLUNG_TAG_DATETIME = 0x06, /**< microseconds since the epoch, UTC */
  PLUNG_TAG_DECIMAL = 0x07,  /**< unscaled integer and scale */
  PLUNG_TAG_DATE = 0x08,     /**< days since the epoch */
  PLUNG_TAG_COUNT = 9        /**< number of tags; not a tag itself */
} plung_tag_t;

/** Largest decimal scale (wire-spec §5). */
#define PLUNG_DECIMAL_SCALE_MAX 18u

/** String or bytes body. */
typedef struct plung_blob {
  const uint8_t *ptr; /**< borrowed (serialize) / borrowed from input
                       * (deserialize) — never freed by this module */
  uint32_t len;       /**< length in bytes */
} plung_blob_t;

/** Decimal body: unscaled / 10^scale. */
typedef struct plung_decimal {
  int64_t unscaled; /**< value times 10^scale */
  uint8_t scale;    /**< 0..PLUNG_DECIMAL_SCALE_MAX */
} plung_decimal_t;

/** Body of a value; plung_value_t::tag selects the valid member. */
typedef union plung_value_body {
  int64_t i64;             /**< int64, datetime (µs) */
  double f64;              /**< float64 — transported as its IEEE-754 bits */
  plung_blob_t blob;       /**< string and bytes */
  uint8_t boolean;         /**< bool: exactly 0 or 1 */
  plung_decimal_t decimal; /**< decimal */
  int32_t date_days;       /**< date: days since epoch */
} plung_value_body_t;

/** One typed value. */
typedef struct plung_value {
  uint8_t tag;           /**< one of plung_tag_t */
  plung_value_body_t as; /**< the value; unused for NULL */
} plung_value_t;

/** Encoded size of `v` (including the tag byte); PLUNG_ERR_ARG if `v` holds
 * an invalid combination (bad tag, scale > 18, bool not 0/1, NULL body,
 * string/bytes NULL pointer with non-zero length). */
int plung_serialized_size(const plung_value_t *v, size_t *out);

/** Serialize `v` into out; *written receives bytes written (never partial:
 * on error *written is left untouched). */
int plung_serialize_value(const plung_value_t *v, uint8_t *out, size_t cap, size_t *written);

/** Parse one value from buf; *consumed receives bytes used. String/bytes
 * pointers in `v` borrow from `buf`. Rejects: unknown tag, truncated
 * body, length prefixes larger than the remaining input, scale > 18,
 * bool byte not 0/1. */
int plung_deserialize_value(const uint8_t *buf, size_t len, plung_value_t *v, size_t *consumed);

#ifdef __cplusplus
}
#endif

#endif /* PLUNG_SERIALIZE_H */
