/*
 * Wire protocol primitives — framing, version encoding, tagged values,
 * error-frame layout. Byte-for-byte mirror of docs/v1/wire-spec.md (LOCKED).
 *
 * All multi-byte integers on the wire are big-endian (wire-spec §1).
 */
#ifndef PLUNG_WIRE_H
#define PLUNG_WIRE_H

#include <plung/plung_err.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------ */
/* Limits (wire-spec §2, §6, §8, §10)                                  */
/* ------------------------------------------------------------------ */

/* Hard cap on frame_len (everything after the 4-byte prefix): 1 MiB. */
#define PLUNG_MAX_FRAME (1024u * 1024u)
/* Bytes of framing overhead: uint32 length prefix + version + type. */
#define PLUNG_FRAME_PREFIX 4u
#define PLUNG_FRAME_OVERHEAD 6u
/* Largest possible byte count of one encoded frame on the wire. */
#define PLUNG_FRAME_MAX_WIRE (PLUNG_MAX_FRAME + PLUNG_FRAME_PREFIX)

/* Frame version byte carried by every v1 frame (major of 0x0100). */
#define PLUNG_FRAME_VERSION 0x01u

/* ROWS chunking bounds (wire-spec §6): whichever limit is hit first. */
#define PLUNG_ROWS_MAX_CHUNK (64u * 1024u)
#define PLUNG_ROWS_MAX_ROWS 64u

/* Prepared-statement cache: LRU, 256 per connection (wire-spec §8). */
#define PLUNG_STMT_CACHE_CAP 256u

/* ------------------------------------------------------------------ */
/* Message types (wire-spec §4) and value tags (wire-spec §5)          */
/* ------------------------------------------------------------------ */

typedef enum plung_msg_type {
  PLUNG_MSG_HELLO = 0x01,
  PLUNG_MSG_AUTH = 0x02,
  PLUNG_MSG_AUTH_OK = 0x03,
  PLUNG_MSG_PREPARE = 0x04,
  PLUNG_MSG_PREPARED = 0x05,
  PLUNG_MSG_EXEC = 0x06,
  PLUNG_MSG_ROWS = 0x07,
  PLUNG_MSG_DONE = 0x08,
  PLUNG_MSG_CLOSE = 0x09,
  PLUNG_MSG_ERR = 0x0A
} plung_msg_type_t;

typedef enum plung_value_tag {
  PLUNG_TAG_NULL = 0x00,
  PLUNG_TAG_INT64 = 0x01,
  PLUNG_TAG_FLOAT64 = 0x02,
  PLUNG_TAG_STRING = 0x03,
  PLUNG_TAG_BYTES = 0x04,
  PLUNG_TAG_BOOL = 0x05,
  PLUNG_TAG_DATETIME = 0x06,
  PLUNG_TAG_DECIMAL = 0x07,
  PLUNG_TAG_DATE = 0x08
} plung_value_tag_t;

/* ------------------------------------------------------------------ */
/* Version encoding (wire-spec §11): uint16 = major << 8 | minor       */
/* ------------------------------------------------------------------ */

#define PLUNG_VER(major, minor) ((uint16_t)(((uint16_t)(major) << 8) | (uint16_t)(minor)))
#define PLUNG_VER_MAJOR(v) ((uint8_t)(((uint16_t)(v) >> 8) & 0xFFu))
#define PLUNG_VER_MINOR(v) ((uint8_t)((uint16_t)(v) & 0xFFu))

/* Daemon protocol range advertised in HELLO (protocol version 1). */
#define PLUNG_PROTO_MIN PLUNG_VER(1, 0)
#define PLUNG_PROTO_MAX PLUNG_VER(1, 0)

/*
 * Highest version inside both ranges. Returns 0 and stores it in *chosen,
 * or -1 if either range is inverted (min > max) or they do not overlap
 * (wire-spec §11: no overlap → VERSION_MISMATCH).
 */
int plung_version_negotiate(uint16_t client_min, uint16_t client_max, uint16_t daemon_min,
                            uint16_t daemon_max, uint16_t *chosen);

/* ------------------------------------------------------------------ */
/* Big-endian primitives — caller bounds-checks the destination first   */
/* ------------------------------------------------------------------ */

void plung_wire_put_u16(uint8_t *dst, uint16_t value);
void plung_wire_put_u32(uint8_t *dst, uint32_t value);
void plung_wire_put_u64(uint8_t *dst, uint64_t value);
uint16_t plung_wire_get_u16(const uint8_t *src);
uint32_t plung_wire_get_u32(const uint8_t *src);
uint64_t plung_wire_get_u64(const uint8_t *src);

/* ------------------------------------------------------------------ */
/* Frame encoding (wire-spec §2)                                       */
/* ------------------------------------------------------------------ */

/*
 * Writes `length | version(0x01) | type | payload` into dst.
 * Returns 0 with *written set, or -1 if the buffer is too small or the
 * frame would exceed PLUNG_MAX_FRAME (fail closed, nothing written).
 */
int plung_frame_encode(uint8_t *dst, size_t cap, uint8_t type, const uint8_t *payload,
                       size_t payload_len, size_t *written);

/* ------------------------------------------------------------------ */
/* Incremental frame reader (partial reads, arbitrary TCP segmentation) */
/* ------------------------------------------------------------------ */

/* Borrowed view of one complete frame; payload points into the reader's
 * buffer and stays valid until the next feed/next/free call. */
typedef struct plung_frame_view {
  uint8_t version;
  uint8_t type;
  const uint8_t *payload;
  size_t payload_len;
} plung_frame_view_t;

typedef enum plung_frame_err {
  PLUNG_FRAME_ERR_NONE = 0,
  /* frame_len > PLUNG_MAX_FRAME: rejected BEFORE any payload allocation. */
  PLUNG_FRAME_ERR_TOO_LARGE,
  /* frame_len < 2 (cannot hold version+type): malformed length prefix. */
  PLUNG_FRAME_ERR_MALFORMED
} plung_frame_err_t;

typedef struct plung_frame_reader {
  uint8_t *buf;
  size_t cap;
  size_t len; /* valid bytes in buf */
  size_t off; /* start of unconsumed data */
} plung_frame_reader_t;

void plung_frame_reader_init(plung_frame_reader_t *reader);
/* Free the buffer and reset the struct (safe on a zeroed reader). */
void plung_frame_reader_free(plung_frame_reader_t *reader);
/*
 * Append raw socket bytes. Returns 0, or -1 if the bytes would exceed the
 * reader's hard cap (PLUNG_FRAME_MAX_WIRE + one I/O chunk) — fail closed;
 * the caller must drop the connection.
 */
int plung_frame_reader_feed(plung_frame_reader_t *reader, const uint8_t *data, size_t len);
/*
 * Pull the next complete frame. Returns 1 (view filled), 0 (need more
 * bytes), or -1 with *err set (connection is fatal: send the matching
 * error frame and close, wire-spec §2).
 */
int plung_frame_reader_next(plung_frame_reader_t *reader, plung_frame_view_t *out,
                            plung_frame_err_t *err);

/* ------------------------------------------------------------------ */
/* Tagged values (wire-spec §5) — all 9 types                          */
/* ------------------------------------------------------------------ */

/*
 * Decoded value. For STRING/BYTES, as.buf borrows the source bytes (no
 * allocation, no copy); the caller must not outlive the input buffer.
 */
typedef struct plung_value {
  uint8_t tag;
  union {
    int64_t i64;
    double f64;
    struct {
      const uint8_t *ptr;
      size_t len;
    } buf;
    uint8_t boolean;
    int64_t datetime_us; /* microseconds since epoch, UTC only */
    struct {
      int64_t unscaled;
      uint8_t scale; /* 0..18 */
    } decimal;
    int32_t date_days; /* days since epoch, UTC */
  } as;
} plung_value_t;

/*
 * Decode one tagged value at *off. Returns 0 with *off advanced past the
 * value, or -1 for anything malformed: truncation, unknown tag, decimal
 * scale outside 0..18, bool byte not 0/1, or invalid UTF-8 in a string.
 * -1 never reads past src+len.
 */
int plung_value_decode(const uint8_t *src, size_t len, size_t *off, plung_value_t *out);

/*
 * Encode one tagged value into dst. Returns 0 with *written set, or -1
 * (value's own invariants violated, or cap too small); nothing is written
 * on -1.
 */
int plung_value_encode(const plung_value_t *value, uint8_t *dst, size_t cap, size_t *written);

/* UTF-8 structural validation (overlongs, surrogates, > U+10FFFF rejected).
 * Returns 1 when [data, data+len) is valid UTF-8 (empty is valid). */
int plung_utf8_valid(const uint8_t *data, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* PLUNG_WIRE_H */
