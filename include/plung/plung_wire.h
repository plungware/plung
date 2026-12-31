/**
 * @file
 * Wire protocol primitives — framing, version encoding, tagged-value
 * validation, error-frame layout. Byte-for-byte mirror of docs/v1/wire-spec.md (LOCKED).
 *
 * All multi-byte integers on the wire are big-endian (wire-spec §1).
 */
#ifndef PLUNG_WIRE_H
#define PLUNG_WIRE_H

#include <plung/plung_err.h>
#include <plung/plung_serialize.h> /* value tags and plung_value_t (wire-spec §5) */

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------ */
/* Limits (wire-spec §2, §6, §8, §10)                                  */
/* ------------------------------------------------------------------ */

/** Hard cap on frame_len (everything after the 4-byte prefix): 1 MiB. */
#define PLUNG_MAX_FRAME (1024u * 1024u)
/** Length of the uint32 length prefix. */
#define PLUNG_FRAME_PREFIX 4u
/** Bytes of framing around a payload: length prefix, version and type. */
#define PLUNG_FRAME_OVERHEAD 6u
/** Largest possible byte count of one encoded frame on the wire. */
#define PLUNG_FRAME_MAX_WIRE (PLUNG_MAX_FRAME + PLUNG_FRAME_PREFIX)

/** Largest payload that fits one frame: the cap covers version + type too. */
#define PLUNG_MAX_PAYLOAD (PLUNG_MAX_FRAME - 2u)

/** Frame version byte carried by every v1 frame (major of 0x0100). The byte
 * has no room for the minor version, so 1.0 and 1.5 frames both carry 0x01. */
#define PLUNG_FRAME_VERSION 0x01u

/** Payload bound of one ROWS chunk; whichever limit is hit first applies
 * (wire-spec §6). */
#define PLUNG_ROWS_MAX_CHUNK (64u * 1024u)
/** Row bound of one ROWS chunk (wire-spec §6). */
#define PLUNG_ROWS_MAX_ROWS 64u

/** Prepared-statement cache: LRU, 256 per connection (wire-spec §8). */
#define PLUNG_STMT_CACHE_CAP 256u

/* ------------------------------------------------------------------ */
/* Message types (wire-spec §4)                                        */
/* ------------------------------------------------------------------ */

/** Frame type byte (wire-spec §4). */
typedef enum plung_msg_type {
  PLUNG_MSG_HELLO = 0x01,    /**< protocol version range */
  PLUNG_MSG_AUTH = 0x02,     /**< bearer token */
  PLUNG_MSG_AUTH_OK = 0x03,  /**< token accepted */
  PLUNG_MSG_PREPARE = 0x04,  /**< statement text */
  PLUNG_MSG_PREPARED = 0x05, /**< statement is ready */
  PLUNG_MSG_EXEC = 0x06,     /**< run a prepared statement with parameters */
  PLUNG_MSG_ROWS = 0x07,     /**< one chunk of result rows */
  PLUNG_MSG_DONE = 0x08,     /**< end of a result */
  PLUNG_MSG_CLOSE = 0x09,    /**< close a statement or the connection */
  PLUNG_MSG_ERR = 0x0A       /**< error frame */
} plung_msg_type_t;

/* ------------------------------------------------------------------ */
/* Version encoding (wire-spec §11): uint16 = major << 8 | minor       */
/* ------------------------------------------------------------------ */

/** Encode a protocol version. */
#define PLUNG_VER(major, minor) ((uint16_t)(((uint16_t)(major) << 8) | (uint16_t)(minor)))
/** Major part of an encoded protocol version. */
#define PLUNG_VER_MAJOR(v) ((uint8_t)(((uint16_t)(v) >> 8) & 0xFFu))
/** Minor part of an encoded protocol version. */
#define PLUNG_VER_MINOR(v) ((uint8_t)((uint16_t)(v) & 0xFFu))

/** Lowest protocol version the daemon advertises in HELLO. */
#define PLUNG_PROTO_MIN PLUNG_VER(1, 0)
/** Highest protocol version the daemon advertises in HELLO. */
#define PLUNG_PROTO_MAX PLUNG_VER(1, 0)

/**
 * Highest version inside both ranges. Returns 0 and stores it in *chosen,
 * or -1 if either range is inverted (min > max) or they do not overlap
 * (wire-spec §11: no overlap → VERSION_MISMATCH).
 */
int plung_version_negotiate(uint16_t client_min, uint16_t client_max, uint16_t daemon_min,
                            uint16_t daemon_max, uint16_t *chosen);

/* ------------------------------------------------------------------ */
/* Big-endian primitives — caller bounds-checks the destination first   */
/* ------------------------------------------------------------------ */

/** Store value at dst as 2 big-endian bytes. */
void plung_wire_put_u16(uint8_t *dst, uint16_t value);
/** Store value at dst as 4 big-endian bytes. */
void plung_wire_put_u32(uint8_t *dst, uint32_t value);
/** Store value at dst as 8 big-endian bytes. */
void plung_wire_put_u64(uint8_t *dst, uint64_t value);
/** Read 2 big-endian bytes from src. */
uint16_t plung_wire_get_u16(const uint8_t *src);
/** Read 4 big-endian bytes from src. */
uint32_t plung_wire_get_u32(const uint8_t *src);
/** Read 8 big-endian bytes from src. */
uint64_t plung_wire_get_u64(const uint8_t *src);

/* ------------------------------------------------------------------ */
/* Frame encoding (wire-spec §2)                                       */
/* ------------------------------------------------------------------ */

/** Writes the 6-byte frame header. payload_len must be <= PLUNG_MAX_PAYLOAD. */
void plung_frame_put_head(uint8_t type, uint8_t dst[PLUNG_FRAME_OVERHEAD], size_t payload_len);

/**
 * Writes `length | version(0x01) | type | payload` into dst.
 * Returns 0 with *written set, or -1 if the buffer is too small or the
 * frame would exceed PLUNG_MAX_FRAME (fail closed, nothing written).
 */
int plung_frame_encode(uint8_t type, const uint8_t *payload, size_t payload_len, uint8_t *dst,
                       size_t cap, size_t *written);

/* ------------------------------------------------------------------ */
/* Incremental frame reader (partial reads, arbitrary TCP segmentation) */
/* ------------------------------------------------------------------ */

/** Largest slice a caller may feed at once. */
#define PLUNG_READER_CHUNK (16u * 1024u)
/** Reader buffer bound: one maximum-size frame plus one slice that may start
 * the next frame. */
#define PLUNG_READER_HARD_CAP (PLUNG_FRAME_MAX_WIRE + PLUNG_READER_CHUNK)

/** Borrowed view of one complete frame; payload points into the reader's
 * buffer and stays valid until the next feed/trim/free call. */
typedef struct plung_frame_view {
  uint8_t version;        /**< frame version byte */
  uint8_t type;           /**< plung_msg_type_t value */
  const uint8_t *payload; /**< payload bytes, borrowed */
  size_t payload_len;     /**< payload length in bytes */
} plung_frame_view_t;

/** Header of the next frame, available before its payload has arrived. */
typedef struct plung_frame_head {
  uint32_t frame_len; /**< version + type + payload, as on the wire */
  uint8_t version;    /**< frame version byte */
  uint8_t type;       /**< plung_msg_type_t value */
} plung_frame_head_t;

/** Why a frame was rejected. All of these are decided from the first six
 * bytes, before any payload is buffered, and all are fatal: the reader stays
 * positioned on the bad header and keeps returning the same error. */
typedef enum plung_frame_err {
  PLUNG_FRAME_ERR_NONE = 0,    /**< no error */
  PLUNG_FRAME_ERR_TOO_LARGE,   /**< frame_len > PLUNG_MAX_FRAME */
  PLUNG_FRAME_ERR_MALFORMED,   /**< frame_len < 2: no room for version + type */
  PLUNG_FRAME_ERR_BAD_VERSION, /**< version byte is not PLUNG_FRAME_VERSION */
  PLUNG_FRAME_ERR_BAD_TYPE     /**< type byte is not in the wire-spec §4 table */
} plung_frame_err_t;

/** Reader state; treat the fields as private. */
typedef struct plung_frame_reader {
  uint8_t *buf; /**< received bytes */
  size_t cap;   /**< allocated bytes */
  size_t end;   /**< one past the last received byte */
  size_t off;   /**< start of unconsumed data; off <= end <= cap */
} plung_frame_reader_t;

/** Start with no data and no buffer. */
void plung_frame_reader_init(plung_frame_reader_t *reader);
/** Zeroize and free the buffer, reset the struct (safe on a zeroed reader). */
void plung_frame_reader_free(plung_frame_reader_t *reader);
/**
 * Append received bytes. The buffer grows with the bytes received, never
 * with the length a peer declares. Returns 0, or -1 (nothing consumed) on
 * allocation failure or if unconsumed + new bytes would exceed
 * PLUNG_READER_HARD_CAP; the caller must drop the connection.
 */
int plung_frame_reader_feed(plung_frame_reader_t *reader, const uint8_t *data, size_t len);
/**
 * Inspect the next frame's header without consuming it. Returns 1 (*out
 * filled), 0 (need more bytes), or -1 with *err set.
 */
int plung_frame_reader_peek(const plung_frame_reader_t *reader, plung_frame_head_t *out,
                            plung_frame_err_t *err);
/**
 * Pull the next complete frame. Returns 1 (view filled), 0 (need more
 * bytes), or -1 with *err set (connection is fatal: send the matching
 * error frame and close, wire-spec §2).
 */
int plung_frame_reader_next(plung_frame_reader_t *reader, plung_frame_view_t *out,
                            plung_frame_err_t *err);
/** Erase already-consumed bytes (they may hold a token or plaintext) and
 * release the buffer when nothing is left in it. Invalidates views. */
void plung_frame_reader_trim(plung_frame_reader_t *reader);

/* ------------------------------------------------------------------ */
/* Tagged values (wire-spec §5)                                        */
/* ------------------------------------------------------------------ */

/**
 * Decode one tagged value received from a peer: the canonical decoder
 * (plung_deserialize_value) plus the wire rule that a string must be valid
 * UTF-8. Returns 0 with *consumed set, or -1 for anything malformed. String
 * and bytes values borrow from src.
 */
int plung_wire_value_decode(const uint8_t *src, size_t len, plung_value_t *out, size_t *consumed);

/** UTF-8 structural validation (overlongs, surrogates, > U+10FFFF rejected).
 * Returns 1 when [data, data+len) is valid UTF-8 (empty is valid). */
int plung_utf8_valid(const uint8_t *data, size_t len);

/* ------------------------------------------------------------------ */
/* Error frame payload (wire-spec §9)                                  */
/* ------------------------------------------------------------------ */

/** code(2) + flags(1) + msg_len(2) + stmt_id(4) around the message. */
#define PLUNG_ERROR_FIXED_LEN 9u
/** Longest error message in bytes (wire-spec §9). */
#define PLUNG_ERROR_MSG_MAX 255u
/** Largest error-frame payload. */
#define PLUNG_ERROR_PAYLOAD_MAX (PLUNG_ERROR_FIXED_LEN + PLUNG_ERROR_MSG_MAX)

/** Decoded error-frame payload (wire-spec §9). */
typedef struct plung_error_frame {
  uint16_t code;    /**< plung_err_code_t value */
  uint8_t flags;    /**< PLUNG_ERR_FLAG_* bits */
  uint16_t msg_len; /**< message length in bytes */
  const char *msg;  /**< not NUL-terminated when decoded; borrowed */
  uint32_t stmt_id; /**< statement, or PLUNG_ERR_STMT_NONE */
} plung_error_frame_t;

/**
 * Encode `code | flags | msg_len | msg | stmt_id`. Returns 0 with *written
 * set, or -1 for an unknown code, a reserved flag bit, a message longer than
 * PLUNG_ERROR_MSG_MAX or not UTF-8, or a short buffer.
 */
int plung_error_frame_encode(const plung_error_frame_t *frame, uint8_t *dst, size_t cap,
                             size_t *written);
/** Strict inverse; the payload must be consumed exactly. Returns 0 or -1. */
int plung_error_frame_decode(const uint8_t *payload, size_t len, plung_error_frame_t *out);

/**
 * Build an operator-safe message (wire-spec §9). fmt is a literal of
 * printable ASCII with only %u, %d, %x and %% allowed: there is no
 * conversion that could copy a string, so input bytes cannot reach a
 * message. Returns the length, or -1 (dst untouched beyond a NUL) for any
 * other conversion or if the result does not fit.
 */
int plung_error_format(char *dst, size_t cap, const char *fmt, va_list args);

#ifdef __cplusplus
}
#endif

#endif /* PLUNG_WIRE_H */
