/**
 * @file
 * Views of byte buffers, so that a pointer and its length travel together and
 * an input cannot be confused with an output.
 */
#ifndef PLUNG_BYTES_H
#define PLUNG_BYTES_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Read-only bytes owned by someone else. ptr may be NULL only if len is 0. */
typedef struct plung_bytes {
  const uint8_t *ptr; /**< first byte */
  size_t len;         /**< number of bytes */
} plung_bytes_t;

/** Output buffer supplied by the caller. */
typedef struct plung_buf {
  uint8_t *ptr; /**< first byte */
  size_t cap;   /**< size of the buffer */
  size_t len;   /**< bytes written by the last call; 0 if it failed */
} plung_buf_t;

/** Make a view of `len` bytes at `ptr`. */
static inline plung_bytes_t plung_bytes(const void *ptr, size_t len) {
  plung_bytes_t view;
  view.ptr = (const uint8_t *)ptr;
  view.len = len;
  return view;
}

/** Make an empty output buffer of `cap` bytes at `ptr`. */
static inline plung_buf_t plung_buf(void *ptr, size_t cap) {
  plung_buf_t buf;
  buf.ptr = (uint8_t *)ptr;
  buf.cap = cap;
  buf.len = 0U;
  return buf;
}

#ifdef __cplusplus
}
#endif

#endif /* PLUNG_BYTES_H */
