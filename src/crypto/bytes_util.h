/*
 * Private big-endian byte helpers — fixed endianness on every platform
 * (wire-spec §1: all multi-byte integers are big-endian). Private to
 * src/crypto and src/keyring.
 */
#ifndef PLUNG_BYTES_UTIL_H
#define PLUNG_BYTES_UTIL_H

#include <stddef.h>
#include <stdint.h>

static inline void plung_put_u16_be(uint8_t *p, uint16_t v) {
  p[0] = (uint8_t)((v >> 8) & 0xFFu);
  p[1] = (uint8_t)(v & 0xFFu);
}

static inline uint16_t plung_get_u16_be(const uint8_t *p) {
  return (uint16_t)(((uint32_t)p[0] << 8) | (uint32_t)p[1]);
}

static inline void plung_put_u32_be(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)((v >> 24) & 0xFFu);
  p[1] = (uint8_t)((v >> 16) & 0xFFu);
  p[2] = (uint8_t)((v >> 8) & 0xFFu);
  p[3] = (uint8_t)(v & 0xFFu);
}

static inline uint32_t plung_get_u32_be(const uint8_t *p) {
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static inline void plung_put_u64_be(uint8_t *p, uint64_t v) {
  p[0] = (uint8_t)((v >> 56) & 0xFFu);
  p[1] = (uint8_t)((v >> 48) & 0xFFu);
  p[2] = (uint8_t)((v >> 40) & 0xFFu);
  p[3] = (uint8_t)((v >> 32) & 0xFFu);
  p[4] = (uint8_t)((v >> 24) & 0xFFu);
  p[5] = (uint8_t)((v >> 16) & 0xFFu);
  p[6] = (uint8_t)((v >> 8) & 0xFFu);
  p[7] = (uint8_t)(v & 0xFFu);
}

static inline uint64_t plung_get_u64_be(const uint8_t *p) {
  return ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48) | ((uint64_t)p[2] << 40) |
         ((uint64_t)p[3] << 32) | ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16) |
         ((uint64_t)p[6] << 8) | (uint64_t)p[7];
}

/* Two's-complement int64/int32 travel in their unsigned bit patterns. */
static inline void plung_put_i64_be(uint8_t *p, int64_t v) { plung_put_u64_be(p, (uint64_t)v); }

static inline int64_t plung_get_i64_be(const uint8_t *p) { return (int64_t)plung_get_u64_be(p); }

static inline void plung_put_i32_be(uint8_t *p, int32_t v) { plung_put_u32_be(p, (uint32_t)v); }

static inline int32_t plung_get_i32_be(const uint8_t *p) { return (int32_t)plung_get_u32_be(p); }

#endif /* PLUNG_BYTES_UTIL_H */
