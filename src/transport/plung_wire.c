/*
 * Wire primitives: big-endian helpers and version negotiation
 * (docs/v1/wire-spec.md §1, §11). Tagged values are in src/crypto/serialize.c.
 * Framing lives in plung_frame.c, the error payload in plung_error_frame.c.
 */
#include <plung/plung_wire.h>

#include <stddef.h>
#include <stdint.h>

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
