/*
 * Wire primitives: big-endian helpers, version negotiation, and validation of
 * tagged values received from a peer (docs/v1/wire-spec.md §1, §5, §11).
 * Framing lives in plung_frame.c, the error payload in plung_error_frame.c.
 */
#include <plung/plung_serialize.h>
#include <plung/plung_status.h>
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
/* Tagged values (wire-spec §5)                                        */
/* ------------------------------------------------------------------ */

int plung_wire_value_decode(const uint8_t *src, size_t len, plung_value_t *out, size_t *consumed) {
  size_t used = 0U;

  if (src == NULL || out == NULL || consumed == NULL) {
    return -1;
  }
  if (plung_deserialize_value(src, len, out, &used) != PLUNG_OK) {
    return -1;
  }
  if (out->tag == (uint8_t)PLUNG_TAG_STRING &&
      !plung_utf8_valid(out->as.blob.ptr, out->as.blob.len)) {
    return -1; /* invalid UTF-8 is a protocol error */
  }
  *consumed = used;
  return 0;
}
