/*
 * Error-frame payload codec and operator-safe message formatting
 * (docs/v1/wire-spec.md §9): code | flags | msg_len | msg | stmt_id.
 */
#include <plung/plung_err.h>
#include <plung/plung_utf8.h>
#include <plung/plung_wire.h>

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int code_known(uint16_t code) {
  return code >= (uint16_t)PLUNG_ERR_AUTH_FAILED && code <= (uint16_t)PLUNG_ERR_TXN_ROLLED_BACK;
}

static int flags_valid(uint8_t flags) { return (flags & PLUNG_ERR_FLAG_RESERVED_MASK) == 0U; }

int plung_error_frame_encode(const plung_error_frame_t *frame, uint8_t *dst, size_t cap,
                             size_t *written) {
  size_t need;

  if (frame == NULL || dst == NULL || written == NULL) {
    return -1;
  }
  if (!code_known(frame->code) || !flags_valid(frame->flags) ||
      frame->msg_len > PLUNG_ERROR_MSG_MAX || (frame->msg == NULL && frame->msg_len != 0U) ||
      !plung_utf8_valid((const uint8_t *)frame->msg, frame->msg_len)) {
    return -1;
  }
  need = (size_t)PLUNG_ERROR_FIXED_LEN + frame->msg_len; /* bounded: <= 264 */
  if (cap < need) {
    return -1;
  }
  plung_wire_put_u16(dst, frame->code);
  dst[2] = frame->flags;
  plung_wire_put_u16(dst + 3, frame->msg_len);
  if (frame->msg_len > 0U) {
    memcpy(dst + 5, frame->msg, frame->msg_len);
  }
  plung_wire_put_u32(dst + 5 + frame->msg_len, frame->stmt_id);
  *written = need;
  return 0;
}

int plung_error_frame_decode(const uint8_t *payload, size_t len, plung_error_frame_t *out) {
  if (payload == NULL || out == NULL || len < (size_t)PLUNG_ERROR_FIXED_LEN) {
    return -1;
  }
  out->code = plung_wire_get_u16(payload);
  out->flags = payload[2];
  out->msg_len = plung_wire_get_u16(payload + 3);
  if (len != (size_t)PLUNG_ERROR_FIXED_LEN + out->msg_len) {
    return -1;
  }
  out->msg = (const char *)(payload + 5);
  out->stmt_id = plung_wire_get_u32(payload + 5 + out->msg_len);
  if (!code_known(out->code) || !flags_valid(out->flags) ||
      !plung_utf8_valid(payload + 5, out->msg_len)) {
    return -1;
  }
  return 0;
}

int plung_error_format(char *dst, size_t cap, const char *fmt, va_list args) {
  size_t used = 0U;
  size_t i;

  if (dst == NULL || cap == 0U) {
    return -1;
  }
  dst[0] = '\0';
  if (fmt == NULL) {
    return -1;
  }
  for (i = 0U; fmt[i] != '\0'; i++) {
    char piece[16];
    int n;

    if (fmt[i] != '%') {
      if (fmt[i] < ' ' || fmt[i] > '~') {
        dst[0] = '\0';
        return -1;
      }
      piece[0] = fmt[i];
      n = 1;
    } else {
      i++;
      switch (fmt[i]) {
      case 'u':
        n = snprintf(piece, sizeof(piece), "%u", va_arg(args, unsigned int));
        break;
      case 'd':
        n = snprintf(piece, sizeof(piece), "%d", va_arg(args, int));
        break;
      case 'x':
        n = snprintf(piece, sizeof(piece), "%x", va_arg(args, unsigned int));
        break;
      case '%':
        piece[0] = '%';
        n = 1;
        break;
      default: /* %s and friends could copy input bytes: refuse */
        dst[0] = '\0';
        return -1;
      }
    }
    if (n < 0 || (size_t)n >= sizeof(piece) || (size_t)n >= cap - used) {
      dst[0] = '\0';
      return -1;
    }
    memcpy(dst + used, piece, (size_t)n);
    used += (size_t)n;
  }
  dst[used] = '\0';
  return (int)used;
}
