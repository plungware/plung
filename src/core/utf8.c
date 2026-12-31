/* UTF-8 validation: rejects overlong forms, surrogates and > U+10FFFF. */
#include <plung/plung_utf8.h>

#include <stddef.h>
#include <stdint.h>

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
