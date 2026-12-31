/* Byte order and version negotiation. */
#include <plung/plung_wire.h>

#include "plung_test.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

static void test_big_endian(void) {
  static const uint8_t bytes[8] = {0x81, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0xF8};
  uint8_t out[8];

  PT_CHECK(plung_wire_get_u16(bytes) == 0x8102U);
  PT_CHECK(plung_wire_get_u32(bytes) == 0x81020304U);
  PT_CHECK(plung_wire_get_u64(bytes) == 0x81020304050607F8ULL);
  plung_wire_put_u16(out, 0x8102U);
  PT_CHECK(memcmp(out, bytes, 2U) == 0);
  plung_wire_put_u32(out, 0x81020304U);
  PT_CHECK(memcmp(out, bytes, 4U) == 0);
  plung_wire_put_u64(out, 0x81020304050607F8ULL);
  PT_CHECK(memcmp(out, bytes, 8U) == 0);
}

typedef struct negotiation {
  uint16_t client_min;
  uint16_t client_max;
  uint16_t daemon_min;
  uint16_t daemon_max;
  uint16_t chosen; /* 0 = no common version */
} negotiation_t;

static void test_version_matrix(void) {
  static const negotiation_t matrix[] = {
      {0x0100U, 0x0102U, 0x0100U, 0x0105U, 0x0102U}, /* roadmap exit criterion 4 */
      {0x0200U, 0x0201U, 0x0100U, 0x0105U, 0U},      /* roadmap exit criterion 4 */
      {0x0100U, 0x0105U, 0x0100U, 0x0102U, 0x0102U}, /* daemon is the older side */
      {0x0100U, 0x0100U, 0x0100U, 0x0100U, 0x0100U}, {0x0103U, 0x0105U, 0x0100U, 0x0103U, 0x0103U},
      {0x0104U, 0x0105U, 0x0100U, 0x0103U, 0U},      {0x0100U, 0x0101U, 0x0102U, 0x0103U, 0U},
      {0x0100U, 0x0300U, 0x0102U, 0x0104U, 0x0104U}, {0x0000U, 0xFFFFU, 0x0100U, 0x0100U, 0x0100U},
      {0x0102U, 0x0101U, 0x0100U, 0x0105U, 0U}, /* inverted client range */
      {0x0100U, 0x0105U, 0x0105U, 0x0100U, 0U}, /* inverted daemon range */
  };
  size_t i;

  for (i = 0U; i < sizeof(matrix) / sizeof(matrix[0]); i++) {
    const negotiation_t *row = &matrix[i];
    uint16_t chosen = 0U;
    int rc = plung_version_negotiate(row->client_min, row->client_max, row->daemon_min,
                                     row->daemon_max, &chosen);
    PT_CHECK_EQ_INT((row->chosen == 0U) ? -1 : 0, rc);
    PT_CHECK_EQ_INT(row->chosen, chosen);
  }
  PT_CHECK_EQ_INT(-1, plung_version_negotiate(0x0100U, 0x0100U, 0x0100U, 0x0100U, NULL));
  PT_CHECK_EQ_INT(0x0102, PLUNG_VER(1, 2));
  PT_CHECK_EQ_INT(1, PLUNG_VER_MAJOR(0x0102U));
  PT_CHECK_EQ_INT(2, PLUNG_VER_MINOR(0x0102U));
}

int main(void) {
  PT_RUN(test_big_endian);
  PT_RUN(test_version_matrix);
  return pt_report();
}
