/* Error-code table (wire-spec §9.1): numbers, names and default flags. */
#include <plung/plung_err.h>

#include "plung_test.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef struct spec_row {
  const char *name;
  plung_err_code_t code;
  uint16_t number;
  uint8_t flags;
} spec_row_t;

/* Transcribed from the table in the wire spec, not from the header. */
static const spec_row_t spec[] = {
    {"AUTH_FAILED", PLUNG_ERR_AUTH_FAILED, 0x0001U, 0x01U},
    {"VERSION_MISMATCH", PLUNG_ERR_VERSION_MISMATCH, 0x0002U, 0x01U},
    {"FRAME_TOO_LARGE", PLUNG_ERR_FRAME_TOO_LARGE, 0x0003U, 0x01U},
    {"POLICY_TAMPERED", PLUNG_ERR_POLICY_TAMPERED, 0x0004U, 0x01U},
    {"RATE_LIMITED", PLUNG_ERR_RATE_LIMITED, 0x0005U, 0x02U},
    {"DB_ERROR", PLUNG_ERR_DB_ERROR, 0x0006U, 0x02U},
    {"POLICY_MAP_UNAVAILABLE", PLUNG_ERR_POLICY_MAP_UNAVAILABLE, 0x0007U, 0x00U},
    {"DECRYPT_FAILED", PLUNG_ERR_DECRYPT_FAILED, 0x0008U, 0x00U},
    {"NOT_SEARCHABLE", PLUNG_ERR_NOT_SEARCHABLE, 0x0009U, 0x00U},
    {"INTERNAL", PLUNG_ERR_INTERNAL, 0x000AU, 0x00U},
    {"CONSTRAINT_FAILED", PLUNG_ERR_CONSTRAINT_FAILED, 0x000BU, 0x00U},
    {"TXN_ROLLED_BACK", PLUNG_ERR_TXN_ROLLED_BACK, 0x000CU, 0x00U},
};

static void test_table_matches_spec(void) {
  size_t i;

  PT_CHECK_EQ_INT(12, sizeof(spec) / sizeof(spec[0]));
  for (i = 0U; i < sizeof(spec) / sizeof(spec[0]); i++) {
    PT_CHECK_EQ_INT(spec[i].number, spec[i].code);
    PT_CHECK_EQ_INT(spec[i].flags, plung_err_default_flags(spec[i].code));
    PT_CHECK_STR_EQ(spec[i].name, plung_err_name(spec[i].code));
  }
}

/* Any bit pattern can sit in an enum object, for example after a missed
 * validation; the tables must not trust it. */
static plung_err_code_t code_from(unsigned int number) {
  plung_err_code_t code;
  memcpy(&code, &number, sizeof(code));
  return code;
}

static void test_unknown_code_fails_closed(void) {
  PT_CHECK_EQ_INT(PLUNG_ERR_FLAG_FATAL_CONN, plung_err_default_flags(code_from(0U)));
  PT_CHECK_EQ_INT(PLUNG_ERR_FLAG_FATAL_CONN, plung_err_default_flags(code_from(13U)));
  PT_CHECK_STR_EQ("UNKNOWN", plung_err_name(code_from(13U)));
}

int main(void) {
  PT_RUN(test_table_matches_spec);
  PT_RUN(test_unknown_code_fails_closed);
  return pt_report();
}
