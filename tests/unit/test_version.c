/* Smoke test: the version symbol and constants are consistent. */
#include <plung/plung_version.h>

#include "plung_test.h"

#include <stddef.h>

static void test_version_string(void) {
  PT_CHECK(plung_version() != NULL);
  PT_CHECK_STR_EQ(PLUNG_VERSION_STRING, plung_version());
  PT_CHECK_STR_EQ("1.0.0-dev", plung_version());
}

static void test_version_constants(void) {
  PT_CHECK_EQ_INT(1, PLUNG_VERSION_MAJOR);
  PT_CHECK_EQ_INT(0, PLUNG_VERSION_MINOR);
  PT_CHECK_EQ_INT(0, PLUNG_VERSION_PATCH);
}

int main(void) {
  PT_RUN(test_version_string);
  PT_RUN(test_version_constants);
  return pt_report();
}
