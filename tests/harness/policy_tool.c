/*
 * Sets the rule of one column in a database that no daemon is using, for tests
 * that start the daemon as a program:
 *
 *   plung_test_policy DATABASE MASTER_KEY_FILE TABLE.COLUMN MODE
 *
 * MODE is random, deterministic or plaintext. Operators get a command for this
 * with plungctl (docs/v1/roadmap, phase 5).
 */
#include <plung/plung_crypto.h>
#include <plung/plung_key_source.h>
#include <plung/plung_policy.h>
#include <plung/plung_status.h>

#include "test_db.h"
#include "toy_crypto.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int parse_mode(const char *text, plung_policy_mode_t *mode) {
  static const char *const names[] = {"plaintext", "random", "deterministic"};
  int i;

  for (i = 0; i < 3; i++) {
    if (strcmp(text, names[i]) == 0) {
      *mode = (plung_policy_mode_t)i;
      return 0;
    }
  }
  return -1;
}

int main(int argc, char **argv) {
  plung_policy_mode_t mode = PLUNG_MODE_PLAINTEXT;
  plung_policy_entry_t rule;
  plung_key_source_t *source;
  uint8_t key[PLUNG_KEY_LEN];
  int rc;

  if (argc != 5 || strchr(argv[3], '.') == NULL || parse_mode(argv[4], &mode) != 0) {
    (void)fputs("usage: plung_test_policy DATABASE MASTER_KEY_FILE TABLE.COLUMN MODE\n", stderr);
    return 2;
  }
  source = plung_key_source_file_create(argv[2]);
  if (source == NULL) {
    return 1;
  }
  rc = source->load(source, key);
  if (rc == PLUNG_OK) {
    rc = pt_register_crypto();
    if (rc == PLUNG_OK) {
      plung_crypto_set_det_enabled(1);
      rule = pt_rule(argv[3], mode);
      rc = pt_db_protect_with(argv[1], key, &rule, 1U);
      plung_crypto_fini();
    }
    source->unload(source, key);
  }
  source->destroy(source);
  if (rc != PLUNG_OK) {
    (void)fprintf(stderr, "plung_test_policy: status %d\n", rc);
  }
  return (rc == PLUNG_OK) ? 0 : 1;
}
