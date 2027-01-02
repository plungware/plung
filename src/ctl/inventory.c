/* Which keys the stored values use, see ctl.h. Only the headers of the values
 * are looked at; nothing is decrypted. */
#include <plung/plung_bytes.h>
#include <plung/plung_crypto.h>
#include <plung/plung_db.h>
#include <plung/plung_keyring.h>
#include <plung/plung_policy.h>
#include <plung/plung_status.h>

#include "ctl.h"

#include <sqlite3.h>

#include <inttypes.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* The values of one column. */
typedef struct tally {
  uint64_t by_key[PLUNG_KEYRING_MAX_DEKS]; /* in the order of the keyring */
  uint64_t unknown_key;
  uint64_t not_ciphertext;
  uint64_t bytes_by_key[PLUNG_KEYRING_MAX_DEKS];
} tally_t;

static void count_value(const plung_keyring_t *ring, sqlite3_stmt *row, tally_t *tally) {
  const void *blob =
      (sqlite3_column_type(row, 0) == SQLITE_BLOB) ? sqlite3_column_blob(row, 0) : NULL;
  plung_ct_header_t header;
  uint32_t i;

  if (blob == NULL || plung_ct_header_parse(plung_bytes(blob, (size_t)sqlite3_column_bytes(row, 0)),
                                            &header) != PLUNG_OK) {
    tally->not_ciphertext++;
    return;
  }
  for (i = 0U; i < ring->dek_count; i++) {
    if (ring->deks[i].key_id == header.key_id) {
      tally->by_key[i]++;
      tally->bytes_by_key[i] += (uint64_t)sqlite3_column_bytes(row, 0);
      return;
    }
  }
  tally->unknown_key++;
}

static int count_column(const ctl_store_t *store, const plung_policy_entry_t *rule,
                        tally_t *tally) {
  char *sql = sqlite3_mprintf("SELECT \"%w\" FROM main.\"%w\" WHERE \"%w\" IS NOT NULL",
                              rule->column, rule->table, rule->column);
  sqlite3_stmt *stmt = NULL;
  int step;

  memset(tally, 0, sizeof(*tally));
  if (sql == NULL) {
    return PLUNG_ERR_NOMEM;
  }
  step = sqlite3_prepare_v2(store->db, sql, -1, &stmt, NULL);
  sqlite3_free(sql);
  while (step == SQLITE_OK || step == SQLITE_ROW) {
    step = sqlite3_step(stmt);
    if (step == SQLITE_ROW) {
      count_value(store->policy->keyring, stmt, tally);
    }
  }
  (void)sqlite3_finalize(stmt);
  return plung_db_status(step);
}

static void print_line(const plung_policy_entry_t *rule, const char *key, uint64_t count,
                       const char *state) {
  ctl_print_name(rule->table);
  (void)putchar('.');
  ctl_print_name(rule->column);
  (void)printf("\t%s\t%" PRIu64 "\t%s\n", key, count, state);
}

static void print_column(const plung_keyring_t *ring, const plung_policy_entry_t *rule,
                         const tally_t *tally) {
  uint32_t i;

  for (i = 0U; i < ring->dek_count; i++) {
    const int current = ring->deks[i].key_id == rule->key_id;
    char key[24];

    /* The current key is listed even if nothing uses it yet. */
    if (current || tally->by_key[i] > 0U) {
      (void)snprintf(key, sizeof(key), "%" PRIu64, ring->deks[i].key_id);
      print_line(rule, key, tally->by_key[i], current ? "current" : "old");
    }
  }
  if (tally->unknown_key > 0U) {
    print_line(rule, "?", tally->unknown_key, "unknown key");
  }
  if (tally->not_ciphertext > 0U) {
    print_line(rule, "-", tally->not_ciphertext, "not encrypted");
  }
}

static void add_up(const plung_keyring_t *ring, const plung_policy_entry_t *rule,
                   const tally_t *tally, ctl_inventory_t *inventory) {
  uint32_t i;

  for (i = 0U; i < ring->dek_count; i++) {
    if (ring->deks[i].key_id != rule->key_id) {
      inventory->old += tally->by_key[i];
    }
  }
  inventory->unreadable += tally->unknown_key + tally->not_ciphertext;
}

int ctl_take_inventory(const ctl_store_t *store, int print, ctl_inventory_t *inventory) {
  const plung_policy_t *policy = store->policy;
  uint32_t i;

  memset(inventory, 0, sizeof(*inventory));
  if (print) {
    (void)puts("column\tkey\tvalues\tstate");
  }
  for (i = 0U; i < policy->count; i++) {
    const plung_policy_entry_t *rule = &policy->entries[i];
    tally_t tally;
    int rc;

    if (!plung_policy_encrypts(rule)) {
      continue;
    }
    rc = count_column(store, rule, &tally);
    if (rc != PLUNG_OK) {
      return rc;
    }
    add_up(policy->keyring, rule, &tally, inventory);
    if (print) {
      print_column(policy->keyring, rule, &tally);
    }
  }
  return PLUNG_OK;
}

int ctl_count_old(const ctl_store_t *store, const plung_policy_entry_t *rule,
                  ctl_old_values_t *old) {
  const plung_keyring_t *ring = store->policy->keyring;
  tally_t tally;
  uint32_t i;
  int rc = count_column(store, rule, &tally);

  for (i = 0U; rc == PLUNG_OK && i < ring->dek_count; i++) {
    if (ring->deks[i].key_id != rule->key_id || rule->mode == (uint8_t)PLUNG_MODE_DETERMINISTIC) {
      old->values += tally.by_key[i];
      old->bytes += tally.bytes_by_key[i];
    }
  }
  old->unreadable = tally.unknown_key + tally.not_ciphertext;
  return rc;
}
