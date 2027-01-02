/* plungctl inspect, policy and rotate. */
#include <plung/plung_change.h>
#include <plung/plung_crypto.h>
#include <plung/plung_db.h>
#include <plung/plung_event.h>
#include <plung/plung_keyring.h>
#include <plung/plung_policy.h>
#include <plung/plung_statement.h>
#include <plung/plung_status.h>

#include "ctl.h"

#include <sqlite3.h>

#include <inttypes.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/* A client's transaction can have the write lock for 30 s. */
#define RECORD_WAIT_MS 35000

static void print_rule(const plung_policy_entry_t *rule) {
  ctl_print_name(rule->table);
  (void)putchar('.');
  ctl_print_name(rule->column);
  (void)printf(": %s", ctl_mode_name(rule->mode));
  if (plung_policy_encrypts(rule)) {
    (void)printf(", %s, key %" PRIu64, ctl_algo_name(rule->algo), rule->key_id);
  }
  (void)putchar('\n');
}

/* ------------------------------------------------------------------ */
/* inspect                                                             */
/* ------------------------------------------------------------------ */

ctl_exit_t ctl_inspect(const ctl_options_t *options) {
  ctl_store_t store;
  ctl_exit_t code = ctl_open(options, PLUNG_DB_INSPECT, &store);
  uint32_t i;

  if (code == CTL_OK) {
    const plung_policy_t *policy = store.policy;

    (void)printf("policy version %" PRIu64 ", signatures verified\n\nrules: %u\n", policy->version,
                 (unsigned int)policy->count);
    for (i = 0U; i < policy->count; i++) {
      (void)fputs("  ", stdout);
      print_rule(&policy->entries[i]);
    }
    (void)printf("\nkeys: %u\n", (unsigned int)policy->keyring->dek_count);
    for (i = 0U; i < policy->keyring->dek_count; i++) {
      const plung_dek_t *dek = &policy->keyring->deks[i];
      (void)printf("  %" PRIu64 ": %s, %s\n", dek->key_id, ctl_algo_name(dek->algo),
                   (dek->status == (uint8_t)PLUNG_DEK_ACTIVE) ? "active" : "retired");
    }
  }
  ctl_close(&store);
  return code;
}

/* ------------------------------------------------------------------ */
/* Changes of a rule                                                   */
/* ------------------------------------------------------------------ */

static ctl_exit_t explain_change(int status) {
  switch (status) {
  case PLUNG_ERR_NOT_FOUND:
    return ctl_problem(CTL_FAILED, "there is no such column in an ordinary table");
  case PLUNG_ERR_ARG:
    return ctl_problem(CTL_FAILED,
                       "the column cannot be encrypted in this mode: see docs/installation.md");
  case PLUNG_ERR_FORMAT:
    return ctl_problem(CTL_FAILED, "a stored text is not valid UTF-8");
  case PLUNG_ERR_AUTH:
    return ctl_problem(CTL_UNVERIFIED, "a stored value cannot be decrypted");
  case PLUNG_ERR_RANGE:
    return ctl_problem(CTL_FAILED, "there is no room for another rule or key, or a value is too "
                                   "large: rotate --retire removes old keys");
  default:
    return ctl_explain(status);
  }
}

/* The gate of the experimental mode follows the signed policy, as in the
 * daemon. */
static void allow_deterministic(const plung_policy_t *policy, const plung_policy_entry_t *rule) {
  int wanted = rule->mode == (uint8_t)PLUNG_MODE_DETERMINISTIC;
  uint32_t i;

  for (i = 0U; i < policy->count; i++) {
    wanted = wanted || policy->entries[i].mode == (uint8_t)PLUNG_MODE_DETERMINISTIC;
  }
  plung_crypto_set_det_enabled(wanted);
}

/* Put a rule in force, together with the values of its column, and record it. */
static ctl_exit_t apply(ctl_store_t *store, const plung_policy_entry_t *rule) {
  const plung_policy_change_t change = {rule, 1U, NULL};
  plung_policy_t *next = NULL;
  ctl_exit_t code;
  int rc;

  allow_deterministic(store->policy, rule);
  rc = plung_policy_change_apply(store->conn, &store->auth_key, store->policy, &change, &next);
  if (rc != PLUNG_OK) {
    return explain_change(rc);
  }
  plung_policy_destroy(store->policy);
  store->policy = next;
  {
    const plung_policy_entry_t *made = plung_policy_find(next, rule->table, rule->column);
    const plung_event_t event = (made != NULL) ? ctl_rule_event(PLUNG_EVENT_POLICY_LOADED, made)
                                               : ctl_event(PLUNG_EVENT_POLICY_LOADED);

    code = ctl_audit(store, &event, 1U);
    if (code == CTL_OK) {
      code = ctl_commit(store);
    }
    if (code == CTL_OK && made != NULL) {
      print_rule(made);
    }
  }
  return code;
}

static ctl_exit_t set_rule(ctl_store_t *store, const ctl_options_t *options) {
  const plung_policy_entry_t *rule = &options->rule;
  const plung_policy_entry_t *now = plung_policy_find(store->policy, rule->table, rule->column);

  if (now != NULL && now->mode == rule->mode) {
    print_rule(now);
    (void)puts("nothing was changed");
    return CTL_OK;
  }
  if (now != NULL && plung_policy_encrypts(now) && !plung_policy_encrypts(rule) &&
      !options->allow_plaintext) {
    return ctl_problem(CTL_USAGE, "this would decrypt the column and store all its values in "
                                  "plaintext: add --allow-plaintext if you want that");
  }
  if (rule->mode == (uint8_t)PLUNG_MODE_DETERMINISTIC) {
    (void)fputs("plungctl: warning: deterministic encryption is experimental, and everybody who "
                "sees the database sees which values of the column are equal\n",
                stderr);
  }
  return apply(store, rule);
}

ctl_exit_t ctl_policy_set(const ctl_options_t *options) {
  ctl_store_t store;
  ctl_exit_t code = ctl_open(options, PLUNG_DB_EXCLUSIVE, &store);

  if (code == CTL_OK) {
    code = set_rule(&store, options);
  }
  ctl_close(&store);
  return code;
}

/* ------------------------------------------------------------------ */
/* Keys                                                                */
/* ------------------------------------------------------------------ */

static ctl_exit_t add_key(ctl_store_t *store, const ctl_options_t *options) {
  const plung_policy_entry_t *now =
      plung_policy_find(store->policy, options->rule.table, options->rule.column);
  plung_policy_entry_t rule;

  if (now == NULL || !plung_policy_encrypts(now)) {
    return ctl_problem(CTL_FAILED, "the policy does not encrypt this column");
  }
  rule = *now;
  rule.key_id = 0U; /* stands for a new one */
  return apply(store, &rule);
}

ctl_exit_t ctl_rotate_add(const ctl_options_t *options) {
  ctl_store_t store;
  ctl_exit_t code = ctl_open(options, PLUNG_DB_EXCLUSIVE, &store);

  if (code == CTL_OK) {
    code = add_key(&store, options);
  }
  ctl_close(&store);
  return code;
}

static ctl_exit_t judge(const ctl_inventory_t *inventory) {
  if (inventory->unreadable > 0U) {
    return ctl_problem(CTL_UNVERIFIED, "some values are not encrypted with a key of this database");
  }
  if (inventory->old > 0U) {
    return ctl_problem(CTL_OLD_KEYS, "some values still use an old key; they get the current one "
                                     "when an application writes them again");
  }
  return CTL_OK;
}

/* Note the check in the audit log. The daemon may be running, so this is a
 * short transaction of its own. */
static ctl_exit_t record_check(const ctl_options_t *options, const ctl_inventory_t *inventory) {
  plung_event_t event = ctl_event(PLUNG_EVENT_ROTATE_CHECK);
  ctl_store_t store = {0};
  int rc = plung_dbconn_open(options->database, PLUNG_DB_WRITER, &store.conn);
  ctl_exit_t code = CTL_FAILED;

  event.count = inventory->old + inventory->unreadable;
  if (rc == PLUNG_OK) {
    store.db = plung_dbconn_db(store.conn);
    rc = plung_db_status(sqlite3_busy_timeout(store.db, RECORD_WAIT_MS));
  }
  if (rc == PLUNG_OK) {
    rc = plung_db_run(store.db, "BEGIN IMMEDIATE");
  }
  if (rc == PLUNG_OK) {
    code = ctl_audit(&store, &event, 1U);
    if (code == CTL_OK) {
      code = ctl_commit(&store);
    }
  } else {
    code = ctl_problem(CTL_FAILED, "the check could not be recorded in the audit log");
  }
  ctl_close(&store);
  return code;
}

ctl_exit_t ctl_rotate_check(const ctl_options_t *options) {
  ctl_inventory_t inventory = {0};
  ctl_store_t store;
  ctl_exit_t code = ctl_open(options, PLUNG_DB_INSPECT, &store);

  if (code == CTL_OK) {
    code = ctl_explain(ctl_take_inventory(&store, 1, &inventory));
  }
  ctl_close(&store);
  if (code == CTL_OK) {
    code = record_check(options, &inventory);
  }
  return (code == CTL_OK) ? judge(&inventory) : code;
}

/* Keys that were taken out of use. */
typedef struct retired {
  plung_event_t events[PLUNG_KEYRING_MAX_DEKS];
  size_t count;
  uint64_t kept; /* the one that stays in the ring, or 0 */
} retired_t;

static int is_in_policy(const plung_policy_t *policy, uint64_t key_id) {
  uint32_t i;

  for (i = 0U; i < policy->count; i++) {
    if (plung_policy_encrypts(&policy->entries[i]) && policy->entries[i].key_id == key_id) {
      return 1;
    }
  }
  return 0;
}

/* Remove every key that no rule names; the caller knows that no value has one.
 * The numbers of new keys follow the highest one, so the key that has it must
 * stay: else its number, which old backups may contain, could come back with
 * another key. */
static int remove_keys(plung_policy_t *next, retired_t *retired) {
  const plung_keyring_t *ring = next->keyring;
  uint64_t highest = 0U;
  uint32_t i;
  int rc = PLUNG_OK;

  for (i = 0U; i < ring->dek_count; i++) {
    highest = (ring->deks[i].key_id > highest) ? ring->deks[i].key_id : highest;
  }
  i = 0U;
  while (rc == PLUNG_OK && i < ring->dek_count) {
    const plung_dek_t dek = ring->deks[i];
    plung_event_t event = ctl_event(PLUNG_EVENT_ROTATE_RETIRE);

    if (is_in_policy(next, dek.key_id) ||
        (dek.key_id == highest && dek.status == (uint8_t)PLUNG_DEK_DECRYPT_ONLY)) {
      i++;
      continue;
    }
    event.key_id = dek.key_id;
    event.algo = dek.algo;
    retired->events[retired->count] = event;
    retired->count++;
    if (dek.key_id == highest) {
      retired->kept = highest;
      rc = plung_keyring_retire_dek(next->keyring, dek.key_id);
      i++;
    } else {
      rc = plung_keyring_remove_dek(next->keyring, dek.key_id);
    }
  }
  return rc;
}

static ctl_exit_t store_retired(ctl_store_t *store, retired_t *retired) {
  plung_policy_t *next = NULL;
  ctl_exit_t code;
  int rc = plung_policy_copy(store->policy, &next);

  if (rc == PLUNG_OK) {
    rc = remove_keys(next, retired);
  }
  if (rc == PLUNG_OK && retired->count > 0U) {
    rc = plung_policy_store(store->db, &store->auth_key, next);
  }
  plung_policy_destroy(next);
  code = ctl_explain(rc);
  if (code == CTL_OK && retired->count > 0U) {
    code = ctl_audit(store, retired->events, retired->count);
    if (code == CTL_OK) {
      code = ctl_commit(store);
    }
  }
  return code;
}

static void print_retired(const retired_t *retired) {
  size_t i;

  if (retired->count == 0U) {
    (void)puts("there is no old key; nothing was changed");
  }
  for (i = 0U; i < retired->count; i++) {
    (void)printf("key %" PRIu64 ": %s\n", retired->events[i].key_id,
                 (retired->events[i].key_id == retired->kept)
                     ? "retired; its entry stays, so that no other key gets its number"
                     : "removed");
  }
}

/* The keys are counted and removed in one transaction, and nobody else has the
 * database open. */
static ctl_exit_t retire(ctl_store_t *store) {
  ctl_inventory_t inventory = {0};
  retired_t retired = {0};
  ctl_exit_t code = ctl_explain(ctl_take_inventory(store, 0, &inventory));

  if (code == CTL_OK) {
    code = judge(&inventory);
    if (code != CTL_OK) {
      return ctl_problem(code, "no key was removed: see rotate --check");
    }
    code = store_retired(store, &retired);
  }
  if (code == CTL_OK) {
    print_retired(&retired);
  }
  return code;
}

ctl_exit_t ctl_rotate_retire(const ctl_options_t *options) {
  ctl_store_t store;
  ctl_exit_t code = ctl_open(options, PLUNG_DB_EXCLUSIVE, &store);

  if (code == CTL_OK) {
    code = retire(&store);
  }
  ctl_close(&store);
  return code;
}
