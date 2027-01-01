/*
 * plungctl doctor: check everything that can be checked from outside, and
 * repair plung's own data with a copy of the database.
 *
 * What is never repaired: values of the application, and entries of the audit
 * log. A break in the log is evidence.
 */
#include <plung/plung_audit.h>
#include <plung/plung_auth.h>
#include <plung/plung_bytes.h>
#include <plung/plung_crypto.h>
#include <plung/plung_db.h>
#include <plung/plung_event.h>
#include <plung/plung_keyring.h>
#include <plung/plung_policy.h>
#include <plung/plung_status.h>
#include <plung/plung_store.h>

#include "ctl.h"

#include <sqlite3.h>

#include <inttypes.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* ------------------------------------------------------------------ */
/* Check                                                               */
/* ------------------------------------------------------------------ */

static void ok(const char *text) { (void)printf("ok      %s\n", text); }

static void note(const char *text) { (void)printf("note    %s\n", text); }

static ctl_exit_t failed(ctl_exit_t code, const char *text) {
  (void)printf("FAILED  %s\n", text);
  return code;
}

/* A failed verification is the worst that can be found. */
static void add(ctl_exit_t *result, ctl_exit_t code) {
  if (*result != CTL_UNVERIFIED && code != CTL_OK && (*result == CTL_OK || code != CTL_FAILED)) {
    *result = code;
  }
}

static ctl_exit_t check_file(sqlite3 *db) {
  sqlite3_stmt *stmt = NULL;
  int sound = 0;

  /* The messages of SQLite are not shown; they may quote the schema. */
  if (sqlite3_prepare_v2(db, "PRAGMA integrity_check(1)", -1, &stmt, NULL) == SQLITE_OK &&
      sqlite3_step(stmt) == SQLITE_ROW) {
    const char *text = (const char *)sqlite3_column_text(stmt, 0);
    sound = text != NULL && strcmp(text, "ok") == 0;
  }
  (void)sqlite3_finalize(stmt);
  if (!sound) {
    return failed(CTL_UNVERIFIED, "the database file is damaged");
  }
  ok("the database file is sound");
  return CTL_OK;
}

static ctl_exit_t check_policy(ctl_store_t *store, const uint8_t master_key[PLUNG_KEY_LEN]) {
  switch (plung_store_load(store->db, master_key, plung_schema_current(), &store->policy)) {
  case PLUNG_OK:
    ok("the policy and the keys are signed with this master key");
    return CTL_OK;
  case PLUNG_ERR_NOT_FOUND:
    return failed(CTL_FAILED, "the database has not been set up for plung");
  case PLUNG_ERR_STATE:
    return failed(CTL_FAILED, "the database has an older version: start the daemon once");
  case PLUNG_ERR_UNSUPPORTED:
    return failed(CTL_FAILED, "the database has a newer version than this program");
  case PLUNG_ERR_TAMPERED:
    return failed(CTL_UNVERIFIED, "the policy or the keys were changed, or this is not their "
                                  "master key");
  default:
    return failed(CTL_FAILED, "the policy cannot be read");
  }
}

static ctl_exit_t check_values(const ctl_store_t *store) {
  ctl_inventory_t inventory = {0};

  if (ctl_take_inventory(store, 0, &inventory) != PLUNG_OK) {
    return failed(CTL_FAILED, "the encrypted columns cannot be read");
  }
  if (inventory.unreadable > 0U) {
    (void)printf("FAILED  %" PRIu64 " values of encrypted columns have no key here, or are not "
                 "encrypted\n",
                 inventory.unreadable);
    return CTL_UNVERIFIED;
  }
  ok("all values of encrypted columns are encrypted with a known key");
  if (inventory.old > 0U) {
    note("some values use an old key: see rotate --check");
  }
  return CTL_OK;
}

static ctl_exit_t check_log(sqlite3 *db) {
  plung_audit_report_t report;

  switch (plung_audit_verify(db, &report)) {
  case PLUNG_OK:
    ok("the audit log is intact");
    return CTL_OK;
  case PLUNG_ERR_TAMPERED:
    return failed(CTL_UNVERIFIED, "the audit log is broken: see audit --verify");
  default:
    return failed(CTL_FAILED, "the audit log cannot be read");
  }
}

static ctl_exit_t check_daemon(const ctl_options_t *options) {
  plung_auth_t auth;
  ctl_probe_t result;

  if (plung_auth_load(&auth, options->token_file) != 0) {
    return failed(CTL_FAILED, "the token file is missing, malformed, or readable by other users");
  }
  result = ctl_probe_daemon(options, auth.token);
  plung_auth_destroy(&auth);
  switch (result) {
  case CTL_PROBE_OK:
    ok("the daemon answers and accepts the token");
    return CTL_OK;
  case CTL_PROBE_ABSENT:
    return failed(CTL_FAILED, "nothing listens on this port");
  case CTL_PROBE_REFUSED:
    return failed(CTL_FAILED, "the daemon has another token");
  case CTL_PROBE_RATE_LIMITED:
    return failed(CTL_RATE_LIMITED, "after too many failed logins the daemon refuses all of them "
                                    "for a while: wait before you try again");
  default:
    return failed(CTL_FAILED, "what listens on this port does not answer like the daemon");
  }
}

static ctl_exit_t check_database(const ctl_options_t *options, const ctl_master_key_t *key) {
  ctl_exit_t result = CTL_OK;
  uint32_t version = 0U;
  ctl_store_t store;
  ctl_exit_t code = ctl_open_raw(options->database, PLUNG_DB_INSPECT, &store);

  if (code == CTL_OK) {
    add(&result, check_file(store.db));
    code = check_policy(&store, key->bytes);
    add(&result, code);
    if (code == CTL_OK) {
      add(&result, check_values(&store));
    }
    if (plung_schema_version(store.db, &version) != PLUNG_ERR_NOT_FOUND) {
      add(&result, check_log(store.db));
    }
  } else {
    result = code;
  }
  ctl_close(&store);
  return result;
}

ctl_exit_t ctl_doctor(const ctl_options_t *options) {
  ctl_master_key_t key;
  ctl_exit_t result = ctl_load_key(options, &key);

  if (result == CTL_OK) {
    ok("the master key file is usable");
    result = check_database(options, &key);
    ctl_drop_key(&key);
  }
  if (options->port != 0U) {
    add(&result, check_daemon(options));
  }
  return result;
}

/* ------------------------------------------------------------------ */
/* Restore                                                             */
/* ------------------------------------------------------------------ */

/* The verified copy. */
typedef struct snapshot {
  ctl_store_t store;
  plung_audit_report_t log;
} snapshot_t;

static ctl_exit_t open_snapshot(const ctl_options_t *options, const ctl_master_key_t *key,
                                snapshot_t *snapshot) {
  ctl_exit_t code = ctl_open_raw(options->snapshot, PLUNG_DB_INSPECT, &snapshot->store);

  if (code == CTL_OK && (plung_store_load(snapshot->store.db, key->bytes, plung_schema_current(),
                                          &snapshot->store.policy) != PLUNG_OK ||
                         plung_audit_verify(snapshot->store.db, &snapshot->log) != PLUNG_OK)) {
    code = CTL_UNVERIFIED;
  }
  return (code == CTL_OK)
             ? CTL_OK
             : ctl_problem(code, "the copy itself cannot be verified; nothing was changed");
}

/* Write the policy of the copy, if it is the one the values belong to. */
static ctl_exit_t restore_policy(ctl_store_t *store, const snapshot_t *snapshot,
                                 const ctl_master_key_t *key) {
  const plung_policy_t *policy = snapshot->store.policy;
  plung_event_t event = ctl_event(PLUNG_EVENT_POLICY_LOADED);
  ctl_inventory_t inventory = {0};
  uint64_t version = 0U;
  int rc = plung_meta_get_int(store->db, PLUNG_META_POLICY_VERSION, &version);

  if (rc != PLUNG_OK || version != policy->version) {
    return ctl_problem(CTL_UNVERIFIED,
                       "the copy has another version of the policy, which may not fit the values: "
                       "restore the complete copy instead; nothing was changed");
  }
  rc = plung_meta_set_int(store->db, PLUNG_META_SCHEMA_VERSION, PLUNG_SCHEMA_VERSION);
  if (rc == PLUNG_OK) {
    rc = plung_policy_store(store->db, &store->auth_key, policy);
  }
  if (rc == PLUNG_OK) {
    rc = plung_store_load(store->db, key->bytes, plung_schema_current(), &store->policy);
  }
  if (rc == PLUNG_OK) {
    rc = ctl_take_inventory(store, 0, &inventory);
  }
  if (rc != PLUNG_OK) {
    return ctl_explain(rc);
  }
  if (inventory.unreadable > 0U) {
    return ctl_problem(CTL_UNVERIFIED, "the values do not belong to the policy of the copy; "
                                       "nothing was changed");
  }
  (void)puts("the policy and the keys will be those of the copy: see inspect");
  return ctl_audit(store, &event, 1U);
}

static int last_hash(sqlite3 *db, uint8_t hash[PLUNG_AUDIT_HASH_LEN]) {
  sqlite3_stmt *stmt = NULL;
  int rc = sqlite3_prepare_v2(db, "SELECT hash FROM plunged_audit ORDER BY seq DESC LIMIT 1", -1,
                              &stmt, NULL);

  memset(hash, 0, PLUNG_AUDIT_HASH_LEN);
  if (rc == SQLITE_OK) {
    rc = sqlite3_step(stmt);
  }
  if (rc == SQLITE_ROW && sqlite3_column_type(stmt, 0) == SQLITE_BLOB &&
      sqlite3_column_bytes(stmt, 0) == (int)PLUNG_AUDIT_HASH_LEN) {
    memcpy(hash, sqlite3_column_blob(stmt, 0), PLUNG_AUDIT_HASH_LEN);
  }
  (void)sqlite3_finalize(stmt);
  return plung_db_status(rc);
}

/* Whether the log still has the last entry of the copy, so that it is the same
 * log and lost nothing that the copy has. */
static int continues(sqlite3 *db, const snapshot_t *snapshot) {
  return snapshot->log.entries == 0U ||
         plung_audit_contains(db, snapshot->log.last, snapshot->log.head) == PLUNG_OK;
}

/* The daemon needs the hash of the last entry to go on. Without it, or if it
 * belongs to an entry that is gone, take that of the last entry there is. */
static ctl_exit_t restore_log(const ctl_store_t *store, const snapshot_t *snapshot, int *changed) {
  uint8_t hash[PLUNG_AUDIT_HASH_LEN];
  plung_audit_report_t report;
  const int end = plung_audit_check_end(store->db);
  int rc = plung_audit_verify(store->db, &report);

  if (rc != PLUNG_OK && rc != PLUNG_ERR_TAMPERED) {
    return ctl_explain(rc);
  }
  if (report.fault != PLUNG_AUDIT_INTACT && report.fault != PLUNG_AUDIT_END) {
    note("the audit log is broken: see audit --verify. Its entries stay as they are");
  }
  if (end != PLUNG_ERR_TAMPERED && end != PLUNG_ERR_STATE) {
    return ctl_explain(end);
  }
  if (!continues(store->db, snapshot)) {
    return ctl_problem(CTL_UNVERIFIED, "the last entry of the copy is not in the audit log, which "
                                       "is from another database or has lost more than its end; "
                                       "nothing was changed");
  }
  rc = last_hash(store->db, hash);
  if (rc == PLUNG_OK) {
    rc = plung_meta_set_blob(store->db, PLUNG_META_AUDIT_HEAD, plung_bytes(hash, sizeof(hash)));
  }
  if (rc == PLUNG_OK) {
    *changed = 1;
    (void)puts("the audit log will go on from its last entry. Entries after it may have been "
               "lost,\nwhich nothing in the database will show any more: keep a copy of it as it "
               "was");
  }
  return ctl_explain(rc);
}

static ctl_exit_t repair(ctl_store_t *store, const snapshot_t *snapshot,
                         const ctl_master_key_t *key) {
  int changed = 0;
  ctl_exit_t code = ctl_check_tables(store->db);
  int rc;

  if (code == CTL_OK) {
    code = ctl_explain(plung_policy_auth_key(key->bytes, &store->auth_key));
  }
  /* The log first: restoring the policy appends to it. */
  if (code == CTL_OK) {
    code = restore_log(store, snapshot, &changed);
  }
  if (code == CTL_OK) {
    rc = plung_store_load(store->db, key->bytes, plung_schema_current(), &store->policy);
    if (rc == PLUNG_ERR_TAMPERED || rc == PLUNG_ERR_UNSUPPORTED || rc == PLUNG_ERR_STATE) {
      code = restore_policy(store, snapshot, key);
      changed = 1;
    } else {
      code = ctl_explain(rc);
    }
  }
  if (code != CTL_OK) {
    return code;
  }
  if (!changed) {
    (void)puts("there is nothing to repair; nothing was changed");
    return CTL_OK;
  }
  code = ctl_commit(store);
  if (code == CTL_OK) {
    (void)puts("repaired; run doctor to check the result");
  }
  return code;
}

ctl_exit_t ctl_doctor_restore(const ctl_options_t *options) {
  ctl_master_key_t key;
  snapshot_t snapshot;
  ctl_store_t store;
  ctl_exit_t code = ctl_load_key(options, &key);

  if (code != CTL_OK) {
    return code;
  }
  memset(&snapshot, 0, sizeof(snapshot));
  code = open_snapshot(options, &key, &snapshot);
  if (code == CTL_OK) {
    code = ctl_open_raw(options->database, PLUNG_DB_EXCLUSIVE, &store);
    if (code == CTL_OK) {
      code = repair(&store, &snapshot, &key);
    }
    ctl_close(&store);
  }
  ctl_close(&snapshot.store);
  ctl_drop_key(&key);
  return code;
}
