/* What the commands of plungctl have in common, see ctl.h. */
#include <plung/plung_audit.h>
#include <plung/plung_crypto.h>
#include <plung/plung_db.h>
#include <plung/plung_err.h>
#include <plung/plung_event.h>
#include <plung/plung_key_source.h>
#include <plung/plung_keyring.h>
#include <plung/plung_mem.h>
#include <plung/plung_policy.h>
#include <plung/plung_statement.h>
#include <plung/plung_status.h>
#include <plung/plung_store.h>

#include "ctl.h"

#include <sqlite3.h>

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* ------------------------------------------------------------------ */
/* Messages                                                            */
/* ------------------------------------------------------------------ */

ctl_exit_t ctl_problem(ctl_exit_t code, const char *text) {
  (void)fprintf(stderr, "plungctl: %s\n", text);
  return code;
}

ctl_exit_t ctl_explain(int status) {
  switch (status) {
  case PLUNG_OK:
    return CTL_OK;
  case PLUNG_ERR_NOT_FOUND:
    return ctl_problem(CTL_FAILED, "the database has not been set up for plung");
  case PLUNG_ERR_UNSUPPORTED:
    return ctl_problem(CTL_FAILED, "the database was written by a newer version of plung");
  case PLUNG_ERR_STATE:
    return ctl_problem(CTL_FAILED, "the database was written by an older version of plung: start "
                                   "the daemon once to upgrade it");
  case PLUNG_ERR_TAMPERED:
    return ctl_problem(CTL_UNVERIFIED, "the stored policy failed verification: it was changed, or "
                                       "this is not its master key");
  case PLUNG_ERR_BUSY:
    return ctl_problem(CTL_IN_USE, "another program uses the database");
  case PLUNG_ERR_NOMEM:
    return ctl_problem(CTL_FAILED, "out of memory");
  default:
    return ctl_problem(CTL_FAILED, "the database cannot be read or written");
  }
}

void ctl_print_name(const char *name) {
  const unsigned char *at = (const unsigned char *)name;

  for (; *at != '\0'; at++) {
    /* U+0080 to U+009F are control characters as well. */
    if (at[0] == 0xC2U && at[1] >= 0x80U && at[1] <= 0x9FU) {
      at++;
      (void)putchar('?');
    } else {
      (void)putchar((*at < 0x20U || *at == 0x7FU) ? '?' : (int)*at);
    }
  }
}

const char *ctl_mode_name(uint8_t mode) {
  static const char *const names[] = {"plaintext", "random", "deterministic"};
  return (mode < sizeof(names) / sizeof(names[0])) ? names[mode] : "unknown";
}

const char *ctl_algo_name(uint64_t algo) {
  switch (algo) {
  case PLUNG_ALGO_AES_256_GCM:
    return "AES-256-GCM";
  case PLUNG_ALGO_CHACHA20_POLY1305:
    return "ChaCha20-Poly1305";
  case PLUNG_ALGO_AES_256_SIV:
    return "AES-256-SIV";
  default:
    return "unknown";
  }
}

/* ------------------------------------------------------------------ */
/* Database                                                            */
/* ------------------------------------------------------------------ */

ctl_exit_t ctl_load_key(const ctl_options_t *options, ctl_master_key_t *key) {
  key->source = plung_key_source_file_create(options->master_key_file);
  if (key->source == NULL || key->source->load(key->source, key->bytes) != PLUNG_OK) {
    plung_key_source_file_destroy(key->source);
    return ctl_problem(CTL_FAILED,
                       "the master key file is missing, malformed, or readable by other users");
  }
  if (key->source->lock_status(key->source) == PLUNG_KEY_LOCK_FAILED) {
    (void)fputs("plungctl: warning: the master key could not be locked in memory and may reach "
                "the swap file\n",
                stderr);
  }
  return CTL_OK;
}

void ctl_drop_key(ctl_master_key_t *key) {
  key->source->unload(key->source, key->bytes);
  key->source->destroy(key->source);
}

/* Whether the file is a database of plung's, before anything opens it for
 * writing. */
static int look_at(const char *path) {
  uint32_t version = 0U;
  sqlite3 *db = NULL;
  int rc = plung_db_open(path, PLUNG_DB_INSPECT, &db);

  if (rc == PLUNG_OK) {
    rc = plung_schema_version(db, &version);
  }
  plung_db_close(db);
  return (rc == PLUNG_ERR_TAMPERED) ? PLUNG_OK : rc; /* left to the command */
}

ctl_exit_t ctl_open_raw(const char *path, plung_db_role_t role, ctl_store_t *store) {
  int rc = PLUNG_OK;

  memset(store, 0, sizeof(*store));
  store->exclusive = role == PLUNG_DB_EXCLUSIVE;
  if (role != PLUNG_DB_INSPECT) {
    rc = look_at(path);
  }
  if (rc == PLUNG_OK) {
    rc = plung_dbconn_open(path, role, &store->conn);
  }
  if (rc == PLUNG_OK) {
    store->db = plung_dbconn_db(store->conn);
    rc = plung_db_run(store->db, (role == PLUNG_DB_INSPECT) ? "BEGIN" : "BEGIN IMMEDIATE");
  }
  if (rc == PLUNG_ERR_BUSY && store->exclusive) {
    return ctl_problem(CTL_IN_USE, "another program uses the database: stop the daemon first");
  }
  return ctl_explain(rc);
}

ctl_exit_t ctl_open(const ctl_options_t *options, plung_db_role_t role, ctl_store_t *store) {
  ctl_master_key_t master_key;
  ctl_exit_t code;
  int rc;

  memset(store, 0, sizeof(*store));
  code = ctl_load_key(options, &master_key);
  if (code != CTL_OK) {
    return code;
  }
  code = ctl_open_raw(options->database, role, store);
  if (code == CTL_OK) {
    rc = plung_store_load(store->db, master_key.bytes, plung_schema_current(), &store->policy);
    if (rc == PLUNG_OK) {
      rc = plung_policy_auth_key(master_key.bytes, &store->auth_key);
    }
    code = ctl_explain(rc);
  }
  ctl_drop_key(&master_key);
  return code;
}

ctl_exit_t ctl_check_tables(sqlite3 *db) {
  uint32_t version = 0U;
  int rc = plung_schema_version(db, &version);

  if (rc == PLUNG_OK && version > PLUNG_SCHEMA_VERSION) {
    rc = PLUNG_ERR_UNSUPPORTED;
  }
  if (rc == PLUNG_OK || rc == PLUNG_ERR_TAMPERED) {
    rc = plung_schema_check(db, plung_schema_current());
  }
  return (rc == PLUNG_ERR_TAMPERED)
             ? ctl_problem(CTL_UNVERIFIED, "plung's tables are missing or were changed: restore "
                                           "the complete copy of the database")
             : ctl_explain(rc);
}

ctl_exit_t ctl_commit(ctl_store_t *store) {
  int rc = plung_db_run(store->db, "COMMIT");

  if (rc != PLUNG_OK) {
    return ctl_explain(rc);
  }
  if (store->exclusive && sqlite3_wal_checkpoint_v2(store->db, "main", SQLITE_CHECKPOINT_TRUNCATE,
                                                    NULL, NULL) != SQLITE_OK) {
    (void)fputs("plungctl: warning: replaced data may stay in the -wal file until the daemon "
                "starts\n",
                stderr);
  }
  return CTL_OK;
}

void ctl_close(ctl_store_t *store) {
  if (store->db != NULL && !sqlite3_get_autocommit(store->db)) {
    (void)plung_db_run(store->db, "ROLLBACK");
  }
  plung_dbconn_close(store->conn);
  plung_policy_destroy(store->policy);
  plung_memzero(store, sizeof(*store));
}

/* ------------------------------------------------------------------ */
/* Audit log                                                           */
/* ------------------------------------------------------------------ */

ctl_exit_t ctl_audit(const ctl_store_t *store, const plung_event_t *events, size_t count) {
  plung_audit_writer_t writer;
  int rc = PLUNG_OK;
  size_t i;

  plung_audit_writer_init(&writer, NULL);
  for (i = 0U; rc == PLUNG_OK && i < count; i++) {
    plung_audit_record_t record;

    record.ts = plung_audit_now();
    record.event = events[i];
    rc = plung_audit_append(&writer, store->db, &record, 1U);
  }
  return (rc == PLUNG_OK) ? CTL_OK
                          : ctl_problem((rc == PLUNG_ERR_TAMPERED) ? CTL_UNVERIFIED : CTL_FAILED,
                                        "the audit log cannot be written");
}

plung_event_t ctl_event(plung_event_kind_t kind) {
  plung_event_t event;

  memset(&event, 0, sizeof(event));
  event.kind = kind;
  event.stmt_id = PLUNG_ERR_STMT_NONE;
  return event;
}

plung_event_t ctl_rule_event(plung_event_kind_t kind, const plung_policy_entry_t *rule) {
  plung_event_t event = ctl_event(kind);

  event.algo = rule->algo;
  event.key_id = rule->key_id;
  (void)snprintf(event.column, sizeof(event.column), "%s.%s", rule->table, rule->column);
  return event;
}
