/*
 * Shared by the commands of plungctl.
 *
 * Commands that only read open the database read-only and work next to a
 * running daemon. Commands that change the policy, the keyring or plung's own
 * data open it with PLUNG_DB_EXCLUSIVE, which fails while a daemon runs and
 * keeps one from starting meanwhile.
 *
 * Output: literal texts of this program, numbers, and names of columns. Values
 * of arguments are never repeated, nor is anything taken from a value, a key or
 * an error message of SQLite.
 */
#ifndef PLUNG_CTL_H
#define PLUNG_CTL_H

#include <plung/plung_address.h>
#include <plung/plung_audit.h>
#include <plung/plung_bytes.h>
#include <plung/plung_control.h>
#include <plung/plung_crypto.h>
#include <plung/plung_db.h>
#include <plung/plung_event.h>
#include <plung/plung_key_source.h>
#include <plung/plung_keyring.h>
#include <plung/plung_policy.h>
#include <plung/plung_statement.h>
#include <plung/plung_tls.h>

#include <stddef.h>
#include <stdint.h>

/* Exit codes, documented in docs/installation.md. */
typedef enum ctl_exit {
  CTL_OK = 0,
  CTL_FAILED = 1,      /* the command could not be carried out */
  CTL_USAGE = 2,       /* wrong arguments */
  CTL_OLD_KEYS = 3,    /* rotate: values still use an old key */
  CTL_UNVERIFIED = 4,  /* the policy or the audit log failed verification */
  CTL_IN_USE = 5,      /* another program uses the database */
  CTL_RATE_LIMITED = 6 /* the daemon refuses logins for a while */
} ctl_exit_t;

typedef struct ctl_options {
  const char *database;
  const char *master_key_file;
  const char *token_file;
  const char *snapshot;
  plung_policy_entry_t rule; /* table, column and mode of the arguments */
  plung_address_t port;      /* of --port and --bind */
  plung_address_t address;   /* of the daemon, if there is a token file */
  const char *server_user;   /* see plung_connect_opts_t */
  const char *server_name;   /* the same */
  plung_tls_paths_t tls;
  uint64_t last;
  uint32_t rate; /* values per second, 0 = no limit */
  int allow_plaintext;
  int allow_deterministic;
  int dry_run;
} ctl_options_t;

/* ---- ctl.c ---- */

/* Print a problem to stderr and return `code`. `text` is a literal. */
ctl_exit_t ctl_problem(ctl_exit_t code, const char *text);
/* The same for a status of opening or reading the database. */
ctl_exit_t ctl_explain(int status);

/* An open database with its verified policy, inside a transaction. */
typedef struct ctl_store {
  plung_dbconn_t *conn;
  struct sqlite3 *db;
  plung_policy_t *policy;
  plung_crypto_key_t auth_key;
  int exclusive;
} ctl_store_t;

/* The master key in locked memory. */
typedef struct ctl_master_key {
  plung_key_source_t *source;
  uint8_t bytes[PLUNG_KEY_LEN];
} ctl_master_key_t;

/* Load the master key. Returns CTL_OK or reports the problem. */
ctl_exit_t ctl_load_key(const ctl_options_t *options, ctl_master_key_t *key);
/* Wipe it. Call it only after ctl_load_key() returned CTL_OK. */
void ctl_drop_key(ctl_master_key_t *key);
/* Open the database and begin a transaction, without loading the policy. Call
 * ctl_close() in any case. */
ctl_exit_t ctl_open_raw(const char *path, plung_db_role_t role, ctl_store_t *store);
/* The same, then load the master key and the policy. */
ctl_exit_t ctl_open(const ctl_options_t *options, plung_db_role_t role, ctl_store_t *store);
/* Check that plung's tables are there and as this version makes them. */
ctl_exit_t ctl_check_tables(struct sqlite3 *db);
/* Commit the transaction. Replaced data is removed from the WAL as well. */
ctl_exit_t ctl_commit(ctl_store_t *store);
/* Roll back whatever was not committed, close and wipe. */
void ctl_close(ctl_store_t *store);

/* Append events to the audit log in the open transaction. */
ctl_exit_t ctl_audit(const ctl_store_t *store, const plung_event_t *events, size_t count);
/* An event without any details. */
plung_event_t ctl_event(plung_event_kind_t kind);
/* An event about a rule. */
plung_event_t ctl_rule_event(plung_event_kind_t kind, const plung_policy_entry_t *rule);

/* Print text from the database with control characters replaced. */
void ctl_print_name(const char *name);
const char *ctl_mode_name(uint8_t mode);
const char *ctl_algo_name(uint64_t algo);

/* ---- inventory.c ---- */

/* How many values there are under which key. */
typedef struct ctl_inventory {
  uint64_t old;        /* values under a key that is not the one of their column */
  uint64_t unreadable; /* not ciphertext, or under a key that does not exist */
} ctl_inventory_t;

/* Look at the headers of all encrypted values, and print the result if asked
 * to. Returns a status. */
int ctl_take_inventory(const ctl_store_t *store, int print, ctl_inventory_t *inventory);

/* What a re-encryption would do to a column. */
typedef struct ctl_old_values {
  uint64_t values; /* under another key; in a deterministic column, all */
  uint64_t bytes;  /* their size */
  uint64_t unreadable;
} ctl_old_values_t;

/* Count them by their headers. Returns a status. */
int ctl_count_old(const ctl_store_t *store, const plung_policy_entry_t *rule,
                  ctl_old_values_t *old);

/* ---- probe.c ---- */

typedef enum ctl_probe {
  CTL_PROBE_OK = 0,
  CTL_PROBE_ABSENT,  /* nobody listens */
  CTL_PROBE_SETUP,   /* the options are wrong; the reason is printed already */
  CTL_PROBE_FOREIGN, /* the daemon belongs to another user */
  CTL_PROBE_TLS,     /* no TLS connection */
  CTL_PROBE_REFUSED, /* not the right token */
  CTL_PROBE_RATE_LIMITED,
  CTL_PROBE_OLD,    /* the daemon does not know plung_control.h */
  CTL_PROBE_STRANGE /* not the answer of a daemon */
} ctl_probe_t;

/* What to print about a result, and the exit code. */
const char *ctl_probe_text(ctl_probe_t result);
ctl_exit_t ctl_probe_code(ctl_probe_t result);

/* Log in once. Nothing is tried again. */
ctl_probe_t ctl_probe_daemon(const ctl_options_t *options, const uint8_t *token);

/* A request for the daemon. */
typedef struct ctl_question {
  const plung_control_request_t *request;
  const plung_crypto_key_t *auth_key; /* for the proof; NULL if it needs none */
  const uint8_t *token;
} ctl_question_t;

/* Log in and send it. If the result is CTL_PROBE_OK, `answer` borrows from
 * `payload`, which the caller frees with plung_free(). */
ctl_probe_t ctl_ask_daemon(const ctl_options_t *options, const ctl_question_t *question,
                           plung_buf_t *payload, plung_control_answer_t *answer);

/* ---- commands ---- */

ctl_exit_t ctl_inspect(const ctl_options_t *options);
ctl_exit_t ctl_policy_set(const ctl_options_t *options);
ctl_exit_t ctl_rotate_check(const ctl_options_t *options);
ctl_exit_t ctl_rotate_add(const ctl_options_t *options);
ctl_exit_t ctl_rotate_retire(const ctl_options_t *options);
ctl_exit_t ctl_rotate_reencrypt(const ctl_options_t *options);
ctl_exit_t ctl_rotate_status(const ctl_options_t *options);
ctl_exit_t ctl_rotate_stop(const ctl_options_t *options);
ctl_exit_t ctl_audit_verify(const ctl_options_t *options);
ctl_exit_t ctl_audit_list(const ctl_options_t *options);
ctl_exit_t ctl_doctor(const ctl_options_t *options);
ctl_exit_t ctl_doctor_restore(const ctl_options_t *options);

/* Run a command line. The crypto backends are registered. */
ctl_exit_t ctl_run(int argc, char **argv);

#endif /* PLUNG_CTL_H */
