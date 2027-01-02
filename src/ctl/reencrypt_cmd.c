/* plungctl rotate --reencrypt, --status and --stop. The daemon does the work;
 * see include/plung/plung_control.h for the way to ask it. Only --dry-run looks
 * into the database itself. */
#include <plung/plung_alloc.h>
#include <plung/plung_auth.h>
#include <plung/plung_bytes.h>
#include <plung/plung_control.h>
#include <plung/plung_crypto.h>
#include <plung/plung_db.h>
#include <plung/plung_keyring.h>
#include <plung/plung_mem.h>
#include <plung/plung_policy.h>

#include "ctl.h"

#include <inttypes.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* ------------------------------------------------------------------ */
/* Dry run                                                             */
/* ------------------------------------------------------------------ */

static int is_wanted(const ctl_options_t *options, const plung_policy_entry_t *rule) {
  return plung_policy_encrypts(rule) &&
         (options->rule.table[0] == '\0' || (strcmp(options->rule.table, rule->table) == 0 &&
                                             strcmp(options->rule.column, rule->column) == 0));
}

static ctl_exit_t print_plan(const ctl_store_t *store, const ctl_options_t *options) {
  uint32_t listed = 0U;
  uint32_t i;

  for (i = 0U; i < store->policy->count; i++) {
    const plung_policy_entry_t *rule = &store->policy->entries[i];
    const int deterministic = rule->mode == (uint8_t)PLUNG_MODE_DETERMINISTIC;
    ctl_old_values_t old = {0U, 0U, 0U};
    ctl_exit_t code;

    if (!is_wanted(options, rule)) {
      continue;
    }
    code = ctl_explain(ctl_count_old(store, rule, &old));
    if (code != CTL_OK) {
      return code;
    }
    if (listed == 0U) {
      (void)puts("column\tvalues\tbytes\tunreadable\tstate");
    }
    listed++;
    ctl_print_name(rule->table);
    (void)putchar('.');
    ctl_print_name(rule->column);
    (void)printf("\t%" PRIu64 "\t%" PRIu64 "\t%" PRIu64 "\t%s\n", old.values, old.bytes,
                 old.unreadable,
                 !deterministic                 ? "would be encrypted again"
                 : options->allow_deterministic ? "would get a new key while writes wait"
                                                : "left out without --include-deterministic");
  }
  return (listed > 0U) ? CTL_OK
                       : ctl_problem(CTL_FAILED, "the policy does not encrypt such a column");
}

static ctl_exit_t dry_run(const ctl_options_t *options) {
  ctl_store_t store;
  ctl_exit_t code = ctl_open(options, PLUNG_DB_INSPECT, &store);

  if (code == CTL_OK) {
    code = print_plan(&store, options);
  }
  ctl_close(&store);
  return code;
}

/* ------------------------------------------------------------------ */
/* Asking                                                              */
/* ------------------------------------------------------------------ */

static ctl_exit_t explain_probe(ctl_probe_t result) {
  switch (result) {
  case CTL_PROBE_OK:
    return CTL_OK;
  case CTL_PROBE_ABSENT:
    return ctl_problem(CTL_FAILED, "nothing listens on this port: the daemon has to run");
  case CTL_PROBE_REFUSED:
    return ctl_problem(CTL_FAILED, "the daemon has another token");
  case CTL_PROBE_RATE_LIMITED:
    return ctl_problem(CTL_RATE_LIMITED, "after too many failed logins the daemon refuses all of "
                                         "them for a while: wait before you try again");
  case CTL_PROBE_OLD:
    return ctl_problem(CTL_FAILED, "the daemon is older than plungctl and cannot do this");
  default:
    return ctl_problem(CTL_FAILED, "what listens on this port does not answer like the daemon");
  }
}

static ctl_exit_t explain_result(uint8_t result) {
  switch (result) {
  case PLUNG_CONTROL_OK:
    return CTL_OK;
  case PLUNG_CONTROL_DENIED:
    return ctl_problem(CTL_FAILED, "the daemon uses another master key");
  case PLUNG_CONTROL_RUNNING:
    return ctl_problem(CTL_FAILED, "a re-encryption is running already: see rotate --status");
  case PLUNG_CONTROL_NOT_RUNNING:
    return ctl_problem(CTL_FAILED, "no re-encryption is running");
  case PLUNG_CONTROL_NO_COLUMN:
    return ctl_problem(CTL_FAILED, "there is no such encrypted column; deterministic ones need "
                                   "--include-deterministic");
  case PLUNG_CONTROL_NEEDS_FLAG:
    return ctl_problem(CTL_FAILED, "the column is deterministic: all writes would wait while its "
                                   "values get a new key. Add --include-deterministic if you want "
                                   "that");
  default:
    return ctl_problem(CTL_FAILED, "the daemon cannot do this now");
  }
}

/* The key that proves who asks. STATUS does not need one. */
static ctl_exit_t load_auth_key(const ctl_options_t *options, plung_crypto_key_t *auth_key) {
  ctl_master_key_t master_key;
  ctl_exit_t code = ctl_load_key(options, &master_key);

  if (code == CTL_OK) {
    code = ctl_explain(plung_policy_auth_key(master_key.bytes, auth_key));
    ctl_drop_key(&master_key);
  }
  return code;
}

/* Send a request. If the result is CTL_OK, `answer` borrows from `payload`, which
 * has to be freed in any case. */
static ctl_exit_t ask(const ctl_options_t *options, const plung_control_request_t *request,
                      plung_buf_t *payload, plung_control_answer_t *answer) {
  const int changes = request->op != (uint8_t)PLUNG_CONTROL_STATUS;
  plung_crypto_key_t auth_key;
  plung_auth_t auth;
  ctl_exit_t code;

  *payload = plung_buf(NULL, 0U);
  memset(answer, 0, sizeof(*answer));
  memset(&auth_key, 0, sizeof(auth_key));
  if (plung_auth_load(&auth, options->token_file) != 0) {
    return ctl_problem(CTL_FAILED,
                       "the token file is missing, malformed, or readable by other users");
  }
  code = changes ? load_auth_key(options, &auth_key) : CTL_OK;
  if (code == CTL_OK) {
    const ctl_question_t question = {request, changes ? &auth_key : NULL, auth.token};
    code = explain_probe(ctl_ask_daemon(options, &question, payload, answer));
  }
  plung_memzero(&auth_key, sizeof(auth_key));
  plung_auth_destroy(&auth);
  return (code == CTL_OK) ? explain_result(answer->result) : code;
}

/* ------------------------------------------------------------------ */
/* Commands                                                            */
/* ------------------------------------------------------------------ */

ctl_exit_t ctl_rotate_reencrypt(const ctl_options_t *options) {
  plung_control_request_t request;
  plung_control_answer_t answer;
  plung_buf_t payload;
  ctl_exit_t code;

  if (options->dry_run) {
    return (options->database != NULL && options->token_file == NULL && options->rate == 0U)
               ? dry_run(options)
               : ctl_problem(CTL_USAGE, "--dry-run reads the database itself: it needs --database, "
                                        "and no --port, --token-file or --max-rows-per-second "
                                        "(see plungctl --help)");
  }
  if (options->token_file == NULL || options->database != NULL) {
    return ctl_problem(CTL_USAGE, "the daemon does this: give --port and --token-file, and "
                                  "--database only with --dry-run (see plungctl --help)");
  }
  memset(&request, 0, sizeof(request));
  request.op = (uint8_t)PLUNG_CONTROL_START;
  request.flags = options->allow_deterministic ? PLUNG_CONTROL_DETERMINISTIC : 0U;
  request.rate = options->rate;
  if (options->rule.table[0] != '\0') {
    (void)snprintf(request.column, sizeof(request.column), "%s.%s", options->rule.table,
                   options->rule.column);
  }
  code = ask(options, &request, &payload, &answer);
  if (code == CTL_OK) {
    (void)printf("started, columns: %u; see rotate --status\n", (unsigned int)answer.column_count);
  }
  plung_free(payload.ptr);
  return code;
}

ctl_exit_t ctl_rotate_stop(const ctl_options_t *options) {
  plung_control_request_t request;
  plung_control_answer_t answer;
  plung_buf_t payload;
  ctl_exit_t code;

  memset(&request, 0, sizeof(request));
  request.op = (uint8_t)PLUNG_CONTROL_STOP;
  code = ask(options, &request, &payload, &answer);
  if (code == CTL_OK) {
    (void)puts("it stops after the current batch; see rotate --status");
  }
  plung_free(payload.ptr);
  return code;
}

static const char *state_name(uint8_t state) {
  static const char *const names[] = {"waiting", "running", "done", "stopped", "failed"};
  return (state < sizeof(names) / sizeof(names[0])) ? names[state] : "unknown";
}

static ctl_exit_t judge(const plung_control_answer_t *answer) {
  if (answer->state != (uint8_t)PLUNG_JOB_FAILED) {
    return CTL_OK;
  }
  switch (answer->reason) {
  case PLUNG_JOB_REASON_VALUES:
    return ctl_problem(CTL_UNVERIFIED, "some values cannot be decrypted; they were left as they "
                                       "are");
  case PLUNG_JOB_REASON_POLICY:
    return ctl_problem(CTL_FAILED, "it ended because the rule of a column was changed");
  case PLUNG_JOB_REASON_DATABASE:
    return ctl_problem(CTL_FAILED, "it ended because the database could not be read or written");
  case PLUNG_JOB_REASON_KEYS:
    return ctl_problem(CTL_FAILED, "there is no room for another key: rotate --retire removes old "
                                   "ones");
  default:
    return ctl_problem(CTL_FAILED, "it ended because of an internal failure");
  }
}

static void print_columns(const plung_control_answer_t *answer) {
  plung_bytes_t rest = answer->columns;
  plung_control_column_t column;

  (void)puts("column\tkey\tvalues\tbytes\tunreadable\tstate");
  while (plung_control_next_column(&rest, &column)) {
    ctl_print_name(column.name);
    if (column.key_id != 0U) {
      (void)printf("\t%" PRIu64, column.key_id);
    } else {
      (void)fputs("\t-", stdout); /* not made yet */
    }
    (void)printf("\t%" PRIu64 "\t%" PRIu64 "\t%" PRIu64 "\t%s\n", column.values, column.bytes,
                 column.failed, state_name(column.state));
  }
}

/* The rows are for the eyes of the operator only: a row id may be a number of
 * the application, such as that of a customer. So it is in no log. */
static void print_failed(const plung_control_answer_t *answer) {
  plung_bytes_t rest = answer->failed;
  plung_control_failed_t failed;

  if (answer->failed_count == 0U) {
    return;
  }
  (void)printf("\nvalues that cannot be decrypted (at most %u are listed):\n",
               PLUNG_CONTROL_FAILED_MAX);
  while (plung_control_next_failed(&rest, &failed)) {
    plung_bytes_t columns = answer->columns;
    plung_control_column_t column;
    uint32_t i = 0U;

    while (plung_control_next_column(&columns, &column) && i < failed.column) {
      i++;
    }
    (void)fputs("  ", stdout);
    ctl_print_name(column.name);
    (void)printf(", row %" PRId64 "\n", failed.rowid);
  }
}

ctl_exit_t ctl_rotate_status(const ctl_options_t *options) {
  plung_control_request_t request;
  plung_control_answer_t answer;
  plung_buf_t payload;
  ctl_exit_t code;

  memset(&request, 0, sizeof(request));
  request.op = (uint8_t)PLUNG_CONTROL_STATUS;
  code = ask(options, &request, &payload, &answer);
  if (code == CTL_OK && answer.state == (uint8_t)PLUNG_JOB_NONE) {
    (void)puts("no re-encryption since the start of the daemon");
  } else if (code == CTL_OK) {
    (void)printf("%s, %" PRIu64 " s\n\n", state_name(answer.state), answer.elapsed_ms / 1000U);
    print_columns(&answer);
    print_failed(&answer);
    code = judge(&answer);
  }
  plung_free(payload.ptr);
  return code;
}
