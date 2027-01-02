/* plungctl audit. */
#include <plung/plung_audit.h>
#include <plung/plung_db.h>
#include <plung/plung_err.h>
#include <plung/plung_event.h>
#include <plung/plung_io.h>
#include <plung/plung_status.h>

#include "ctl.h"

#include <inttypes.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

static void print_hash(const uint8_t hash[PLUNG_AUDIT_HASH_LEN]) {
  size_t i;

  for (i = 0U; i < PLUNG_AUDIT_HASH_LEN; i++) {
    (void)printf("%02x", hash[i]);
  }
}

/* ------------------------------------------------------------------ */
/* --verify                                                            */
/* ------------------------------------------------------------------ */

static const char *fault_text(plung_audit_fault_t fault) {
  switch (fault) {
  case PLUNG_AUDIT_START:
    return "the entries before it are missing, and no entry says why";
  case PLUNG_AUDIT_GAP:
    return "entries before it are missing";
  case PLUNG_AUDIT_LINK:
    return "it does not continue from the entry before it";
  case PLUNG_AUDIT_CONTENT:
    return "its content was changed";
  default:
    return "it is not the last one that was written";
  }
}

ctl_exit_t ctl_audit_verify(const ctl_options_t *options) {
  plung_audit_report_t report = {0};
  const uint64_t began = plung_now_ms();
  ctl_store_t store;
  ctl_exit_t code = ctl_open_raw(options->database, PLUNG_DB_INSPECT, &store);
  int rc = PLUNG_OK;

  if (code == CTL_OK) {
    code = ctl_check_tables(store.db);
  }
  if (code == CTL_OK) {
    rc = plung_audit_verify(store.db, &report);
  }
  if (code == CTL_OK && rc == PLUNG_ERR_TAMPERED) {
    (void)printf("entry %" PRIu64 ": %s\n", report.fault_seq, fault_text(report.fault));
    code = ctl_problem(CTL_UNVERIFIED, "the audit log is broken");
  } else if (code == CTL_OK) {
    code = ctl_explain(rc);
    if (code == CTL_OK) {
      (void)printf("the audit log is intact: %" PRIu64 " entries, %" PRIu64 " to %" PRIu64
                   ", checked in %" PRIu64 " ms\nhash of the last entry: ",
                   report.entries, report.first, report.last, plung_now_ms() - began);
      print_hash(report.head);
      (void)putchar('\n');
    }
  }
  ctl_close(&store);
  return code;
}

/* ------------------------------------------------------------------ */
/* --list                                                              */
/* ------------------------------------------------------------------ */

typedef struct date {
  int64_t year;
  unsigned int month;
  unsigned int day;
} date_t;

/* Days since 1970-01-01 to a date of the Gregorian calendar; counted in eras of
 * 400 years that begin on the 1st of March. */
static date_t to_date(int64_t days) {
  const int64_t shifted = days + 719468;
  const int64_t era = ((shifted >= 0) ? shifted : shifted - 146096) / 146097;
  const unsigned int of_era = (unsigned int)(shifted - era * 146097);
  const unsigned int year = (of_era - of_era / 1460U + of_era / 36524U - of_era / 146096U) / 365U;
  const unsigned int of_year = of_era - (365U * year + year / 4U - year / 100U);
  const unsigned int month = (5U * of_year + 2U) / 153U;
  date_t date;

  date.day = of_year - (153U * month + 2U) / 5U + 1U;
  date.month = (month < 10U) ? month + 3U : month - 9U;
  date.year = (int64_t)year + era * 400 + ((date.month <= 2U) ? 1 : 0);
  return date;
}

/* Microseconds since 1970 as 2026-01-31T12:34:56.789012Z. */
static void print_time(int64_t ts) {
  const int64_t per_day = INT64_C(86400000000);
  int64_t days = ts / per_day;
  int64_t rest = ts % per_day;
  date_t date;

  if (rest < 0) {
    rest += per_day;
    days--;
  }
  date = to_date(days);
  (void)printf("%04" PRId64 "-%02u-%02uT%02d:%02d:%02d.%06dZ", date.year, date.month, date.day,
               (int)(rest / INT64_C(3600000000)), (int)(rest / 60000000 % 60),
               (int)(rest / 1000000 % 60), (int)(rest % 1000000));
}

static void print_number(const char *name, uint64_t value) {
  if (value != 0U) {
    (void)printf(" %s=%" PRIu64, name, value);
  }
}

static const char *phase_name(uint8_t phase) {
  static const char *const names[] = {"unknown", "started", "finished", "stopped", "failed"};
  return (phase < sizeof(names) / sizeof(names[0])) ? names[phase] : names[0];
}

static int print_entry(void *user, const plung_audit_entry_t *entry) {
  const plung_event_t *event = &entry->event;

  (void)user;
  (void)printf("%" PRIu64 " ", entry->seq);
  print_time(entry->ts);
  if (event->kind == PLUNG_EVENT_NONE) {
    (void)printf(" event %" PRId64, entry->type); /* of a newer version */
  } else {
    (void)printf(" %s", plung_event_name(entry->type));
  }
  print_number("conn", event->conn_id);
  if (event->stmt_id != PLUNG_ERR_STMT_NONE) {
    (void)printf(" stmt=%u", (unsigned int)event->stmt_id);
  }
  if (event->column[0] != '\0') {
    (void)fputs(" column=", stdout);
    ctl_print_name(event->column);
  }
  print_number("key", event->key_id);
  if (event->algo != 0U) {
    (void)printf(" algo=%s", ctl_algo_name(event->algo));
  }
  print_number("ciphertext_bytes", event->ct_len);
  if (event->kind == PLUNG_EVENT_ROTATE_REENCRYPT) {
    (void)printf(" phase=%s", phase_name(event->phase));
  }
  print_number("count", event->count);
  print_number("deleted_through", entry->dropped_through);
  (void)fputs(" hash=", stdout);
  print_hash(entry->hash);
  (void)putchar('\n');
  return PLUNG_OK;
}

ctl_exit_t ctl_audit_list(const ctl_options_t *options) {
  ctl_store_t store;
  ctl_exit_t code = ctl_open_raw(options->database, PLUNG_DB_INSPECT, &store);

  if (code == CTL_OK) {
    code = ctl_check_tables(store.db);
  }
  if (code == CTL_OK) {
    code = ctl_explain(plung_audit_read(store.db, options->last, print_entry, NULL));
  }
  ctl_close(&store);
  return code;
}
