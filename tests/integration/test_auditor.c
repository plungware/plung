/*
 * From the event to the entry in the audit log: order, lost events, a database
 * that cannot be written, and the daemon under load.
 */
#include <plung/plung_audit.h>
#include <plung/plung_auditor.h>
#include <plung/plung_change.h>
#include <plung/plung_crypto.h>
#include <plung/plung_db.h>
#include <plung/plung_engine.h>
#include <plung/plung_err.h>
#include <plung/plung_event.h>
#include <plung/plung_io.h>
#include <plung/plung_keyring.h>
#include <plung/plung_policy.h>
#include <plung/plung_serialize.h>
#include <plung/plung_status.h>
#include <plung/plung_store.h>

#include "plung_test.h"
#include "test_db.h"
#include "test_server.h"
#include "test_support.h"
#include "toy_crypto.h"

#include <sqlite3.h>

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define DB "test_auditor.db"
#define QUEUE_CAP PLUNG_AUDIT_QUEUE_CAP

static pt_server_t server;

static void setup(void) {
  pt_db_remove(DB);
  PT_CHECK_EQ_INT(PLUNG_OK, plung_store_create(DB, pt_master_key));
  PT_CHECK_EQ_INT(0, pt_db_run(DB, "CREATE TABLE plain(a, b)"));
}

static void count_log(void *user, const char *text) {
  (void)text;
  atomic_fetch_add((atomic_uint *)user, 1U);
}

static plung_auditor_t *open_auditor(atomic_uint *logged) {
  plung_auditor_opts_t opts;
  plung_auditor_t *auditor = NULL;

  memset(&opts, 0, sizeof(opts));
  opts.path = DB;
  opts.log = count_log;
  opts.log_user = logged;
  atomic_init(logged, 0U);
  PT_CHECK_EQ_INT(PLUNG_OK, plung_auditor_create(&opts, &auditor));
  if (auditor == NULL) {
    pt_give_up();
  }
  return auditor;
}

/* Where an event comes from. */
typedef struct source {
  uint32_t conn_id;
  uint32_t stmt_id;
} source_t;

static void report(plung_auditor_t *auditor, source_t source) {
  plung_event_t event;

  memset(&event, 0, sizeof(event));
  event.kind = PLUNG_EVENT_MAP_REJECTED;
  event.conn_id = source.conn_id;
  event.stmt_id = source.stmt_id;
  (void)snprintf(event.column, sizeof(event.column), "t.c%u", source.conn_id);
  plung_auditor_report(auditor, &event);
}

/* ---- reading the log ---- */

typedef struct summary {
  uint64_t entries;
  uint64_t overflows;
  uint64_t lost;           /* count of the last overflow */
  uint64_t after_overflow; /* stmt_id of the entry behind it */
  uint64_t by_kind[PT_EVENT_KINDS];
  uint32_t next[8]; /* stmt_id expected next from each reporter */
  int disordered;
  int64_t last_ts;
} summary_t;

static int on_entry(void *user, const plung_audit_entry_t *entry) {
  summary_t *summary = (summary_t *)user;
  static uint64_t previous_overflow;

  if (entry->type == PLUNG_EVENT_AUDIT_OVERFLOW) {
    summary->overflows++;
    summary->lost = entry->event.count;
    previous_overflow = entry->seq;
  } else if (entry->seq == previous_overflow + 1U && summary->overflows > 0U) {
    summary->after_overflow = entry->event.stmt_id;
  }
  if (entry->type > 0 && entry->type < (int64_t)PT_EVENT_KINDS) {
    summary->by_kind[entry->type]++;
  }
  if (entry->event.conn_id < 8U && entry->type == PLUNG_EVENT_MAP_REJECTED) {
    summary->disordered |= entry->event.stmt_id != summary->next[entry->event.conn_id];
    summary->next[entry->event.conn_id] = entry->event.stmt_id + 1U;
  }
  summary->entries++;
  summary->last_ts = entry->ts;
  return PLUNG_OK;
}

/* Verify the chain and say what is in it. */
static summary_t read_log(void) {
  plung_audit_report_t found;
  summary_t summary;
  sqlite3 *db = NULL;

  memset(&summary, 0, sizeof(summary));
  PT_CHECK_EQ_INT(PLUNG_OK, plung_db_open(DB, PLUNG_DB_INSPECT, &db));
  PT_CHECK_EQ_INT(PLUNG_OK, plung_db_run(db, "BEGIN"));
  PT_CHECK_EQ_INT(PLUNG_OK, plung_audit_verify(db, &found));
  PT_CHECK_EQ_INT(PLUNG_OK, plung_audit_read(db, 0U, on_entry, &summary));
  PT_CHECK_EQ_INT(found.entries, summary.entries);
  PT_CHECK(summary.entries == 0U || found.last - found.first + 1U == summary.entries);
  plung_db_close(db);
  return summary;
}

static void drain_all(plung_auditor_t *auditor) {
  while (plung_auditor_pending(auditor)) {
    PT_CHECK_EQ_INT(PLUNG_OK, plung_auditor_drain(auditor));
  }
}

/* Holds the write lock, as another program or a transaction would. */
static sqlite3 *lock_database(void) {
  sqlite3 *db = NULL;

  PT_CHECK_EQ_INT(PLUNG_OK, plung_db_open(DB, PLUNG_DB_WRITER, &db));
  PT_CHECK_EQ_INT(PLUNG_OK, plung_db_run(db, "BEGIN IMMEDIATE"));
  return db;
}

static void unlock_database(sqlite3 *db) {
  PT_CHECK_EQ_INT(PLUNG_OK, plung_db_run(db, "ROLLBACK"));
  plung_db_close(db);
}

/* ---- queue ---- */

#define REPORTERS 4U
#define REPORTS 2000U

typedef struct reporter {
  plung_auditor_t *auditor;
  uint32_t id;
} reporter_t;

static void report_many(void *arg) {
  const reporter_t *reporter = (const reporter_t *)arg;
  uint32_t i;

  for (i = 0U; i < REPORTS; i++) {
    report(reporter->auditor, (source_t){reporter->id, i});
  }
}

/* One order for the events of all threads, which keeps that of each thread. */
static void test_order(void) {
  reporter_t reporters[REPORTERS];
  pt_thread_t *threads[REPORTERS];
  atomic_uint logged;
  plung_auditor_t *auditor;
  summary_t summary;
  uint32_t i;

  setup();
  auditor = open_auditor(&logged);
  PT_CHECK(!plung_auditor_pending(auditor));
  PT_CHECK_EQ_INT(PLUNG_OK, plung_auditor_drain(auditor));
  for (i = 0U; i < REPORTERS; i++) {
    reporters[i].auditor = auditor;
    reporters[i].id = i;
    threads[i] = pt_thread_start(report_many, &reporters[i]);
  }
  drain_all(auditor); /* while they report */
  for (i = 0U; i < REPORTERS; i++) {
    pt_thread_join(threads[i]);
  }
  plung_auditor_destroy(auditor); /* writes the rest */
  summary = read_log();
  PT_CHECK_EQ_INT((uint64_t)REPORTERS * REPORTS, summary.entries);
  PT_CHECK(!summary.disordered);
  for (i = 0U; i < REPORTERS; i++) {
    PT_CHECK_EQ_INT(REPORTS, summary.next[i]);
  }
  PT_CHECK_EQ_INT(0, atomic_load(&logged));
  PT_CHECK(summary.last_ts > INT64_C(1700000000000000)); /* microseconds of this century */
  PT_CHECK(summary.last_ts < INT64_C(7000000000000000));
}

static void test_overflow(void) {
  atomic_uint logged;
  plung_auditor_t *auditor;
  summary_t summary;
  uint32_t i;

  setup();
  auditor = open_auditor(&logged);
  for (i = 0U; i < QUEUE_CAP; i++) {
    report(auditor, (source_t){9U, i});
  }
  drain_all(auditor);
  PT_CHECK_EQ_INT(0, atomic_load(&logged)); /* just fits */
  PT_CHECK_EQ_INT(0, read_log().overflows);
  for (i = 0U; i < QUEUE_CAP + 300U; i++) {
    report(auditor, (source_t){9U, i});
  }
  PT_CHECK_EQ_INT(1, atomic_load(&logged));
  drain_all(auditor);
  summary = read_log();
  PT_CHECK_EQ_INT(1, summary.overflows);
  PT_CHECK_EQ_INT(300, summary.lost);
  PT_CHECK_EQ_INT(300, summary.after_overflow); /* the first one that was not lost */
  PT_CHECK_EQ_INT(2U * QUEUE_CAP + 1U, summary.entries);
  plung_auditor_destroy(auditor);
}

/* While the database is locked nothing waits and nothing is lost. */
static void test_locked(void) {
  atomic_uint logged;
  plung_auditor_t *auditor;
  summary_t summary;
  sqlite3 *lock;
  uint32_t i;

  setup();
  auditor = open_auditor(&logged);
  lock = lock_database();
  for (i = 0U; i < 1000U; i++) {
    report(auditor, (source_t){0U, i});
    PT_CHECK_EQ_INT(PLUNG_ERR_BUSY, plung_auditor_drain(auditor));
  }
  PT_CHECK(plung_auditor_pending(auditor));
  PT_CHECK_EQ_INT(1, atomic_load(&logged));
  unlock_database(lock);
  drain_all(auditor);
  PT_CHECK_EQ_INT(2, atomic_load(&logged)); /* written again */
  summary = read_log();
  PT_CHECK_EQ_INT(1000, summary.entries);
  PT_CHECK(!summary.disordered);

  /* Too many events for the memory: one entry says how many are missing. */
  lock = lock_database();
  for (i = 0U; i < 2U * QUEUE_CAP; i++) {
    report(auditor, (source_t){9U, i});
    if (i % 1000U == 0U) {
      PT_CHECK_EQ_INT(PLUNG_ERR_BUSY, plung_auditor_drain(auditor));
    }
  }
  unlock_database(lock);
  drain_all(auditor);
  summary = read_log();
  PT_CHECK_EQ_INT(1, summary.overflows);
  /* The batch that could not be written has one event, the queue the rest. */
  PT_CHECK_EQ_INT(QUEUE_CAP - 1U, summary.lost);
  PT_CHECK_EQ_INT(1000U + 1U + 1U + QUEUE_CAP, summary.entries);
  plung_auditor_destroy(auditor);
}

/* Any other failure is handled like that as well, and a log that cannot be
 * written until the end is at least mentioned. */
static void test_failure(void) {
  atomic_uint logged;
  plung_auditor_t *auditor;

  setup();
  auditor = open_auditor(&logged);
  PT_CHECK_EQ_INT(0, pt_db_run(DB, "ALTER TABLE plunged_audit RENAME TO elsewhere"));
  report(auditor, (source_t){0U, 0U});
  PT_CHECK_EQ_INT(PLUNG_ERR_DB, plung_auditor_drain(auditor));
  report(auditor, (source_t){0U, 1U});
  PT_CHECK_EQ_INT(PLUNG_ERR_DB, plung_auditor_drain(auditor));
  PT_CHECK_EQ_INT(1, atomic_load(&logged));
  PT_CHECK_EQ_INT(0, pt_db_run(DB, "ALTER TABLE elsewhere RENAME TO plunged_audit"));
  drain_all(auditor);
  PT_CHECK_EQ_INT(2, atomic_load(&logged));
  PT_CHECK_EQ_INT(2, read_log().entries);
  PT_CHECK(!read_log().disordered);
  PT_CHECK_EQ_INT(0, pt_db_run(DB, "DELETE FROM plunged_meta WHERE name = 'audit_head'"));
  report(auditor, (source_t){0U, 2U});
  plung_auditor_destroy(auditor);
  PT_CHECK_EQ_INT(4, atomic_load(&logged));
  PT_CHECK_EQ_INT(2, pt_db_int(DB, "SELECT count(*) FROM plunged_audit"));
}

/* A damaged end is mentioned, a missing one is refused. */
static void test_open(void) {
  plung_auditor_opts_t opts;
  atomic_uint logged;
  plung_auditor_t *auditor;

  setup();
  auditor = open_auditor(&logged);
  report(auditor, (source_t){0U, 0U});
  report(auditor, (source_t){0U, 1U});
  plung_auditor_destroy(auditor);
  PT_CHECK_EQ_INT(0, atomic_load(&logged));
  PT_CHECK_EQ_INT(0, pt_db_run(DB, "DELETE FROM plunged_audit WHERE seq = 2"));
  auditor = open_auditor(&logged);
  PT_CHECK_EQ_INT(1, atomic_load(&logged));
  plung_auditor_destroy(auditor);
  PT_CHECK_EQ_INT(0, pt_db_run(DB, "DELETE FROM plunged_meta WHERE name = 'audit_head'"));
  memset(&opts, 0, sizeof(opts));
  opts.path = DB;
  auditor = NULL;
  PT_CHECK_EQ_INT(PLUNG_ERR_TAMPERED, plung_auditor_create(&opts, &auditor));
  PT_CHECK(auditor == NULL);
  plung_auditor_destroy(NULL);
}

/* A trigger that somebody has put on the log does not run. */
static void test_trigger(void) {
  atomic_uint logged;
  plung_auditor_t *auditor;

  setup();
  PT_CHECK_EQ_INT(0, pt_db_run(DB, "CREATE TRIGGER hide AFTER INSERT ON plunged_audit BEGIN "
                                   "DELETE FROM plunged_audit; END"));
  auditor = open_auditor(&logged);
  report(auditor, (source_t){0U, 0U});
  report(auditor, (source_t){0U, 1U});
  plung_auditor_destroy(auditor);
  PT_CHECK_EQ_INT(2, read_log().entries);
}

/* ---- daemon ---- */

static void no_wake(void *user) { (void)user; }

/* plungctl may change the policy after the daemon has read it and before the
 * daemon has its connections. */
static void test_stale_policy(void) {
  plung_engine_opts_t opts;
  plung_engine_t *engine = NULL;
  plung_crypto_key_t auth_key;

  setup();
  memset(&opts, 0, sizeof(opts));
  PT_CHECK_EQ_INT(PLUNG_OK, plung_policy_auth_key(pt_master_key, &auth_key));
  PT_CHECK_EQ_INT(PLUNG_OK,
                  plung_store_open(DB, pt_master_key, plung_schema_current(), &opts.policy));
  PT_CHECK_EQ_INT(0, pt_db_run(DB, "UPDATE plunged_meta SET value = value + 1 WHERE name = "
                                   "'policy_version'"));
  opts.path = DB;
  opts.auth_key = &auth_key;
  opts.workers = 1U;
  opts.wake = no_wake;
  PT_CHECK_EQ_INT(PLUNG_ERR_STATE, plung_engine_create(&opts, &engine));
  PT_CHECK(engine == NULL);
  plung_policy_destroy(opts.policy);
}

static void start(const plung_engine_limits_t *limits) {
  if (pt_server_start(&server, DB, limits, 0U) != PLUNG_OK) {
    PT_CHECK(0);
    pt_give_up();
  }
}

static void stop(void) {
  PT_CHECK_EQ_INT(0, server.fatal);
  pt_server_stop(&server);
}

/* Wait until the log has at least this many entries. */
static void wait_for_entries(long long count) {
  const uint64_t give_up_ms = plung_now_ms() + PT_WAIT_LIMIT_MS;

  while (pt_db_int(DB, "SELECT count(*) FROM plunged_audit") < count) {
    if (plung_now_ms() > give_up_ms) {
      PT_CHECK(0);
      return;
    }
  }
}

static atomic_int keep_going;
/* What went wrong on other threads; PT_CHECK is for the main thread only. */
static atomic_uint thread_problems;

static void expect(int condition) {
  if (!condition) {
    atomic_fetch_add(&thread_problems, 1U);
  }
}

static void write_rows(void *arg) {
  pt_client_t client;
  pt_result_t result;

  (void)arg;
  expect(pt_server_connect(&server, &client) == 0);
  while (atomic_load(&keep_going)) {
    expect(pt_run(&client, "INSERT INTO plain VALUES (1, 2)", &result) == 0);
  }
  pt_client_close(&client);
}

static void fail_statements(void *arg) {
  pt_client_t client;
  pt_result_t result;
  int i;

  (void)arg;
  for (i = 0; i < 20; i++) {
    expect(pt_server_connect(&server, &client) == 0);
    expect(pt_run(&client, "SELECT 1", &result) == 0);
    expect(pt_query(&client, "SELECT secret FROM hidden", "-", NULL, 0U, &result) ==
           PLUNG_ERR_POLICY_MAP_UNAVAILABLE);
    pt_client_close(&client);
  }
}

/* Every event of a daemon under load ends up in the log, in a chain that
 * verifies, and the next daemon goes on from there. */
static void test_daemon(void) {
  plung_policy_entry_t rule = pt_rule("hidden.secret", PLUNG_MODE_RANDOM);
  plung_policy_change_t change = {&rule, 1U, NULL};
  pt_thread_t *threads[6];
  uint64_t expected[PT_EVENT_KINDS] = {0U};
  uint64_t all = 0U;
  int run;

  setup();
  PT_CHECK_EQ_INT(0, pt_db_run(DB, "CREATE TABLE hidden(secret)"));
  PT_CHECK_EQ_INT(PLUNG_OK, pt_db_protect(DB, &rule, 1U));
  for (run = 0; run < 2; run++) {
    summary_t summary;
    size_t i;
    unsigned int kind;

    start(NULL);
    atomic_store(&keep_going, 1);
    for (i = 0U; i < 6U; i++) {
      threads[i] = pt_thread_start((i < 2U) ? write_rows : fail_statements, NULL);
    }
    PT_CHECK_EQ_INT(PLUNG_OK, plung_engine_change_policy(server.engine, &change));
    /* Entries appear while the writer always has other work. */
    wait_for_entries((long long)all + 50);
    for (i = 2U; i < 6U; i++) {
      pt_thread_join(threads[i]);
    }
    atomic_store(&keep_going, 0);
    pt_thread_join(threads[0]);
    pt_thread_join(threads[1]);
    for (kind = 1U; kind < PT_EVENT_KINDS; kind++) {
      plung_event_t newest;
      expected[kind] += pt_server_events(&server, (plung_event_kind_t)kind, &newest);
    }
    stop();
    summary = read_log();
    all = 0U;
    for (kind = 1U; kind < PT_EVENT_KINDS; kind++) {
      PT_CHECK_EQ_INT(expected[kind], summary.by_kind[kind]);
      all += expected[kind];
    }
    PT_CHECK_EQ_INT(all, summary.entries);
    PT_CHECK_EQ_INT(0, atomic_load(&thread_problems));
    PT_CHECK(expected[PLUNG_EVENT_MAP_REJECTED] >= 80U && expected[PLUNG_EVENT_AUTH_OK] >= 82U);
    PT_CHECK_EQ_INT(0, summary.overflows);
  }
}

/* Events wait for the end of a client's transaction, whose statements do not
 * notice them. */
static void test_transaction(void) {
  pt_client_t client;
  pt_result_t result;

  setup();
  start(NULL);
  PT_CHECK_EQ_INT(0, pt_server_connect(&server, &client));
  wait_for_entries(2); /* POLICY_LOADED and AUTH_OK */
  PT_CHECK_EQ_INT(0, pt_run(&client, "BEGIN", &result));
  PT_CHECK_EQ_INT(0, pt_run(&client, "INSERT INTO plain VALUES (1, 2)", &result));
  report(server.auditor, (source_t){1U, 1U});
  PT_CHECK_EQ_INT(0, pt_run(&client, "INSERT INTO plain VALUES (3, 4)", &result));
  PT_CHECK_EQ_INT(0, pt_run(&client, "SELECT count(*) FROM plain", &result));
  PT_CHECK_EQ_INT(2, result.number);
  PT_CHECK_EQ_INT(2, pt_db_int(DB, "SELECT count(*) FROM plunged_audit"));
  PT_CHECK_EQ_INT(0, pt_run(&client, "COMMIT", &result));
  wait_for_entries(3);
  PT_CHECK_EQ_INT(2, pt_db_int(DB, "SELECT count(*) FROM plain"));
  pt_client_close(&client);
  stop();
}

/* ENCRYPT_FAIL cannot be caused from outside, so tests/python/test_canary.py
 * does not have it: the value is in neither the answer nor the log. */
static void test_encrypt_fail(void) {
  static const char canary[] = "canary-5b1f0c27";
  const plung_policy_entry_t rule = pt_rule("plain.a", PLUNG_MODE_DETERMINISTIC);
  plung_value_t param = pt_text(canary);
  summary_t summary;
  pt_client_t client;
  pt_result_t result;

  setup();
  plung_crypto_set_det_enabled(1);
  PT_CHECK_EQ_INT(PLUNG_OK, pt_db_protect(DB, &rule, 1U));
  start(NULL);
  PT_CHECK_EQ_INT(0, pt_server_connect(&server, &client));
  plung_crypto_set_det_enabled(0);
  PT_CHECK_EQ_INT(PLUNG_ERR_INTERNAL,
                  pt_query(&client, "INSERT INTO plain(a) VALUES (?)", "", &param, 1U, &result));
  PT_CHECK_STR_EQ("encryption failed (-6)", result.text);
  pt_client_close(&client);
  stop();
  summary = read_log();
  PT_CHECK_EQ_INT(1, summary.by_kind[PLUNG_EVENT_ENCRYPT_FAIL]);
  /* conn 1, stmt 1, column, key, algorithm, and nothing else */
  PT_CHECK_EQ_INT(1, pt_db_int(DB, "SELECT count(*) FROM plunged_audit WHERE event_type = 6 AND "
                                   "hex(metadata) = '0100080000000000000001' || "
                                   "'0200080000000000000001' || '030007' || hex('plain.a') || "
                                   "'0400080000000000000001' || '0500080000000000000003'"));
  PT_CHECK(!pt_db_contains(DB, canary));
}

#define LOGINS 200
#define BURST 200U

static void flood(void *arg) {
  uint32_t i;

  (void)arg;
  for (i = 0U; i < BURST; i++) {
    report(server.auditor, (source_t){9U, 1U});
  }
}

/* Neither a flood of events nor a log that cannot be written delays anybody:
 * all of this happens while another program holds the write lock. */
static void test_latency(void) {
  plung_event_t newest;
  sqlite3 *lock;
  uint64_t slowest = 0U;
  summary_t summary;
  int i;

  setup();
  start(NULL);
  wait_for_entries(1);
  lock = lock_database();
  for (i = 0; i < LOGINS; i++) {
    /* One burst for each login, not one thread for all: valgrind runs one thread
     * at a time, and an endless one may keep all others waiting. */
    pt_thread_t *thread = pt_thread_start(flood, NULL);
    const uint64_t began = plung_now_ms();
    pt_client_t client;
    pt_result_t result;

    PT_CHECK_EQ_INT(0, pt_server_connect(&server, &client));
    PT_CHECK_EQ_INT(0, pt_run(&client, "SELECT count(*) FROM plain", &result));
    pt_client_close(&client);
    slowest = (plung_now_ms() - began > slowest) ? plung_now_ms() - began : slowest;
    pt_thread_join(thread);
  }
  /* A bound that only waiting for the lock could exceed. */
  (void)printf("slowest login and query during the flood: %u ms\n", (unsigned int)slowest);
  PT_CHECK(slowest < PLUNG_DB_BUSY_MS);
  PT_CHECK_EQ_INT(LOGINS, pt_server_events(&server, PLUNG_EVENT_AUTH_OK, &newest));
  PT_CHECK_EQ_INT(1, pt_db_int(DB, "SELECT count(*) FROM plunged_audit"));
  unlock_database(lock);
  stop();
  summary = read_log();
  PT_CHECK_EQ_INT(1, summary.overflows);
  /* Each event is written or counted as lost: the bursts, the logins, the
   * start, and the entry that says so. */
  PT_CHECK_EQ_INT((uint64_t)LOGINS * (BURST + 1U) + 2U, summary.entries + summary.lost);
  PT_CHECK(summary.lost > 0U);
}

int main(int argc, char **argv) {
  pt_use_transport(argc, argv);
  PT_CHECK_EQ_INT(0, plung_io_init());
  PT_CHECK_EQ_INT(PLUNG_OK, pt_register_crypto());
  PT_RUN(test_order);
  PT_RUN(test_overflow);
  PT_RUN(test_locked);
  PT_RUN(test_failure);
  PT_RUN(test_open);
  PT_RUN(test_trigger);
  PT_RUN(test_stale_policy);
  PT_RUN(test_daemon);
  PT_RUN(test_transaction);
  PT_RUN(test_encrypt_fail);
  PT_RUN(test_latency);
  plung_crypto_fini();
  plung_io_cleanup();
  pt_db_remove(DB);
  return pt_report();
}
