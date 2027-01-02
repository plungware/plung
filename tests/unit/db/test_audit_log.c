/*
 * The hash chain of the audit log: what goes in and comes out, what
 * verification finds, and what happens at the limits.
 */
#include <plung/plung_audit.h>
#include <plung/plung_bytes.h>
#include <plung/plung_crypto.h>
#include <plung/plung_db.h>
#include <plung/plung_err.h>
#include <plung/plung_event.h>
#include <plung/plung_status.h>
#include <plung/plung_store.h>

#include "plung_test.h"
#include "test_db.h"
#include "toy_crypto.h"

#include <sqlite3.h>

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define DB "test_audit_log.db"

static void run(sqlite3 *db, const char *sql) { PT_CHECK_EQ_INT(PLUNG_OK, plung_db_run(db, sql)); }

static long long number(sqlite3 *db, const char *sql) {
  sqlite3_stmt *stmt = NULL;
  long long value = -1;

  if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) == SQLITE_OK &&
      sqlite3_step(stmt) == SQLITE_ROW) {
    value = (long long)sqlite3_column_int64(stmt, 0);
  }
  (void)sqlite3_finalize(stmt);
  return value;
}

static sqlite3 *open_new(void) {
  sqlite3 *db = NULL;

  pt_db_remove(DB);
  PT_CHECK_EQ_INT(PLUNG_OK, plung_store_create(DB, pt_master_key));
  PT_CHECK_EQ_INT(PLUNG_OK, plung_db_open(DB, PLUNG_DB_WRITER, &db));
  return db;
}

static plung_audit_record_t record(uint32_t conn_id) {
  plung_audit_record_t made;

  memset(&made, 0, sizeof(made));
  made.ts = 1000 + (int64_t)conn_id;
  made.event.kind = PLUNG_EVENT_AUTH_OK;
  made.event.conn_id = conn_id;
  made.event.stmt_id = PLUNG_ERR_STMT_NONE;
  return made;
}

/* Append `count` events in one transaction. Returns the status. */
static int append(plung_audit_writer_t *writer, sqlite3 *db, uint32_t first, size_t count) {
  size_t i;
  int rc = plung_db_run(db, "BEGIN IMMEDIATE");

  for (i = 0U; rc == PLUNG_OK && i < count; i++) {
    plung_audit_record_t one = record(first + (uint32_t)i);
    rc = plung_audit_append(writer, db, &one, 1U);
  }
  PT_CHECK_EQ_INT(PLUNG_OK, plung_db_run(db, (rc == PLUNG_OK) ? "COMMIT" : "ROLLBACK"));
  return rc;
}

/* A chain with entries 1 to `count`. */
static sqlite3 *open_chain(size_t count) {
  plung_audit_writer_t writer;
  sqlite3 *db = open_new();

  plung_audit_writer_init(&writer, NULL);
  PT_CHECK_EQ_INT(PLUNG_OK, append(&writer, db, 1U, count));
  return db;
}

static void check_fault(sqlite3 *db, plung_audit_fault_t fault, uint64_t seq) {
  plung_audit_report_t report;

  PT_CHECK_EQ_INT((fault == PLUNG_AUDIT_INTACT) ? PLUNG_OK : PLUNG_ERR_TAMPERED,
                  plung_audit_verify(db, &report));
  PT_CHECK_EQ_INT(fault, report.fault);
  PT_CHECK_EQ_INT(seq, report.fault_seq);
}

/* ---- metadata ---- */

static void test_metadata(void) {
  uint8_t bytes[PLUNG_AUDIT_METADATA_MAX];
  plung_buf_t out = plung_buf(bytes, sizeof(bytes));
  plung_audit_entry_t in;
  plung_audit_entry_t back;
  size_t len;

  /* The largest entry there can be. */
  memset(&in, 0, sizeof(in));
  in.type = PLUNG_EVENT_DECRYPT_FAIL;
  in.event.kind = PLUNG_EVENT_DECRYPT_FAIL;
  in.event.conn_id = UINT32_MAX;
  in.event.stmt_id = 0U;
  in.event.algo = PLUNG_ALGO_AES_256_SIV;
  in.event.key_id = UINT64_MAX;
  in.event.ct_len = 77U;
  in.event.count = 5U;
  memset(in.event.column, 'x', PLUNG_AAD_MAX);
  in.dropped_through = 9U;
  memset(in.dropped_hash, 0xAB, sizeof(in.dropped_hash));
  PT_CHECK_EQ_INT(PLUNG_OK, plung_audit_encode(&in, &out));
  memset(&back, 0, sizeof(back));
  back.type = in.type;
  PT_CHECK_EQ_INT(PLUNG_OK, plung_audit_decode(plung_bytes(bytes, out.len), &back));
  PT_CHECK_EQ_INT(PLUNG_EVENT_DECRYPT_FAIL, back.event.kind);
  PT_CHECK_EQ_INT(UINT32_MAX, back.event.conn_id);
  PT_CHECK_EQ_INT(0, back.event.stmt_id);
  PT_CHECK_EQ_INT(PLUNG_ALGO_AES_256_SIV, back.event.algo);
  PT_CHECK(back.event.key_id == UINT64_MAX);
  PT_CHECK_EQ_INT(77, back.event.ct_len);
  PT_CHECK_EQ_INT(5, back.event.count);
  PT_CHECK_STR_EQ(in.event.column, back.event.column);
  PT_CHECK_EQ_INT(9, back.dropped_through);
  PT_CHECK(memcmp(in.dropped_hash, back.dropped_hash, sizeof(in.dropped_hash)) == 0);

  /* Cut off anywhere but between two fields it is an error, never a read
   * beyond the end. */
  for (len = 0U; len < 40U; len++) {
    int rc = plung_audit_decode(plung_bytes(bytes, len), &back);
    PT_CHECK_EQ_INT((len == 0U || len == 11U || len == 22U) ? PLUNG_OK : PLUNG_ERR_FORMAT, rc);
  }

  memset(&in, 0, sizeof(in));
  in.event.stmt_id = PLUNG_ERR_STMT_NONE;
  PT_CHECK_EQ_INT(PLUNG_OK, plung_audit_encode(&in, &out));
  PT_CHECK_EQ_INT(0, out.len);
  out.cap--;
  PT_CHECK_EQ_INT(PLUNG_ERR_RANGE, plung_audit_encode(&in, &out));
  out.cap++;
  memset(in.event.column, 'x', sizeof(in.event.column));
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_audit_encode(&in, &out));
}

static void test_metadata_refused(void) {
  static const struct {
    const char *bytes;
    size_t len;
    int rc;
  } cases[] = {
      {"\x01\x00\x08\x00\x00\x00\x00\x00\x00\x00\x07", 11U, PLUNG_OK},
      {"\x01\x00\x08\x00\x00\x00\x01\x00\x00\x00\x07", 11U, PLUNG_ERR_FORMAT}, /* over 32 bits */
      {"\x02\x00\x08\x00\x00\x00\x01\x00\x00\x00\x07", 11U, PLUNG_ERR_FORMAT},
      {"\x05\x00\x08\x00\x00\x00\x00\x00\x00\x01\x00", 11U, PLUNG_ERR_FORMAT},
      {"\x04\x00\x04\x00\x00\x00\x07", 7U, PLUNG_ERR_FORMAT}, /* not 8 bytes */
      {"\x03\x00\x00", 3U, PLUNG_ERR_FORMAT},                 /* empty name */
      {"\x03\x00\x03"
       "a\0b",
       6U, PLUNG_ERR_FORMAT},
      {"\x09\x00\x01\x00", 4U, PLUNG_ERR_FORMAT}, /* not a hash */
      {"\xF0\x00\x02zz\x01\x00\x08\x00\x00\x00\x00\x00\x00\x00\x07", 16U,
       PLUNG_OK}, /* a field of a later version */
  };
  uint8_t name[3U + PLUNG_AAD_MAX + 1U];
  plung_audit_entry_t entry;
  size_t i;

  memset(&entry, 0, sizeof(entry));
  for (i = 0U; i < sizeof(cases) / sizeof(cases[0]); i++) {
    PT_CHECK_EQ_INT(cases[i].rc,
                    plung_audit_decode(plung_bytes(cases[i].bytes, cases[i].len), &entry));
    PT_CHECK_EQ_INT((cases[i].rc == PLUNG_OK) ? 7 : 0, entry.event.conn_id & 0xFFU);
  }
  memset(name, 'n', sizeof(name));
  name[0] = 3U;
  name[1] = (uint8_t)((PLUNG_AAD_MAX + 1U) >> 8);
  name[2] = (uint8_t)((PLUNG_AAD_MAX + 1U) & 0xFFU);
  PT_CHECK_EQ_INT(PLUNG_ERR_FORMAT, plung_audit_decode(plung_bytes(name, sizeof(name)), &entry));
}

static void test_names(void) {
  int64_t kind;

  for (kind = 1; kind <= PLUNG_EVENT_ROTATE_REENCRYPT; kind++) {
    PT_CHECK(strcmp(plung_event_name(kind), "UNKNOWN") != 0);
    PT_CHECK(kind == 1 || strcmp(plung_event_name(kind), plung_event_name(kind - 1)) != 0);
  }
  PT_CHECK_STR_EQ("UNKNOWN", plung_event_name(0));
  PT_CHECK_STR_EQ("UNKNOWN", plung_event_name(PLUNG_EVENT_ROTATE_REENCRYPT + 1));
  PT_CHECK_STR_EQ("UNKNOWN", plung_event_name(-1));
}

/* ---- chain ---- */

typedef struct reading {
  uint64_t count;
  uint64_t next_conn;
  uint64_t last_seq;
} reading_t;

static int on_entry(void *user, const plung_audit_entry_t *entry) {
  reading_t *reading = (reading_t *)user;

  PT_CHECK(reading->count == 0U || entry->seq == reading->last_seq + 1U);
  PT_CHECK_EQ_INT(reading->next_conn, entry->event.conn_id);
  PT_CHECK_EQ_INT(1000 + (long long)reading->next_conn, entry->ts);
  PT_CHECK_EQ_INT(PLUNG_EVENT_AUTH_OK, entry->type);
  reading->next_conn++;
  reading->last_seq = entry->seq;
  reading->count++;
  return PLUNG_OK;
}

static void test_append_and_read(void) {
  plung_audit_writer_t writer;
  plung_audit_report_t report;
  reading_t reading = {0U, 1U, 0U};
  sqlite3 *db = open_new();

  check_fault(db, PLUNG_AUDIT_INTACT, 0U); /* an empty log is one, too */
  PT_CHECK_EQ_INT(PLUNG_OK, plung_audit_check_end(db));
  plung_audit_writer_init(&writer, NULL);
  PT_CHECK_EQ_INT(PLUNG_OK, append(&writer, db, 1U, 5U));
  plung_db_close(db);

  /* The chain goes on in another process, with another writer. */
  db = NULL;
  PT_CHECK_EQ_INT(PLUNG_OK, plung_db_open(DB, PLUNG_DB_WRITER, &db));
  plung_audit_writer_init(&writer, NULL);
  PT_CHECK_EQ_INT(PLUNG_OK, append(&writer, db, 6U, 3U));
  PT_CHECK_EQ_INT(PLUNG_OK, plung_audit_verify(db, &report));
  PT_CHECK_EQ_INT(8, report.entries);
  PT_CHECK_EQ_INT(1, report.first);
  PT_CHECK_EQ_INT(8, report.last);
  PT_CHECK_EQ_INT(PLUNG_OK, plung_audit_contains(db, 8U, report.head));
  PT_CHECK_EQ_INT(PLUNG_ERR_NOT_FOUND, plung_audit_contains(db, 7U, report.head));
  PT_CHECK_EQ_INT(PLUNG_ERR_NOT_FOUND, plung_audit_contains(db, 9U, report.head));
  PT_CHECK_EQ_INT(PLUNG_OK, plung_audit_read(db, 0U, on_entry, &reading));
  PT_CHECK_EQ_INT(8, reading.count);
  memset(&reading, 0, sizeof(reading));
  reading.next_conn = 6U;
  PT_CHECK_EQ_INT(PLUNG_OK, plung_audit_read(db, 3U, on_entry, &reading));
  PT_CHECK_EQ_INT(3, reading.count);
  memset(&reading, 0, sizeof(reading));
  reading.next_conn = 1U;
  PT_CHECK_EQ_INT(PLUNG_OK, plung_audit_read(db, 100U, on_entry, &reading));
  PT_CHECK_EQ_INT(8, reading.count);
  plung_db_close(db);
}

/* Two writers that take turns, as the daemon and plungctl do. */
static void test_two_writers(void) {
  plung_audit_writer_t writers[2];
  plung_audit_limits_t limits = {10U, 0U};
  sqlite3 *connections[2] = {NULL, NULL};
  uint32_t i;

  connections[0] = open_new();
  PT_CHECK_EQ_INT(PLUNG_OK, plung_db_open(DB, PLUNG_DB_WRITER, &connections[1]));
  plung_audit_writer_init(&writers[0], &limits);
  plung_audit_writer_init(&writers[1], &limits);
  for (i = 0U; i < 40U; i++) {
    PT_CHECK_EQ_INT(PLUNG_OK, append(&writers[i % 2U], connections[i % 2U], i, 1U));
    PT_CHECK(number(connections[0], "SELECT count(*) FROM plunged_audit") <= 10);
  }
  check_fault(connections[0], PLUNG_AUDIT_INTACT, 0U);
  plung_db_close(connections[1]);
  plung_db_close(connections[0]);
}

/* What was rolled back did not happen, also for the writer. */
static void test_rollback(void) {
  plung_audit_record_t one = record(1U);
  plung_audit_writer_t writer;
  sqlite3 *db = open_new();

  plung_audit_writer_init(&writer, NULL);
  PT_CHECK_EQ_INT(PLUNG_OK, append(&writer, db, 1U, 2U));
  run(db, "BEGIN IMMEDIATE");
  PT_CHECK_EQ_INT(PLUNG_OK, plung_audit_append(&writer, db, &one, 1U));
  PT_CHECK_EQ_INT(3, writer.rows);
  run(db, "ROLLBACK");
  PT_CHECK_EQ_INT(PLUNG_OK, append(&writer, db, 3U, 1U));
  PT_CHECK_EQ_INT(3, writer.rows);
  check_fault(db, PLUNG_AUDIT_INTACT, 0U);
  PT_CHECK_EQ_INT(3, number(db, "SELECT max(seq) FROM plunged_audit"));
  plung_db_close(db);
}

/* ---- tampering ---- */

typedef struct damage {
  const char *sql;
  plung_audit_fault_t fault;
  uint64_t seq;
} damage_t;

static void test_damage(void) {
  static const damage_t cases[] = {
      {"UPDATE plunged_audit SET ts = ts + 1 WHERE seq = 5", PLUNG_AUDIT_CONTENT, 5U},
      {"UPDATE plunged_audit SET event_type = 2 WHERE seq = 5", PLUNG_AUDIT_CONTENT, 5U},
      {"UPDATE plunged_audit SET metadata = x'' WHERE seq = 1", PLUNG_AUDIT_CONTENT, 1U},
      {"UPDATE plunged_audit SET metadata = zeroblob(2000000) WHERE seq = 2", PLUNG_AUDIT_CONTENT,
       2U},
      {"UPDATE plunged_audit SET metadata = zeroblob(3000000) WHERE seq = 2", PLUNG_AUDIT_CONTENT,
       2U},
      {"UPDATE plunged_audit SET metadata = CAST(metadata || x'00' AS BLOB) WHERE seq = 10",
       PLUNG_AUDIT_CONTENT, 10U},
      {"UPDATE plunged_audit SET hash = zeroblob(32) WHERE seq = 5", PLUNG_AUDIT_CONTENT, 5U},
      {"UPDATE plunged_audit SET hash = x'00' WHERE seq = 5", PLUNG_AUDIT_CONTENT, 5U},
      {"UPDATE plunged_audit SET prev_hash = zeroblob(32) WHERE seq = 5", PLUNG_AUDIT_LINK, 5U},
      {"UPDATE plunged_audit SET prev_hash = x'' WHERE seq = 5", PLUNG_AUDIT_CONTENT, 5U},
      {"UPDATE plunged_audit SET prev_hash = randomblob(32) WHERE seq = 1", PLUNG_AUDIT_START, 1U},
      {"DELETE FROM plunged_audit WHERE seq = 5", PLUNG_AUDIT_GAP, 6U},
      {"DELETE FROM plunged_audit WHERE seq = 5; UPDATE plunged_audit SET seq = seq - 1 "
       "WHERE seq > 5",
       PLUNG_AUDIT_LINK, 5U},
      {"DELETE FROM plunged_audit WHERE seq < 4", PLUNG_AUDIT_START, 4U},
      {"DELETE FROM plunged_audit WHERE seq > 7", PLUNG_AUDIT_END, 7U},
      {"DELETE FROM plunged_audit", PLUNG_AUDIT_END, 0U},
      {"UPDATE plunged_audit SET seq = 50 WHERE seq = 5", PLUNG_AUDIT_GAP, 6U},
      {"UPDATE plunged_audit SET seq = 11 WHERE seq = 4; UPDATE plunged_audit SET seq = 4 "
       "WHERE seq = 5; UPDATE plunged_audit SET seq = 5 WHERE seq = 11",
       PLUNG_AUDIT_LINK, 4U}, /* two entries change places */
      {"INSERT INTO plunged_audit VALUES(11, zeroblob(32), zeroblob(32), 1, 0, x'')",
       PLUNG_AUDIT_LINK, 11U},
      {"INSERT INTO plunged_audit SELECT 11, hash, zeroblob(32), 1, 0, x'' FROM plunged_audit "
       "WHERE seq = 10",
       PLUNG_AUDIT_CONTENT, 11U},
      {"INSERT INTO plunged_audit VALUES(0, zeroblob(32), zeroblob(32), 1, 0, x'')",
       PLUNG_AUDIT_START, 0U},
      {"UPDATE plunged_meta SET value = zeroblob(32) WHERE name = 'audit_head'", PLUNG_AUDIT_END,
       10U},
      {"UPDATE plunged_meta SET value = 7 WHERE name = 'audit_head'", PLUNG_AUDIT_END, 10U},
      {"DELETE FROM plunged_meta WHERE name = 'audit_head'", PLUNG_AUDIT_END, 10U},
  };
  sqlite3 *db = open_chain(10U);
  size_t i;

  for (i = 0U; i < sizeof(cases) / sizeof(cases[0]); i++) {
    (void)sqlite3_limit(db, SQLITE_LIMIT_LENGTH, 10000000);
    run(db, "BEGIN IMMEDIATE");
    run(db, cases[i].sql);
    (void)sqlite3_limit(db, SQLITE_LIMIT_LENGTH, PLUNG_DB_MAX_VALUE);
    check_fault(db, cases[i].fault, cases[i].seq);
    run(db, "ROLLBACK");
  }
  check_fault(db, PLUNG_AUDIT_INTACT, 0U);
  plung_db_close(db);
}

/* Every bit of an entry counts. */
static void test_every_byte(void) {
  static const char *const columns[] = {"prev_hash", "hash", "metadata"};
  sqlite3 *db = open_chain(4U);
  size_t c;

  for (c = 0U; c < sizeof(columns) / sizeof(columns[0]); c++) {
    char sql[256];
    long long len;
    long long i;

    (void)snprintf(sql, sizeof(sql), "SELECT length(%s) FROM plunged_audit WHERE seq = 3",
                   columns[c]);
    len = number(db, sql);
    PT_CHECK(len >= 11);
    for (i = 1; i <= len; i++) {
      plung_audit_report_t report;

      run(db, "BEGIN IMMEDIATE");
      (void)snprintf(sql, sizeof(sql),
                     "UPDATE plunged_audit SET %s = CAST(substr(%s, 1, %lld) || "
                     "CASE substr(%s, %lld, 1) WHEN x'01' THEN x'00' ELSE x'01' END || "
                     "substr(%s, %lld) AS BLOB) WHERE seq = 3",
                     columns[c], columns[c], i - 1, columns[c], i, columns[c], i + 1);
      run(db, sql);
      PT_CHECK_EQ_INT(PLUNG_ERR_TAMPERED, plung_audit_verify(db, &report));
      PT_CHECK_EQ_INT(3, report.fault_seq);
      run(db, "ROLLBACK");
    }
  }
  plung_db_close(db);
}

/* An event of a later version does not disturb the chain. */
static void test_unknown_event(void) {
  static const uint8_t field[] = {0xC8U, 0U, 1U, 'z'};
  /* hash of entry 2, seq 3, type 13, ts 0, one unknown field */
  uint8_t content[PLUNG_AUDIT_HASH_LEN + 24U + sizeof(field)] = {0U};
  uint8_t hash[PLUNG_AUDIT_HASH_LEN];
  plung_audit_writer_t writer;
  sqlite3_stmt *stmt = NULL;
  sqlite3 *db = open_chain(2U);

  PT_CHECK_EQ_INT(SQLITE_OK, sqlite3_prepare_v2(db, "SELECT hash FROM plunged_audit WHERE seq = 2",
                                                -1, &stmt, NULL));
  PT_CHECK_EQ_INT(SQLITE_ROW, sqlite3_step(stmt));
  memcpy(content, sqlite3_column_blob(stmt, 0), PLUNG_AUDIT_HASH_LEN);
  (void)sqlite3_finalize(stmt);
  content[PLUNG_AUDIT_HASH_LEN + 7U] = 3U;
  content[PLUNG_AUDIT_HASH_LEN + 15U] = PLUNG_EVENT_ROTATE_REENCRYPT + 1;
  memcpy(content + PLUNG_AUDIT_HASH_LEN + 24U, field, sizeof(field));
  PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_sha256(plung_bytes(content, sizeof(content)), hash));
  PT_CHECK_EQ_INT(SQLITE_OK,
                  sqlite3_prepare_v2(db,
                                     "INSERT INTO plunged_audit VALUES(3, (SELECT hash FROM "
                                     "plunged_audit WHERE seq = 2), ?1, 13, 0, x'C800017A')",
                                     -1, &stmt, NULL));
  (void)sqlite3_bind_blob(stmt, 1, hash, (int)sizeof(hash), SQLITE_STATIC);
  PT_CHECK_EQ_INT(SQLITE_DONE, sqlite3_step(stmt));
  (void)sqlite3_finalize(stmt);
  run(db, "UPDATE plunged_meta SET value = (SELECT hash FROM plunged_audit WHERE seq = 3) WHERE "
          "name = 'audit_head'");
  check_fault(db, PLUNG_AUDIT_INTACT, 0U);
  plung_audit_writer_init(&writer, NULL);
  PT_CHECK_EQ_INT(PLUNG_OK, append(&writer, db, 4U, 1U));
  check_fault(db, PLUNG_AUDIT_INTACT, 0U);
  PT_CHECK_EQ_INT(4, number(db, "SELECT count(*) FROM plunged_audit"));
  plung_db_close(db);
}

/* Appending never hides a break. */
static void test_damage_stays(void) {
  plung_audit_writer_t writer;
  sqlite3 *db = open_chain(6U);

  plung_audit_writer_init(&writer, NULL);
  run(db, "DELETE FROM plunged_audit WHERE seq = 6");
  PT_CHECK_EQ_INT(PLUNG_ERR_STATE, plung_audit_check_end(db));
  PT_CHECK_EQ_INT(PLUNG_OK, append(&writer, db, 7U, 2U));
  check_fault(db, PLUNG_AUDIT_LINK, 6U);
  run(db, "UPDATE plunged_meta SET value = x'00' WHERE name = 'audit_head'");
  PT_CHECK_EQ_INT(PLUNG_ERR_TAMPERED, plung_audit_check_end(db));
  PT_CHECK_EQ_INT(PLUNG_ERR_TAMPERED, append(&writer, db, 9U, 1U));
  PT_CHECK_EQ_INT(7, number(db, "SELECT count(*) FROM plunged_audit"));
  /* No counting ever gets here. */
  plung_db_close(db);
  db = open_chain(1U);
  plung_audit_writer_init(&writer, NULL);
  run(db, "UPDATE plunged_audit SET seq = 9223372036854775807");
  PT_CHECK_EQ_INT(PLUNG_ERR_TAMPERED, append(&writer, db, 9U, 1U));
  run(db, "UPDATE plunged_audit SET seq = -5");
  PT_CHECK_EQ_INT(PLUNG_ERR_TAMPERED, append(&writer, db, 9U, 1U));
  plung_db_close(db);
}

/* ---- limits ---- */

typedef struct dropping {
  uint64_t markers;
  uint64_t dropped;
  uint64_t through;
} dropping_t;

static int on_dropped(void *user, const plung_audit_entry_t *entry) {
  dropping_t *dropping = (dropping_t *)user;

  if (entry->type == PLUNG_EVENT_AUDIT_OVERFLOW) {
    dropping->markers++;
    dropping->dropped = entry->event.count;
    dropping->through = entry->dropped_through;
  }
  return PLUNG_OK;
}

static void test_row_limit(void) {
  const plung_audit_limits_t limits = {20U, 0U};
  plung_audit_writer_t writer;
  plung_audit_report_t report;
  dropping_t dropping = {0U, 0U, 0U};
  sqlite3 *db = open_new();
  uint32_t i;

  plung_audit_writer_init(&writer, &limits);
  PT_CHECK_EQ_INT(PLUNG_OK, append(&writer, db, 1U, 19U));
  PT_CHECK_EQ_INT(19, number(db, "SELECT count(*) FROM plunged_audit"));
  PT_CHECK_EQ_INT(1, number(db, "SELECT min(seq) FROM plunged_audit"));
  PT_CHECK_EQ_INT(PLUNG_OK, append(&writer, db, 20U, 1U));
  PT_CHECK_EQ_INT(20, number(db, "SELECT count(*) FROM plunged_audit"));
  PT_CHECK_EQ_INT(2, number(db, "SELECT min(seq) FROM plunged_audit"));
  PT_CHECK_EQ_INT(PLUNG_OK, plung_audit_read(db, 0U, on_dropped, &dropping));
  PT_CHECK_EQ_INT(1, dropping.markers);
  PT_CHECK_EQ_INT(1, dropping.dropped);
  PT_CHECK_EQ_INT(1, dropping.through);
  for (i = 0U; i < 200U; i++) {
    PT_CHECK_EQ_INT(PLUNG_OK, append(&writer, db, i, 1U + i % 3U));
    PT_CHECK(number(db, "SELECT count(*) FROM plunged_audit") <= 20);
    PT_CHECK_EQ_INT(PLUNG_OK, plung_audit_verify(db, &report));
  }
  PT_CHECK_EQ_INT(writer.rows, report.entries);

  /* Whoever deletes more than was recorded is found out. */
  run(db, "DELETE FROM plunged_audit WHERE seq = (SELECT min(seq) FROM plunged_audit)");
  check_fault(db, PLUNG_AUDIT_START, report.first + 1U);
  plung_db_close(db);
}

/* The entry that explains the start has to agree with it. */
static void test_marker_must_fit(void) {
  const plung_audit_limits_t limits = {10U, 0U};
  plung_audit_writer_t writer;
  sqlite3 *db = open_new();
  uint64_t first;

  plung_audit_writer_init(&writer, &limits);
  PT_CHECK_EQ_INT(PLUNG_OK, append(&writer, db, 1U, 10U));
  check_fault(db, PLUNG_AUDIT_INTACT, 0U);
  first = (uint64_t)number(db, "SELECT min(seq) FROM plunged_audit");
  PT_CHECK_EQ_INT(2, first);
  /* The marker is the only entry that names entry 1; without it there is
   * no explanation. Entry 10 is the marker. */
  PT_CHECK_EQ_INT(PLUNG_EVENT_AUDIT_OVERFLOW,
                  number(db, "SELECT event_type FROM plunged_audit WHERE seq = 10"));
  run(db, "DELETE FROM plunged_audit WHERE seq >= 10");
  run(db, "UPDATE plunged_meta SET value = (SELECT hash FROM plunged_audit WHERE seq = 9) "
          "WHERE name = 'audit_head'");
  check_fault(db, PLUNG_AUDIT_START, 2U);
  plung_db_close(db);
}

/* A break right behind the deleted entries does not go away with them. */
static void test_marker_knows_the_hash(void) {
  const plung_audit_limits_t limits = {10U, 0U};
  plung_audit_writer_t writer;
  sqlite3 *db = open_new();

  plung_audit_writer_init(&writer, &limits);
  PT_CHECK_EQ_INT(PLUNG_OK, append(&writer, db, 1U, 1U));
  run(db, "UPDATE plunged_meta SET value = zeroblob(32) WHERE name = 'audit_head'");
  PT_CHECK_EQ_INT(PLUNG_OK, append(&writer, db, 2U, 1U));
  check_fault(db, PLUNG_AUDIT_LINK, 2U);
  PT_CHECK_EQ_INT(PLUNG_OK, append(&writer, db, 3U, 8U));
  PT_CHECK_EQ_INT(2, number(db, "SELECT min(seq) FROM plunged_audit"));
  check_fault(db, PLUNG_AUDIT_START, 2U);
  plung_db_close(db);
}

static void test_byte_limit(void) {
  const plung_audit_limits_t limits = {0U, 10000U};
  plung_audit_writer_t writer;
  sqlite3 *db = open_new();
  uint32_t i;

  plung_audit_writer_init(&writer, &limits);
  for (i = 0U; i < 300U; i++) {
    PT_CHECK_EQ_INT(PLUNG_OK, append(&writer, db, i, 1U));
    PT_CHECK(number(db, "SELECT sum(88 + length(metadata)) FROM plunged_audit") <= 10000);
    PT_CHECK_EQ_INT(writer.bytes, number(db, "SELECT sum(88 + length(metadata)) "
                                             "FROM plunged_audit"));
  }
  PT_CHECK(writer.rows > 50U);
  check_fault(db, PLUNG_AUDIT_INTACT, 0U);
  /* A huge entry of whatever origin goes first. */
  run(db, "UPDATE plunged_audit SET metadata = zeroblob(50000) WHERE seq = (SELECT max(seq) "
          "FROM plunged_audit)");
  plung_audit_writer_init(&writer, &limits);
  PT_CHECK_EQ_INT(PLUNG_OK, append(&writer, db, i, 1U));
  PT_CHECK(writer.bytes <= 10000U);
  PT_CHECK_EQ_INT(2, writer.rows);
  plung_db_close(db);
}

/* The limits of the specification with the full number of entries. */
static void test_real_limits(void) {
  static plung_audit_record_t records[1000];
  plung_audit_writer_t writer;
  plung_audit_report_t report;
  sqlite3 *db = open_new();
  size_t i;
  int round;

  PT_CHECK_EQ_INT(100000, PLUNG_AUDIT_MAX_ROWS);
  PT_CHECK_EQ_INT(64LL * 1024 * 1024, PLUNG_AUDIT_MAX_BYTES);
  for (i = 0U; i < 1000U; i++) {
    records[i] = record((uint32_t)i + 1U);
  }
  plung_audit_writer_init(&writer, NULL);
  run(db, "BEGIN IMMEDIATE");
  for (round = 0; round < 100; round++) {
    /* The last entry of 100000 needs room for a marker. */
    PT_CHECK_EQ_INT(PLUNG_OK,
                    plung_audit_append(&writer, db, records, (round < 99) ? 1000U : 999U));
  }
  PT_CHECK_EQ_INT(99999, writer.rows);
  PT_CHECK_EQ_INT(PLUNG_OK, plung_audit_append(&writer, db, records, 1U));
  PT_CHECK(writer.rows < 99100U && writer.rows > 98900U); /* 1 % is dropped at once */
  run(db, "COMMIT");
  PT_CHECK_EQ_INT(writer.rows, number(db, "SELECT count(*) FROM plunged_audit"));
  PT_CHECK_EQ_INT(PLUNG_OK, plung_audit_verify(db, &report));
  PT_CHECK_EQ_INT(writer.rows, report.entries);

  /* No event of this version is large enough to reach the other limit. */
  run(db, "UPDATE plunged_audit SET metadata = zeroblob(100000) WHERE seq < 1700");
  PT_CHECK(number(db, "SELECT sum(length(metadata)) FROM plunged_audit") > 64LL * 1024 * 1024);
  plung_audit_writer_init(&writer, NULL);
  run(db, "BEGIN IMMEDIATE");
  PT_CHECK_EQ_INT(PLUNG_OK, plung_audit_append(&writer, db, records, 1U));
  run(db, "COMMIT");
  PT_CHECK(writer.bytes <= PLUNG_AUDIT_MAX_BYTES);
  PT_CHECK(writer.bytes > PLUNG_AUDIT_MAX_BYTES / 2U);
  PT_CHECK_EQ_INT(writer.bytes, number(db, "SELECT sum(88 + length(metadata)) FROM plunged_audit"));
  plung_db_close(db);
}

int main(void) {
  PT_CHECK_EQ_INT(PLUNG_OK, pt_register_crypto());
  PT_RUN(test_metadata);
  PT_RUN(test_metadata_refused);
  PT_RUN(test_names);
  PT_RUN(test_append_and_read);
  PT_RUN(test_two_writers);
  PT_RUN(test_rollback);
  PT_RUN(test_damage);
  PT_RUN(test_every_byte);
  PT_RUN(test_unknown_event);
  PT_RUN(test_damage_stays);
  PT_RUN(test_row_limit);
  PT_RUN(test_marker_must_fit);
  PT_RUN(test_marker_knows_the_hash);
  PT_RUN(test_byte_limit);
  PT_RUN(test_real_limits);
  plung_crypto_fini();
  pt_db_remove(DB);
  return pt_report();
}
