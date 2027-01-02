/*
 * Fuzz target for the audit log: whatever stands in plunged_audit, reading,
 * verifying and continuing it ends in a defined way (roadmap phase 5).
 *
 * Input: byte 0 chooses whether the chain is computed again after the changes,
 * which lets the fuzzer look behind the hashes. Then changes to a good log
 * follow, see apply(). They are rolled back afterwards. Checked besides memory
 * safety:
 *   - only an unchanged, a recomputed or an empty chain is intact. The log of a new
 *     database is empty, and its head is zero. So deleting everything and writing
 *     that head is the one recomputation that needs no hash;
 *   - the first problem has a place, and continuing the chain neither removes
 *     it nor makes a new one;
 *   - metadata that can be read stays the same when it is written again.
 *
 * The chain is computed here from the description in plung_audit.h, not with
 * the code of the daemon.
 */
#include <plung/plung_audit.h>
#include <plung/plung_bytes.h>
#include <plung/plung_crypto.h>
#include <plung/plung_db.h>
#include <plung/plung_err.h>
#include <plung/plung_event.h>
#include <plung/plung_status.h>
#include <plung/plung_store.h>

#include "fuzz_input.h"
#include "fuzz_target.h"
#include "test_db.h"
#include "toy_crypto.h"

#include <sqlite3.h>

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define DB "fuzz_audit_log.db"
#define CHANGES_MAX 16
#define ENTRIES 6U
#define HASH_LEN PLUNG_AUDIT_HASH_LEN
#define HEAD_LEN (HASH_LEN + 24U)
#define MESSAGE_MAX 4096U

static sqlite3 *db;
static uint8_t original[HASH_LEN];

/* ---- database ---- */

static sqlite3_stmt *prepare(const char *sql) {
  sqlite3_stmt *stmt = NULL;

  REQUIRE(sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) == SQLITE_OK);
  return stmt;
}

/* Run it; constraints may refuse a row. */
static void finish(sqlite3_stmt *stmt) {
  (void)sqlite3_step(stmt);
  (void)sqlite3_finalize(stmt);
}

static void bind_blob(sqlite3_stmt *stmt, int at, plung_bytes_t bytes) {
  (void)sqlite3_bind_blob(stmt, at, (bytes.len > 0U) ? (const void *)bytes.ptr : "", (int)bytes.len,
                          SQLITE_STATIC);
}

static void put_integer(uint8_t *out, sqlite3_int64 value) {
  size_t i;

  for (i = 0U; i < 8U; i++) {
    out[i] = (uint8_t)((uint64_t)value >> (56U - 8U * i));
  }
}

/* A hash over the whole log, to see whether the changes had an effect. */
static void fingerprint(uint8_t out[HASH_LEN]) {
  sqlite3_stmt *stmt = prepare("SELECT seq, event_type, ts, prev_hash, hash, metadata FROM "
                               "plunged_audit UNION ALL SELECT 0, 0, 0, value, x'', x'' FROM "
                               "plunged_meta WHERE name = 'audit_head' ORDER BY 1");

  memset(out, 0, HASH_LEN);
  while (sqlite3_step(stmt) == SQLITE_ROW) {
    uint8_t message[MESSAGE_MAX];
    size_t len = HASH_LEN;
    int column;

    memcpy(message, out, HASH_LEN);
    for (column = 0; column < 3; column++) {
      put_integer(message + len, sqlite3_column_int64(stmt, column));
      len += 8U;
    }
    for (column = 3; column < 6; column++) {
      const void *bytes = sqlite3_column_blob(stmt, column);
      const size_t size = (size_t)sqlite3_column_bytes(stmt, column);

      REQUIRE(len + 8U + size <= sizeof(message));
      put_integer(message + len, (sqlite3_int64)size);
      len += 8U;
      if (size > 0U) {
        memcpy(message + len, bytes, size);
        len += size;
      }
    }
    REQUIRE(plung_crypto_sha256(plung_bytes(message, len), out) == PLUNG_OK);
  }
  (void)sqlite3_finalize(stmt);
}

/* ---- changes ---- */

static void put_entry(input_t *input) {
  sqlite3_stmt *stmt = prepare("INSERT OR REPLACE INTO plunged_audit(seq, event_type, metadata, "
                               "ts, prev_hash, hash) VALUES(?1, ?2, ?3, 1, zeroblob(32), "
                               "zeroblob(32))");

  (void)sqlite3_bind_int64(stmt, 1, take_byte(input));
  (void)sqlite3_bind_int64(stmt, 2, (int8_t)take_byte(input));
  bind_blob(stmt, 3, take_bytes(input));
  finish(stmt);
}

/* Change one byte of a hash. */
static void flip(input_t *input, const char *select, const char *update) {
  const int seq = take_byte(input);
  const size_t place = take_byte(input);
  const uint8_t mask = take_byte(input);
  sqlite3_stmt *stmt = prepare(select);
  sqlite3_stmt *change = prepare(update);
  uint8_t copy[256];

  (void)sqlite3_bind_int(stmt, 1, seq);
  (void)sqlite3_bind_int(change, 1, seq);
  if (sqlite3_step(stmt) == SQLITE_ROW) {
    const size_t len = (size_t)sqlite3_column_bytes(stmt, 0);
    const void *bytes = sqlite3_column_blob(stmt, 0);

    if (len > 0U && len <= sizeof(copy)) {
      memcpy(copy, bytes, len);
      copy[place % len] ^= mask;
      (void)sqlite3_bind_blob(change, 2, copy, (int)len, SQLITE_STATIC);
      (void)sqlite3_step(change);
    }
  }
  (void)sqlite3_finalize(stmt);
  (void)sqlite3_finalize(change);
}

/* An AUDIT_OVERFLOW entry that explains a missing start. */
static void put_marker(input_t *input) {
  sqlite3_stmt *stmt = prepare(
      "UPDATE plunged_audit SET event_type = 10, metadata = CAST(x'080008' || ?2 || x'090020' || "
      "(SELECT prev_hash FROM plunged_audit ORDER BY seq LIMIT 1) AS BLOB) WHERE seq = ?1");
  uint8_t through[8];

  (void)sqlite3_bind_int(stmt, 1, take_byte(input));
  put_integer(through, take_byte(input));
  (void)sqlite3_bind_blob(stmt, 2, through, (int)sizeof(through), SQLITE_STATIC);
  finish(stmt);
}

static void apply(input_t *input) {
  sqlite3_stmt *stmt;

  switch (take_byte(input) % 8U) {
  case 0:
    put_entry(input);
    return;
  case 1:
    stmt = prepare("DELETE FROM plunged_audit WHERE seq = ?1");
    (void)sqlite3_bind_int(stmt, 1, take_byte(input));
    break;
  case 2:
    flip(input, "SELECT hash FROM plunged_audit WHERE seq = ?1",
         "UPDATE plunged_audit SET hash = ?2 WHERE seq = ?1");
    return;
  case 3:
    flip(input, "SELECT prev_hash FROM plunged_audit WHERE seq = ?1",
         "UPDATE plunged_audit SET prev_hash = ?2 WHERE seq = ?1");
    return;
  case 4:
    stmt = prepare("UPDATE plunged_audit SET hash = ?2 WHERE seq = ?1");
    (void)sqlite3_bind_int(stmt, 1, take_byte(input));
    bind_blob(stmt, 2, take_bytes(input));
    break;
  case 5:
    stmt = prepare("UPDATE plunged_meta SET value = ?1 WHERE name = 'audit_head'");
    bind_blob(stmt, 1, take_bytes(input));
    break;
  case 6:
    put_marker(input);
    return;
  default: /* a number at the end of what an integer holds */
    stmt = prepare("UPDATE plunged_audit SET seq = ?2 WHERE seq = ?1");
    (void)sqlite3_bind_int(stmt, 1, take_byte(input));
    (void)sqlite3_bind_int64(stmt, 2, (take_byte(input) % 2U == 0U) ? INT64_MAX : INT64_MIN);
    break;
  }
  finish(stmt);
}

/* ---- computing the chain ---- */

static void rehash(void) {
  sqlite3_stmt *stmt = prepare("SELECT seq, event_type, ts, metadata, prev_hash FROM "
                               "plunged_audit ORDER BY seq");
  uint8_t head[HASH_LEN] = {0U};
  int first = 1;

  while (sqlite3_step(stmt) == SQLITE_ROW) {
    sqlite3_stmt *update = prepare("UPDATE plunged_audit SET prev_hash = ?2, hash = ?3 WHERE "
                                   "seq = ?1");
    const size_t len = (size_t)sqlite3_column_bytes(stmt, 3);
    uint8_t message[MESSAGE_MAX];
    uint8_t next[HASH_LEN];
    int i;

    /* After a deletion the start stays what the marker says. */
    if (first && sqlite3_column_int64(stmt, 0) != 1 &&
        sqlite3_column_bytes(stmt, 4) == (int)HASH_LEN) {
      memcpy(head, sqlite3_column_blob(stmt, 4), HASH_LEN);
    }
    first = 0;
    memcpy(message, head, HASH_LEN);
    for (i = 0; i < 3; i++) {
      put_integer(message + HASH_LEN + 8U * (size_t)i, sqlite3_column_int64(stmt, i));
    }
    REQUIRE(HEAD_LEN + len <= sizeof(message));
    if (len > 0U) {
      memcpy(message + HEAD_LEN, sqlite3_column_blob(stmt, 3), len);
    }
    REQUIRE(plung_crypto_sha256(plung_bytes(message, HEAD_LEN + len), next) == PLUNG_OK);
    (void)sqlite3_bind_int64(update, 1, sqlite3_column_int64(stmt, 0));
    (void)sqlite3_bind_blob(update, 2, head, (int)HASH_LEN, SQLITE_STATIC);
    (void)sqlite3_bind_blob(update, 3, next, (int)HASH_LEN, SQLITE_STATIC);
    finish(update);
    memcpy(head, next, HASH_LEN);
  }
  (void)sqlite3_finalize(stmt);
  stmt = prepare("UPDATE plunged_meta SET value = ?1 WHERE name = 'audit_head'");
  (void)sqlite3_bind_blob(stmt, 1, head, (int)HASH_LEN, SQLITE_STATIC);
  finish(stmt);
}

/* ---- checks ---- */

static int on_entry(void *user, const plung_audit_entry_t *entry) {
  uint8_t bytes[PLUNG_AUDIT_METADATA_MAX];
  plung_buf_t metadata = plung_buf(bytes, sizeof(bytes));
  plung_audit_entry_t again;

  *(uint64_t *)user += 1U;
  REQUIRE(plung_event_name(entry->type) != NULL);
  REQUIRE(memchr(entry->event.column, 0, sizeof(entry->event.column)) != NULL);
  again = *entry;
  REQUIRE(plung_audit_encode(entry, &metadata) == PLUNG_OK);
  REQUIRE(plung_audit_decode(plung_bytes(metadata.ptr, metadata.len), &again) == PLUNG_OK);
  REQUIRE(again.event.kind == entry->event.kind && again.event.conn_id == entry->event.conn_id &&
          again.event.stmt_id == entry->event.stmt_id && again.event.algo == entry->event.algo &&
          again.event.key_id == entry->event.key_id && again.event.ct_len == entry->event.ct_len &&
          again.event.count == entry->event.count &&
          strcmp(again.event.column, entry->event.column) == 0 &&
          again.dropped_through == entry->dropped_through);
  return PLUNG_OK;
}

static plung_audit_report_t verify(void) {
  plung_audit_report_t report;
  const int rc = plung_audit_verify(db, &report);

  REQUIRE(rc == PLUNG_OK || rc == PLUNG_ERR_TAMPERED);
  REQUIRE((rc == PLUNG_OK) == (report.fault == PLUNG_AUDIT_INTACT));
  return report;
}

static void append_one(plung_audit_writer_t *writer, const plung_audit_report_t *before) {
  plung_audit_record_t record;
  plung_audit_report_t after;
  int rc;

  memset(&record, 0, sizeof(record));
  record.event.kind = PLUNG_EVENT_AUTH_OK;
  record.event.stmt_id = PLUNG_ERR_STMT_NONE;
  rc = plung_audit_append(writer, db, &record, 1U);
  if (rc != PLUNG_OK) {
    REQUIRE(before->fault != PLUNG_AUDIT_INTACT || before->last == (uint64_t)INT64_MAX);
    return;
  }
  after = verify();
  REQUIRE((after.fault == PLUNG_AUDIT_INTACT) == (before->fault == PLUNG_AUDIT_INTACT));
  if (before->fault == PLUNG_AUDIT_INTACT) {
    REQUIRE(after.entries == before->entries + 1U && after.last == before->last + 1U);
  } else if (before->fault != PLUNG_AUDIT_END && before->fault != PLUNG_AUDIT_START) {
    /* The other two are only known at the end, so that something may be found at
     * the new entry first. */
    REQUIRE(after.fault == before->fault && after.fault_seq == before->fault_seq);
  }
}

/* ---- main ---- */

static void clean_up(void) {
  plung_db_close(db);
  plung_crypto_fini();
  pt_db_remove(DB);
}

static void set_up(void) {
  plung_audit_record_t records[ENTRIES];
  plung_audit_writer_t writer;
  uint8_t computed[HASH_LEN];
  size_t i;

  if (db != NULL) {
    return;
  }
  pt_db_remove(DB);
  REQUIRE(pt_register_toy_crypto() == PLUNG_OK);
  REQUIRE(plung_store_create(DB, pt_master_key) == PLUNG_OK);
  REQUIRE(plung_db_open(DB, PLUNG_DB_WRITER, &db) == PLUNG_OK);
  memset(records, 0, sizeof(records));
  for (i = 0U; i < ENTRIES; i++) {
    records[i].ts = (int64_t)i;
    records[i].event.kind = (plung_event_kind_t)(i + 1U);
    records[i].event.conn_id = (uint32_t)i;
  }
  plung_audit_writer_init(&writer, NULL);
  REQUIRE(plung_db_run(db, "BEGIN IMMEDIATE") == PLUNG_OK);
  REQUIRE(plung_audit_append(&writer, db, records, ENTRIES) == PLUNG_OK);
  REQUIRE(plung_db_run(db, "COMMIT") == PLUNG_OK);
  fingerprint(original);
  /* Computing the unchanged chain must give what is there already. */
  rehash();
  fingerprint(computed);
  REQUIRE(memcmp(computed, original, HASH_LEN) == 0);
  (void)atexit(clean_up);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  input_t input = {data, size};
  plung_audit_report_t report;
  plung_audit_writer_t writer;
  uint8_t now[HASH_LEN];
  uint64_t entries = 0U;
  int again;
  int count;
  int rc;

  set_up();
  again = (take_byte(&input) & 1U) != 0U;
  REQUIRE(plung_db_run(db, "BEGIN IMMEDIATE") == PLUNG_OK);
  for (count = 0; count < CHANGES_MAX && input.size > 0U; count++) {
    apply(&input);
  }
  if (again) {
    rehash();
  }
  fingerprint(now);
  report = verify();
  REQUIRE(report.fault != PLUNG_AUDIT_INTACT || again || report.entries == 0U ||
          memcmp(now, original, HASH_LEN) == 0);
  REQUIRE(plung_audit_read(db, 0U, on_entry, &entries) == PLUNG_OK);
  REQUIRE(report.fault != PLUNG_AUDIT_INTACT || entries == report.entries);
  rc = plung_audit_check_end(db);
  REQUIRE(report.fault != PLUNG_AUDIT_INTACT || rc == PLUNG_OK);
  plung_audit_writer_init(&writer, NULL);
  append_one(&writer, &report);
  REQUIRE(plung_db_run(db, "ROLLBACK") == PLUNG_OK);
  return 0;
}
