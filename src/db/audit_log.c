/* The audit log in the database, see include/plung/plung_audit.h. */
#include <plung/plung_alloc.h>
#include <plung/plung_audit.h>
#include <plung/plung_bytes.h>
#include <plung/plung_crypto.h>
#include <plung/plung_db.h>
#include <plung/plung_err.h>
#include <plung/plung_event.h>
#include <plung/plung_status.h>

#include "../crypto/bytes_util.h"

#include <sqlite3.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

#define HASH_LEN ((size_t)PLUNG_AUDIT_HASH_LEN)
/* seq, event_type, ts and the two hashes. */
#define FIXED_BYTES (24U + 2U * PLUNG_AUDIT_HASH_LEN)
/* An entry and the AUDIT_OVERFLOW that may come before it. */
#define ROOM_NEEDED ((uint64_t)2U * (FIXED_BYTES + PLUNG_AUDIT_METADATA_MAX))
/* prev_hash, seq, event_type and ts in front of the metadata. */
#define HASHED_HEAD (HASH_LEN + 24U)

int64_t plung_audit_now(void) {
  struct timespec now;

  if (timespec_get(&now, TIME_UTC) != TIME_UTC) {
    return 0;
  }
  return (int64_t)now.tv_sec * 1000000 + (int64_t)now.tv_nsec / 1000;
}

const char *plung_event_name(int64_t kind) {
  switch (kind) {
  case PLUNG_EVENT_AUTH_OK:
    return "AUTH_OK";
  case PLUNG_EVENT_AUTH_FAIL:
    return "AUTH_FAIL";
  case PLUNG_EVENT_POLICY_LOADED:
    return "POLICY_LOADED";
  case PLUNG_EVENT_POLICY_TAMPERED:
    return "POLICY_TAMPERED";
  case PLUNG_EVENT_MAP_REJECTED:
    return "MAP_REJECTED";
  case PLUNG_EVENT_ENCRYPT_FAIL:
    return "ENCRYPT_FAIL";
  case PLUNG_EVENT_DECRYPT_FAIL:
    return "DECRYPT_FAIL";
  case PLUNG_EVENT_ROTATE_CHECK:
    return "ROTATE_CHECK";
  case PLUNG_EVENT_ROTATE_RETIRE:
    return "ROTATE_RETIRE";
  case PLUNG_EVENT_AUDIT_OVERFLOW:
    return "AUDIT_OVERFLOW";
  case PLUNG_EVENT_RATE_LIMITED:
    return "RATE_LIMITED";
  case PLUNG_EVENT_ROTATE_REENCRYPT:
    return "ROTATE_REENCRYPT";
  default:
    return "UNKNOWN";
  }
}

/* ------------------------------------------------------------------ */
/* Metadata                                                            */
/* ------------------------------------------------------------------ */

/* Field tags. A tag is never given a new meaning. */
enum field {
  FIELD_CONN_ID = 1,
  FIELD_STMT_ID = 2,
  FIELD_COLUMN = 3,
  FIELD_KEY_ID = 4,
  FIELD_ALGO = 5,
  FIELD_CT_LEN = 6,
  FIELD_COUNT = 7,
  FIELD_DROPPED_THROUGH = 8,
  FIELD_DROPPED_HASH = 9,
  FIELD_PHASE = 10
};

#define FIELD_HEAD 3U

static void put_field(plung_buf_t *out, enum field tag, plung_bytes_t value) {
  uint8_t *at = out->ptr + out->len;

  at[0] = (uint8_t)tag;
  plung_put_u16_be(at + 1U, (uint16_t)value.len);
  memcpy(at + FIELD_HEAD, value.ptr, value.len);
  out->len += FIELD_HEAD + value.len;
}

typedef struct number {
  enum field tag;
  uint64_t value;
} number_t;

static void put_number(plung_buf_t *out, number_t number) {
  uint8_t bytes[8];

  if (number.value != 0U) {
    plung_put_u64_be(bytes, number.value);
    put_field(out, number.tag, plung_bytes(bytes, sizeof(bytes)));
  }
}

int plung_audit_encode(const plung_audit_entry_t *entry, plung_buf_t *out) {
  const plung_event_t *event = &entry->event;
  const char *end = (const char *)memchr(event->column, '\0', sizeof(event->column));

  out->len = 0U;
  if (out->cap < PLUNG_AUDIT_METADATA_MAX) {
    return PLUNG_ERR_RANGE;
  }
  if (end == NULL) {
    return PLUNG_ERR_ARG;
  }
  put_number(out, (number_t){FIELD_CONN_ID, event->conn_id});
  if (event->stmt_id != PLUNG_ERR_STMT_NONE) {
    uint8_t bytes[8];
    plung_put_u64_be(bytes, event->stmt_id); /* 0 is an id, too */
    put_field(out, FIELD_STMT_ID, plung_bytes(bytes, sizeof(bytes)));
  }
  if (end != event->column) {
    put_field(out, FIELD_COLUMN, plung_bytes(event->column, (size_t)(end - event->column)));
  }
  put_number(out, (number_t){FIELD_KEY_ID, event->key_id});
  put_number(out, (number_t){FIELD_ALGO, event->algo});
  put_number(out, (number_t){FIELD_CT_LEN, event->ct_len});
  put_number(out, (number_t){FIELD_COUNT, event->count});
  put_number(out, (number_t){FIELD_PHASE, event->phase});
  if (entry->dropped_through != 0U) {
    put_number(out, (number_t){FIELD_DROPPED_THROUGH, entry->dropped_through});
    put_field(out, FIELD_DROPPED_HASH, plung_bytes(entry->dropped_hash, HASH_LEN));
  }
  return PLUNG_OK;
}

static int take_number(plung_bytes_t value, uint64_t limit, uint64_t *out) {
  uint64_t number;

  if (value.len != sizeof(number)) {
    return PLUNG_ERR_FORMAT;
  }
  number = plung_get_u64_be(value.ptr);
  if (number > limit) {
    return PLUNG_ERR_FORMAT;
  }
  *out = number;
  return PLUNG_OK;
}

static int take_column(plung_bytes_t value, plung_event_t *event) {
  if (value.len == 0U || value.len > PLUNG_AAD_MAX || memchr(value.ptr, 0, value.len) != NULL) {
    return PLUNG_ERR_FORMAT;
  }
  memcpy(event->column, value.ptr, value.len);
  event->column[value.len] = '\0';
  return PLUNG_OK;
}

static int take_field(unsigned int tag, plung_bytes_t value, plung_audit_entry_t *entry) {
  plung_event_t *event = &entry->event;
  uint64_t number = 0U;
  int rc;

  switch (tag) {
  case FIELD_CONN_ID:
    rc = take_number(value, UINT32_MAX, &number);
    event->conn_id = (uint32_t)number;
    return rc;
  case FIELD_STMT_ID:
    rc = take_number(value, UINT32_MAX, &number);
    event->stmt_id = (rc == PLUNG_OK) ? (uint32_t)number : PLUNG_ERR_STMT_NONE;
    return rc;
  case FIELD_COLUMN:
    return take_column(value, event);
  case FIELD_KEY_ID:
    return take_number(value, UINT64_MAX, &event->key_id);
  case FIELD_ALGO:
    rc = take_number(value, UINT8_MAX, &number);
    event->algo = (uint8_t)number;
    return rc;
  case FIELD_CT_LEN:
    rc = take_number(value, UINT32_MAX, &number);
    event->ct_len = (size_t)number;
    return rc;
  case FIELD_COUNT:
    return take_number(value, UINT64_MAX, &event->count);
  case FIELD_PHASE:
    rc = take_number(value, UINT8_MAX, &number);
    event->phase = (uint8_t)number;
    return rc;
  case FIELD_DROPPED_THROUGH:
    return take_number(value, UINT64_MAX, &entry->dropped_through);
  case FIELD_DROPPED_HASH:
    if (value.len != HASH_LEN) {
      return PLUNG_ERR_FORMAT;
    }
    memcpy(entry->dropped_hash, value.ptr, HASH_LEN);
    return PLUNG_OK;
  default:
    return PLUNG_OK; /* of a later version */
  }
}

int plung_audit_decode(plung_bytes_t metadata, plung_audit_entry_t *entry) {
  size_t at = 0U;

  memset(&entry->event, 0, sizeof(entry->event));
  entry->event.stmt_id = PLUNG_ERR_STMT_NONE;
  entry->event.kind = (entry->type > 0 && entry->type <= PLUNG_EVENT_ROTATE_REENCRYPT)
                          ? (plung_event_kind_t)entry->type
                          : PLUNG_EVENT_NONE;
  entry->dropped_through = 0U;
  memset(entry->dropped_hash, 0, sizeof(entry->dropped_hash));
  while (at < metadata.len) {
    size_t left = metadata.len - at;
    size_t len;
    int rc;

    if (left < FIELD_HEAD) {
      return PLUNG_ERR_FORMAT;
    }
    len = plung_get_u16_be(metadata.ptr + at + 1U);
    if (len > left - FIELD_HEAD) {
      return PLUNG_ERR_FORMAT;
    }
    rc = take_field(metadata.ptr[at], plung_bytes(metadata.ptr + at + FIELD_HEAD, len), entry);
    if (rc != PLUNG_OK) {
      return rc;
    }
    at += FIELD_HEAD + len;
  }
  return PLUNG_OK;
}

/* ------------------------------------------------------------------ */
/* Hash                                                                */
/* ------------------------------------------------------------------ */

/* What the hash of an entry covers. */
typedef struct content {
  const uint8_t *prev_hash; /* PLUNG_AUDIT_HASH_LEN bytes */
  int64_t seq;
  int64_t type;
  int64_t ts;
  plung_bytes_t metadata;
} content_t;

/* `scratch` has room for HASHED_HEAD bytes and the metadata. */
static int hash_content(const content_t *content, uint8_t *scratch, uint8_t out[]) {
  memcpy(scratch, content->prev_hash, HASH_LEN);
  plung_put_i64_be(scratch + HASH_LEN, content->seq);
  plung_put_i64_be(scratch + HASH_LEN + 8U, content->type);
  plung_put_i64_be(scratch + HASH_LEN + 16U, content->ts);
  if (content->metadata.len > 0U) {
    memcpy(scratch + HASHED_HEAD, content->metadata.ptr, content->metadata.len);
  }
  return plung_crypto_sha256(plung_bytes(scratch, HASHED_HEAD + content->metadata.len), out);
}

/* ------------------------------------------------------------------ */
/* Statements                                                          */
/* ------------------------------------------------------------------ */

static int prepare(sqlite3 *db, const char *sql, sqlite3_stmt **stmt) {
  return plung_db_status(sqlite3_prepare_v2(db, sql, -1, stmt, NULL));
}

/* A blob column of exactly HASH_LEN bytes, or NULL. */
static const uint8_t *column_hash(sqlite3_stmt *stmt, int column) {
  return (sqlite3_column_type(stmt, column) == SQLITE_BLOB &&
          sqlite3_column_bytes(stmt, column) == (int)HASH_LEN)
             ? (const uint8_t *)sqlite3_column_blob(stmt, column)
             : NULL;
}

static plung_bytes_t column_bytes(sqlite3_stmt *stmt, int column) {
  const void *blob = sqlite3_column_blob(stmt, column); /* NULL if it is empty */
  return plung_bytes(blob, (blob != NULL) ? (size_t)sqlite3_column_bytes(stmt, column) : 0U);
}

static int read_head(sqlite3 *db, uint8_t head[PLUNG_AUDIT_HASH_LEN]) {
  plung_buf_t out = plung_buf(head, HASH_LEN);
  return plung_meta_get_blob(db, PLUNG_META_AUDIT_HEAD, &out);
}

/* The newest entry. */
typedef struct chain_end {
  int64_t seq; /* 0 if the log is empty */
  uint8_t hash[PLUNG_AUDIT_HASH_LEN];
} chain_end_t;

static int find_end(sqlite3 *db, chain_end_t *end) {
  sqlite3_stmt *stmt = NULL;
  int rc = prepare(db, "SELECT seq, hash FROM plunged_audit ORDER BY seq DESC LIMIT 1", &stmt);

  memset(end, 0, sizeof(*end));
  if (rc == PLUNG_OK) {
    int step = sqlite3_step(stmt);

    if (step == SQLITE_ROW) {
      const uint8_t *hash = column_hash(stmt, 1);

      end->seq = sqlite3_column_int64(stmt, 0);
      if (hash != NULL) {
        memcpy(end->hash, hash, HASH_LEN);
      }
    }
    rc = plung_db_status(step);
  }
  (void)sqlite3_finalize(stmt);
  return rc;
}

int plung_audit_check_end(struct sqlite3 *db) {
  uint8_t head[PLUNG_AUDIT_HASH_LEN];
  chain_end_t end;
  int rc = read_head(db, head);

  if (rc == PLUNG_OK) {
    rc = find_end(db, &end);
  }
  if (rc != PLUNG_OK) {
    return rc;
  }
  return (memcmp(end.hash, head, HASH_LEN) == 0) ? PLUNG_OK : PLUNG_ERR_STATE;
}

/* ------------------------------------------------------------------ */
/* Append                                                              */
/* ------------------------------------------------------------------ */

void plung_audit_writer_init(plung_audit_writer_t *writer, const plung_audit_limits_t *limits) {
  memset(writer, 0, sizeof(*writer));
  if (limits != NULL) {
    writer->limits = *limits;
  }
  if (writer->limits.rows == 0U) {
    writer->limits.rows = PLUNG_AUDIT_MAX_ROWS;
  }
  if (writer->limits.bytes == 0U) {
    writer->limits.bytes = PLUNG_AUDIT_MAX_BYTES;
  }
}

static int count_all(plung_audit_writer_t *writer, sqlite3 *db) {
  sqlite3_stmt *stmt = NULL;
  int rc = prepare(db, "SELECT count(*), total(length(metadata)) FROM plunged_audit", &stmt);

  if (rc == PLUNG_OK) {
    int step = sqlite3_step(stmt);

    if (step == SQLITE_ROW) {
      writer->rows = (uint64_t)sqlite3_column_int64(stmt, 0);
      writer->bytes = writer->rows * FIXED_BYTES + (uint64_t)sqlite3_column_double(stmt, 1);
      writer->counted = 1;
    }
    rc = plung_db_status(step);
  }
  (void)sqlite3_finalize(stmt);
  return rc;
}

/* A transaction that appends. */
typedef struct appending {
  plung_audit_writer_t *writer;
  sqlite3 *db;
  sqlite3_stmt *insert;
  int64_t seq; /* of the newest entry */
} appending_t;

static int insert_entry(appending_t *to, const plung_audit_entry_t *entry) {
  plung_audit_writer_t *writer = to->writer;
  uint8_t scratch[HASHED_HEAD + PLUNG_AUDIT_METADATA_MAX];
  uint8_t metadata[PLUNG_AUDIT_METADATA_MAX];
  uint8_t hash[PLUNG_AUDIT_HASH_LEN];
  plung_buf_t encoded = plung_buf(metadata, sizeof(metadata));
  content_t content = {writer->head, to->seq, entry->type, entry->ts, {NULL, 0U}};
  int bad = 0;
  int rc = plung_audit_encode(entry, &encoded);

  if (rc != PLUNG_OK) {
    return rc;
  }
  if (to->seq < 0 || to->seq == INT64_MAX) {
    return PLUNG_ERR_TAMPERED; /* never reached by counting */
  }
  content.seq++;
  content.metadata = plung_bytes(encoded.ptr, encoded.len);
  rc = hash_content(&content, scratch, hash);
  if (rc != PLUNG_OK) {
    return rc;
  }
  bad |= sqlite3_bind_int64(to->insert, 1, content.seq);
  bad |= sqlite3_bind_blob(to->insert, 2, writer->head, (int)HASH_LEN, SQLITE_STATIC);
  bad |= sqlite3_bind_blob(to->insert, 3, hash, (int)HASH_LEN, SQLITE_STATIC);
  bad |= sqlite3_bind_int64(to->insert, 4, content.type);
  bad |= sqlite3_bind_int64(to->insert, 5, content.ts);
  bad |= sqlite3_bind_blob(to->insert, 6, metadata, (int)encoded.len, SQLITE_STATIC);
  if (bad != SQLITE_OK) {
    return PLUNG_ERR_DB;
  }
  (void)sqlite3_step(to->insert);
  rc = plung_db_status(sqlite3_reset(to->insert));
  (void)sqlite3_clear_bindings(to->insert);
  if (rc == PLUNG_OK) {
    memcpy(writer->head, hash, HASH_LEN);
    writer->rows++;
    writer->bytes += FIXED_BYTES + encoded.len;
    to->seq = content.seq;
  }
  return rc;
}

/* How much the oldest entries have to give up. */
typedef struct excess {
  uint64_t rows;
  uint64_t bytes;
} excess_t;

/* Find the entry up to which to delete, and note it in `marker`. */
static int find_cut(sqlite3 *db, excess_t excess, plung_audit_entry_t *marker) {
  sqlite3_stmt *stmt = NULL;
  int step = SQLITE_ROW;
  int rc = prepare(db, "SELECT seq, hash, length(metadata) FROM plunged_audit ORDER BY seq", &stmt);

  while (rc == PLUNG_OK && step == SQLITE_ROW && (excess.rows > 0U || excess.bytes > 0U)) {
    step = sqlite3_step(stmt);
    if (step == SQLITE_ROW) {
      const uint64_t bytes = FIXED_BYTES + (uint64_t)sqlite3_column_int64(stmt, 2);
      const uint8_t *hash = column_hash(stmt, 1);

      marker->dropped_through = (uint64_t)sqlite3_column_int64(stmt, 0);
      memset(marker->dropped_hash, 0, HASH_LEN);
      if (hash != NULL) {
        memcpy(marker->dropped_hash, hash, HASH_LEN);
      }
      excess.rows -= (excess.rows > 0U) ? 1U : 0U;
      excess.bytes -= (excess.bytes > bytes) ? bytes : excess.bytes;
    }
    rc = plung_db_status(step);
  }
  (void)sqlite3_finalize(stmt);
  return rc;
}

/* Delete enough of the oldest entries for a while, and say so in the log. The
 * new entry holds the hash that the remaining chain has to start from. */
static int drop_oldest(appending_t *to, int64_t ts) {
  const plung_audit_limits_t *limits = &to->writer->limits;
  uint64_t rows_wanted = limits->rows - limits->rows / 100U - 2U;
  uint64_t bytes_wanted = limits->bytes - limits->bytes / 100U;
  plung_audit_entry_t marker;
  sqlite3_stmt *stmt = NULL;
  excess_t excess;
  int rc;

  bytes_wanted -= (bytes_wanted > ROOM_NEEDED) ? ROOM_NEEDED : bytes_wanted;
  excess.rows = (to->writer->rows > rows_wanted) ? to->writer->rows - rows_wanted : 0U;
  excess.bytes = (to->writer->bytes > bytes_wanted) ? to->writer->bytes - bytes_wanted : 0U;
  memset(&marker, 0, sizeof(marker));
  marker.type = PLUNG_EVENT_AUDIT_OVERFLOW;
  marker.ts = ts;
  marker.event.stmt_id = PLUNG_ERR_STMT_NONE;
  rc = find_cut(to->db, excess, &marker);
  if (rc == PLUNG_OK) {
    rc = prepare(to->db, "DELETE FROM plunged_audit WHERE seq <= ?1", &stmt);
  }
  if (rc == PLUNG_OK) {
    rc = plung_db_status(sqlite3_bind_int64(stmt, 1, (sqlite3_int64)marker.dropped_through));
  }
  if (rc == PLUNG_OK) {
    rc = plung_db_status(sqlite3_step(stmt));
  }
  if (rc == PLUNG_OK) {
    marker.event.count = (uint64_t)sqlite3_changes64(to->db);
  }
  (void)sqlite3_finalize(stmt);
  if (rc == PLUNG_OK) {
    rc = count_all(to->writer, to->db);
  }
  return (rc == PLUNG_OK) ? insert_entry(to, &marker) : rc;
}

static int append_record(appending_t *to, const plung_audit_record_t *record) {
  const plung_audit_writer_t *writer = to->writer;
  plung_audit_entry_t entry;
  int rc = PLUNG_OK;

  if (writer->rows + 2U > writer->limits.rows ||
      writer->bytes + ROOM_NEEDED > writer->limits.bytes) {
    rc = drop_oldest(to, record->ts);
  }
  memset(&entry, 0, sizeof(entry));
  entry.type = record->event.kind;
  entry.ts = record->ts;
  entry.event = record->event;
  return (rc == PLUNG_OK) ? insert_entry(to, &entry) : rc;
}

/* Find out where the chain goes on. */
static int begin_append(appending_t *to) {
  plung_audit_writer_t *writer = to->writer;
  uint8_t head[PLUNG_AUDIT_HASH_LEN];
  chain_end_t end = {0};
  int rc = read_head(to->db, head);

  if (rc == PLUNG_OK) {
    rc = find_end(to->db, &end);
  }
  if (rc == PLUNG_OK) {
    to->seq = end.seq;
    if (!writer->counted || memcmp(writer->head, head, HASH_LEN) != 0) {
      memcpy(writer->head, head, HASH_LEN);
      rc = count_all(writer, to->db);
    }
  }
  if (rc == PLUNG_OK) {
    rc = prepare(to->db,
                 "INSERT INTO plunged_audit(seq, prev_hash, hash, event_type, ts, metadata) "
                 "VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
                 &to->insert);
  }
  return rc;
}

int plung_audit_append(plung_audit_writer_t *writer, struct sqlite3 *db,
                       const plung_audit_record_t *records, size_t count) {
  appending_t to = {writer, db, NULL, 0};
  size_t i;
  int rc = begin_append(&to);

  for (i = 0U; rc == PLUNG_OK && i < count; i++) {
    rc = append_record(&to, &records[i]);
  }
  (void)sqlite3_finalize(to.insert);
  if (rc == PLUNG_OK) {
    rc = plung_meta_set_blob(db, PLUNG_META_AUDIT_HEAD, plung_bytes(writer->head, HASH_LEN));
  }
  if (rc != PLUNG_OK) {
    writer->counted = 0;
  }
  return rc;
}

/* ------------------------------------------------------------------ */
/* Verify                                                              */
/* ------------------------------------------------------------------ */

#define SELECT_ENTRIES "SELECT seq, prev_hash, hash, event_type, ts, metadata FROM plunged_audit "

/* A chain that is being read. */
typedef struct reading {
  plung_audit_report_t *report;
  uint64_t seq;     /* entry that is looked at */
  uint8_t *scratch; /* what is hashed */
  size_t scratch_cap;
  /* What a recorded deletion has to say if entry 1 is gone. */
  uint8_t start_hash[PLUNG_AUDIT_HASH_LEN];
  int start_known;
} reading_t;

static int found(reading_t *reading, plung_audit_fault_t fault) {
  reading->report->fault = fault;
  reading->report->fault_seq = reading->seq;
  return PLUNG_ERR_TAMPERED;
}

/* An AUDIT_OVERFLOW entry may explain why the first entry is not entry 1. */
static void look_for_start(reading_t *reading, const content_t *content) {
  plung_audit_entry_t entry;

  if (reading->start_known || content->type != PLUNG_EVENT_AUDIT_OVERFLOW) {
    return;
  }
  entry.type = content->type;
  if (plung_audit_decode(content->metadata, &entry) == PLUNG_OK &&
      entry.dropped_through == reading->report->first - 1U &&
      memcmp(entry.dropped_hash, reading->start_hash, HASH_LEN) == 0) {
    reading->start_known = 1;
  }
}

static int check_first(reading_t *reading, uint64_t seq, const uint8_t *prev_hash) {
  static const uint8_t none[PLUNG_AUDIT_HASH_LEN] = {0U};

  reading->report->first = seq;
  memcpy(reading->start_hash, prev_hash, HASH_LEN);
  if (seq > 1U) {
    return PLUNG_OK; /* a later entry has to explain it */
  }
  reading->start_known = 1;
  return (seq == 1U && memcmp(prev_hash, none, HASH_LEN) == 0) ? PLUNG_OK
                                                               : found(reading, PLUNG_AUDIT_START);
}

/* Later versions may write longer entries than this one, up to the
 * PLUNG_DB_MAX_VALUE bytes that a connection returns. */
static int make_room(reading_t *reading, size_t needed) {
  if (needed <= reading->scratch_cap) {
    return PLUNG_OK;
  }
  plung_free(reading->scratch);
  reading->scratch = (uint8_t *)plung_malloc(needed);
  reading->scratch_cap = (reading->scratch != NULL) ? needed : 0U;
  return (reading->scratch != NULL) ? PLUNG_OK : PLUNG_ERR_NOMEM;
}

static int check_entry(reading_t *reading, sqlite3_stmt *row) {
  plung_audit_report_t *report = reading->report;
  const uint64_t seq = (uint64_t)sqlite3_column_int64(row, 0);
  const uint8_t *hash = column_hash(row, 2);
  uint8_t expected[PLUNG_AUDIT_HASH_LEN];
  content_t content;
  int rc = PLUNG_OK;

  reading->seq = seq;
  content.prev_hash = column_hash(row, 1);
  content.seq = sqlite3_column_int64(row, 0);
  content.type = sqlite3_column_int64(row, 3);
  content.ts = sqlite3_column_int64(row, 4);
  content.metadata = column_bytes(row, 5);
  if (report->entries > 0U && seq != report->last + 1U) {
    return found(reading, PLUNG_AUDIT_GAP);
  }
  if (content.prev_hash == NULL || hash == NULL) {
    return found(reading, PLUNG_AUDIT_CONTENT);
  }
  if (report->entries == 0U) {
    rc = check_first(reading, seq, content.prev_hash);
  } else if (memcmp(content.prev_hash, report->head, HASH_LEN) != 0) {
    rc = found(reading, PLUNG_AUDIT_LINK);
  }
  if (rc == PLUNG_OK) {
    rc = make_room(reading, HASHED_HEAD + content.metadata.len);
  }
  if (rc == PLUNG_OK) {
    rc = hash_content(&content, reading->scratch, expected);
  }
  if (rc == PLUNG_OK && memcmp(expected, hash, HASH_LEN) != 0) {
    rc = found(reading, PLUNG_AUDIT_CONTENT);
  }
  if (rc == PLUNG_OK) {
    look_for_start(reading, &content);
    report->entries++;
    report->last = seq;
    memcpy(report->head, hash, HASH_LEN);
  }
  return rc;
}

static int check_entries(reading_t *reading, sqlite3 *db) {
  sqlite3_stmt *stmt = NULL;
  int step = SQLITE_ROW;
  int rc = prepare(db, SELECT_ENTRIES "ORDER BY seq", &stmt);

  while (rc == PLUNG_OK && step == SQLITE_ROW) {
    step = sqlite3_step(stmt);
    if (step == SQLITE_TOOBIG) { /* nobody writes such an entry */
      reading->seq = reading->report->last + 1U;
      rc = found(reading, PLUNG_AUDIT_CONTENT);
    } else {
      rc = (step == SQLITE_ROW) ? check_entry(reading, stmt) : plung_db_status(step);
    }
  }
  (void)sqlite3_finalize(stmt);
  return rc;
}

int plung_audit_verify(struct sqlite3 *db, plung_audit_report_t *report) {
  uint8_t head[PLUNG_AUDIT_HASH_LEN];
  reading_t reading;
  int rc;

  memset(report, 0, sizeof(*report));
  memset(&reading, 0, sizeof(reading));
  reading.report = report;
  rc = check_entries(&reading, db);
  if (rc == PLUNG_OK && report->entries > 0U && !reading.start_known) {
    reading.seq = report->first;
    rc = found(&reading, PLUNG_AUDIT_START);
  }
  plung_free(reading.scratch);
  if (rc == PLUNG_OK) {
    rc = read_head(db, head);
    if (rc == PLUNG_ERR_TAMPERED || (rc == PLUNG_OK && memcmp(head, report->head, HASH_LEN) != 0)) {
      reading.seq = report->last;
      rc = found(&reading, PLUNG_AUDIT_END);
    }
  }
  return rc;
}

/* ------------------------------------------------------------------ */
/* Read                                                                */
/* ------------------------------------------------------------------ */

int plung_audit_contains(struct sqlite3 *db, uint64_t seq,
                         const uint8_t hash[PLUNG_AUDIT_HASH_LEN]) {
  sqlite3_stmt *stmt = NULL;
  int rc = prepare(db, "SELECT hash FROM plunged_audit WHERE seq = ?1", &stmt);

  if (rc == PLUNG_OK) {
    rc = plung_db_status(sqlite3_bind_int64(stmt, 1, (sqlite3_int64)seq));
  }
  if (rc == PLUNG_OK) {
    int step = sqlite3_step(stmt);
    const uint8_t *stored = (step == SQLITE_ROW) ? column_hash(stmt, 0) : NULL;

    rc = plung_db_status(step);
    if (rc == PLUNG_OK && (stored == NULL || memcmp(stored, hash, HASH_LEN) != 0)) {
      rc = PLUNG_ERR_NOT_FOUND;
    }
  }
  (void)sqlite3_finalize(stmt);
  return rc;
}

static int read_entry(sqlite3_stmt *row, plung_audit_entry_fn body, void *user) {
  const uint8_t *hash = column_hash(row, 2);
  plung_audit_entry_t entry;

  memset(&entry, 0, sizeof(entry));
  entry.seq = (uint64_t)sqlite3_column_int64(row, 0);
  entry.type = sqlite3_column_int64(row, 3);
  entry.ts = sqlite3_column_int64(row, 4);
  if (hash != NULL) {
    memcpy(entry.hash, hash, HASH_LEN);
  }
  (void)plung_audit_decode(column_bytes(row, 5), &entry);
  return body(user, &entry);
}

int plung_audit_read(struct sqlite3 *db, uint64_t last, plung_audit_entry_fn body, void *user) {
  sqlite3_stmt *stmt = NULL;
  int step = SQLITE_ROW;
  int rc = prepare(db,
                   SELECT_ENTRIES
                   "WHERE seq >= coalesce((SELECT seq FROM plunged_audit ORDER BY seq DESC "
                   "LIMIT 1 OFFSET ?1), -9223372036854775808) ORDER BY seq",
                   &stmt);

  if (rc == PLUNG_OK) {
    const sqlite3_int64 skip =
        (last == 0U || last > (uint64_t)INT64_MAX) ? INT64_MAX : (sqlite3_int64)(last - 1U);
    rc = plung_db_status(sqlite3_bind_int64(stmt, 1, skip));
  }
  while (rc == PLUNG_OK && step == SQLITE_ROW) {
    step = sqlite3_step(stmt);
    rc = (step == SQLITE_ROW) ? read_entry(stmt, body, user) : plung_db_status(step);
  }
  (void)sqlite3_finalize(stmt);
  return rc;
}
