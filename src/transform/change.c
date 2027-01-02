/* Policy changes, see include/plung/plung_change.h. */
#include <plung/plung_alloc.h>
#include <plung/plung_bytes.h>
#include <plung/plung_change.h>
#include <plung/plung_crypto.h>
#include <plung/plung_db.h>
#include <plung/plung_keyring.h>
#include <plung/plung_mem.h>
#include <plung/plung_policy.h>
#include <plung/plung_serialize.h>
#include <plung/plung_statement.h>
#include <plung/plung_status.h>
#include <plung/plung_store.h>

#include "statement_impl.h"

#include <sqlite3.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* What the SQL function plunged_recode() does to one column. */
typedef struct recode {
  const plung_policy_t *policy;       /* the new one; it has all old keys, too */
  const plung_policy_entry_t *before; /* NULL = there was no rule */
  const plung_policy_entry_t *after;
  plung_aad_t aad;
  plung_policy_rewritten_t sealed;
  int rc; /* first failure */
} recode_t;

/* ------------------------------------------------------------------ */
/* Values                                                              */
/* ------------------------------------------------------------------ */

static int take_stored(sqlite3_value *stored, plung_value_t *value) {
  memset(value, 0, sizeof(*value));
  switch (sqlite3_value_type(stored)) {
  case SQLITE_INTEGER:
    value->tag = PLUNG_TAG_INT64;
    value->as.i64 = sqlite3_value_int64(stored);
    return PLUNG_OK;
  case SQLITE_FLOAT:
    value->tag = PLUNG_TAG_FLOAT64;
    value->as.f64 = sqlite3_value_double(stored);
    return PLUNG_OK;
  case SQLITE_TEXT:
    value->tag = PLUNG_TAG_STRING;
    value->as.blob.ptr = sqlite3_value_text(stored);
    break;
  case SQLITE_BLOB:
    value->tag = PLUNG_TAG_BYTES;
    value->as.blob.ptr = (const uint8_t *)sqlite3_value_blob(stored);
    break;
  default:
    value->tag = PLUNG_TAG_NULL;
    return PLUNG_OK;
  }
  value->as.blob.len = (uint32_t)sqlite3_value_bytes(stored);
  return (value->as.blob.ptr == NULL && value->as.blob.len > 0U) ? PLUNG_ERR_NOMEM : PLUNG_OK;
}

static int return_sealed(sqlite3_context *context, recode_t *recode, const plung_value_t *value) {
  plung_buf_t blob;
  size_t size = 0U;
  int rc = plung_serialized_size(value, &size);

  if (rc != PLUNG_OK) {
    return PLUNG_ERR_FORMAT; /* only text that is not UTF-8 can get here */
  }
  blob = plung_buf(plung_malloc(PLUNG_SEALED_LEN(size)), PLUNG_SEALED_LEN(size));
  if (blob.ptr == NULL) {
    return PLUNG_ERR_NOMEM;
  }
  rc = plung_keyring_seal_with(recode->policy->keyring, recode->after->key_id, &recode->aad, value,
                               &blob);
  if (rc != PLUNG_OK) {
    plung_free(blob.ptr);
    return rc;
  }
  recode->sealed.values++;
  recode->sealed.bytes += blob.len;
  sqlite3_result_blob64(context, blob.ptr, blob.len, plung_free);
  return PLUNG_OK;
}

static int return_plain(sqlite3_context *context, const plung_value_t *value) {
  char text[STORED_TEXT_MAX];
  plung_value_t stored;
  void *copy;

  if (plung_stored_form(value, text, &stored) != PLUNG_OK) {
    return PLUNG_ERR_RANGE;
  }
  switch (stored.tag) {
  case PLUNG_TAG_INT64:
    sqlite3_result_int64(context, stored.as.i64);
    break;
  case PLUNG_TAG_FLOAT64:
    sqlite3_result_double(context, stored.as.f64);
    break;
  case PLUNG_TAG_STRING:
  case PLUNG_TAG_BYTES:
    copy = plung_copy(stored.as.blob.ptr, stored.as.blob.len);
    if (copy == NULL) {
      return PLUNG_ERR_NOMEM;
    }
    if (stored.tag == PLUNG_TAG_STRING) {
      sqlite3_result_text64(context, (const char *)copy, stored.as.blob.len, plung_free,
                            SQLITE_UTF8);
    } else {
      sqlite3_result_blob64(context, copy, stored.as.blob.len, plung_free);
    }
    break;
  default:
    sqlite3_result_null(context);
    break;
  }
  return PLUNG_OK;
}

static int recode_opened(sqlite3_context *context, recode_t *recode, const plung_value_t *value) {
  return plung_policy_encrypts(recode->after) ? return_sealed(context, recode, value)
                                              : return_plain(context, value);
}

static int recode_value(sqlite3_context *context, recode_t *recode, sqlite3_value *stored) {
  plung_value_t value;
  plung_buf_t plain;
  plung_bytes_t blob;
  int rc;

  if (recode->before == NULL || !plung_policy_encrypts(recode->before)) {
    rc = take_stored(stored, &value);
    return (rc == PLUNG_OK) ? recode_opened(context, recode, &value) : rc;
  }
  if (sqlite3_value_type(stored) != SQLITE_BLOB || sqlite3_value_bytes(stored) == 0) {
    return PLUNG_ERR_AUTH; /* not something plung stored */
  }
  blob.ptr = (const uint8_t *)sqlite3_value_blob(stored);
  blob.len = (size_t)sqlite3_value_bytes(stored);
  plain = plung_buf(plung_malloc(blob.len), blob.len);
  if (plain.ptr == NULL) {
    return PLUNG_ERR_NOMEM;
  }
  rc = plung_keyring_open(recode->policy->keyring, &recode->aad, blob, &plain, &value, NULL);
  rc = (rc == PLUNG_OK) ? recode_opened(context, recode, &value) : PLUNG_ERR_AUTH;
  plung_memzero(plain.ptr, plain.cap);
  plung_free(plain.ptr);
  return rc;
}

/* plunged_recode(value). NULL is filtered out by the statement. */
static void recode_function(sqlite3_context *context, int argc, sqlite3_value **argv) {
  recode_t *recode = (recode_t *)sqlite3_user_data(context);
  int rc = (argc == 1) ? recode_value(context, recode, argv[0]) : PLUNG_ERR_ARG;

  if (rc != PLUNG_OK) {
    recode->rc = (recode->rc == PLUNG_OK) ? rc : recode->rc;
    sqlite3_result_error_code(context, SQLITE_ABORT);
  }
}

/* ------------------------------------------------------------------ */
/* Columns                                                             */
/* ------------------------------------------------------------------ */

static int needs_rewrite(const plung_policy_entry_t *before, const plung_policy_entry_t *after) {
  int was = before != NULL && plung_policy_encrypts(before);

  if (!was || !plung_policy_encrypts(after)) {
    return was != plung_policy_encrypts(after);
  }
  return before->mode != after->mode ||
         (after->mode == (uint8_t)PLUNG_MODE_DETERMINISTIC && before->key_id != after->key_id);
}

static int run_update(sqlite3 *db, const plung_policy_entry_t *entry) {
  char *sql = sqlite3_mprintf("UPDATE main.\"%w\" SET \"%w\" = plunged_recode(\"%w\") "
                              "WHERE \"%w\" IS NOT NULL",
                              entry->table, entry->column, entry->column, entry->column);
  int rc = (sql != NULL) ? plung_db_run(db, sql) : PLUNG_ERR_NOMEM;

  sqlite3_free(sql);
  return rc;
}

/* Rewrite one column. Triggers stay off meanwhile: the values do not change
 * for the application. */
static int rewrite(sqlite3 *db, recode_t *recode) {
  int triggers = -1;
  int rc = plung_crypto_aad(recode->after->table, recode->after->column, &recode->aad);

  if (rc == PLUNG_OK) {
    rc = plung_db_status(sqlite3_create_function_v2(db, "plunged_recode", 1,
                                                    SQLITE_UTF8 | SQLITE_DIRECTONLY, recode,
                                                    recode_function, NULL, NULL, NULL));
  }
  if (rc != PLUNG_OK) {
    return rc;
  }
  rc = plung_db_status(sqlite3_db_config(db, SQLITE_DBCONFIG_ENABLE_TRIGGER, 0, &triggers));
  if (rc == PLUNG_OK && triggers == 0) {
    rc = run_update(db, recode->after);
  }
  if (sqlite3_db_config(db, SQLITE_DBCONFIG_ENABLE_TRIGGER, 1, &triggers) != SQLITE_OK &&
      rc == PLUNG_OK) {
    rc = PLUNG_ERR_DB;
  }
  (void)sqlite3_create_function_v2(db, "plunged_recode", 1, SQLITE_UTF8, NULL, NULL, NULL, NULL,
                                   NULL);
  return (recode->rc != PLUNG_OK) ? recode->rc : rc;
}

/* ------------------------------------------------------------------ */
/* Policy                                                              */
/* ------------------------------------------------------------------ */

static uint64_t highest_key_id(const plung_keyring_t *ring) {
  uint64_t highest = 0U;
  uint32_t i;

  for (i = 0U; i < ring->dek_count; i++) {
    highest = (ring->deks[i].key_id > highest) ? ring->deks[i].key_id : highest;
  }
  return highest;
}

static int add_entry(sqlite3 *db, plung_policy_t *next, const plung_policy_entry_t *wanted) {
  plung_policy_entry_t entry = *wanted;
  int rc = plung_store_check_column(db, &entry);

  if (rc == PLUNG_OK) {
    rc = plung_store_check_references(db, &entry);
  }
  if (rc != PLUNG_OK) {
    return rc;
  }
  if (plung_policy_encrypts(&entry) && entry.algo == 0U) {
    entry.algo = (entry.mode == (uint8_t)PLUNG_MODE_DETERMINISTIC)
                     ? (uint8_t)PLUNG_ALGO_AES_256_SIV
                     : (uint8_t)PLUNG_ALGO_AES_256_GCM;
  }
  if (plung_policy_encrypts(&entry) && entry.key_id == 0U) {
    plung_dek_spec_t spec;

    spec.key_id = highest_key_id(next->keyring) + 1U;
    spec.version = 1U;
    spec.algo = entry.algo;
    if (spec.key_id > (uint64_t)INT64_MAX) {
      return PLUNG_ERR_RANGE;
    }
    rc = plung_keyring_add_dek(next->keyring, &spec);
    entry.key_id = spec.key_id;
  }
  return (rc == PLUNG_OK) ? plung_policy_set(next, &entry) : rc;
}

static int rewrite_changed(plung_dbconn_t *writer, const plung_policy_t *current,
                           const plung_policy_t *next, const plung_policy_change_t *change) {
  plung_policy_rewritten_t sealed = {0U, 0U};
  size_t i;
  int rc = plung_dbconn_check_writes(writer, next);

  for (i = 0U; rc == PLUNG_OK && i < change->count; i++) {
    const char *table = change->entries[i].table;
    const char *column = change->entries[i].column;
    recode_t recode;

    memset(&recode, 0, sizeof(recode));
    recode.policy = next;
    recode.before = plung_policy_find(current, table, column);
    recode.after = plung_policy_find(next, table, column);
    if (recode.after == NULL) {
      return PLUNG_ERR_ARG;
    }
    if (needs_rewrite(recode.before, recode.after)) {
      rc = rewrite(plung_dbconn_db(writer), &recode);
      sealed.values += recode.sealed.values;
      sealed.bytes += recode.sealed.bytes;
    }
  }
  if (rc == PLUNG_OK && plung_dbconn_write_refused(writer)) {
    rc = PLUNG_ERR_STATE;
  }
  (void)plung_dbconn_check_writes(writer, NULL);
  if (rc == PLUNG_OK && change->rewritten != NULL) {
    *change->rewritten = sealed;
  }
  return rc;
}

/* Two rules for one column in the same change contradict each other. */
static int has_duplicates(const plung_policy_change_t *change) {
  size_t i;
  size_t k;

  for (i = 0U; i < change->count; i++) {
    for (k = 0U; k < i; k++) {
      if (strcmp(change->entries[i].table, change->entries[k].table) == 0 &&
          strcmp(change->entries[i].column, change->entries[k].column) == 0) {
        return 1;
      }
    }
  }
  return 0;
}

int plung_policy_change_apply(plung_dbconn_t *writer, const plung_crypto_key_t *auth_key,
                              const plung_policy_t *current, const plung_policy_change_t *change,
                              plung_policy_t **next) {
  sqlite3 *db = plung_dbconn_db(writer);
  plung_policy_t *made = NULL;
  size_t i;
  int rc;

  *next = NULL;
  if (change->count == 0U || change->count > PLUNG_POLICY_MAX_ENTRIES || has_duplicates(change)) {
    return PLUNG_ERR_ARG;
  }
  rc = plung_policy_copy(current, &made);
  for (i = 0U; rc == PLUNG_OK && i < change->count; i++) {
    rc = add_entry(db, made, &change->entries[i]);
  }
  if (rc == PLUNG_OK) {
    rc = plung_policy_store(db, auth_key, made);
  }
  if (rc == PLUNG_OK) {
    rc = rewrite_changed(writer, current, made, change);
  }
  if (rc != PLUNG_OK) {
    plung_policy_destroy(made);
    return rc;
  }
  *next = made;
  return PLUNG_OK;
}
