/*
 * The policy in the database, see include/plung/plung_policy.h.
 *
 *   row signature = HMAC(K, "plung.policy.row.v1" 00 | kind(1) | mode(1) | algo(1) |
 *                           key_id(8) | len(2) table | len(2) column)
 *   ring digest   = HMAC(K, "plung.policy.key.v1" 00 | exported keyring)
 *   seal          = HMAC(K, "plung.policy.set.v1" 00 | schema version(4) | policy version(8) |
 *                           ring digest(32) | row count(4) | row signatures in table order)
 *
 * K is the policy-auth key and integers are big-endian. The labels have the
 * same length and differ, so one of these values can never pass for another.
 */
#include <plung/plung_alloc.h>
#include <plung/plung_bytes.h>
#include <plung/plung_crypto.h>
#include <plung/plung_db.h>
#include <plung/plung_keyring.h>
#include <plung/plung_mem.h>
#include <plung/plung_policy.h>
#include <plung/plung_status.h>

#include "../crypto/bytes_util.h"

#include <sqlite3.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Kinds of rows. Later versions add more; this one stops at an unknown kind. */
#define ROW_KIND_COLUMN 1
#define RING_KIND_EXPORT 1

#define LABEL_LEN 20U
#define ROW_MAX (LABEL_LEN + 11U + 2U * (2U + PLUNG_NAME_MAX))
#define SEAL_HEAD_LEN (LABEL_LEN + 4U + 8U + PLUNG_HMAC_LEN + 4U)
#define RING_MAX PLUNG_KEYRING_EXPORT_LEN(PLUNG_KEYRING_MAX_DEKS)

/* With the terminating NUL each has LABEL_LEN bytes. */
static const char row_label[LABEL_LEN] = "plung.policy.row.v1";
static const char ring_label[LABEL_LEN] = "plung.policy.key.v1";
static const char seal_label[LABEL_LEN] = "plung.policy.set.v1";

/* ------------------------------------------------------------------ */
/* Signatures                                                          */
/* ------------------------------------------------------------------ */

static size_t put_name(uint8_t *out, const char *name) {
  /* At most PLUNG_NAME_MAX: checked by the callers. */
  const plung_bytes_t text = plung_bytes(name, strlen(name));

  plung_put_u16_be(out, (uint16_t)text.len);
  memcpy(out + 2U, text.ptr, text.len);
  return 2U + text.len;
}

static int sign_row(const plung_crypto_key_t *key, const plung_policy_entry_t *entry,
                    uint8_t out[PLUNG_HMAC_LEN]) {
  uint8_t message[ROW_MAX];
  size_t len = LABEL_LEN;

  memcpy(message, row_label, LABEL_LEN);
  message[len++] = ROW_KIND_COLUMN;
  message[len++] = entry->mode;
  message[len++] = entry->algo;
  plung_put_u64_be(message + len, entry->key_id);
  len += 8U;
  len += put_name(message + len, entry->table);
  len += put_name(message + len, entry->column);
  return plung_crypto_hmac_sha256(key->bytes, sizeof(key->bytes), plung_bytes(message, len), out);
}

/* Collects what the seal covers while rows are written or read. */
typedef struct seal_input {
  uint8_t *bytes; /* SEAL_HEAD_LEN, then the signatures */
  uint32_t rows;
} seal_input_t;

static int seal_begin(seal_input_t *input) {
  input->rows = 0U;
  input->bytes = (uint8_t *)plung_calloc(
      SEAL_HEAD_LEN + (size_t)PLUNG_POLICY_MAX_ENTRIES * PLUNG_HMAC_LEN, 1U);
  return (input->bytes != NULL) ? PLUNG_OK : PLUNG_ERR_NOMEM;
}

static uint8_t *seal_next_row(seal_input_t *input) {
  uint8_t *at = input->bytes + SEAL_HEAD_LEN + (size_t)input->rows * PLUNG_HMAC_LEN;
  input->rows++;
  return at;
}

static int seal_finish(seal_input_t *input, const plung_crypto_key_t *key, uint32_t schema_version,
                       const plung_policy_t *policy, plung_bytes_t ring,
                       uint8_t out[PLUNG_HMAC_LEN]) {
  uint8_t *labelled = (uint8_t *)plung_malloc(LABEL_LEN + RING_MAX);
  uint8_t *p = input->bytes;
  int rc;

  if (labelled == NULL || ring.len > RING_MAX) {
    plung_free(labelled);
    return PLUNG_ERR_NOMEM;
  }
  memcpy(p, seal_label, LABEL_LEN);
  p += LABEL_LEN;
  plung_put_u32_be(p, schema_version);
  plung_put_u64_be(p + 4U, policy->version);
  p += 12U;
  memcpy(labelled, ring_label, LABEL_LEN);
  memcpy(labelled + LABEL_LEN, ring.ptr, ring.len);
  rc = plung_crypto_hmac_sha256(key->bytes, sizeof(key->bytes),
                                plung_bytes(labelled, LABEL_LEN + ring.len), p);
  plung_free(labelled);
  if (rc != PLUNG_OK) {
    return rc;
  }
  plung_put_u32_be(p + PLUNG_HMAC_LEN, input->rows);
  return plung_crypto_hmac_sha256(
      key->bytes, sizeof(key->bytes),
      plung_bytes(input->bytes, SEAL_HEAD_LEN + (size_t)input->rows * PLUNG_HMAC_LEN), out);
}

static int same_mac(const uint8_t a[PLUNG_HMAC_LEN], const uint8_t b[PLUNG_HMAC_LEN]) {
  uint8_t difference = 0U;
  size_t i;

  for (i = 0U; i < PLUNG_HMAC_LEN; i++) {
    difference |= (uint8_t)(a[i] ^ b[i]);
  }
  return difference == 0U;
}

/* ------------------------------------------------------------------ */
/* Store                                                               */
/* ------------------------------------------------------------------ */

static int insert_row(sqlite3_stmt *stmt, const plung_policy_entry_t *entry,
                      const uint8_t signature[PLUNG_HMAC_LEN]) {
  int bad = 0;

  bad |= sqlite3_bind_int(stmt, 1, ROW_KIND_COLUMN);
  bad |= sqlite3_bind_text(stmt, 2, entry->table, -1, SQLITE_STATIC);
  bad |= sqlite3_bind_text(stmt, 3, entry->column, -1, SQLITE_STATIC);
  bad |= sqlite3_bind_int(stmt, 4, entry->mode);
  bad |= sqlite3_bind_int(stmt, 5, entry->algo);
  bad |= sqlite3_bind_int64(stmt, 6, (sqlite3_int64)entry->key_id);
  bad |= sqlite3_bind_blob(stmt, 7, signature, (int)PLUNG_HMAC_LEN, SQLITE_STATIC);
  if (bad != SQLITE_OK) {
    return PLUNG_ERR_DB;
  }
  (void)sqlite3_step(stmt);
  return plung_db_status(sqlite3_reset(stmt));
}

static int store_rows(sqlite3 *db, const plung_crypto_key_t *key, const plung_policy_t *policy,
                      seal_input_t *input) {
  sqlite3_stmt *stmt = NULL;
  uint32_t i;
  int rc = plung_db_run(db, "DELETE FROM plunged_policy");

  if (rc == PLUNG_OK) {
    rc = plung_db_status(sqlite3_prepare_v2(
        db,
        "INSERT INTO plunged_policy(kind, table_name, column_name, mode, algo, key_id, signature) "
        "VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        -1, &stmt, NULL));
  }
  for (i = 0U; rc == PLUNG_OK && i < policy->count; i++) {
    uint8_t *signature = seal_next_row(input);

    rc = sign_row(key, &policy->entries[i], signature);
    if (rc == PLUNG_OK) {
      rc = insert_row(stmt, &policy->entries[i], signature);
    }
  }
  (void)sqlite3_finalize(stmt);
  return rc;
}

static int store_ring(sqlite3 *db, plung_bytes_t ring) {
  sqlite3_stmt *stmt = NULL;
  int rc = plung_db_run(db, "DELETE FROM plunged_keyring");

  if (rc != PLUNG_OK) {
    return rc;
  }
  rc = sqlite3_prepare_v2(db, "INSERT INTO plunged_keyring(kind, data) VALUES(?1, ?2)", -1, &stmt,
                          NULL);
  if (rc == SQLITE_OK) {
    rc = sqlite3_bind_int(stmt, 1, RING_KIND_EXPORT);
  }
  if (rc == SQLITE_OK) {
    rc = sqlite3_bind_blob64(stmt, 2, ring.ptr, ring.len, SQLITE_STATIC);
  }
  if (rc == SQLITE_OK) {
    rc = sqlite3_step(stmt);
  }
  (void)sqlite3_finalize(stmt);
  return plung_db_status(rc);
}

int plung_policy_store(struct sqlite3 *db, const plung_crypto_key_t *auth_key,
                       const plung_policy_t *policy) {
  uint8_t seal[PLUNG_HMAC_LEN];
  uint64_t schema_version = 0U;
  seal_input_t input;
  plung_buf_t ring = plung_buf(plung_malloc(RING_MAX), RING_MAX);
  int rc = seal_begin(&input);

  if (ring.ptr == NULL) {
    rc = PLUNG_ERR_NOMEM;
  }
  if (rc == PLUNG_OK) {
    rc = plung_meta_get_int(db, PLUNG_META_SCHEMA_VERSION, &schema_version);
  }
  if (rc == PLUNG_OK) {
    rc = plung_keyring_export(&policy->keyring, &ring);
  }
  if (rc == PLUNG_OK) {
    rc = store_ring(db, plung_bytes(ring.ptr, ring.len));
  }
  if (rc == PLUNG_OK) {
    rc = store_rows(db, auth_key, policy, &input);
  }
  if (rc == PLUNG_OK) {
    rc = seal_finish(&input, auth_key, (uint32_t)schema_version, policy,
                     plung_bytes(ring.ptr, ring.len), seal);
  }
  if (rc == PLUNG_OK) {
    rc = plung_meta_set_int(db, PLUNG_META_POLICY_VERSION, policy->version);
  }
  if (rc == PLUNG_OK) {
    rc = plung_meta_set_blob(db, PLUNG_META_POLICY_SEAL, plung_bytes(seal, sizeof(seal)));
  }
  plung_free(input.bytes);
  plung_free(ring.ptr);
  return rc;
}

/* ------------------------------------------------------------------ */
/* Load                                                                */
/* ------------------------------------------------------------------ */

static int read_name(sqlite3_stmt *row, int column, char out[PLUNG_NAME_MAX + 1U]) {
  const unsigned char *text = sqlite3_column_text(row, column);
  int len = sqlite3_column_bytes(row, column);

  if (text == NULL || len <= 0 || (size_t)len > PLUNG_NAME_MAX ||
      memchr(text, 0, (size_t)len) != NULL) {
    return PLUNG_ERR_TAMPERED;
  }
  memcpy(out, text, (size_t)len);
  out[len] = '\0';
  return PLUNG_OK;
}

/* An integer column with a value from 0 to 255. */
static int read_byte(sqlite3_stmt *row, int column, uint8_t *out) {
  sqlite3_int64 value = sqlite3_column_int64(row, column);

  if (value < 0 || value > UINT8_MAX) {
    return PLUNG_ERR_UNSUPPORTED;
  }
  *out = (uint8_t)value;
  return PLUNG_OK;
}

static int read_entry(sqlite3_stmt *row, plung_policy_entry_t *entry) {
  int rc;

  memset(entry, 0, sizeof(*entry));
  if (sqlite3_column_int64(row, 0) != ROW_KIND_COLUMN) {
    return PLUNG_ERR_UNSUPPORTED; /* never skipped: it may forbid something */
  }
  rc = read_name(row, 1, entry->table);
  if (rc == PLUNG_OK) {
    rc = read_name(row, 2, entry->column);
  }
  if (rc == PLUNG_OK) {
    rc = read_byte(row, 3, &entry->mode);
  }
  if (rc == PLUNG_OK) {
    rc = read_byte(row, 4, &entry->algo);
  }
  if (rc != PLUNG_OK) {
    return rc;
  }
  if (entry->mode > (uint8_t)PLUNG_MODE_DETERMINISTIC || entry->algo > PLUNG_ALGO_AES_256_SIV) {
    return PLUNG_ERR_UNSUPPORTED;
  }
  if (sqlite3_column_int64(row, 5) < 0) {
    return PLUNG_ERR_TAMPERED;
  }
  entry->key_id = (uint64_t)sqlite3_column_int64(row, 5);
  return PLUNG_OK;
}

static int load_row(sqlite3_stmt *row, const plung_crypto_key_t *key, plung_policy_t *policy,
                    seal_input_t *input) {
  plung_policy_entry_t entry;
  uint8_t *signature;
  const void *stored;
  int rc = read_entry(row, &entry);

  if (rc != PLUNG_OK) {
    return rc;
  }
  if (input->rows >= PLUNG_POLICY_MAX_ENTRIES) {
    return PLUNG_ERR_TAMPERED;
  }
  signature = seal_next_row(input);
  rc = sign_row(key, &entry, signature);
  if (rc != PLUNG_OK) {
    return rc;
  }
  stored = sqlite3_column_blob(row, 6);
  if (stored == NULL || sqlite3_column_bytes(row, 6) != (int)PLUNG_HMAC_LEN ||
      !same_mac((const uint8_t *)stored, signature)) {
    return PLUNG_ERR_TAMPERED;
  }
  /* The row is ours. What does not fit now cannot be used either. */
  return (plung_policy_set(policy, &entry) == PLUNG_OK) ? PLUNG_OK : PLUNG_ERR_TAMPERED;
}

static int load_rows(sqlite3 *db, const plung_crypto_key_t *key, plung_policy_t *policy,
                     seal_input_t *input) {
  sqlite3_stmt *stmt = NULL;
  int rc = PLUNG_OK;
  int step = sqlite3_prepare_v2(
      db,
      "SELECT kind, table_name, column_name, mode, algo, key_id, signature FROM plunged_policy "
      "ORDER BY kind, table_name, column_name",
      -1, &stmt, NULL);

  while (rc == PLUNG_OK && (step == SQLITE_OK || step == SQLITE_ROW)) {
    step = sqlite3_step(stmt);
    if (step == SQLITE_ROW) {
      rc = load_row(stmt, key, policy, input);
    }
  }
  (void)sqlite3_finalize(stmt);
  return (rc != PLUNG_OK) ? rc : plung_db_status(step);
}

/* The one keyring row. `ring` gets a copy of it. */
static int load_ring(sqlite3 *db, const uint8_t master_key[PLUNG_KEY_LEN], plung_policy_t *policy,
                     plung_buf_t *ring) {
  sqlite3_stmt *stmt = NULL;
  int rows = 0;
  int unknown = 0;
  int step = sqlite3_prepare_v2(db, "SELECT kind, data FROM plunged_keyring ORDER BY kind", -1,
                                &stmt, NULL);

  while (step == SQLITE_OK || step == SQLITE_ROW) {
    step = sqlite3_step(stmt);
    if (step != SQLITE_ROW) {
      break;
    }
    rows++;
    if (sqlite3_column_int64(stmt, 0) != RING_KIND_EXPORT) {
      unknown = 1;
    } else {
      const void *data = sqlite3_column_blob(stmt, 1);
      size_t len = (size_t)sqlite3_column_bytes(stmt, 1);

      if (data != NULL && len <= ring->cap) {
        memcpy(ring->ptr, data, len);
        ring->len = len;
      }
    }
  }
  (void)sqlite3_finalize(stmt);
  if (step != SQLITE_DONE) {
    return plung_db_status(step);
  }
  if (unknown) {
    return PLUNG_ERR_UNSUPPORTED;
  }
  if (rows != 1 || ring->len == 0U) {
    return PLUNG_ERR_TAMPERED;
  }
  switch (plung_keyring_import(&policy->keyring, master_key, plung_bytes(ring->ptr, ring->len))) {
  case PLUNG_OK:
    return PLUNG_OK;
  case PLUNG_ERR_UNSUPPORTED:
    return PLUNG_ERR_UNSUPPORTED;
  case PLUNG_ERR_NO_BACKEND:
    return PLUNG_ERR_NO_BACKEND;
  default:
    return PLUNG_ERR_TAMPERED;
  }
}

static int load_verified(sqlite3 *db, const plung_crypto_key_t *key,
                         const uint8_t master_key[PLUNG_KEY_LEN], plung_policy_t *policy) {
  uint8_t stored[PLUNG_HMAC_LEN];
  uint8_t seal[PLUNG_HMAC_LEN];
  plung_buf_t stored_buf = plung_buf(stored, sizeof(stored));
  plung_buf_t ring = plung_buf(plung_malloc(RING_MAX), RING_MAX);
  uint64_t schema_version = 0U;
  seal_input_t input;
  int rc = seal_begin(&input);

  if (ring.ptr == NULL) {
    rc = PLUNG_ERR_NOMEM;
  }
  if (rc == PLUNG_OK) {
    rc = plung_meta_check_names(db);
  }
  if (rc == PLUNG_OK) {
    rc = plung_meta_get_int(db, PLUNG_META_SCHEMA_VERSION, &schema_version);
  }
  if (rc == PLUNG_OK) {
    rc = plung_meta_get_int(db, PLUNG_META_POLICY_VERSION, &policy->version);
  }
  if (rc == PLUNG_OK) {
    rc = plung_meta_get_blob(db, PLUNG_META_POLICY_SEAL, &stored_buf);
  }
  if (rc == PLUNG_OK) {
    rc = load_ring(db, master_key, policy, &ring);
  }
  if (rc == PLUNG_OK) {
    rc = load_rows(db, key, policy, &input);
  }
  if (rc == PLUNG_OK) {
    rc = seal_finish(&input, key, (uint32_t)schema_version, policy, plung_bytes(ring.ptr, ring.len),
                     seal);
  }
  if (rc == PLUNG_OK && !same_mac(stored, seal)) {
    rc = PLUNG_ERR_TAMPERED;
  }
  plung_free(input.bytes);
  plung_free(ring.ptr);
  return rc;
}

int plung_policy_load(struct sqlite3 *db, const uint8_t master_key[PLUNG_KEY_LEN],
                      plung_policy_t **out) {
  plung_crypto_key_t key;
  plung_policy_t *policy = NULL;
  int rc;

  *out = NULL;
  rc = plung_policy_auth_key(master_key, &key);
  if (rc == PLUNG_OK) {
    rc = plung_policy_create(master_key, &policy);
  }
  if (rc == PLUNG_OK) {
    rc = load_verified(db, &key, master_key, policy);
  }
  plung_memzero(&key, sizeof(key));
  if (rc != PLUNG_OK) {
    plung_policy_destroy(policy);
    return rc;
  }
  *out = policy;
  return PLUNG_OK;
}
