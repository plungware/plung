/*
 * Parameters and results: from the wire encoding to what SQLite stores and
 * back, with encryption for the columns the policy says.
 *
 * SQLite knows fewer types than the wire format. In a column without
 * encryption, bool becomes an integer, and datetime, date and decimal become
 * text: "YYYY-MM-DD HH:MM:SS.ffffff" in UTC, "YYYY-MM-DD" and an exact decimal
 * number. SQLite's date functions read the first two, and equal values look
 * equal. An encrypted column keeps the exact type.
 */
#include <plung/plung_alloc.h>
#include <plung/plung_bytes.h>
#include <plung/plung_crypto.h>
#include <plung/plung_err.h>
#include <plung/plung_event.h>
#include <plung/plung_keyring.h>
#include <plung/plung_mem.h>
#include <plung/plung_policy.h>
#include <plung/plung_serialize.h>
#include <plung/plung_statement.h>
#include <plung/plung_status.h>
#include <plung/plung_wire.h>

#include "statement_impl.h"

#include <sqlite3.h>

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define MICROS_PER_SECOND INT64_C(1000000)
#define MICROS_PER_DAY (INT64_C(86400) * MICROS_PER_SECOND)
/* 0001-01-01 and 9999-12-31 as days since the epoch: the years that have four
 * digits. */
#define FIRST_DAY INT64_C(-719162)
#define LAST_DAY INT64_C(2932896)

/* ------------------------------------------------------------------ */
/* Text forms                                                          */
/* ------------------------------------------------------------------ */

typedef struct civil {
  int year;
  int month;
  int day;
} civil_t;

/* Proleptic Gregorian date of a day number between FIRST_DAY and LAST_DAY.
 * Counts from 0000-03-01, so that the leap day comes last in a year. */
static civil_t civil_from_days(int64_t days) {
  int64_t shifted = days + 719468;
  int64_t era = shifted / 146097; /* shifted is positive in the given range */
  int64_t day_of_era = shifted - era * 146097;
  int64_t year_of_era =
      (day_of_era - day_of_era / 1460 + day_of_era / 36524 - day_of_era / 146096) / 365;
  int64_t day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
  int64_t shifted_month = (5 * day_of_year + 2) / 153;
  civil_t date;

  date.day = (int)(day_of_year - (153 * shifted_month + 2) / 5 + 1);
  date.month = (int)((shifted_month < 10) ? shifted_month + 3 : shifted_month - 9);
  date.year = (int)(year_of_era + era * 400) + ((date.month <= 2) ? 1 : 0);
  return date;
}

static int date_text(int64_t days, char out[STORED_TEXT_MAX]) {
  civil_t date;

  if (days < FIRST_DAY || days > LAST_DAY) {
    return -1;
  }
  date = civil_from_days(days);
  return snprintf(out, STORED_TEXT_MAX, "%04d-%02d-%02d", date.year, date.month, date.day);
}

static int datetime_text(int64_t micros, char out[STORED_TEXT_MAX]) {
  int64_t days = micros / MICROS_PER_DAY;
  int64_t rest = micros % MICROS_PER_DAY;
  int len;
  int more;

  if (rest < 0) {
    rest += MICROS_PER_DAY;
    days--;
  }
  len = date_text(days, out);
  if (len < 0) {
    return -1;
  }
  more = snprintf(out + len, STORED_TEXT_MAX - (size_t)len, " %02d:%02d:%02d.%06d",
                  (int)(rest / (3600 * MICROS_PER_SECOND)),
                  (int)(rest / (60 * MICROS_PER_SECOND) % 60), (int)(rest / MICROS_PER_SECOND % 60),
                  (int)(rest % MICROS_PER_SECOND));
  return (more < 0) ? -1 : len + more;
}

static int decimal_text(const plung_decimal_t *decimal, char out[STORED_TEXT_MAX]) {
  uint64_t magnitude =
      (decimal->unscaled < 0) ? 0U - (uint64_t)decimal->unscaled : (uint64_t)decimal->unscaled;
  const char *sign = (decimal->unscaled < 0) ? "-" : "";
  uint64_t unit = 1U;
  uint8_t i;

  for (i = 0U; i < decimal->scale; i++) {
    unit *= 10U; /* at most 10^18 */
  }
  if (decimal->scale == 0U) {
    return snprintf(out, STORED_TEXT_MAX, "%s%llu", sign, (unsigned long long)magnitude);
  }
  return snprintf(out, STORED_TEXT_MAX, "%s%llu.%0*llu", sign,
                  (unsigned long long)(magnitude / unit), (int)decimal->scale,
                  (unsigned long long)(magnitude % unit));
}

/* ------------------------------------------------------------------ */
/* Parameters                                                          */
/* ------------------------------------------------------------------ */

int plung_stored_form(const plung_value_t *value, char text[STORED_TEXT_MAX], plung_value_t *out) {
  int len;

  *out = *value;
  switch (value->tag) {
  case PLUNG_TAG_BOOL:
    out->tag = PLUNG_TAG_INT64;
    out->as.i64 = value->as.boolean;
    return PLUNG_OK;
  case PLUNG_TAG_DATETIME:
    len = datetime_text(value->as.i64, text);
    break;
  case PLUNG_TAG_DECIMAL:
    len = decimal_text(&value->as.decimal, text);
    break;
  case PLUNG_TAG_DATE:
    len = date_text(value->as.date_days, text);
    break;
  case PLUNG_TAG_STRING:
  case PLUNG_TAG_BYTES:
    if (out->as.blob.ptr == NULL) {
      out->as.blob.ptr = (const uint8_t *)""; /* SQLite takes a NULL pointer for NULL */
    }
    return PLUNG_OK;
  default:
    return PLUNG_OK; /* SQLite has this type itself */
  }
  if (len < 0) {
    return PLUNG_ERR_RANGE;
  }
  out->tag = PLUNG_TAG_STRING;
  out->as.blob.ptr = (const uint8_t *)text;
  out->as.blob.len = (uint32_t)len;
  return PLUNG_OK;
}

void *plung_copy(const void *bytes, size_t len) {
  void *copy = plung_malloc(len + 1U); /* never of size 0 */

  if (copy != NULL && len > 0U) {
    memcpy(copy, bytes, len);
  }
  return copy;
}

static int bind_plain(sqlite3_stmt *stmt, int index, const plung_value_t *value) {
  char text[STORED_TEXT_MAX];
  plung_value_t stored;
  void *copy;

  if (plung_stored_form(value, text, &stored) != PLUNG_OK) {
    return SQLITE_RANGE;
  }
  switch (stored.tag) {
  case PLUNG_TAG_NULL:
    return sqlite3_bind_null(stmt, index);
  case PLUNG_TAG_INT64:
    return sqlite3_bind_int64(stmt, index, stored.as.i64);
  case PLUNG_TAG_FLOAT64:
    return sqlite3_bind_double(stmt, index, stored.as.f64);
  case PLUNG_TAG_STRING:
    if (value->tag == PLUNG_TAG_STRING) {
      return sqlite3_bind_text64(stmt, index, (const char *)stored.as.blob.ptr, stored.as.blob.len,
                                 SQLITE_STATIC, SQLITE_UTF8);
    }
    copy = plung_copy(stored.as.blob.ptr, stored.as.blob.len); /* it is in `text` */
    if (copy == NULL) {
      return SQLITE_NOMEM;
    }
    return sqlite3_bind_text64(stmt, index, (const char *)copy, stored.as.blob.len, plung_free,
                               SQLITE_UTF8);
  default:
    return sqlite3_bind_blob64(stmt, index, stored.as.blob.ptr, stored.as.blob.len, SQLITE_STATIC);
  }
}

/* Encrypt a value for the column of `entry`. `encoded_len` is the length of
 * its encoding. */
static int bind_sealed(sqlite3_stmt *stmt, int index, const plung_policy_t *policy,
                       const plung_policy_entry_t *entry, const plung_value_t *value,
                       size_t encoded_len, plung_fault_t *fault) {
  plung_aad_t aad;
  plung_buf_t blob;
  int rc;

  if (value->tag == PLUNG_TAG_NULL) {
    return sqlite3_bind_null(stmt, index);
  }
  blob = plung_buf(plung_malloc(PLUNG_SEALED_LEN(encoded_len)), PLUNG_SEALED_LEN(encoded_len));
  if (blob.ptr == NULL) {
    return SQLITE_NOMEM;
  }
  rc = plung_crypto_aad(entry->table, entry->column, &aad);
  if (rc == PLUNG_OK) {
    rc = plung_keyring_seal_with(&policy->keyring, entry->key_id, &aad, value, &blob);
  }
  if (rc != PLUNG_OK) {
    plung_free(blob.ptr);
    (void)plung_fault_set(fault, PLUNG_ERR_INTERNAL, "encryption failed (%d)");
    fault->detail = rc;
    plung_fault_event(fault, PLUNG_EVENT_ENCRYPT_FAIL, entry);
    return SQLITE_ABORT;
  }
  return sqlite3_bind_blob64(stmt, index, blob.ptr, blob.len, plung_free);
}

int plung_stmt_bind(plung_stmt_t *stmt, const plung_policy_t *policy, plung_bytes_t params,
                    plung_fault_t *fault) {
  uint32_t i;

  for (i = 0U; i < stmt->param_count && params.len > 0U; i++) {
    plung_value_t value;
    size_t used = 0U;
    int rc;

    if (plung_deserialize_value(params, &value, &used) != PLUNG_OK) {
      (void)plung_fault_set(fault, PLUNG_ERR_INTERNAL, "malformed parameter");
      fault->fatal = 1;
      return PLUNG_ERR_FORMAT;
    }
    (void)plung_fault_set(fault, PLUNG_ERR_INTERNAL, NULL);
    rc = (stmt->roles[i] == NO_ENTRY)
             ? bind_plain(stmt->native, (int)i + 1, &value)
             : bind_sealed(stmt->native, (int)i + 1, policy, &policy->entries[stmt->roles[i]],
                           &value, used, fault);
    if (rc == SQLITE_RANGE) {
      return plung_fault_set(fault, PLUNG_ERR_INTERNAL, "date outside the years 1 to 9999");
    }
    if (rc != SQLITE_OK) {
      return (fault->text != NULL) ? PLUNG_ERR_UNSUPPORTED : plung_fault_sqlite(fault, rc);
    }
    params.ptr += used;
    params.len -= used;
  }
  if (i != stmt->param_count || params.len != 0U) {
    return plung_fault_set(fault, PLUNG_ERR_INTERNAL, "wrong number of parameters");
  }
  return PLUNG_OK;
}

/* ------------------------------------------------------------------ */
/* Results                                                             */
/* ------------------------------------------------------------------ */

static int append_value(const plung_value_t *value, plung_buf_t *out) {
  plung_buf_t rest = plung_buf(out->ptr + out->len, out->cap - out->len);
  int rc = plung_serialize_value(value, &rest);

  out->len += rest.len;
  return rc;
}

/* Statement id, number of parameters, number of columns. */
#define DESCRIBE_HEAD 8U
/* Tag and length before a name. */
#define NAME_HEAD 5U

static int append_names(const plung_stmt_t *stmt, plung_buf_t *out) {
  uint32_t i;
  int rc = PLUNG_OK;

  for (i = 0U; rc == PLUNG_OK && i < stmt->column_count; i++) {
    const char *name = sqlite3_column_name(stmt->native, (int)i);
    plung_value_t value;

    if (name == NULL) {
      return PLUNG_ERR_NOMEM;
    }
    memset(&value, 0, sizeof(value));
    value.tag = PLUNG_TAG_STRING;
    value.as.blob.ptr = (const uint8_t *)name;
    value.as.blob.len = (uint32_t)strlen(name);
    rc = append_value(&value, out);
  }
  return rc;
}

int plung_stmt_describe(const plung_stmt_t *stmt, plung_buf_t *out, plung_fault_t *fault) {
  size_t len = DESCRIBE_HEAD;
  uint32_t i;
  int rc;

  for (i = 0U; i < stmt->column_count; i++) {
    const char *name = sqlite3_column_name(stmt->native, (int)i);
    len += NAME_HEAD + ((name != NULL) ? strlen(name) : 0U);
  }
  if (len > PLUNG_MAX_PAYLOAD) {
    return plung_fault_set(fault, PLUNG_ERR_INTERNAL, "the column names are too long");
  }
  *out = plung_buf(plung_calloc(1U, len), len);
  if (out->ptr == NULL) {
    return plung_fault_sqlite(fault, SQLITE_NOMEM);
  }
  plung_wire_put_u16(out->ptr + 4, (uint16_t)stmt->param_count);
  plung_wire_put_u16(out->ptr + 6, (uint16_t)stmt->column_count);
  out->len = DESCRIBE_HEAD;
  rc = append_names(stmt, out);
  if (rc != PLUNG_OK) {
    plung_memzero(out->ptr, out->len);
    plung_free(out->ptr);
    *out = plung_buf(NULL, 0U);
    return (rc == PLUNG_ERR_ARG)
               ? plung_fault_set(fault, PLUNG_ERR_INTERNAL, "a column name is not UTF-8")
               : plung_fault_sqlite(fault, SQLITE_NOMEM);
  }
  return PLUNG_OK;
}

static int append_plain(sqlite3_stmt *stmt, int column, plung_buf_t *out, plung_fault_t *fault) {
  plung_value_t value;
  const void *bytes;
  int rc;

  memset(&value, 0, sizeof(value));
  switch (sqlite3_column_type(stmt, column)) {
  case SQLITE_INTEGER:
    value.tag = PLUNG_TAG_INT64;
    value.as.i64 = sqlite3_column_int64(stmt, column);
    break;
  case SQLITE_FLOAT:
    value.tag = PLUNG_TAG_FLOAT64;
    value.as.f64 = sqlite3_column_double(stmt, column);
    break;
  case SQLITE_TEXT:
  case SQLITE_BLOB:
    value.tag =
        (sqlite3_column_type(stmt, column) == SQLITE_TEXT) ? PLUNG_TAG_STRING : PLUNG_TAG_BYTES;
    bytes = (value.tag == PLUNG_TAG_STRING) ? (const void *)sqlite3_column_text(stmt, column)
                                            : sqlite3_column_blob(stmt, column);
    value.as.blob.ptr = (const uint8_t *)bytes;
    value.as.blob.len = (uint32_t)sqlite3_column_bytes(stmt, column);
    if (bytes == NULL && value.as.blob.len > 0U) {
      return plung_fault_sqlite(fault, SQLITE_NOMEM);
    }
    break;
  default:
    value.tag = PLUNG_TAG_NULL;
    break;
  }
  rc = append_value(&value, out);
  if (rc == PLUNG_ERR_ARG) {
    return plung_fault_set(fault, PLUNG_ERR_INTERNAL, "stored text is not UTF-8");
  }
  return rc;
}

/* The key and algorithm in the event are those of the stored value, if it has
 * a readable header. */
static int refuse_stored(plung_fault_t *fault, const plung_policy_entry_t *entry,
                         plung_bytes_t blob, const char *text) {
  int rc = plung_fault_set(fault, PLUNG_ERR_DECRYPT_FAILED, text);
  plung_ct_header_t header;

  plung_fault_event(fault, PLUNG_EVENT_DECRYPT_FAIL, entry);
  memset(&header, 0, sizeof(header));
  if (plung_ct_header_parse(blob, &header) != PLUNG_OK) {
    memset(&header, 0, sizeof(header));
  }
  fault->event.algo = header.algo;
  fault->event.key_id = header.key_id;
  fault->event.ct_len = blob.len;
  return rc;
}

/* Decrypt straight into the frame: the plaintext is the wire encoding. */
static int append_opened(sqlite3_stmt *stmt, int column, const plung_policy_t *policy,
                         const plung_policy_entry_t *entry, plung_buf_t *out,
                         plung_fault_t *fault) {
  static const plung_value_t null_value = {PLUNG_TAG_NULL, {0}};
  plung_value_t value;
  plung_aad_t aad;
  plung_buf_t plain;
  plung_bytes_t blob;
  int rc;

  if (sqlite3_column_type(stmt, column) == SQLITE_NULL) {
    return append_value(&null_value, out);
  }
  if (sqlite3_column_type(stmt, column) != SQLITE_BLOB) {
    return refuse_stored(fault, entry, plung_bytes(NULL, 0U), "a stored value is not encrypted");
  }
  blob.ptr = (const uint8_t *)sqlite3_column_blob(stmt, column);
  blob.len = (size_t)sqlite3_column_bytes(stmt, column);
  if (blob.len > PLUNG_CT_BLOB_MIN && out->cap - out->len < blob.len - PLUNG_CT_BLOB_MIN) {
    return PLUNG_ERR_RANGE;
  }
  plain = plung_buf(out->ptr + out->len, out->cap - out->len);
  rc = plung_crypto_aad(entry->table, entry->column, &aad);
  if (rc == PLUNG_OK) {
    rc = plung_keyring_open(&policy->keyring, &aad, blob, &plain, &value, NULL);
  }
  if (rc != PLUNG_OK) {
    return refuse_stored(fault, entry, blob, "a stored value cannot be decrypted");
  }
  out->len += plain.len;
  return PLUNG_OK;
}

int plung_stmt_row(plung_stmt_t *stmt, const plung_policy_t *policy, plung_buf_t *out,
                   plung_fault_t *fault) {
  const uint32_t *roles = stmt->roles + stmt->param_count;
  size_t start = out->len;
  uint32_t i;
  int rc = PLUNG_OK;

  for (i = 0U; rc == PLUNG_OK && i < stmt->column_count; i++) {
    rc = (roles[i] == NO_ENTRY)
             ? append_plain(stmt->native, (int)i, out, fault)
             : append_opened(stmt->native, (int)i, policy, &policy->entries[roles[i]], out, fault);
  }
  if (rc != PLUNG_OK) {
    plung_memzero(out->ptr + start, out->len - start);
    out->len = start;
  }
  return rc;
}
