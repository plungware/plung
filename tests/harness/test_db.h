/*
 * Databases for tests: files in the working directory, raw SQL behind plung's
 * back, policies and the payloads of PREPARE and EXEC frames.
 */
#ifndef PLUNG_TEST_DB_H
#define PLUNG_TEST_DB_H

#include <plung/plung_bytes.h>
#include <plung/plung_policy.h>
#include <plung/plung_serialize.h>

#include <stddef.h>
#include <stdint.h>

extern const uint8_t pt_master_key[PLUNG_KEY_LEN];

/* Remove a database with everything that belongs to it. */
void pt_db_remove(const char *path);
/* Run statements with plain SQLite, without any check. Returns 0 or -1. */
int pt_db_run(const char *path, const char *sql);
/* First column of the first row as an integer; -1 if there is none. */
long long pt_db_int(const char *path, const char *sql);
/* Bytes of the file, or 0. The caller frees *data with free(). */
size_t pt_read_file(const char *path, uint8_t **data);
/* Make a file with these contents. Returns 0 or -1. */
int pt_write_file(const char *path, const void *data, size_t len);
int pt_file_exists(const char *path);
/* Whether the file or its WAL contains the text; -1 if the file is not there. */
int pt_db_contains(const char *path, const char *text);

/* A rule with the usual algorithm and a new key. `column` is "table.column". */
plung_policy_entry_t pt_rule(const char *column, plung_policy_mode_t mode);
/* Apply rules in one transaction, as the daemon would. Returns the status. */
int pt_db_protect(const char *path, const plung_policy_entry_t *rules, size_t count);
/* The same with another master key than pt_master_key. */
int pt_db_protect_with(const char *path, const uint8_t master_key[PLUNG_KEY_LEN],
                       const plung_policy_entry_t *rules, size_t count);

/* ---- payloads ---- */

/* Values for the wire. */
plung_value_t pt_int(int64_t value);
plung_value_t pt_text(const char *text);
plung_value_t pt_null(void);

/* A growing message. */
typedef struct pt_message {
  uint8_t bytes[128U * 1024U];
  size_t len;
} pt_message_t;

/* PREPARE payload. `map` is a comma-separated list such as "users.ssn,-", where
 * "-" is an unmapped position; "" means no map. */
void pt_make_prepare(pt_message_t *message, const char *sql, const char *map);
void pt_add_u32(pt_message_t *message, uint32_t value);
void pt_add_value(pt_message_t *message, plung_value_t value);

#endif /* PLUNG_TEST_DB_H */
