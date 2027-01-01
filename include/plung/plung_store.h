/**
 * @file
 * Creating, opening and upgrading a database that plung manages.
 *
 * A database without plung's tables is never set up in passing: that state is
 * also what is left when someone deletes them, and treating it as new would
 * store new values in plaintext. Setting one up is a separate, explicit step
 * (plung_store_create()).
 *
 * Going back to an older version: docs/upgrade.md.
 */
#ifndef PLUNG_STORE_H
#define PLUNG_STORE_H

#include <plung/plung_db.h>
#include <plung/plung_policy.h>

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Add plung's tables with an empty policy to the database at `path`. The file
 * is created if it does not exist. Returns PLUNG_ERR_STATE if the database
 * already has tables of plung's; nothing is changed then.
 */
int plung_store_create(const char *path, const uint8_t master_key[PLUNG_KEY_LEN]);

/**
 * Check a database, upgrade it if an older plung wrote it, and load its
 * policy. `schema` is plung_schema_current(), except in tests.
 *
 * Before an upgrade, the database is copied to "<path>.backup-v<N>" where N is
 * the old schema version, or to "<path>.backup-v<N>-<number>" if that exists.
 * The upgrade itself is one transaction.
 *
 * Returns, with the database unchanged:
 *   PLUNG_ERR_NOT_FOUND    no plung tables
 *   PLUNG_ERR_UNSUPPORTED  written by a newer version, or has entries this
 *                          build does not know
 *   PLUNG_ERR_TAMPERED     tables or signatures are not what plung wrote, a
 *                          protected column is missing, or the master key is
 *                          not the right one
 *   PLUNG_ERR_IO, PLUNG_ERR_PERM, PLUNG_ERR_DB, PLUNG_ERR_BUSY
 *                          the database, its backup or its upgrade failed
 */
int plung_store_open(const char *path, const uint8_t master_key[PLUNG_KEY_LEN],
                     const plung_schema_t *schema, plung_policy_t **policy);

/**
 * Check a database that is open and load its policy, without changing
 * anything. The caller has a transaction open. Returns the same as
 * plung_store_open(), except PLUNG_ERR_STATE for a database of an older
 * version, which is not upgraded here.
 */
int plung_store_load(struct sqlite3 *db, const uint8_t master_key[PLUNG_KEY_LEN],
                     const plung_schema_t *schema, plung_policy_t **policy);

/** Whether a policy can protect this column: it exists in an ordinary table
 * and can hold ciphertext. Returns PLUNG_OK, PLUNG_ERR_NOT_FOUND, or
 * PLUNG_ERR_ARG for a column that cannot, such as an INTEGER PRIMARY KEY.
 * The entry's mode is taken into account. */
int plung_store_check_column(struct sqlite3 *db, const plung_policy_entry_t *entry);
/** Whether the column takes part in a foreign key, which cannot work with
 * encryption: the ciphertexts of two columns never match. Returns PLUNG_OK or
 * PLUNG_ERR_ARG. */
int plung_store_check_references(struct sqlite3 *db, const plung_policy_entry_t *entry);

#ifdef __cplusplus
}
#endif

#endif /* PLUNG_STORE_H */
