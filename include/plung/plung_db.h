/**
 * @file
 * The embedded SQLite database: connections with the settings every part of
 * plung relies on, plung's own tables, and copies for upgrades
 * (docs/v1/decisions.md #5 and #8, docs/v1/architecture.md §3.2).
 *
 * Readers and the one writer have a connection each; a connection belongs to
 * one thread at a time. SQL given to plung_db_run() is always a literal of
 * this program. Client statements go through plung_statement.h, which checks
 * them.
 */
#ifndef PLUNG_DB_H
#define PLUNG_DB_H

#include <plung/plung_bytes.h>
#include <plung/plung_status.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct sqlite3;

/** What a connection is for. */
typedef enum plung_db_role {
  PLUNG_DB_INSPECT = 0, /**< opened read-only; never changes the database file */
  PLUNG_DB_READER,      /**< a worker: write statements fail */
  PLUNG_DB_WRITER,      /**< the one connection that writes; switches the file to WAL mode */
  PLUNG_DB_EXCLUSIVE    /**< a writer that shares the database with nobody */
} plung_db_role_t;

/** How long a connection waits for a lock of another process. */
#define PLUNG_DB_BUSY_MS 5000

/** Longest string, blob or row SQLite handles for plung. A value has to fit in
 * a frame of 1 MiB, so larger ones could not be transferred anyway. */
#define PLUNG_DB_MAX_VALUE (2 * 1024 * 1024)

/**
 * Open an existing database. Returns PLUNG_ERR_IO if it cannot be opened and
 * PLUNG_ERR_DB if it is not usable. Close it with plung_db_close().
 *
 * PLUNG_DB_EXCLUSIVE needs that no other connection is open, in this program or
 * another, even an idle one, and gives PLUNG_ERR_BUSY otherwise; as long as it
 * is open, every other plung_db_open() gives PLUNG_ERR_BUSY. The lock is one of
 * the operating system on the database file and ends with the program.
 */
int plung_db_open(const char *path, plung_db_role_t role, struct sqlite3 **out);
/** Close a connection. Every statement must be finalized before. Accepts NULL. */
void plung_db_close(struct sqlite3 *db);

/** Status for an SQLite result code; PLUNG_OK for SQLITE_OK, _ROW and _DONE. */
int plung_db_status(int sqlite_rc);
/** Run literal SQL and ignore any rows. */
int plung_db_run(struct sqlite3 *db, const char *sql);

/** A file for plung_db_create_file(). */
typedef struct plung_db_new_file {
  const char *path; /**< its name */
  const char *like; /**< existing file whose permissions it gets, or NULL */
} plung_db_new_file_t;

/**
 * Create an empty file, which must not exist. It is private to its owner, or
 * gets the permissions of the file `like` if that is not NULL. On Windows a
 * private file is one with the permissions its directory hands down. Returns
 * PLUNG_ERR_STATE if the file exists, PLUNG_ERR_PERM if the permissions could
 * not be set, or PLUNG_ERR_IO.
 */
int plung_db_create_file(const plung_db_new_file_t *file);
/** Delete a file made by plung_db_create_file(). */
void plung_db_remove_file(const char *path);

/**
 * Copy the database to the new file `copy_path` with the permissions of the
 * original, and check the copy. Includes changes that are still in the WAL.
 * The caller holds the write lock through another connection, so the copy is
 * the state right before its changes. Returns PLUNG_ERR_STATE if `copy_path`
 * exists. On failure no new file is left behind.
 */
int plung_db_backup(const char *path, const char *copy_path);

/* ------------------------------------------------------------------ */
/* plung's own tables                                                  */
/* ------------------------------------------------------------------ */

/** Version of the tables that this build creates and understands. */
#define PLUNG_SCHEMA_VERSION 1u

/** One table of a schema. */
typedef struct plung_schema_table {
  const char *name; /**< name, starting with "plunged_" */
  const char *sql;  /**< the exact CREATE TABLE statement */
} plung_schema_table_t;

/** One upgrade step: change the tables from one version to the next, inside
 * the transaction of the caller. */
typedef int (*plung_schema_step_fn)(struct sqlite3 *db);

/** A set of tables and how to get there from older versions. */
typedef struct plung_schema {
  uint32_t version;                   /**< version of `tables`, at least 1 */
  const plung_schema_table_t *tables; /**< all tables plung owns */
  size_t table_count;                 /**< number of tables */
  const plung_schema_step_fn *steps;  /**< version - 1 steps; steps[0] makes version 2 */
} plung_schema_t;

/** The schema of this build. */
const plung_schema_t *plung_schema_current(void);

/** Create the tables and record the version. Returns PLUNG_ERR_STATE if any
 * object named "plunged_..." exists already. Runs in the caller's
 * transaction. */
int plung_schema_create(struct sqlite3 *db, const plung_schema_t *schema);
/** Read the version stored in the database. Returns PLUNG_ERR_NOT_FOUND if
 * there is no plung table at all, and PLUNG_ERR_TAMPERED if there are some but
 * no readable version. */
int plung_schema_version(struct sqlite3 *db, uint32_t *version);
/** Compare the objects in the database with `schema`. Anything missing,
 * different or additional, such as a trigger, gives PLUNG_ERR_TAMPERED. */
int plung_schema_check(struct sqlite3 *db, const plung_schema_t *schema);

/* Entries of plunged_meta. */
#define PLUNG_META_SCHEMA_VERSION "schema_version" /**< integer */
#define PLUNG_META_POLICY_VERSION "policy_version" /**< integer; +1 for every change */
#define PLUNG_META_POLICY_SEAL "policy_seal"       /**< HMAC over the complete policy */
#define PLUNG_META_AUDIT_HEAD "audit_head" /**< last hash of the audit log (plung_audit.h) */

/** Read an integer entry of plunged_meta. Returns PLUNG_ERR_TAMPERED if it is
 * missing, negative or not an integer. */
int plung_meta_get_int(struct sqlite3 *db, const char *name, uint64_t *value);
/** Write an integer entry; at most INT64_MAX. */
int plung_meta_set_int(struct sqlite3 *db, const char *name, uint64_t value);
/** Read a blob entry that has exactly out->cap bytes; anything else gives
 * PLUNG_ERR_TAMPERED. */
int plung_meta_get_blob(struct sqlite3 *db, const char *name, plung_buf_t *out);
/** Write a blob entry. */
int plung_meta_set_blob(struct sqlite3 *db, const char *name, plung_bytes_t value);
/** Refuse entries this build does not know with PLUNG_ERR_UNSUPPORTED: a newer
 * version may have given them a meaning that must not be ignored. */
int plung_meta_check_names(struct sqlite3 *db);

#ifdef __cplusplus
}
#endif

#endif /* PLUNG_DB_H */
