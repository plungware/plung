/**
 * @file
 * The audit log (docs/v1/security.md §7): a hash chain in the table
 * plunged_audit, whose last hash is also in plunged_meta.
 *
 *   hash = SHA256(prev_hash | seq(8) | event_type(8) | ts(8) | metadata)
 *
 * Integers are big-endian. `seq` counts from 1, `ts` is in microseconds since
 * 1970 (UTC), and `prev_hash` is the hash of the entry before, or 32 zero
 * bytes in entry 1. The metadata is a list of fields, each a tag byte, a
 * length of two bytes and the value. A reader skips fields it does not know,
 * and the chain can be verified without understanding any of them, so a later
 * version may add events and fields.
 *
 * What the chain shows and what not: the hashes need no key, so whoever can
 * write to the database can also compute a new chain that verifies. It finds
 * damage, and changes by someone who did not think of it or could not finish.
 * A head hash that was noted down elsewhere finds the rest: it has to be in
 * the chain as long as its entry was not dropped.
 *
 * Full log: at PLUNG_AUDIT_MAX_ROWS entries or PLUNG_AUDIT_MAX_BYTES the
 * oldest ones are deleted, and an AUDIT_OVERFLOW entry names the last of them
 * and its hash. The oldest remaining entry has to continue from there.
 */
#ifndef PLUNG_AUDIT_H
#define PLUNG_AUDIT_H

#include <plung/plung_bytes.h>
#include <plung/plung_crypto.h>
#include <plung/plung_event.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct sqlite3;

/** Most entries of the log. */
#define PLUNG_AUDIT_MAX_ROWS 100000u
/** Most bytes of the log: the contents of all columns. */
#define PLUNG_AUDIT_MAX_BYTES ((uint64_t)64u * 1024u * 1024u)
/** Length of a hash. */
#define PLUNG_AUDIT_HASH_LEN PLUNG_SHA256_LEN
/** Longest metadata this build writes. */
#define PLUNG_AUDIT_METADATA_MAX (PLUNG_AAD_MAX + 128u)

/** An event and when it happened. */
typedef struct plung_audit_record {
  int64_t ts;          /**< microseconds since 1970, UTC */
  plung_event_t event; /**< what happened */
} plung_audit_record_t;

/** An entry of the log as plung_audit_read() returns it. */
typedef struct plung_audit_entry {
  uint64_t seq;                               /**< position in the chain */
  int64_t type;                               /**< plung_event_kind_t, or one of a newer version */
  int64_t ts;                                 /**< microseconds since 1970, UTC */
  uint8_t hash[PLUNG_AUDIT_HASH_LEN];         /**< hash of the entry */
  plung_event_t event;                        /**< the fields; `kind` is 0 for an unknown type */
  uint64_t dropped_through;                   /**< AUDIT_OVERFLOW: last entry deleted, or 0 */
  uint8_t dropped_hash[PLUNG_AUDIT_HASH_LEN]; /**< the hash of that entry */
} plung_audit_entry_t;

/** Limits of the log; 0 stands for the constants above. For tests. */
typedef struct plung_audit_limits {
  uint64_t rows;  /**< entries, at least 4 */
  uint64_t bytes; /**< bytes, enough for a few entries */
} plung_audit_limits_t;

/** What a writer remembers about the log between transactions. If the log is
 * not as it left it, it counts again. */
typedef struct plung_audit_writer {
  plung_audit_limits_t limits;        /**< limits in force */
  int counted;                        /**< whether the rest is known */
  uint8_t head[PLUNG_AUDIT_HASH_LEN]; /**< hash of the newest entry */
  uint64_t rows;                      /**< entries */
  uint64_t bytes;                     /**< bytes */
} plung_audit_writer_t;

/** The time now, in the unit of plung_audit_record_t. */
int64_t plung_audit_now(void);

/** Prepare a writer. `limits` may be NULL. */
void plung_audit_writer_init(plung_audit_writer_t *writer, const plung_audit_limits_t *limits);

/**
 * Append events, dropping old entries as needed. The caller has a write
 * transaction open, commits on success and must roll back otherwise. Returns
 * PLUNG_ERR_TAMPERED if there is no head hash to continue from. A chain that
 * does not end with that hash is continued from the hash, so the break stays
 * visible.
 */
int plung_audit_append(plung_audit_writer_t *writer, struct sqlite3 *db,
                       const plung_audit_record_t *records, size_t count);

/** What is wrong with a chain. */
typedef enum plung_audit_fault {
  PLUNG_AUDIT_INTACT = 0, /**< nothing */
  PLUNG_AUDIT_START,      /**< the oldest entry does not continue from a recorded deletion */
  PLUNG_AUDIT_GAP,        /**< entries before this one are missing */
  PLUNG_AUDIT_LINK,       /**< it does not continue from the entry before */
  PLUNG_AUDIT_CONTENT,    /**< its content does not match its hash */
  PLUNG_AUDIT_END         /**< the newest entry is not the one plunged_meta names */
} plung_audit_fault_t;

/** Result of plung_audit_verify(). */
typedef struct plung_audit_report {
  uint64_t entries;                   /**< entries read */
  uint64_t first;                     /**< seq of the oldest, 0 if there is none */
  uint64_t last;                      /**< seq of the newest that was read */
  uint8_t head[PLUNG_AUDIT_HASH_LEN]; /**< hash of that entry */
  plung_audit_fault_t fault;          /**< the first problem */
  uint64_t fault_seq;                 /**< the entry it was found at */
} plung_audit_report_t;

/**
 * Recompute the chain from the oldest entry to the newest, in constant memory,
 * and stop at the first problem. The caller has a read transaction open.
 * Returns PLUNG_OK if the chain is intact, PLUNG_ERR_TAMPERED if not, and
 * something else if the database could not be read.
 */
int plung_audit_verify(struct sqlite3 *db, plung_audit_report_t *report);

/** Compare only the newest entry with the head hash, which takes no time.
 * Returns PLUNG_ERR_TAMPERED if there is no head hash, and PLUNG_ERR_STATE if
 * it belongs to another entry. */
int plung_audit_check_end(struct sqlite3 *db);

/** Whether the chain contains this entry. Returns PLUNG_OK, or
 * PLUNG_ERR_NOT_FOUND. */
int plung_audit_contains(struct sqlite3 *db, uint64_t seq,
                         const uint8_t hash[PLUNG_AUDIT_HASH_LEN]);

/** Receives an entry; a result other than PLUNG_OK stops the reading. */
typedef int (*plung_audit_entry_fn)(void *user, const plung_audit_entry_t *entry);

/** Read the newest `last` entries, oldest first, or all if `last` is 0. Fields
 * that cannot be read stay empty; nothing is verified. */
int plung_audit_read(struct sqlite3 *db, uint64_t last, plung_audit_entry_fn body, void *user);

/** Encode the fields of `entry` that are not empty; out->cap must be at least
 * PLUNG_AUDIT_METADATA_MAX. */
int plung_audit_encode(const plung_audit_entry_t *entry, plung_buf_t *out);
/** Read the fields into `entry`; the other members stay as they are. Returns
 * PLUNG_ERR_FORMAT if a field is cut off or a known one is malformed. */
int plung_audit_decode(plung_bytes_t metadata, plung_audit_entry_t *entry);

/** The name of an event, such as "AUTH_OK", or "UNKNOWN". */
const char *plung_event_name(int64_t kind);

#ifdef __cplusplus
}
#endif

#endif /* PLUNG_AUDIT_H */
