/**
 * @file
 * The encryption policy: which columns are protected, how, and with which key
 * (docs/v1/security.md §5 and §6), together with the keyring it refers to.
 *
 * Policy and keyring share one version number. Every change to either makes a
 * new, complete plung_policy_t, which never changes once it is published
 * through a plung_registry_t (plung_registry.h).
 *
 * In the database every policy row has a signature of its own. In addition a
 * seal covers the schema version, the policy version, the keyring and the
 * list of all row signatures, so a missing, additional or older row is found
 * as well. Both are HMAC-SHA256 with the policy-auth key. Putting back an
 * older copy of the complete database cannot be detected from inside it.
 */
#ifndef PLUNG_POLICY_H
#define PLUNG_POLICY_H

#include <plung/plung_crypto.h>
#include <plung/plung_db.h>
#include <plung/plung_keyring.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** How the values of a column are stored. */
typedef enum plung_policy_mode {
  PLUNG_MODE_PLAINTEXT = 0,    /**< as they are, by explicit decision */
  PLUNG_MODE_RANDOM = 1,       /**< encrypted with a random nonce; not searchable */
  PLUNG_MODE_DETERMINISTIC = 2 /**< experimental: equal values look equal (security.md §4.3) */
} plung_policy_mode_t;

/** Most columns one policy can name. */
#define PLUNG_POLICY_MAX_ENTRIES 1024u

/** The rule for one column. Names are canonical: see plung_crypto_aad(). */
typedef struct plung_policy_entry {
  char table[PLUNG_NAME_MAX + 1u];  /**< table name */
  char column[PLUNG_NAME_MAX + 1u]; /**< column name */
  uint8_t mode;                     /**< plung_policy_mode_t */
  uint8_t algo;                     /**< PLUNG_ALGO_* for new values; 0 in plaintext mode */
  uint64_t key_id;                  /**< DEK for new values; 0 in plaintext mode */
} plung_policy_entry_t;

/** A complete policy with its keyring. */
typedef struct plung_policy {
  uint64_t version;              /**< grows by one with every change */
  uint32_t count;                /**< used entries */
  plung_policy_entry_t *entries; /**< sorted by table, then column */
  plung_keyring_t *keyring;      /**< all DEKs, wrapped; from plung_secret_alloc() */
} plung_policy_t;

/** Make an empty policy, version 0, with an empty keyring. Free it with
 * plung_policy_destroy(). */
int plung_policy_create(const uint8_t master_key[PLUNG_KEY_LEN], plung_policy_t **out);
/** Make an independent copy with the version increased by one, to be changed
 * and then published. */
int plung_policy_copy(const plung_policy_t *policy, plung_policy_t **out);
/** Wipe and free. Accepts NULL. */
void plung_policy_destroy(plung_policy_t *policy);

/** Whether the entry encrypts, which every mode but plaintext does. */
static inline int plung_policy_encrypts(const plung_policy_entry_t *entry) {
  return entry->mode != (uint8_t)PLUNG_MODE_PLAINTEXT;
}

/** Index of the first entry of `table`, or policy->count. The entries of a
 * table are next to each other. */
uint32_t plung_policy_find_table(const plung_policy_t *policy, const char *table);
/** The rule for a column, or NULL. */
const plung_policy_entry_t *plung_policy_find(const plung_policy_t *policy, const char *table,
                                              const char *column);
/**
 * Add an entry or replace the one of the same column. Returns PLUNG_ERR_ARG
 * for a name that is not canonical, a table of plung's own, or a mode,
 * algorithm and DEK that do not belong together; PLUNG_ERR_NOT_FOUND or
 * PLUNG_ERR_STATE if the DEK does not exist or is retired; PLUNG_ERR_RANGE if
 * the policy is full.
 */
int plung_policy_set(plung_policy_t *policy, const plung_policy_entry_t *entry);

/** Write the complete policy, replacing what is stored. Runs in the caller's
 * transaction, together with the changes to the data it governs
 * (docs/v1/decisions.md #7). */
int plung_policy_store(struct sqlite3 *db, const plung_crypto_key_t *auth_key,
                       const plung_policy_t *policy);

/**
 * Read and verify the complete policy. Returns PLUNG_ERR_TAMPERED if any
 * signature or the seal is wrong, or something is missing or malformed; that
 * is also the result for the wrong master key. Returns PLUNG_ERR_UNSUPPORTED
 * for a kind of entry, a mode or an algorithm that this build does not know.
 */
int plung_policy_load(struct sqlite3 *db, const uint8_t master_key[PLUNG_KEY_LEN],
                      plung_policy_t **out);

#ifdef __cplusplus
}
#endif

#endif /* PLUNG_POLICY_H */
