/**
 * @file
 * Changes of the policy together with the data it governs, in one transaction
 * (docs/v1/decisions.md #7).
 */
#ifndef PLUNG_CHANGE_H
#define PLUNG_CHANGE_H

#include <plung/plung_crypto.h>
#include <plung/plung_policy.h>
#include <plung/plung_statement.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** What a change did to stored values. */
typedef struct plung_policy_rewritten {
  uint64_t values; /**< values that were encrypted */
  uint64_t bytes;  /**< bytes they have now */
} plung_policy_rewritten_t;

/** Several changes that belong together. */
typedef struct plung_policy_change {
  const plung_policy_entry_t *entries; /**< new rules; see plung_policy_change_apply() */
  size_t count;                        /**< number of rules */
  /** Receives how much was rewritten, if it is not NULL and the change
   * succeeds. */
  plung_policy_rewritten_t *rewritten;
} plung_policy_change_t;

/**
 * Store a new policy and bring the existing data in line with it. The caller
 * has a write transaction open on the writer's connection; it commits on
 * success, and must roll back otherwise.
 *
 * Each entry adds or replaces the rule of one column. In an encrypting entry,
 * `algo` 0 stands for the usual algorithm of the mode and `key_id` 0 for a new
 * DEK. Plaintext values become int64, float64, string or bytes, whatever
 * SQLite has stored; decrypted ones are stored as a client's parameters would
 * be. Values of a random column stay under their old DEK if only the DEK
 * changes. Those of a deterministic column are always rewritten, because
 * equality search needs all of them under one DEK.
 *
 * `next` receives the new policy, to be published after the commit. Returns
 * PLUNG_ERR_NOT_FOUND if a table or column does not exist, PLUNG_ERR_ARG if it
 * cannot be protected like this, PLUNG_ERR_FORMAT if a stored text is not
 * UTF-8, and PLUNG_ERR_AUTH if a stored value cannot be decrypted.
 */
int plung_policy_change_apply(plung_dbconn_t *writer, const plung_crypto_key_t *auth_key,
                              const plung_policy_t *current, const plung_policy_change_t *change,
                              plung_policy_t **next);

#ifdef __cplusplus
}
#endif

#endif /* PLUNG_CHANGE_H */
