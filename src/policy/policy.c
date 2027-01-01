/* The policy in memory, see include/plung/plung_policy.h. */
#include <plung/plung_alloc.h>
#include <plung/plung_crypto.h>
#include <plung/plung_keyring.h>
#include <plung/plung_mem.h>
#include <plung/plung_policy.h>
#include <plung/plung_status.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* The keyring has pages of its own because of the KEK. The rest is no secret and
 * stays on the heap, where tools that look for leaks can follow its pointers. */
static plung_policy_t *allocate(void) {
  plung_policy_t *policy = (plung_policy_t *)plung_calloc(1U, sizeof(*policy));

  if (policy == NULL) {
    return NULL;
  }
  policy->entries =
      (plung_policy_entry_t *)plung_calloc(PLUNG_POLICY_MAX_ENTRIES, sizeof(*policy->entries));
  policy->keyring = (plung_keyring_t *)plung_secret_alloc(sizeof(*policy->keyring));
  if (policy->entries == NULL || policy->keyring == NULL) {
    plung_policy_destroy(policy);
    return NULL;
  }
  return policy;
}

int plung_policy_create(const uint8_t master_key[PLUNG_KEY_LEN], plung_policy_t **out) {
  plung_policy_t *policy;
  int rc;

  *out = NULL;
  policy = allocate();
  if (policy == NULL) {
    return PLUNG_ERR_NOMEM;
  }
  rc = plung_keyring_init(policy->keyring, master_key);
  if (rc != PLUNG_OK) {
    plung_policy_destroy(policy);
    return rc;
  }
  *out = policy;
  return PLUNG_OK;
}

int plung_policy_copy(const plung_policy_t *policy, plung_policy_t **out) {
  plung_policy_t *copy = NULL;

  *out = NULL;
  if (policy->version >= (uint64_t)INT64_MAX) {
    return PLUNG_ERR_RANGE;
  }
  copy = allocate();
  if (copy == NULL) {
    return PLUNG_ERR_NOMEM;
  }
  memcpy(copy->entries, policy->entries, (size_t)policy->count * sizeof(*copy->entries));
  copy->count = policy->count;
  *copy->keyring = *policy->keyring;
  copy->version = policy->version + 1U;
  *out = copy;
  return PLUNG_OK;
}

void plung_policy_destroy(plung_policy_t *policy) {
  if (policy == NULL) {
    return;
  }
  plung_free(policy->entries);
  plung_secret_free(policy->keyring, sizeof(*policy->keyring));
  plung_free(policy);
}

static int order(const plung_policy_entry_t *entry, const char *table, const char *column) {
  int by_table = strcmp(entry->table, table);
  return (by_table != 0) ? by_table : strcmp(entry->column, column);
}

/* Index of the first entry that is not before table.column. */
static uint32_t lower_bound(const plung_policy_t *policy, const char *table, const char *column) {
  uint32_t low = 0U;
  uint32_t high = policy->count;

  while (low < high) {
    uint32_t middle = low + (high - low) / 2U;
    if (order(&policy->entries[middle], table, column) < 0) {
      low = middle + 1U;
    } else {
      high = middle;
    }
  }
  return low;
}

uint32_t plung_policy_find_table(const plung_policy_t *policy, const char *table) {
  uint32_t at = lower_bound(policy, table, "");
  return (at < policy->count && strcmp(policy->entries[at].table, table) == 0) ? at : policy->count;
}

const plung_policy_entry_t *plung_policy_find(const plung_policy_t *policy, const char *table,
                                              const char *column) {
  uint32_t at = lower_bound(policy, table, column);
  return (at < policy->count && order(&policy->entries[at], table, column) == 0)
             ? &policy->entries[at]
             : NULL;
}

/* The key has to exist, except in plaintext mode, which must not name one. */
static int check_key(const plung_policy_t *policy, const plung_policy_entry_t *entry) {
  uint32_t i;

  if (!plung_policy_encrypts(entry)) {
    return (entry->algo == 0U && entry->key_id == 0U) ? PLUNG_OK : PLUNG_ERR_ARG;
  }
  for (i = 0U; i < policy->keyring->dek_count; i++) {
    if (policy->keyring->deks[i].key_id == entry->key_id) {
      if (policy->keyring->deks[i].algo != entry->algo) {
        return PLUNG_ERR_ARG;
      }
      return (policy->keyring->deks[i].status == (uint8_t)PLUNG_DEK_ACTIVE) ? PLUNG_OK
                                                                            : PLUNG_ERR_STATE;
    }
  }
  return PLUNG_ERR_NOT_FOUND;
}

static int check_mode(const plung_policy_entry_t *entry) {
  switch (entry->mode) {
  case PLUNG_MODE_PLAINTEXT:
    return PLUNG_OK; /* see check_key() */
  case PLUNG_MODE_RANDOM:
    return (entry->algo == PLUNG_ALGO_AES_256_GCM || entry->algo == PLUNG_ALGO_CHACHA20_POLY1305)
               ? PLUNG_OK
               : PLUNG_ERR_ARG;
  case PLUNG_MODE_DETERMINISTIC:
    return (entry->algo == PLUNG_ALGO_AES_256_SIV) ? PLUNG_OK : PLUNG_ERR_ARG;
  default:
    return PLUNG_ERR_ARG;
  }
}

int plung_policy_set(plung_policy_t *policy, const plung_policy_entry_t *entry) {
  plung_aad_t aad; /* building it checks both names */
  uint32_t at;
  int rc = plung_crypto_aad(entry->table, entry->column, &aad);

  if (rc != PLUNG_OK) {
    return PLUNG_ERR_ARG;
  }
  if (strncmp(entry->table, "plunged_", 8U) == 0 || strncmp(entry->table, "sqlite_", 7U) == 0) {
    return PLUNG_ERR_ARG;
  }
  rc = check_mode(entry);
  if (rc == PLUNG_OK) {
    rc = check_key(policy, entry);
  }
  if (rc != PLUNG_OK) {
    return rc;
  }
  at = lower_bound(policy, entry->table, entry->column);
  if (at == policy->count || order(&policy->entries[at], entry->table, entry->column) != 0) {
    if (policy->count >= PLUNG_POLICY_MAX_ENTRIES) {
      return PLUNG_ERR_RANGE;
    }
    memmove(&policy->entries[at + 1U], &policy->entries[at],
            (size_t)(policy->count - at) * sizeof(*policy->entries));
    policy->count++;
  }
  policy->entries[at] = *entry;
  return PLUNG_OK;
}
