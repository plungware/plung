/* Token authentication and rate limiting — see include/plung/plung_auth.h. */
#include <plung/plung_auth.h>
#include <plung/plung_crypto.h>
#include <plung/plung_key_source.h>
#include <plung/plung_mem.h>
#include <plung/plung_status.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>

_Static_assert(PLUNG_TOKEN_BYTES == PLUNG_KEY_LEN,
               "the token file is read by the master-key file loader");

int plung_auth_load(plung_auth_t *auth, const char *path) {
  plung_key_source_t *source;
  uint8_t loaded[PLUNG_TOKEN_BYTES] = {0U};
  int rc = -1;

  if (auth == NULL) {
    return -1;
  }
  plung_auth_destroy(auth);
  source = plung_key_source_file_create(path);
  if (source == NULL) {
    return -1;
  }
  if (source->load(source, loaded) == PLUNG_OK) {
    memcpy(auth->token, loaded, sizeof(auth->token));
    rc = 0;
  }
  source->unload(source, loaded); /* unlocks and zeroizes the local copy */
  plung_key_source_file_destroy(source);
  return rc;
}

int plung_auth_verify(const plung_auth_t *auth, const uint8_t *presented, size_t presented_len) {
  /* volatile keeps the compiler from turning the loop into an early-out
   * comparison; every byte is always visited. */
  volatile uint8_t diff = 0U;
  size_t i;

  if (auth == NULL || presented == NULL || presented_len != (size_t)PLUNG_TOKEN_BYTES) {
    return 0;
  }
  for (i = 0U; i < (size_t)PLUNG_TOKEN_BYTES; i++) {
    diff = (uint8_t)(diff | (uint8_t)(auth->token[i] ^ presented[i]));
  }
  return (diff == 0U) ? 1 : 0;
}

void plung_auth_destroy(plung_auth_t *auth) {
  if (auth != NULL) {
    plung_memzero(auth->token, sizeof(auth->token));
  }
}

void plung_rate_limiter_init(plung_rate_limiter_t *limiter, const plung_rate_limits_t *limits) {
  if (limiter == NULL) {
    return;
  }
  limiter->max_failures = PLUNG_AUTH_DEFAULT_MAX_FAILURES;
  limiter->backoff_ms = PLUNG_AUTH_DEFAULT_BACKOFF_MS;
  if (limits != NULL && limits->max_failures > 0) {
    limiter->max_failures = limits->max_failures;
  }
  if (limits != NULL && limits->backoff_ms > 0) {
    limiter->backoff_ms = limits->backoff_ms;
  }
  plung_rate_limiter_reset(limiter);
}

int plung_rate_limiter_check(plung_rate_limiter_t *limiter, uint64_t now_ms) {
  if (limiter == NULL) {
    return 0;
  }
  if (limiter->blocked_until_ms == 0U) {
    return 1;
  }
  if (now_ms < limiter->blocked_until_ms) {
    return 0;
  }
  plung_rate_limiter_reset(limiter);
  return 1;
}

void plung_rate_limiter_fail(plung_rate_limiter_t *limiter, uint64_t now_ms) {
  if (!plung_rate_limiter_check(limiter, now_ms)) {
    return; /* already blocked: refused attempts do not extend the block */
  }
  limiter->failures++;
  if (limiter->failures >= limiter->max_failures) {
    limiter->blocked_until_ms = now_ms + (uint64_t)limiter->backoff_ms;
  }
}

void plung_rate_limiter_reset(plung_rate_limiter_t *limiter) {
  if (limiter == NULL) {
    return;
  }
  limiter->failures = 0;
  limiter->blocked_until_ms = 0U;
}

/* ------------------------------------------------------------------ */
/* One counter per user                                                */
/* ------------------------------------------------------------------ */

static int is_same_user(const plung_peer_t *a, const plung_peer_t *b) {
  return a->len == b->len && memcmp(a->id, b->id, a->len) == 0;
}

static plung_rate_user_t *find_user(plung_rate_table_t *table, const plung_peer_t *peer) {
  size_t i;

  for (i = 0U; i < PLUNG_RATE_USERS; i++) {
    plung_rate_user_t *user = &table->users[i];

    if (user->used && is_same_user(&user->peer, peer)) {
      return user;
    }
  }
  return NULL;
}

/* An entry that is free or can be given up, or NULL if all are blocked. */
static plung_rate_user_t *find_room(plung_rate_table_t *table, uint64_t now_ms) {
  plung_rate_user_t *oldest = NULL;
  size_t i;

  for (i = 0U; i < PLUNG_RATE_USERS; i++) {
    plung_rate_user_t *user = &table->users[i];

    if (!user->used) {
      return user;
    }
    if (plung_rate_limiter_check(&user->limiter, now_ms) &&
        (oldest == NULL || user->failed_ms < oldest->failed_ms)) {
      oldest = user;
    }
  }
  return oldest;
}

void plung_rate_table_init(plung_rate_table_t *table, const plung_rate_limits_t *limits) {
  memset(table, 0, sizeof(*table));
  if (limits != NULL) {
    table->limits = *limits;
  }
}

int plung_rate_table_check(plung_rate_table_t *table, const plung_peer_t *peer, uint64_t now_ms) {
  plung_rate_user_t *user = find_user(table, peer);

  return (user != NULL) ? plung_rate_limiter_check(&user->limiter, now_ms)
                        : find_room(table, now_ms) != NULL;
}

void plung_rate_table_fail(plung_rate_table_t *table, const plung_peer_t *peer, uint64_t now_ms) {
  plung_rate_user_t *user = find_user(table, peer);

  if (user == NULL) {
    user = find_room(table, now_ms);
    if (user == NULL) {
      return; /* refused before the token was looked at */
    }
    user->peer = *peer;
    user->used = 1U;
    plung_rate_limiter_init(&user->limiter, &table->limits);
  }
  user->failed_ms = now_ms;
  plung_rate_limiter_fail(&user->limiter, now_ms);
}

void plung_rate_table_reset(plung_rate_table_t *table, const plung_peer_t *peer) {
  plung_rate_user_t *user = find_user(table, peer);

  if (user != NULL) {
    memset(user, 0, sizeof(*user));
  }
}
