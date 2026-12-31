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
