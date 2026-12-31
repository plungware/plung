/*
 * Token authentication and auth rate limiting (wire-spec §1.1,
 * decisions.md #4). The token never leaves this module's buffers and is
 * never written to a log, message, or audit event.
 *
 * Token file format (consistent with security.md's master-key file rules):
 * RFC 4648 base64 of exactly 32 bytes, strict parse, plus a restrictive
 * file permission check — Linux 0600 (no group/other bits at all) or a
 * Windows DACL that grants nothing to World / Users / Interactive /
 * Authenticated Users. Every failure is fail-closed: the daemon refuses to
 * start (load) or refuses the attempt (verify).
 */
#ifndef PLUNG_AUTH_H
#define PLUNG_AUTH_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PLUNG_TOKEN_BYTES 32u

typedef struct plung_auth {
  uint8_t token[PLUNG_TOKEN_BYTES];
} plung_auth_t;

/*
 * Load and validate the token file at path. Returns 0 on success, -1 on
 * any failure (missing file, unreadable, bad permissions/DACL, bad base64,
 * decoded length != 32). On failure the token buffer is zeroized.
 */
int plung_auth_load(plung_auth_t *auth, const char *path);

/*
 * Constant-time comparison of a presented token against the loaded one.
 * Returns 1 on match, 0 otherwise. The comparison runs over all
 * PLUNG_TOKEN_BYTES with no early-out; a length mismatch returns 0
 * immediately (length is not secret).
 */
int plung_auth_verify(const plung_auth_t *auth, const uint8_t *presented, size_t presented_len);

/* Zeroize the loaded token. Safe to call repeatedly. */
void plung_auth_destroy(plung_auth_t *auth);

/* ------------------------------------------------------------------ */
/* Rate limiting (per-IP failed-attempt counter with backoff)          */
/* ------------------------------------------------------------------ */

#define PLUNG_RATE_MAX_SLOTS 8u

typedef struct plung_rate_slot {
  uint8_t key[16];
  uint8_t key_len;
  uint8_t used;
  int failures;
  uint64_t blocked_until_ms;
} plung_rate_slot_t;

typedef struct plung_rate_limiter {
  int max_failures; /* failures before RATE_LIMITED trips */
  int backoff_ms;   /* block duration once tripped */
  plung_rate_slot_t slots[PLUNG_RATE_MAX_SLOTS];
} plung_rate_limiter_t;

/* max_failures/backoff_ms must be > 0; otherwise clamped to defaults
 * (5 / 1000 ms) — fail closed rather than disabling the limit. */
void plung_rate_limiter_init(plung_rate_limiter_t *limiter, int max_failures, int backoff_ms);

/* Returns 1 if an attempt for this key is currently allowed, 0 if the key
 * is blocked (→ RATE_LIMITED) or the slot table is full (fail closed). */
int plung_rate_limiter_check(plung_rate_limiter_t *limiter, const uint8_t *key, size_t key_len,
                             uint64_t now_ms);

/* Record a failed attempt; trips the block once max_failures is reached. */
void plung_rate_limiter_fail(plung_rate_limiter_t *limiter, const uint8_t *key, size_t key_len,
                             uint64_t now_ms);

/* Successful authentication clears the key's failures and block. */
void plung_rate_limiter_reset(plung_rate_limiter_t *limiter, const uint8_t *key, size_t key_len);

#ifdef __cplusplus
}
#endif

#endif /* PLUNG_AUTH_H */
