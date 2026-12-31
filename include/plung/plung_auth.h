/**
 * @file
 * Token authentication and auth rate limiting (wire-spec §1.1,
 * decisions.md #4). The token is never written to a log, message, or audit
 * event, and every buffer that held it is zeroized.
 *
 * The wire spec fixes the token at 256 bits but not how the file encodes it.
 * plung uses the master-key file format and the same strict loader
 * (plung_key_source.h): RFC 4648 base64 of exactly 32 bytes with nothing
 * else in the file, not even a trailing newline, plus a fail-closed
 * permission check (0600 on POSIX, no broad-access DACL entry on Windows).
 */
#ifndef PLUNG_AUTH_H
#define PLUNG_AUTH_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Token length: 256 bits (wire-spec §1.1). */
#define PLUNG_TOKEN_BYTES 32u

/** The loaded token; wipe it with plung_auth_destroy(). */
typedef struct plung_auth {
  uint8_t token[PLUNG_TOKEN_BYTES]; /**< decoded secret bytes */
} plung_auth_t;

/**
 * Load and validate the token file at path. Returns 0 on success, -1 on
 * any failure (missing file, unreadable, bad permissions/DACL, bad base64,
 * decoded length != 32). On failure the token buffer is zeroized. The
 * daemon must refuse to start when this fails.
 */
int plung_auth_load(plung_auth_t *auth, const char *path);

/**
 * Constant-time comparison of a presented token against the loaded one.
 * Returns 1 on match, 0 otherwise. The comparison runs over all
 * PLUNG_TOKEN_BYTES with no early-out; a length mismatch returns 0
 * immediately (length is not secret).
 */
int plung_auth_verify(const plung_auth_t *auth, const uint8_t *presented, size_t presented_len);

/** Zeroize the loaded token. Safe to call repeatedly. */
void plung_auth_destroy(plung_auth_t *auth);

/* ------------------------------------------------------------------ */
/* Rate limiting: failed-attempt counter with backoff                  */
/* ------------------------------------------------------------------ */

/** Failed attempts allowed before the block, unless configured. */
#define PLUNG_AUTH_DEFAULT_MAX_FAILURES 5
/** Block duration in milliseconds, unless configured. */
#define PLUNG_AUTH_DEFAULT_BACKOFF_MS 1000

/**
 * One counter per listener. The limit is meant per client address, and a
 * loopback listener has exactly one client host. Keying on the literal
 * source address would weaken it: a local process can connect from any
 * address in 127.0.0.0/8 and would get a fresh allowance for each.
 *
 * AUTH_FAILED closes the connection (wire-spec §9.1), so the counter has to
 * outlive connections. Attempts refused while blocked are not counted, so
 * hammering a blocked listener cannot extend the block.
 */
typedef struct plung_rate_limiter {
  int max_failures;          /**< failures before RATE_LIMITED trips */
  int backoff_ms;            /**< block duration once tripped */
  int failures;              /**< failed attempts since the last success or expired block */
  uint64_t blocked_until_ms; /**< 0 = not blocked */
} plung_rate_limiter_t;

/** Limits passed to plung_rate_limiter_init(); values <= 0 mean the default. */
typedef struct plung_rate_limits {
  int max_failures; /**< failures before RATE_LIMITED trips */
  int backoff_ms;   /**< block duration in milliseconds */
} plung_rate_limits_t;

/** Values <= 0 are replaced by the defaults: the limit cannot be disabled. */
void plung_rate_limiter_init(plung_rate_limiter_t *limiter, const plung_rate_limits_t *limits);

/** Returns 1 if an attempt is allowed at now_ms, 0 if it must be refused with
 * RATE_LIMITED. An expired block is cleared together with its counter. */
int plung_rate_limiter_check(plung_rate_limiter_t *limiter, uint64_t now_ms);

/** Record a failed attempt; trips the block once max_failures is reached. */
void plung_rate_limiter_fail(plung_rate_limiter_t *limiter, uint64_t now_ms);

/** Successful authentication clears the counter and any block. */
void plung_rate_limiter_reset(plung_rate_limiter_t *limiter);

#ifdef __cplusplus
}
#endif

#endif /* PLUNG_AUTH_H */
