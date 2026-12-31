/**
 * @file
 * Master-key source interface (decision #10: pluggable, file default for
 * v1, PKCS#11/KMS later; secrets live in files, never in ENV).
 *
 * Lifecycle (security.md §5.1):
 *   create(path) -> load() once at daemon start -> ... -> unload() ->
 * destroy(). load() fails CLOSED on every violation: missing file,
 * malformed base64, wrong length, loose permissions, symlinked path.
 *
 * The file implementation decodes RFC 4648 base64 of EXACTLY 32 bytes
 * with a strict parser (no whitespace, canonical padding, exact length)
 * into the caller's buffer, then best-effort mlock()s it (result
 * reported, never assumed). unload() explicitly zeroes the caller's
 * buffer. The source keeps no copy of the key after load() returns.
 */
#ifndef PLUNG_KEY_SOURCE_H
#define PLUNG_KEY_SOURCE_H

#include <plung/plung_crypto.h>
#include <plung/plung_status.h>

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** How thoroughly file permissions could be verified (honest report —
 * the POSIX path checks the exact mode; the Windows path is best-effort). */
typedef enum plung_perm_check {
  PLUNG_PERM_UNAVAILABLE = 0, /**< could not verify -> load() fails closed */
  PLUNG_PERM_BEST_EFFORT = 1, /**< Windows: no broad-access ACE found */
  PLUNG_PERM_EXACT = 2        /**< POSIX: st_mode == 0600 verified */
} plung_perm_check_t;

/** A master-key source: a small vtable plus its private state. */
typedef struct plung_key_source {
  const char *name; /**< source type for diagnostics, never the path */
  uint32_t caps;    /**< PLUNG_KEYCAP_* — updated by load() */
  /** Load exactly PLUNG_KEY_LEN bytes into `out`. 0 = success; any
   * violation returns a negative plung_status_t and writes nothing. */
  int (*load)(struct plung_key_source *source, uint8_t out[PLUNG_KEY_LEN]);
  /** Best-effort lock report from the most recent load(): 1 locked,
   * 0 attempted-and-failed (platform refused; reported, not fatal),
   * -1 not attempted. */
  int (*mlock_status)(const struct plung_key_source *source);
  /** Permission-check depth of the most recent load(). */
  plung_perm_check_t (*perm_check)(const struct plung_key_source *source);
  /** Explicitly zero `key` (munlock best-effort) — call on shutdown. */
  void (*unload)(struct plung_key_source *source, uint8_t key[PLUNG_KEY_LEN]);
  /** Release the source (does NOT zero a key still held by the caller). */
  void (*destroy)(struct plung_key_source *source);
  void *ctx; /**< private to the implementation */
} plung_key_source_t;

#define PLUNG_KEYCAP_FILE 0x1u  /**< the key comes from a file */
#define PLUNG_KEYCAP_MLOCK 0x2u /**< set by load() when mlock succeeded */

/**
 * File-backed source for `path` (config key `master_key_file`).
 * Returns NULL only on allocation failure or a NULL/empty path; file
 * problems surface from load() so the caller sees the exact reason.
 * Ownership: caller frees with plung_key_source_file_destroy().
 */
plung_key_source_t *plung_key_source_file_create(const char *path);
/** Free a source made by plung_key_source_file_create(). Accepts NULL. */
void plung_key_source_file_destroy(plung_key_source_t *source);

#ifdef __cplusplus
}
#endif

#endif /* PLUNG_KEY_SOURCE_H */
