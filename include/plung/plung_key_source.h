/**
 * @file
 * Sources of a 256-bit secret (decisions.md #10): the master key and the
 * client token. v1 has the file source; PKCS#11 and KMS can follow behind the
 * same struct. Secrets live in files, never in the environment.
 *
 * Lifecycle (security.md §5.1): create -> load() once at start -> use ->
 * unload() -> destroy.
 *
 * The file source accepts exactly this, and fails closed on anything else:
 *   - the RFC 4648 base64 encoding of 32 bytes: 44 characters, canonical
 *     padding, no whitespace, not even a trailing newline;
 *   - a regular file, never a symbolic link or reparse point;
 *   - POSIX: mode 0600, owned by the daemon's user or by root;
 *   - Windows: owned by the daemon's account, SYSTEM or Administrators, and a
 *     DACL that grants access to nobody else.
 *
 * All checks are made on the opened file, so swapping the path afterwards has
 * no effect. The directories leading to the file are not checked: keep them
 * writable for administrators only.
 */
#ifndef PLUNG_KEY_SOURCE_H
#define PLUNG_KEY_SOURCE_H

#include <plung/plung_bytes.h>
#include <plung/plung_crypto.h>

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Outcome of locking the most recently loaded key into memory. */
typedef enum plung_key_lock {
  PLUNG_KEY_LOCK_NONE = -1,  /**< nothing is loaded */
  PLUNG_KEY_LOCK_FAILED = 0, /**< the platform refused; the key may be swapped */
  PLUNG_KEY_LOCK_OK = 1      /**< locked with mlock() or VirtualLock() */
} plung_key_lock_t;

#define PLUNG_KEYCAP_FILE 0x1u /**< the key comes from a file */

/** A source of one secret: a small vtable plus its private state. */
typedef struct plung_key_source {
  const char *name; /**< source type for diagnostics, never the path */
  uint32_t caps;    /**< PLUNG_KEYCAP_* bits */
  /** Load the secret into `out` and try to lock that memory. Returns PLUNG_OK
   * or, with `out` zeroed: PLUNG_ERR_IO (missing or unreadable),
   * PLUNG_ERR_PERM (wrong kind of file, owner or permissions), PLUNG_ERR_KEY
   * (wrong content) or PLUNG_ERR_ARG. */
  int (*load)(struct plung_key_source *source, uint8_t out[PLUNG_KEY_LEN]);
  /** Whether the memory of the last load() is locked. Locking is best effort,
   * so the caller has to log PLUNG_KEY_LOCK_FAILED. Locks apply to whole pages
   * and do not nest: unload() of one key ends the lock of others on its page. */
  plung_key_lock_t (*lock_status)(const struct plung_key_source *source);
  /** Zero `key` and undo the lock. Call it for every loaded buffer. */
  void (*unload)(struct plung_key_source *source, uint8_t key[PLUNG_KEY_LEN]);
  /** Free the source. Does not touch keys that are still loaded. */
  void (*destroy)(struct plung_key_source *source);
  void *ctx; /**< private to the implementation */
} plung_key_source_t;

/**
 * File source for `path`. Returns NULL for a NULL or empty path or if memory
 * is exhausted; problems with the file are reported by load(). Free it with
 * plung_key_source_file_destroy().
 */
plung_key_source_t *plung_key_source_file_create(const char *path);
/** Free a source made by plung_key_source_file_create(). Accepts NULL. */
void plung_key_source_file_destroy(plung_key_source_t *source);

/** Read a whole file that must be as private as the one of a key: same kind, owner
 * and permissions. For secrets with another format. Returns PLUNG_OK, or
 * PLUNG_ERR_IO, PLUNG_ERR_PERM or PLUNG_ERR_KEY (too long) with `out` zeroed. */
int plung_secret_file_read(const char *path, plung_buf_t *out);
/** Read a whole file that everybody may read, but that only its owner (who is the
 * one of a key) and administrators can change. For certificates. Returns the
 * same. */
int plung_trusted_file_read(const char *path, plung_buf_t *out);

#ifdef __cplusplus
}
#endif

#endif /* PLUNG_KEY_SOURCE_H */
