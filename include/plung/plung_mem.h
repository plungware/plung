/**
 * @file
 * Handling of secret material (docs/v1/decisions.md #14, security.md §8.5).
 *
 * Zeroization: a plain memset() may be optimized away once the buffer is dead —
 * plung_memzero() may not be. Use it for every key, DEK, KEK, and master-key
 * buffer on release (keyring snapshot teardown, key-source unload, test scratch
 * keys).
 *
 * Keys that stay in memory as long as the daemon runs belong into memory from
 * plung_secret_alloc(), which does not reach the swap file. A swap file is data
 * at rest just like the database.
 */
#ifndef PLUNG_MEM_H
#define PLUNG_MEM_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Zero `len` bytes at `p` with a barrier the optimizer cannot remove.
 * Accepts p == NULL only when len == 0 (no-op). */
void plung_memzero(void *p, size_t len);

/**
 * Zero the unused stack below the caller, for 8 KiB. To be called after a
 * function of OpenSSL that got a key: its assembly code may keep copies of keys in
 * its stack frames and not wipe them, as ChaCha20-Poly1305 does on Linux.
 */
void plung_stack_wipe(void);

/**
 * Zeroed memory for long-lived keys, in pages of its own. They are locked, so
 * they are not written to the swap file, and on Linux they are left out of core
 * dumps. Locking is best effort, see plung_secret_all_locked(). Returns NULL if
 * size is 0 or there is no memory.
 */
void *plung_secret_alloc(size_t size);
/** Zero and free memory of plung_secret_alloc(); `size` is the size that was
 * asked for. Accepts NULL. */
void plung_secret_free(void *mem, size_t size);
/** 0 if the system has refused to lock an allocation since the start of the
 * process; the caller has to log it. */
int plung_secret_all_locked(void);

/** Keep the system from writing the memory of this process to a file when it
 * crashes. Best effort, and without effect on Windows. */
void plung_forbid_core_dumps(void);

#ifdef __cplusplus
}
#endif

#endif /* PLUNG_MEM_H */
