/*
 * Platform half of the file key source: open a secret file safely and lock
 * memory. Implemented by key_file_posix.c and key_file_win.c.
 */
#ifndef PLUNG_KEY_FILE_H
#define PLUNG_KEY_FILE_H

#include <plung/plung_bytes.h>

#include <stddef.h>
#include <stdint.h>

/*
 * Read the whole file into `raw`. Kind, owner and permissions are checked on
 * the opened file before anything is read. Returns PLUNG_OK, PLUNG_ERR_IO,
 * PLUNG_ERR_PERM, or PLUNG_ERR_KEY if the file does not fit. `raw` may hold
 * part of the secret after a failure; the caller wipes it either way.
 */
int plung_key_file_read(const char *path, plung_buf_t *raw);

/* The same for a file that is no secret: others may read it, but not change it. */
int plung_key_public_file_read(const char *path, plung_buf_t *raw);

/* Keep memory out of the swap or page file. Returns 1 if it worked. */
int plung_key_memory_lock(uint8_t *mem, size_t len);
void plung_key_memory_unlock(uint8_t *mem, size_t len);

#ifdef _WIN32
/* The owner and DACL rules, on a self-relative or absolute security
 * descriptor. Separate, so that tests can try owners a test may not set. */
int plung_key_descriptor_is_private(void *descriptor);
#endif

#endif /* PLUNG_KEY_FILE_H */
