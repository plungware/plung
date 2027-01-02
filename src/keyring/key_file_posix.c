/* POSIX half of the file key source, see key_file.h. */
#ifndef _WIN32

#include <plung/plung_bytes.h>
#include <plung/plung_status.h>

#include "key_file.h"

#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

/* Mode 0600 also rules out access through an ACL: its mask is what the group
 * bits show. Root can read and replace everything anyway. */
static int is_private_file(int fd) {
  struct stat st;

  return fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 07777) == 0600 &&
         (st.st_uid == geteuid() || st.st_uid == 0);
}

/* A program for certificates often leaves a link to the newest one, so a link is
 * followed. What counts is the file behind it. */
static int is_trusted_file(int fd) {
  struct stat st;

  return fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & (S_IWGRP | S_IWOTH)) == 0U &&
         (st.st_uid == geteuid() || st.st_uid == 0);
}

static int read_all(int fd, plung_buf_t *raw) {
  raw->len = 0U;
  while (raw->len < raw->cap) {
    ssize_t got = read(fd, raw->ptr + raw->len, raw->cap - raw->len);

    if (got < 0) {
      return PLUNG_ERR_IO;
    }
    if (got == 0) {
      return PLUNG_OK;
    }
    raw->len += (size_t)got;
  }
  return PLUNG_ERR_KEY; /* the buffer is full, so the file is too long */
}

int plung_key_file_read(const char *path, plung_buf_t *raw) {
  /* O_NOFOLLOW refuses a symlink. O_NONBLOCK keeps a FIFO from blocking the
   * open until someone writes to it; it has no effect on regular files. */
  int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
  int rc;

  if (fd < 0) {
    return PLUNG_ERR_IO;
  }
  rc = is_private_file(fd) ? read_all(fd, raw) : PLUNG_ERR_PERM;
  (void)close(fd);
  return rc;
}

int plung_key_public_file_read(const char *path, plung_buf_t *raw) {
  int fd = open(path, O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
  int rc;

  if (fd < 0) {
    return PLUNG_ERR_IO;
  }
  rc = is_trusted_file(fd) ? read_all(fd, raw) : PLUNG_ERR_PERM;
  (void)close(fd);
  return rc;
}

int plung_key_memory_lock(uint8_t *mem, size_t len) { return mlock(mem, len) == 0; }

void plung_key_memory_unlock(uint8_t *mem, size_t len) { (void)munlock(mem, len); }

#endif /* !_WIN32 */
