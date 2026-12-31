/* POSIX half of the database files, see db_file.h and plung_db.h. */
#ifndef _WIN32

#include <plung/plung_alloc.h>
#include <plung/plung_db.h>
#include <plung/plung_status.h>

#include "db_file.h"

#include <fcntl.h>
#include <stddef.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

char *plung_db_path_utf8(const char *path) {
  size_t size = strlen(path) + 1U;
  char *copy = (char *)plung_malloc(size);

  if (copy != NULL) {
    memcpy(copy, path, size);
  }
  return copy;
}

/* Same owner, group and mode. Changing the owner first keeps the file closed
 * to others until everything is right. */
static int copy_permissions(int fd, const char *like) {
  struct stat wanted;
  struct stat now;

  if (stat(like, &wanted) != 0 || fstat(fd, &now) != 0) {
    return PLUNG_ERR_IO;
  }
  if ((wanted.st_uid != now.st_uid || wanted.st_gid != now.st_gid) &&
      fchown(fd, wanted.st_uid, wanted.st_gid) != 0) {
    return PLUNG_ERR_PERM;
  }
  return (fchmod(fd, wanted.st_mode & 0777) == 0) ? PLUNG_OK : PLUNG_ERR_PERM;
}

int plung_db_create_file(const plung_db_new_file_t *file) {
  int fd;
  int rc = PLUNG_OK;

  if (file->path == NULL) {
    return PLUNG_ERR_ARG;
  }
  fd = open(file->path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, S_IRUSR | S_IWUSR);
  if (fd < 0) {
    struct stat existing;
    return (lstat(file->path, &existing) == 0) ? PLUNG_ERR_STATE : PLUNG_ERR_IO;
  }
  if (file->like != NULL) {
    rc = copy_permissions(fd, file->like);
  }
  if (close(fd) != 0 && rc == PLUNG_OK) {
    rc = PLUNG_ERR_IO;
  }
  if (rc != PLUNG_OK) {
    (void)unlink(file->path);
  }
  return rc;
}

void plung_db_remove_file(const char *path) { (void)unlink(path); }

#endif /* !_WIN32 */
