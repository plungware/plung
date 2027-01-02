/*
 * Unix domain sockets (docs/v1.2.0/transport.md §3.1).
 *
 * The directory decides who can take the place of the socket, so it and all
 * directories above it must belong to this user or root, and nobody else may be
 * able to rename anything in them. After that check, no other user can get
 * between the steps below.
 */
#include <plung/plung_address.h>
#include <plung/plung_alloc.h>
#include <plung/plung_auth.h>
#include <plung/plung_io.h>
#include <plung/plung_stream.h>

#include "stream_impl.h"
#ifdef __linux__
#include "local_native.h"
#endif

#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

#ifdef __linux__

#define BACKLOG 128
/* Behind the path of the socket. */
#define LOCK_SUFFIX ".lock"
/* For the lists that the system keeps of users and groups. */
#define ACCOUNT_BUFFER ((size_t)16U * 1024U)

typedef struct unix_listener {
  plung_listener_t base;
  plung_sock_t sock;
  int lock;
  int has_group;
  gid_t group;
  struct sockaddr_un place; /* the path without any links in it */
} unix_listener_t;

/* ------------------------------------------------------------------ */
/* Users and groups                                                    */
/* ------------------------------------------------------------------ */

/* A decimal number that an id can have. Returns 0 or -1. */
static int parse_id(const char *text, uint32_t *out) {
  uint64_t value = 0U;
  size_t i;

  for (i = 0U; text[i] >= '0' && text[i] <= '9' && value < UINT32_MAX; i++) {
    value = value * 10U + (uint64_t)(text[i] - '0');
  }
  /* The largest number means "no change" to chown(). */
  if (i == 0U || text[i] != '\0' || value >= UINT32_MAX) {
    return -1;
  }
  *out = (uint32_t)value;
  return 0;
}

static int find_group(const char *name, gid_t *out) {
  struct group entry;
  struct group *found = NULL;
  uint32_t number = 0U;
  char *buffer;

  if (parse_id(name, &number) == 0) {
    *out = (gid_t)number;
    return 0;
  }
  buffer = (char *)plung_malloc(ACCOUNT_BUFFER);
  if (buffer != NULL && getgrnam_r(name, &entry, buffer, ACCOUNT_BUFFER, &found) == 0 &&
      found != NULL) {
    *out = entry.gr_gid;
  }
  plung_free(buffer);
  return (found != NULL) ? 0 : -1;
}

static int find_user(const char *name, uid_t *out) {
  struct passwd entry;
  struct passwd *found = NULL;
  uint32_t number = 0U;
  char *buffer;

  if (parse_id(name, &number) == 0) {
    *out = (uid_t)number;
    return 0;
  }
  buffer = (char *)plung_malloc(ACCOUNT_BUFFER);
  if (buffer != NULL && getpwnam_r(name, &entry, buffer, ACCOUNT_BUFFER, &found) == 0 &&
      found != NULL) {
    *out = entry.pw_uid;
  }
  plung_free(buffer);
  return (found != NULL) ? 0 : -1;
}

/* Whether the process at the other end had the group of the listener as an
 * additional one when it connected. */
static int peer_has_group(const unix_listener_t *listener, plung_sock_t sock) {
  const size_t room = native_peer_group_count(sock);
  gid_t *groups = (room > 0U) ? (gid_t *)plung_calloc(room, sizeof(gid_t)) : NULL;
  size_t count;
  size_t i;
  int found = 0;

  if (groups == NULL) {
    return 0;
  }
  count = native_peer_groups(sock, groups, room);
  for (i = 0U; i < count && !found; i++) {
    found = groups[i] == listener->group;
  }
  plung_free(groups);
  return found;
}

static int is_allowed(const unix_listener_t *listener, plung_sock_t sock,
                      const struct ucred *peer) {
  if (peer->uid == geteuid() || peer->uid == 0U) {
    return 1;
  }
  return listener->has_group && (peer->gid == listener->group || peer_has_group(listener, sock));
}

/* ------------------------------------------------------------------ */
/* The path                                                            */
/* ------------------------------------------------------------------ */

static int is_ours(const struct stat *st) { return st->st_uid == geteuid() || st->st_uid == 0U; }

/* A directory above may be like /tmp, where everybody can make files, but only
 * their owners can rename them. */
static int is_safe_directory(const char *path, int is_last) {
  struct stat st;

  if (lstat(path, &st) != 0 || !S_ISDIR(st.st_mode) || !is_ours(&st)) {
    return 0;
  }
  return (st.st_mode & (S_IWGRP | S_IWOTH)) == 0U || (!is_last && (st.st_mode & S_ISVTX) != 0U);
}

/* `path` is absolute and without links. */
static int is_safe_path(char *path) {
  size_t i;

  if (!is_safe_directory("/", path[1] == '\0')) {
    return 0;
  }
  for (i = 1U; path[i] != '\0'; i++) {
    if (path[i] == '/') {
      int ok;

      path[i] = '\0';
      ok = is_safe_directory(path, 0);
      path[i] = '/';
      if (!ok) {
        return 0;
      }
    }
  }
  return path[1] == '\0' || is_safe_directory(path, 1);
}

/* Find the directory of `wanted`, check it, and write the real path of the socket
 * to `out`. */
static plung_open_result_t resolve(const char *wanted, struct sockaddr_un *out) {
  const char *name = strrchr(wanted, '/') + 1;
  char directory[PLUNG_ADDRESS_NAME_MAX + 1U];
  char real[NATIVE_PATH_MAX];
  int len;

  if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) {
    return PLUNG_OPEN_OCCUPIED;
  }
  (void)snprintf(directory, sizeof(directory), "%.*s", (int)(name - wanted), wanted);
  if (realpath(directory, real) == NULL || !is_safe_path(real)) {
    return PLUNG_OPEN_DIRECTORY;
  }
  memset(out, 0, sizeof(*out));
  out->sun_family = AF_UNIX;
  len =
      snprintf(out->sun_path, sizeof(out->sun_path), "%s/%s", (real[1] == '\0') ? "" : real, name);
  return (len > 0 && (size_t)len < sizeof(out->sun_path)) ? PLUNG_OPEN_OK : PLUNG_OPEN_DIRECTORY;
}

/* The lock shows that a daemon is running. The file stays when the daemon ends:
 * removing it would let two daemons lock two different files. */
static plung_open_result_t take_lock(const struct sockaddr_un *place, int *out) {
  char path[sizeof(place->sun_path) + sizeof(LOCK_SUFFIX)];
  struct stat st;
  int fd;

  (void)snprintf(path, sizeof(path), "%s%s", place->sun_path, LOCK_SUFFIX);
  fd = open(path, O_RDWR | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC, 0600);
  if (fd < 0) {
    return PLUNG_OPEN_OCCUPIED;
  }
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || !is_ours(&st)) {
    (void)close(fd);
    return PLUNG_OPEN_OCCUPIED;
  }
  if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
    (void)close(fd);
    return PLUNG_OPEN_IN_USE;
  }
  *out = fd;
  return PLUNG_OPEN_OK;
}

/* Somebody may have deleted the lock file of a running daemon. */
static int is_answered(const struct sockaddr_un *place) {
  const int sock = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  int answered = 1;

  if (sock >= 0) {
    answered = connect(sock, (const struct sockaddr *)place, (socklen_t)sizeof(*place)) == 0 ||
               !native_was_refused();
    (void)close(sock);
  }
  return answered;
}

/* A daemon that was killed leaves its socket behind. Called with the lock held. */
static plung_open_result_t remove_leftover(const struct sockaddr_un *place) {
  struct stat st;

  if (lstat(place->sun_path, &st) != 0) {
    return native_was_absent() ? PLUNG_OPEN_OK : PLUNG_OPEN_OCCUPIED;
  }
  if (!S_ISSOCK(st.st_mode) || st.st_uid != geteuid()) {
    return PLUNG_OPEN_OCCUPIED;
  }
  if (is_answered(place)) {
    return PLUNG_OPEN_IN_USE;
  }
  return (unlink(place->sun_path) == 0) ? PLUNG_OPEN_OK : PLUNG_OPEN_OCCUPIED;
}

/* Without a group, only this user and root can connect. */
static int set_access(const unix_listener_t *listener) {
  const char *path = listener->place.sun_path;
  const mode_t mode = listener->has_group ? (mode_t)0660 : (mode_t)0600;
  struct stat st;

  /* A service may not be allowed to call chown at all, and does not need it if its
   * own group is the one. */
  if (listener->has_group &&
      (lstat(path, &st) != 0 ||
       (st.st_gid != listener->group && lchown(path, (uid_t)-1, listener->group) != 0))) {
    return -1;
  }
  if (chmod(path, mode) != 0 || lstat(path, &st) != 0) {
    return -1;
  }
  return (S_ISSOCK(st.st_mode) && (st.st_mode & 07777U) == mode && st.st_uid == geteuid() &&
          (!listener->has_group || st.st_gid == listener->group))
             ? 0
             : -1;
}

/* ------------------------------------------------------------------ */
/* Listener                                                            */
/* ------------------------------------------------------------------ */

static void unix_close(plung_listener_t *base) {
  unix_listener_t *listener = (unix_listener_t *)base;

  if (listener->sock != PLUNG_INVALID_SOCK) {
    (void)unlink(listener->place.sun_path); /* ours, as long as the lock is held */
    plung_socket_close(listener->sock);
  }
  if (listener->lock >= 0) {
    (void)close(listener->lock);
  }
  plung_free(listener);
}

static int unix_watch(plung_listener_t *base, plung_pollfd_t *fd) {
  return listener_watch_socket(((unix_listener_t *)base)->sock, fd);
}

static int unix_ready(plung_listener_t *base, unsigned int revents) {
  (void)base;
  return revents != 0U;
}

static void make_peer(uid_t user, plung_peer_t *out) {
  const uint32_t number = (uint32_t)user;

  memset(out, 0, sizeof(*out));
  out->len = (uint8_t)sizeof(number);
  out->id[0] = (uint8_t)(number >> 24);
  out->id[1] = (uint8_t)(number >> 16);
  out->id[2] = (uint8_t)(number >> 8);
  out->id[3] = (uint8_t)number;
}

static int unix_accept(plung_listener_t *base, plung_stream_t **out) {
  const unix_listener_t *listener = (const unix_listener_t *)base;
  plung_sock_t sock = PLUNG_INVALID_SOCK;
  struct ucred credentials;
  plung_peer_t peer;
  int rc = plung_socket_accept(listener->sock, &sock);

  if (rc != PLUNG_IO_OK) {
    return rc;
  }
  if (native_peer(sock, &credentials) != 0 || !is_allowed(listener, sock, &credentials)) {
    plung_socket_close(sock);
    return PLUNG_IO_WOULDBLOCK;
  }
  make_peer(credentials.uid, &peer);
  *out = stream_from_socket(sock, &peer);
  return (*out != NULL) ? PLUNG_IO_OK : PLUNG_IO_EXHAUSTED;
}

static const listener_ops_t unix_ops = {
    .close = unix_close,
    .watch = unix_watch,
    .ready = unix_ready,
    .accept = unix_accept,
};

/* Nobody can connect before listen(), so the access is set by then. */
static plung_open_result_t bind_socket(unix_listener_t *listener) {
  const int sock = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);

  if (sock < 0) {
    return PLUNG_OPEN_FAILED;
  }
  if (bind(sock, (const struct sockaddr *)&listener->place, (socklen_t)sizeof(listener->place)) !=
      0) {
    (void)close(sock);
    return PLUNG_OPEN_IN_USE;
  }
  listener->sock = sock;
  if (set_access(listener) != 0) {
    return PLUNG_OPEN_ACCOUNT;
  }
  return (listen(sock, BACKLOG) == 0) ? PLUNG_OPEN_OK : PLUNG_OPEN_FAILED;
}

plung_open_result_t local_listen(const plung_listen_opts_t *opts, plung_listener_t **out) {
  unix_listener_t *listener;
  plung_open_result_t rc;

  if (opts->allowed_count > 1U) {
    return PLUNG_OPEN_ACCOUNT; /* a file has one group */
  }
  listener = (unix_listener_t *)plung_calloc(1U, sizeof(*listener));
  if (listener == NULL) {
    return PLUNG_OPEN_FAILED;
  }
  listener->base.ops = &unix_ops;
  listener->base.address = *opts->address;
  listener->sock = PLUNG_INVALID_SOCK;
  listener->lock = -1;
  listener->has_group = opts->allowed_count == 1U;
  rc = (listener->has_group && find_group(opts->allowed[0], &listener->group) != 0)
           ? PLUNG_OPEN_ACCOUNT
           : resolve(opts->address->name, &listener->place);
  if (rc == PLUNG_OPEN_OK) {
    rc = take_lock(&listener->place, &listener->lock);
  }
  if (rc == PLUNG_OPEN_OK) {
    rc = remove_leftover(&listener->place);
  }
  if (rc == PLUNG_OPEN_OK) {
    rc = bind_socket(listener);
  }
  if (rc != PLUNG_OPEN_OK) {
    unix_close(&listener->base);
    return rc;
  }
  *out = &listener->base;
  return PLUNG_OPEN_OK;
}

/* ------------------------------------------------------------------ */
/* Client                                                              */
/* ------------------------------------------------------------------ */

/* The system remembers who called listen(), so this cannot be fooled by what
 * happens to the path meanwhile. */
static plung_open_result_t check_server(const char *server_user, plung_sock_t sock) {
  struct ucred server;
  uid_t expected = geteuid();

  if (server_user != NULL && find_user(server_user, &expected) != 0) {
    return PLUNG_OPEN_ACCOUNT;
  }
  if (native_peer(sock, &server) != 0) {
    return PLUNG_OPEN_ABSENT;
  }
  return (server.uid == expected || (server_user == NULL && server.uid == 0U))
             ? PLUNG_OPEN_OK
             : PLUNG_OPEN_STRANGER;
}

plung_open_result_t local_connect(const plung_connect_opts_t *opts, plung_stream_t **out) {
  struct sockaddr_un place;
  plung_open_result_t rc;
  plung_sock_t sock;

  memset(&place, 0, sizeof(place));
  place.sun_family = AF_UNIX;
  memcpy(place.sun_path, opts->address->name, strlen(opts->address->name)); /* at most 107 */
  sock = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (sock == PLUNG_INVALID_SOCK) {
    return PLUNG_OPEN_FAILED;
  }
  /* While the daemon has no room for more connections, this waits. */
  native_limit_connect(sock);
  rc = (connect(sock, (const struct sockaddr *)&place, (socklen_t)sizeof(place)) == 0)
           ? check_server(opts->server_user, sock)
           : PLUNG_OPEN_ABSENT;
  if (rc == PLUNG_OPEN_OK && plung_socket_set_nonblocking(sock) != 0) {
    rc = PLUNG_OPEN_FAILED;
  }
  if (rc != PLUNG_OPEN_OK) {
    plung_socket_close(sock);
    return rc;
  }
  *out = stream_from_socket(sock, NULL);
  return (*out != NULL) ? PLUNG_OPEN_OK : PLUNG_OPEN_FAILED;
}

#else /* another system: no way to ask who is at the other end */

plung_open_result_t local_listen(const plung_listen_opts_t *opts, plung_listener_t **out) {
  (void)opts;
  (void)out;
  return PLUNG_OPEN_UNSUPPORTED;
}

plung_open_result_t local_connect(const plung_connect_opts_t *opts, plung_stream_t **out) {
  (void)opts;
  (void)out;
  return PLUNG_OPEN_UNSUPPORTED;
}

#endif /* __linux__ */
