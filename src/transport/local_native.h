/*
 * What local_posix.c needs of Linux itself. Private to that file.
 */
#ifndef PLUNG_LOCAL_NATIVE_H
#define PLUNG_LOCAL_NATIVE_H

#include <plung/plung_io.h>

#include <errno.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>

/* Longest path that realpath() gives, with the NUL. */
#define NATIVE_PATH_MAX PATH_MAX
/* More groups than this are not looked at; Linux allows 65536. */
#define NATIVE_GROUPS_MAX 65536U

/* The user and group of the process that called connect() or listen() at the other
 * end. Returns 0 or -1. */
static inline int native_peer(plung_sock_t sock, struct ucred *out) {
  socklen_t len = (socklen_t)sizeof(*out);
  return (getsockopt(sock, SOL_SOCKET, SO_PEERCRED, out, &len) == 0 && len == sizeof(*out)) ? 0
                                                                                            : -1;
}

/* How many additional groups that process had, 0 if there is no telling. */
static inline size_t native_peer_group_count(plung_sock_t sock) {
  gid_t none = 0;
  socklen_t size = 0;

  /* Without room it fails, and says how much it needs. */
  return (getsockopt(sock, SOL_SOCKET, SO_PEERGROUPS, &none, &size) != 0 && errno == ERANGE &&
          size <= NATIVE_GROUPS_MAX * sizeof(gid_t))
             ? size / sizeof(gid_t)
             : 0U;
}

/* The same groups, at most `count`. Returns their number. */
static inline size_t native_peer_groups(plung_sock_t sock, gid_t *groups, size_t count) {
  socklen_t size = (socklen_t)(count * sizeof(gid_t));
  return (getsockopt(sock, SOL_SOCKET, SO_PEERGROUPS, groups, &size) == 0) ? size / sizeof(gid_t)
                                                                           : 0U;
}

/* How long connect() waits while the listener has no room. */
#define NATIVE_CONNECT_LIMIT_S 5

static inline void native_limit_connect(plung_sock_t sock) {
  const struct timeval limit = {NATIVE_CONNECT_LIMIT_S, 0};
  (void)setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &limit, (socklen_t)sizeof(limit));
}

/* Why the last call failed: nobody listens, or no such file. */
static inline int native_was_refused(void) { return errno == ECONNREFUSED; }
static inline int native_was_absent(void) { return errno == ENOENT; }

#endif /* PLUNG_LOCAL_NATIVE_H */
