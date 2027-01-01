/*
 * The few system names test_support.c and perf_util.c need whose real home is a
 * private glibc header, so that no portable include provides them by name. Same
 * arrangement as src/transport/plung_native.h; keep it to such names only.
 */
#ifndef PLUNG_TEST_NATIVE_H
#define PLUNG_TEST_NATIVE_H

#include <plung/plung_io.h>

#ifdef _WIN32
#include <winsock2.h>
typedef int native_socklen_t;
#else
#include <pthread.h>
#include <sys/socket.h>
#include <time.h>
typedef pthread_t native_thread_t;
typedef socklen_t native_socklen_t;
#endif

/* Make the next close discard unsent data and send a reset. */
static inline void native_reset_on_close(plung_sock_t sock) {
  struct linger option;

  option.l_onoff = 1;
  option.l_linger = 0;
  (void)setsockopt(sock, SOL_SOCKET, SO_LINGER, (const char *)&option,
                   (native_socklen_t)sizeof(option));
}

#ifndef _WIN32
/* A clock that never jumps. */
static inline struct timespec native_monotonic_now(void) {
  struct timespec now = {0, 0};

  (void)clock_gettime(CLOCK_MONOTONIC, &now);
  return now;
}
#endif

#endif /* PLUNG_TEST_NATIVE_H */
