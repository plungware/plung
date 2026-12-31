/* The parts of thread.c that depend on the clock of a condition variable. */
#ifndef PLUNG_THREAD_POSIX_H
#define PLUNG_THREAD_POSIX_H

#include <pthread.h>
#include <stdint.h>
#include <time.h>

/* Returns 0 or -1. */
static inline int native_cond_init(pthread_cond_t *cond) {
#ifdef __APPLE__
  /* No choice of clock here; the waits below are relative instead. */
  return (pthread_cond_init(cond, NULL) == 0) ? 0 : -1;
#else
  pthread_condattr_t attr;
  int rc = -1;

  if (pthread_condattr_init(&attr) != 0) {
    return -1;
  }
  if (pthread_condattr_setclock(&attr, CLOCK_MONOTONIC) == 0 &&
      pthread_cond_init(cond, &attr) == 0) {
    rc = 0;
  }
  (void)pthread_condattr_destroy(&attr);
  return rc;
#endif
}

/* May return early: callers loop on their condition. */
static inline void native_cond_wait_ms(pthread_cond_t *cond, pthread_mutex_t *mutex,
                                       uint32_t limit_ms) {
  struct timespec when = {0};

#ifdef __APPLE__
  when.tv_sec = (time_t)(limit_ms / 1000U);
  when.tv_nsec = (long)(limit_ms % 1000U) * 1000000L;
  (void)pthread_cond_timedwait_relative_np(cond, mutex, &when);
#else
  if (clock_gettime(CLOCK_MONOTONIC, &when) != 0) {
    return;
  }
  when.tv_sec += (time_t)(limit_ms / 1000U);
  when.tv_nsec += (long)(limit_ms % 1000U) * 1000000L;
  if (when.tv_nsec >= 1000000000L) {
    when.tv_sec += 1;
    when.tv_nsec -= 1000000000L;
  }
  (void)pthread_cond_timedwait(cond, mutex, &when);
#endif
}

#endif /* PLUNG_THREAD_POSIX_H */
