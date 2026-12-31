/**
 * @file
 * Threads, mutexes and condition variables: a small layer over pthreads and
 * the Win32 primitives, because C11 threads are missing on some of the
 * supported platforms.
 *
 * Creating something returns PLUNG_OK or PLUNG_ERR_NOMEM. The other calls
 * cannot fail for an object that was created and is used correctly.
 */
#ifndef PLUNG_THREAD_H
#define PLUNG_THREAD_H

#include <plung/plung_status.h>

#include <stdint.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <pthread.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

/** A non-recursive lock. */
typedef struct plung_mutex {
#ifdef _WIN32
  SRWLOCK native; /**< platform object */
#else
  pthread_mutex_t native; /**< platform object */
#endif
} plung_mutex_t;

/** A condition variable. Its time limits use a clock that never jumps. */
typedef struct plung_cond {
#ifdef _WIN32
  CONDITION_VARIABLE native; /**< platform object */
#else
  pthread_cond_t native; /**< platform object */
#endif
} plung_cond_t;

/** What a thread runs. */
typedef void (*plung_thread_fn)(void *arg);

/** A thread that was started and has to be joined. It must stay at the same
 * address until then. */
typedef struct plung_thread {
#ifdef _WIN32
  HANDLE native; /**< platform object */
#else
  pthread_t native; /**< platform object */
#endif
  plung_thread_fn body; /**< function the thread runs */
  void *arg;            /**< its argument */
} plung_thread_t;

/** Create a mutex. */
int plung_mutex_init(plung_mutex_t *mutex);
/** Free a mutex that nobody holds. */
void plung_mutex_destroy(plung_mutex_t *mutex);
/** Wait for the lock and take it. */
void plung_mutex_lock(plung_mutex_t *mutex);
/** Give the lock back. */
void plung_mutex_unlock(plung_mutex_t *mutex);

/** Create a condition variable. */
int plung_cond_init(plung_cond_t *cond);
/** Free a condition variable that nobody waits on. */
void plung_cond_destroy(plung_cond_t *cond);
/** Wake one waiter. */
void plung_cond_signal(plung_cond_t *cond);
/** Wake all waiters. */
void plung_cond_broadcast(plung_cond_t *cond);
/** Wait for a wake-up, with the mutex released meanwhile. May return without
 * one, so callers check their condition in a loop. */
void plung_cond_wait(plung_cond_t *cond, plung_mutex_t *mutex);
/** The same, but at most about `limit_ms` milliseconds. */
void plung_cond_wait_ms(plung_cond_t *cond, plung_mutex_t *mutex, uint32_t limit_ms);

/** Run body(arg) on a new thread. */
int plung_thread_start(plung_thread_t *thread, plung_thread_fn body, void *arg);
/** Wait until the thread has ended. Call it exactly once. */
void plung_thread_join(plung_thread_t *thread);

/** Number of processors available, at least 1. */
uint32_t plung_cpu_count(void);

#ifdef __cplusplus
}
#endif

#endif /* PLUNG_THREAD_H */
