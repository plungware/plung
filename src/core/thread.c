/* Threads and locks, see include/plung/plung_thread.h. */
#include <plung/plung_status.h>
#include <plung/plung_thread.h>

#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32

#include <process.h>

int plung_mutex_init(plung_mutex_t *mutex) {
  InitializeSRWLock(&mutex->native);
  return PLUNG_OK;
}

void plung_mutex_destroy(plung_mutex_t *mutex) { (void)mutex; }
void plung_mutex_lock(plung_mutex_t *mutex) { AcquireSRWLockExclusive(&mutex->native); }
void plung_mutex_unlock(plung_mutex_t *mutex) { ReleaseSRWLockExclusive(&mutex->native); }

int plung_cond_init(plung_cond_t *cond) {
  InitializeConditionVariable(&cond->native);
  return PLUNG_OK;
}

void plung_cond_destroy(plung_cond_t *cond) { (void)cond; }
void plung_cond_signal(plung_cond_t *cond) { WakeConditionVariable(&cond->native); }
void plung_cond_broadcast(plung_cond_t *cond) { WakeAllConditionVariable(&cond->native); }

void plung_cond_wait(plung_cond_t *cond, plung_mutex_t *mutex) {
  (void)SleepConditionVariableSRW(&cond->native, &mutex->native, INFINITE, 0U);
}

void plung_cond_wait_ms(plung_cond_t *cond, plung_mutex_t *mutex, uint32_t limit_ms) {
  /* INFINITE is the largest value. */
  DWORD limit = (limit_ms == INFINITE) ? INFINITE - 1U : (DWORD)limit_ms;
  (void)SleepConditionVariableSRW(&cond->native, &mutex->native, limit, 0U);
}

static unsigned int __stdcall thread_main(void *arg) {
  const plung_thread_t *thread = (const plung_thread_t *)arg;
  thread->body(thread->arg);
  return 0U;
}

int plung_thread_start(plung_thread_t *thread, plung_thread_fn body, void *arg) {
  uintptr_t handle;

  thread->body = body;
  thread->arg = arg;
  handle = _beginthreadex(NULL, 0U, thread_main, thread, 0U, NULL);
  if (handle == 0U) {
    return PLUNG_ERR_NOMEM;
  }
  thread->native = (HANDLE)handle;
  return PLUNG_OK;
}

void plung_thread_join(plung_thread_t *thread) {
  (void)WaitForSingleObject(thread->native, INFINITE);
  (void)CloseHandle(thread->native);
}

uint32_t plung_cpu_count(void) {
  SYSTEM_INFO info;
  GetSystemInfo(&info);
  return (info.dwNumberOfProcessors > 0U) ? (uint32_t)info.dwNumberOfProcessors : 1U;
}

#else /* POSIX */

#include "thread_posix.h"

#include <pthread.h>
#include <unistd.h>

int plung_mutex_init(plung_mutex_t *mutex) {
  return (pthread_mutex_init(&mutex->native, NULL) == 0) ? PLUNG_OK : PLUNG_ERR_NOMEM;
}

void plung_mutex_destroy(plung_mutex_t *mutex) { (void)pthread_mutex_destroy(&mutex->native); }
void plung_mutex_lock(plung_mutex_t *mutex) { (void)pthread_mutex_lock(&mutex->native); }
void plung_mutex_unlock(plung_mutex_t *mutex) { (void)pthread_mutex_unlock(&mutex->native); }

int plung_cond_init(plung_cond_t *cond) {
  return (native_cond_init(&cond->native) == 0) ? PLUNG_OK : PLUNG_ERR_NOMEM;
}

void plung_cond_destroy(plung_cond_t *cond) { (void)pthread_cond_destroy(&cond->native); }
void plung_cond_signal(plung_cond_t *cond) { (void)pthread_cond_signal(&cond->native); }
void plung_cond_broadcast(plung_cond_t *cond) { (void)pthread_cond_broadcast(&cond->native); }

void plung_cond_wait(plung_cond_t *cond, plung_mutex_t *mutex) {
  (void)pthread_cond_wait(&cond->native, &mutex->native);
}

void plung_cond_wait_ms(plung_cond_t *cond, plung_mutex_t *mutex, uint32_t limit_ms) {
  native_cond_wait_ms(&cond->native, &mutex->native, limit_ms);
}

static void *thread_main(void *arg) {
  const plung_thread_t *thread = (const plung_thread_t *)arg;
  thread->body(thread->arg);
  return NULL;
}

int plung_thread_start(plung_thread_t *thread, plung_thread_fn body, void *arg) {
  thread->body = body;
  thread->arg = arg;
  return (pthread_create(&thread->native, NULL, thread_main, thread) == 0) ? PLUNG_OK
                                                                           : PLUNG_ERR_NOMEM;
}

void plung_thread_join(plung_thread_t *thread) { (void)pthread_join(thread->native, NULL); }

uint32_t plung_cpu_count(void) {
  long count = sysconf(_SC_NPROCESSORS_ONLN);
  return (count > 0 && count <= 65536) ? (uint32_t)count : 1U;
}

#endif /* _WIN32 */
