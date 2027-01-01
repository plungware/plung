/*
 * Memory for keys that stay as long as the daemon runs, see plung_mem.h. Each
 * allocation has pages of its own: locks apply to whole pages and do not nest,
 * so on a shared page freeing one key would end the lock of another.
 */
#include <plung/plung_mem.h>

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <sys/mman.h>
#include <sys/resource.h>
#include <unistd.h>
#endif

static atomic_int not_locked; /* locking has failed at least once */

/* Rounded up to whole pages; 0 if that is not possible. */
static size_t whole_pages(size_t size) {
  size_t page;
#ifdef _WIN32
  SYSTEM_INFO info;

  GetSystemInfo(&info);
  page = (size_t)info.dwPageSize;
#else
  page = (size_t)sysconf(_SC_PAGESIZE);
#endif
  return (size == 0U || size > SIZE_MAX - page) ? 0U : (size + page - 1U) / page * page;
}

#ifdef _WIN32

static void *get_pages(size_t len) {
  void *mem = VirtualAlloc(NULL, len, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);

  if (mem != NULL && !VirtualLock(mem, len)) {
    atomic_store(&not_locked, 1);
  }
  return mem;
}

/* Releasing the pages ends the lock. */
static void drop_pages(void *mem, size_t len) {
  (void)len;
  (void)VirtualFree(mem, 0U, MEM_RELEASE);
}

void plung_forbid_core_dumps(void) {} /* only Windows Error Reporting makes any */

#else

static void *get_pages(size_t len) {
  void *mem = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

  if (mem == MAP_FAILED) {
    return NULL;
  }
  if (mlock(mem, len) != 0) {
    atomic_store(&not_locked, 1);
  }
#ifdef MADV_DONTDUMP
  (void)madvise(mem, len, MADV_DONTDUMP);
#endif
  return mem;
}

static void drop_pages(void *mem, size_t len) { (void)munmap(mem, len); }

void plung_forbid_core_dumps(void) {
  const struct rlimit none = {0, 0};

  (void)setrlimit(RLIMIT_CORE, &none);
}

#endif

void *plung_secret_alloc(size_t size) {
  size_t len = whole_pages(size);

  return (len > 0U) ? get_pages(len) : NULL;
}

void plung_secret_free(void *mem, size_t size) {
  if (mem != NULL) {
    plung_memzero(mem, size); /* while it is still locked */
    drop_pages(mem, whole_pages(size));
  }
}

int plung_secret_all_locked(void) { return atomic_load(&not_locked) == 0; }
