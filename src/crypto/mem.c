/*
 * Explicit zeroization (include/plung/plung_mem.h) — decisions.md #14,
 * security.md §8.5. Uses the platform's guaranteed-not-elided wipe:
 * SecureZeroMemory (Windows) / explicit_bzero (glibc, BSD, macOS), with a
 * volatile-byte fallback so no platform can silently get a plain memset.
 */
#include <plung/plung_mem.h>

#include <stddef.h>

#ifdef _WIN32
#include <windows.h> /* SecureZeroMemory */
#elif defined(__GLIBC__) || defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) ||  \
    defined(__NetBSD__)
#include <string.h> /* explicit_bzero */
#endif

void plung_memzero(void *p, size_t len) {
  if (p == NULL || len == 0U) {
    return;
  }
#if defined(_WIN32)
  SecureZeroMemory(p, len);
#elif defined(__GLIBC__) || defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) ||  \
    defined(__NetBSD__)
  explicit_bzero(p, len);
#else
  {
    volatile unsigned char *vp = (volatile unsigned char *)p;
    size_t i;
    for (i = 0U; i < len; i++) {
      vp[i] = 0U;
    }
  }
#endif
}
