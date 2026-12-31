/*
 * Placeholder daemon entry point (Phase 0 scaffold).
 *
 * The real main() — config load, token file, reactor loop — lands with the
 * Phase 1 transport skeleton (docs/v1/roadmap/phase-1-wire-and-skeleton.md).
 * This stub exists so the top-level `plung` target builds and links from
 * Phase 0 onward.
 */
#include <plung/plung_version.h>

#include <stdio.h>

int main(void) {
  printf("plung %s (phase-0 scaffold)\n", plung_version());
  return 0;
}
