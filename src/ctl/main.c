/*
 * Placeholder `plungctl` entry point (Phase 0 scaffold).
 *
 * The real subcommands — rotate --check/--retire, audit --verify, inspect,
 * doctor — land in Phase 5 (docs/v1/roadmap/phase-5-audit-and-ctl.md).
 */
#include <plung/plung_version.h>

#include <stdio.h>

int main(void) {
  printf("plungctl %s (phase-0 scaffold)\n", plung_version());
  return 0;
}
