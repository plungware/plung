/*
 * plungctl entry point. The subcommands — rotate --check/--retire, audit
 * --verify, inspect, doctor — land in Phase 5
 * (docs/v1/roadmap/phase-5-audit-and-ctl.md).
 */
#include <plung/plung_version.h>

#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
  if (argc == 2 && strcmp(argv[1], "--version") == 0) {
    return (printf("plungctl %s\n", plung_version()) < 0) ? 1 : 0;
  }
  (void)fputs("usage: plungctl --version\n"
              "\n"
              "No commands are implemented in this version.\n",
              stderr);
  return 2;
}
