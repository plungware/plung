/* plungctl entry point; the command line is read in options.c. */
#include <plung/plung_crypto.h>
#include <plung/plung_mem.h>
#include <plung/plung_status.h>
#include <plung/plung_version.h>

#include "ctl.h"

#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
  ctl_exit_t code;

  if (argc == 2 && strcmp(argv[1], "--version") == 0) {
    return (printf("plungctl %s\n", plung_version()) < 0) ? 1 : 0;
  }
  plung_forbid_core_dumps();
  if (plung_crypto_register_default_backends() != PLUNG_OK) {
    (void)fputs("plungctl: this build has no cryptography (it was built without OpenSSL)\n",
                stderr);
    return CTL_FAILED;
  }
  code = ctl_run(argc, argv);
  plung_crypto_fini();
  /* Somebody may rely on the output, so losing it is a failure. */
  if (fflush(stdout) != 0 || ferror(stdout) != 0) {
    (void)fputs("plungctl: the output could not be written\n", stderr);
    return (code == CTL_OK) ? CTL_FAILED : (int)code;
  }
  return (int)code;
}
