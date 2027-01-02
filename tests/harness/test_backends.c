/* Takes the place of src/crypto/backends in the daemon that the tests start in
 * a build without OpenSSL. */
#include <plung/plung_crypto.h>
#include <plung/plung_status.h>
#include <plung/plung_tls.h>

#include "toy_crypto.h"

#include <stddef.h>

int plung_crypto_register_default_backends(void) { return pt_register_toy_crypto(); }

/* There is no toy TLS. */
int plung_tls_context_create(plung_tls_role_t role, const plung_tls_files_t *files,
                             plung_tls_context_t **out) {
  (void)role;
  (void)files;
  *out = NULL;
  return PLUNG_ERR_UNSUPPORTED;
}
