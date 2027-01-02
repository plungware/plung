/*
 * No-backend stub: linked instead of the OpenSSL backends when the build
 * is configured with PLUNG_WITH_OPENSSL=OFF.
 *
 * plung_crypto_register_default_backends() returns PLUNG_ERR_UNSUPPORTED
 * so a build without a crypto backend FAILS CLOSED — the daemon refuses
 * to start rather than running without encryption (decisions.md #6/#10). The same
 * goes for TLS.
 */
#include <plung/plung_crypto.h>
#include <plung/plung_status.h>
#include <plung/plung_tls.h>

#include <stddef.h>

int plung_crypto_register_default_backends(void) { return PLUNG_ERR_UNSUPPORTED; }

int plung_tls_context_create(plung_tls_role_t role, const plung_tls_files_t *files,
                             plung_tls_context_t **out) {
  (void)role;
  (void)files;
  *out = NULL;
  return PLUNG_ERR_UNSUPPORTED;
}
