/* Takes the place of src/crypto/backends in the daemon that the tests start in
 * a build without OpenSSL. */
#include <plung/plung_crypto.h>

#include "toy_crypto.h"

int plung_crypto_register_default_backends(void) { return pt_register_toy_crypto(); }
