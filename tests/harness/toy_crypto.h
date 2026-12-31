/*
 * A crypto backend for tests of builds without OpenSSL. IT IS NOT SECURE: it
 * only behaves like one, so that changed ciphertexts, wrong keys and wrong
 * associated data are noticed. Nothing outside tests/ may link it.
 */
#ifndef PLUNG_TOY_CRYPTO_H
#define PLUNG_TOY_CRYPTO_H

/* Register the backends of this build, or the toy if it has none. Returns
 * PLUNG_OK or an error. */
int pt_register_crypto(void);
/* Register the toy whatever the build has, for results that never change. */
int pt_register_toy_crypto(void);

#endif /* PLUNG_TOY_CRYPTO_H */
