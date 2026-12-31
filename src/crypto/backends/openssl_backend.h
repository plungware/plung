/*
 * What the files in this directory share, plus AES-256-SIV with a key of the
 * caller's choice, which the published vectors need. Free of OpenSSL types.
 * Argument rules and failure behaviour are those of the vtable in
 * include/plung/plung_crypto.h.
 */
#ifndef PLUNG_OPENSSL_BACKEND_H
#define PLUNG_OPENSSL_BACKEND_H

#include <plung/plung_bytes.h>
#include <plung/plung_crypto.h>

#include <stddef.h>
#include <stdint.h>

#define PLUNG_SIV_KEY_LEN 64u

/* RFC 5297 order: S2V key, then CTR key. */
typedef struct plung_siv_key {
  uint8_t bytes[PLUNG_SIV_KEY_LEN];
} plung_siv_key_t;

int plung_openssl_hkdf(const plung_hkdf_t *hkdf, uint8_t *out, size_t out_len);

/* AES-256-SIV with aead->aad as the only associated-data component, even if it
 * is empty; aead->tag is the synthetic IV. The other fields are not looked at.
 * Works only while the backend below is registered. */
int plung_openssl_siv_seal(const plung_siv_key_t *key, plung_aead_t *aead, plung_bytes_t pt,
                           uint8_t *ct);
int plung_openssl_siv_open(const plung_siv_key_t *key, const plung_aead_t *aead, plung_bytes_t ct,
                           uint8_t *pt);

/* Register the experimental deterministic backend (det_siv_backend.c). */
int plung_det_backend_register(void);

#endif /* PLUNG_OPENSSL_BACKEND_H */
