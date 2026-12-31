/*
 * Internal helpers shared by the OpenSSL-family backends. Private to
 * src/crypto/backends/ — deliberately carries NO OpenSSL types so the
 * DET backend can reuse the AES-GCM path through plain bytes.
 */
#ifndef PLUNG_OPENSSL_BACKEND_H
#define PLUNG_OPENSSL_BACKEND_H

#include <stddef.h>
#include <stdint.h>

/* Raw AES-256-GCM (no framing): used by the openssl and DET backends. */
int plung_backend_aes_gcm_seal(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad,
                               size_t aad_len, uint8_t tag[16], const uint8_t *pt, size_t pt_len,
                               uint8_t *ct);
int plung_backend_aes_gcm_open(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad,
                               size_t aad_len, const uint8_t *ct, size_t ct_len,
                               const uint8_t tag[16], uint8_t *pt);

/* HKDF-SHA256 (RFC 5869) — also used to derive the DET subkeys. */
int plung_backend_hkdf_sha256(const uint8_t *ikm, size_t ikm_len, const uint8_t *salt,
                              size_t salt_len, const uint8_t *info, size_t info_len, uint8_t *out,
                              size_t out_len);

/* HMAC-SHA256 one-shot — DET derives its nonce through this. */
int plung_backend_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *msg,
                              size_t msg_len, uint8_t out[32]);

/* Register the experimental DET-GCM-256 backend (det_gcm_backend.c). */
int plung_det_backend_register(void);

#endif /* PLUNG_OPENSSL_BACKEND_H */
