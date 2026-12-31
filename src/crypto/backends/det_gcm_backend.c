/*
 * DET-GCM-256 — EXPERIMENTAL, OPT-IN (invariants I4, decision #12).
 *
 * Construction (LOCKED, docs/v1/security.md §4.3):
 *
 *     N  = HMAC-SHA256(k_mac, plaintext)[:12]      # 96-bit derived nonce
 *     ct = AES-256-GCM(k_enc, N, plaintext, AAD = table.column)
 *
 * Subkey derivation (Phase 2 documented choice): k_mac and k_enc are
 * SEPARATE 32-byte subkeys of the DEK, derived with HKDF-SHA256 using
 * distinct info strings ("plung.det.kmac" / "plung.det.kenc") and an
 * empty salt. HKDF is chosen over a direct split/copy of the DEK because
 * (a) it is already the key-hierarchy primitive of security.md §5, (b) it
 * domain-separates the PRF key from the cipher key even if a future DEK
 * shape changes, and (c) it is deterministic, so the same DEK + plaintext
 * reproduces byte-identical ciphertext in ANY process (the DET contract).
 *
 * !!! This is explicitly NOT RFC 5297 AES-SIV. !!!
 * It provides no S2V binding and none of SIV's misuse-resistant
 * properties. It only guarantees: same (DEK, plaintext) -> same
 * ciphertext, distinct plaintexts -> distinct ciphertexts, and AEAD
 * authentication under the derived nonce.
 *
 * Known design caveat (flagged for review, LOCKED by security.md §4.3):
 * the nonce depends on the plaintext but NOT on the AAD, so the same
 * plaintext under the same DEK in two different columns reuses the GCM
 * key+nonce pair with different AADs. Equality leakage is intentional
 * (that is what DET is for); deployments must not reuse one DEK across
 * columns with differing AADs unless this interaction is acceptable —
 * per-column DEKs (the keyring default) keep it out of reach.
 *
 * Gate: sealing with PLUNG_ALGO_DET_GCM_256 returns PLUNG_ERR_DISABLED
 * unless plung_crypto_set_det_enabled(1) was called (default OFF).
 */
#include "openssl_backend.h"

#include <plung/plung_crypto.h>
#include <plung/plung_mem.h>
#include <plung/plung_status.h>

#include <stdint.h>
#include <string.h>

#define PLUNG_DET_KMAC_INFO "plung.det.kmac"
#define PLUNG_DET_KENC_INFO "plung.det.kenc"

static int det_subkeys(const uint8_t dek[PLUNG_KEY_LEN], uint8_t k_mac[PLUNG_KEY_LEN],
                       uint8_t k_enc[PLUNG_KEY_LEN]) {
  int rc;

  rc = plung_backend_hkdf_sha256(dek, PLUNG_KEY_LEN, NULL, 0U, (const uint8_t *)PLUNG_DET_KMAC_INFO,
                                 strlen(PLUNG_DET_KMAC_INFO), k_mac, PLUNG_KEY_LEN);
  if (rc != PLUNG_OK) {
    return rc;
  }
  return plung_backend_hkdf_sha256(dek, PLUNG_KEY_LEN, NULL, 0U,
                                   (const uint8_t *)PLUNG_DET_KENC_INFO,
                                   strlen(PLUNG_DET_KENC_INFO), k_enc, PLUNG_KEY_LEN);
}

/* N = HMAC-SHA256(k_mac, plaintext)[:12] — the whole determinism story. */
static int det_nonce(const uint8_t k_mac[PLUNG_KEY_LEN], const uint8_t *pt, size_t pt_len,
                     uint8_t nonce[PLUNG_NONCE_LEN]) {
  uint8_t mac[32];
  int rc = plung_backend_hmac_sha256(k_mac, PLUNG_KEY_LEN, pt, pt_len, mac);

  if (rc != PLUNG_OK) {
    return rc;
  }
  memcpy(nonce, mac, PLUNG_NONCE_LEN);
  return PLUNG_OK;
}

static int det_seal(const plung_crypto_key_t *key, uint8_t algo, const uint8_t *nonce_in,
                    size_t nonce_in_len, const uint8_t *aad, size_t aad_len, const uint8_t *pt,
                    size_t pt_len, uint8_t *nonce_out, size_t nonce_out_cap, size_t *nonce_out_len,
                    uint8_t *ct, size_t ct_cap, size_t *ct_len, uint8_t *tag, size_t tag_cap,
                    size_t *tag_len) {
  uint8_t k_mac[PLUNG_KEY_LEN];
  uint8_t k_enc[PLUNG_KEY_LEN];
  int rc;

  (void)nonce_in_len;
  if (key == NULL || nonce_out == NULL || nonce_out_len == NULL || ct_len == NULL || tag == NULL ||
      tag_len == NULL) {
    return PLUNG_ERR_ARG;
  }
  if (algo != PLUNG_ALGO_DET_GCM_256) {
    return PLUNG_ERR_UNSUPPORTED;
  }
  if (nonce_in != NULL) {
    /* The nonce is DEFINED by the plaintext; letting a caller override it
     * would silently break determinism. Reject instead. */
    return PLUNG_ERR_ARG;
  }
  if (nonce_out_cap < PLUNG_NONCE_LEN || tag_cap < PLUNG_TAG_LEN || ct_cap < pt_len) {
    return PLUNG_ERR_RANGE;
  }
  rc = det_subkeys(key->bytes, k_mac, k_enc);
  if (rc == PLUNG_OK) {
    rc = det_nonce(k_mac, pt, pt_len, nonce_out);
  }
  if (rc == PLUNG_OK) {
    rc = plung_backend_aes_gcm_seal(k_enc, nonce_out, aad, aad_len, tag, pt, pt_len, ct);
  }
  plung_memzero(k_mac, sizeof(k_mac));
  plung_memzero(k_enc, sizeof(k_enc));
  if (rc != PLUNG_OK) {
    return rc;
  }
  *nonce_out_len = PLUNG_NONCE_LEN;
  *ct_len = pt_len;
  *tag_len = PLUNG_TAG_LEN;
  return PLUNG_OK;
}

static int det_open(const plung_crypto_key_t *key, uint8_t algo, const uint8_t *nonce,
                    size_t nonce_len, const uint8_t *aad, size_t aad_len, const uint8_t *ct,
                    size_t ct_len, const uint8_t *tag, size_t tag_len, uint8_t *pt, size_t pt_cap,
                    size_t *pt_len) {
  uint8_t k_mac[PLUNG_KEY_LEN];
  uint8_t k_enc[PLUNG_KEY_LEN];
  int rc;

  if (key == NULL || nonce == NULL || tag == NULL || pt_len == NULL) {
    return PLUNG_ERR_ARG;
  }
  if (algo != PLUNG_ALGO_DET_GCM_256) {
    return PLUNG_ERR_UNSUPPORTED;
  }
  if (nonce_len != PLUNG_NONCE_LEN || tag_len != PLUNG_TAG_LEN) {
    return PLUNG_ERR_FORMAT;
  }
  if (pt_cap < ct_len) {
    return PLUNG_ERR_RANGE;
  }
  rc = det_subkeys(key->bytes, k_mac, k_enc);
  if (rc == PLUNG_OK) {
    /* The stored nonce is used as-is; the GCM tag authenticates it. */
    rc = plung_backend_aes_gcm_open(k_enc, nonce, aad, aad_len, ct, ct_len, tag, pt);
  }
  plung_memzero(k_mac, sizeof(k_mac));
  plung_memzero(k_enc, sizeof(k_enc));
  if (rc != PLUNG_OK) {
    return rc;
  }
  *pt_len = ct_len;
  return PLUNG_OK;
}

static size_t det_nonce_len(uint8_t algo) {
  return algo == PLUNG_ALGO_DET_GCM_256 ? PLUNG_NONCE_LEN : 0U;
}

static size_t det_tag_len(uint8_t algo) {
  return algo == PLUNG_ALGO_DET_GCM_256 ? PLUNG_TAG_LEN : 0U;
}

static const plung_crypto_backend_t g_det_backend = {
    "det-gcm-256", PLUNG_CAP_DET, NULL,     NULL, det_nonce_len,
    det_tag_len,   det_seal,      det_open, NULL, /* no RNG: DET draws nothing random, by definition
                                                   */
    NULL,          NULL,
};

int plung_det_backend_register(void) { return plung_crypto_register_backend(&g_det_backend); }
