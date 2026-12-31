/*
 * Ciphertext header codec: the blob layout documented in
 * include/plung/plung_crypto.h (security.md §3). A blob either yields a
 * complete header or an error; nothing is parsed partially.
 */
#include <plung/plung_bytes.h>
#include <plung/plung_crypto.h>
#include <plung/plung_status.h>

#include "bytes_util.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define OFF_VERSION 4U
#define OFF_KEY_ID 5U
#define OFF_ALGO 13U
#define OFF_NONCE 14U

_Static_assert(OFF_NONCE + PLUNG_NONCE_LEN == PLUNG_CT_HEADER_LEN, "header layout");

/* PLUNG_CT_MAGIC as bytes: a fixed 4-byte field, not a C string. */
static const uint8_t ct_magic[PLUNG_CT_MAGIC_LEN] = {'P', 'L', 'N', 'G'};

static int algo_is_known(uint8_t algo) {
  return algo == PLUNG_ALGO_AES_256_GCM || algo == PLUNG_ALGO_CHACHA20_POLY1305 ||
         algo == PLUNG_ALGO_AES_256_SIV;
}

int plung_ct_header_serialize(const plung_ct_header_t *header, uint8_t out[PLUNG_CT_HEADER_LEN]) {
  if (header == NULL || out == NULL || header->version != PLUNG_CT_VERSION ||
      !algo_is_known(header->algo)) {
    return PLUNG_ERR_ARG;
  }
  memcpy(out, ct_magic, sizeof(ct_magic));
  out[OFF_VERSION] = header->version;
  plung_put_u64_be(out + OFF_KEY_ID, header->key_id);
  out[OFF_ALGO] = header->algo;
  memcpy(out + OFF_NONCE, header->nonce, PLUNG_NONCE_LEN);
  return PLUNG_OK;
}

int plung_ct_header_parse(plung_bytes_t blob, plung_ct_header_t *header) {
  if (blob.ptr == NULL || header == NULL) {
    return PLUNG_ERR_ARG;
  }
  if (blob.len < PLUNG_CT_BLOB_MIN || memcmp(blob.ptr, ct_magic, sizeof(ct_magic)) != 0 ||
      blob.ptr[OFF_VERSION] != PLUNG_CT_VERSION) {
    return PLUNG_ERR_FORMAT;
  }
  if (!algo_is_known(blob.ptr[OFF_ALGO])) {
    return PLUNG_ERR_UNSUPPORTED;
  }
  header->version = blob.ptr[OFF_VERSION];
  header->key_id = plung_get_u64_be(blob.ptr + OFF_KEY_ID);
  header->algo = blob.ptr[OFF_ALGO];
  memcpy(header->nonce, blob.ptr + OFF_NONCE, PLUNG_NONCE_LEN);
  return PLUNG_OK;
}
