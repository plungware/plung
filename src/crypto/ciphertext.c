/*
 * Ciphertext header codec — serialize/parse of the self-describing blob
 * layout documented in include/plung/plung_crypto.h (security.md §3).
 *
 * Every path bounds-checks before reading; there is no partial parse:
 * a blob either yields a complete header + consistent lengths or a
 * negative status. Error text never exists here — callers see only
 * status codes (no input bytes ever reach a message).
 */
#include <plung/plung_crypto.h>
#include <plung/plung_status.h>

#include "bytes_util.h"

#include <stdint.h>
#include <string.h>

/* PLUNG_CT_MAGIC as bytes: a fixed 4-byte field, not a C string. */
static const uint8_t ct_magic[PLUNG_CT_MAGIC_LEN] = {'P', 'L', 'N', 'G'};

static int algo_is_known(uint8_t algo) {
  return algo == PLUNG_ALGO_AES_256_GCM || algo == PLUNG_ALGO_CHACHA20_POLY1305 ||
         algo == PLUNG_ALGO_DET_GCM_256;
}

int plung_ct_header_serialize(const plung_ct_header_t *header, uint8_t *out, size_t cap,
                              size_t *written) {
  if (header == NULL || out == NULL || written == NULL) {
    return PLUNG_ERR_ARG;
  }
  if (header->version != PLUNG_CT_VERSION || !algo_is_known(header->algo)) {
    return PLUNG_ERR_ARG; /* only v1 headers with known algos are legal */
  }
  if (cap < PLUNG_CT_HEADER_LEN) {
    return PLUNG_ERR_RANGE;
  }
  memcpy(out, ct_magic, sizeof(ct_magic));
  out[4] = header->version;
  plung_put_u64_be(out + 5, header->key_id);
  out[13] = header->algo;
  memcpy(out + 14, header->nonce, PLUNG_NONCE_LEN);
  *written = PLUNG_CT_HEADER_LEN;
  return PLUNG_OK;
}

int plung_ct_header_parse(const uint8_t *buf, size_t len, plung_ct_header_t *header,
                          size_t *header_len) {
  if (buf == NULL || header == NULL || header_len == NULL) {
    return PLUNG_ERR_ARG;
  }
  if (len < PLUNG_CT_HEADER_LEN) {
    return PLUNG_ERR_FORMAT;
  }
  if (memcmp(buf, ct_magic, sizeof(ct_magic)) != 0) {
    return PLUNG_ERR_FORMAT;
  }
  if (buf[4] != PLUNG_CT_VERSION) {
    return PLUNG_ERR_FORMAT;
  }
  header->version = buf[4];
  header->key_id = plung_get_u64_be(buf + 5);
  header->algo = buf[13];
  if (!algo_is_known(header->algo)) {
    /* Self-describing means every byte is interpretable; an unknown algo
     * is rejected here so it can never reach a decrypt path. */
    return PLUNG_ERR_UNSUPPORTED;
  }
  memcpy(header->nonce, buf + 14, PLUNG_NONCE_LEN);
  *header_len = PLUNG_CT_HEADER_LEN;
  return PLUNG_OK;
}

int plung_ct_blob_lengths(const uint8_t *buf, size_t len, size_t *header_len, size_t *ct_len,
                          size_t *tag_len) {
  plung_ct_header_t hdr;
  size_t parsed = 0U;
  int rc;

  if (buf == NULL || header_len == NULL || ct_len == NULL || tag_len == NULL) {
    return PLUNG_ERR_ARG;
  }
  if (len < PLUNG_CT_BLOB_MIN) {
    return PLUNG_ERR_FORMAT;
  }
  rc = plung_ct_header_parse(buf, len, &hdr, &parsed);
  if (rc != PLUNG_OK) {
    return rc;
  }
  /* header(26) + ct + tag(16) == len, checked without underflow. */
  *ct_len = len - PLUNG_CT_HEADER_LEN - PLUNG_TAG_LEN;
  *header_len = parsed;
  *tag_len = PLUNG_TAG_LEN;
  return PLUNG_OK;
}
