/*
 * Crypto facade — backend registry, high-level seal/open, DET gate, AAD
 * builder, primitive dispatch (include/plung/plung_crypto.h).
 *
 * The facade itself contains no cryptography: it validates arguments and
 * lengths (checked arithmetic via plung_size_add), serializes the
 * self-describing header, and delegates to the registered vtable backend
 * (decision #6 — OpenSSL stays behind src/crypto/backends/).
 *
 * open() decrypts into a temporary buffer first so that a failed
 * authentication NEVER writes plaintext (not even unauthenticated
 * plaintext) to the caller's buffer.
 */
#include <plung/plung_alloc.h>
#include <plung/plung_crypto.h>
#include <plung/plung_mem.h>

#include "bytes_util.h"

#include <stdatomic.h>
#include <string.h>

static plung_crypto_backend_t g_backends[PLUNG_CRYPTO_BACKEND_MAX];
static size_t g_backend_count;
static atomic_int g_det_enabled; /* invariant I4: 0 = off (default) */

static int algo_cap(uint8_t algo, uint32_t *cap_out) {
  switch (algo) {
    case PLUNG_ALGO_AES_256_GCM:
      *cap_out = PLUNG_CAP_AES_GCM;
      return 0;
    case PLUNG_ALGO_CHACHA20_POLY1305:
      *cap_out = PLUNG_CAP_CHACHA;
      return 0;
    case PLUNG_ALGO_DET_GCM_256:
      *cap_out = PLUNG_CAP_DET;
      return 0;
    default:
      return -1;
  }
}

int plung_crypto_register_backend(const plung_crypto_backend_t *backend) {
  size_t i;

  if (backend == NULL || backend->name == NULL || backend->name[0] == '\0' ||
      backend->seal == NULL || backend->open == NULL || backend->nonce_len == NULL ||
      backend->tag_len == NULL) {
    return PLUNG_ERR_ARG;
  }
  for (i = 0U; i < g_backend_count; i++) {
    if (strcmp(g_backends[i].name, backend->name) == 0) {
      return PLUNG_ERR_RANGE; /* duplicate name: fail closed */
    }
  }
  if (g_backend_count >= PLUNG_CRYPTO_BACKEND_MAX) {
    return PLUNG_ERR_RANGE;
  }
  g_backends[g_backend_count] = *backend;
  g_backend_count++;
  if (backend->init != NULL) {
    int rc = backend->init();
    if (rc != 0) {
      g_backend_count--; /* roll back the registration */
      return rc;
    }
  }
  return PLUNG_OK;
}

const plung_crypto_backend_t *plung_crypto_backend_for(uint8_t algo) {
  uint32_t want = 0U;
  size_t i;

  if (algo_cap(algo, &want) != 0) {
    return NULL;
  }
  for (i = 0U; i < g_backend_count; i++) {
    if ((g_backends[i].caps & want) != 0U) {
      return &g_backends[i];
    }
  }
  return NULL;
}

const plung_crypto_backend_t *plung_crypto_backend_with(uint32_t cap) {
  size_t i;

  if (cap == 0U) {
    return NULL;
  }
  for (i = 0U; i < g_backend_count; i++) {
    if ((g_backends[i].caps & cap) == cap) {
      return &g_backends[i];
    }
  }
  return NULL;
}

size_t plung_crypto_backend_count(void) {
  return g_backend_count;
}

void plung_crypto_reset_registry(void) {
  memset(g_backends, 0, sizeof(g_backends));
  g_backend_count = 0U;
}

int plung_crypto_init(void) {
  size_t i;

  for (i = 0U; i < g_backend_count; i++) {
    if (g_backends[i].init != NULL) {
      int rc = g_backends[i].init();
      if (rc != 0) {
        return rc;
      }
    }
  }
  return PLUNG_OK;
}

void plung_crypto_fini(void) {
  size_t i;

  for (i = 0U; i < g_backend_count; i++) {
    if (g_backends[i].fini != NULL) {
      g_backends[i].fini();
    }
  }
}

void plung_crypto_set_det_enabled(int enabled) {
  atomic_store(&g_det_enabled, enabled != 0 ? 1 : 0);
}

int plung_crypto_det_enabled(void) {
  return atomic_load(&g_det_enabled);
}

int plung_crypto_aad(const char *table, const char *column, uint8_t *out, size_t cap,
                     size_t *len) {
  size_t tlen;
  size_t clen;
  size_t need;

  if (table == NULL || column == NULL || out == NULL || len == NULL) {
    return PLUNG_ERR_ARG;
  }
  tlen = strlen(table);
  clen = strlen(column);
  if (tlen == 0U || clen == 0U || strchr(table, '.') != NULL ||
      strchr(column, '.') != NULL) {
    /* Empty or dotted fields make "table.column" ambiguous — fail closed
     * (invariant I2 depends on the join being unambiguous). */
    return PLUNG_ERR_ARG;
  }
  if (tlen > SIZE_MAX - clen - 2U) {
    return PLUNG_ERR_RANGE;
  }
  need = tlen + 1U + clen + 1U; /* table '.' column NUL */
  if (cap < need) {
    return PLUNG_ERR_RANGE;
  }
  memcpy(out, table, tlen);
  out[tlen] = '.';
  memcpy(out + tlen + 1U, column, clen);
  out[need - 1U] = '\0';
  *len = need - 1U;
  return PLUNG_OK;
}

int plung_crypto_seal(const plung_crypto_key_t *key, uint64_t key_id, uint8_t algo,
                      const uint8_t *aad, size_t aad_len, const uint8_t *pt, size_t pt_len,
                      uint8_t *out, size_t out_cap, size_t *out_len) {
  const plung_crypto_backend_t *be;
  plung_ct_header_t hdr;
  size_t need = 0U;
  size_t nonce_len = 0U;
  size_t ct_len = 0U;
  size_t tag_len = 0U;
  size_t written = 0U;
  uint8_t *ct;
  uint8_t *tag;
  int rc;

  if (key == NULL || out == NULL || out_len == NULL || (pt == NULL && pt_len > 0U) ||
      (aad == NULL && aad_len > 0U)) {
    return PLUNG_ERR_ARG;
  }
  if (algo == PLUNG_ALGO_DET_GCM_256 && plung_crypto_det_enabled() == 0) {
    return PLUNG_ERR_DISABLED; /* invariant I4: DET is opt-in */
  }
  be = plung_crypto_backend_for(algo);
  if (be == NULL) {
    return PLUNG_ERR_NO_BACKEND;
  }
  if (be->nonce_len(algo) != PLUNG_NONCE_LEN || be->tag_len(algo) != PLUNG_TAG_LEN) {
    return PLUNG_ERR_UNSUPPORTED; /* v1 format fixes nonce=12, tag=16 */
  }
  if (plung_size_add(PLUNG_CT_HEADER_LEN, pt_len, &need) != 0 ||
      plung_size_add(need, PLUNG_TAG_LEN, &need) != 0) {
    return PLUNG_ERR_RANGE;
  }
  if (out_cap < need) {
    return PLUNG_ERR_RANGE;
  }

  hdr.version = PLUNG_CT_VERSION;
  hdr.key_id = key_id;
  hdr.algo = algo;
  memset(hdr.nonce, 0, sizeof(hdr.nonce));

  ct = out + PLUNG_CT_HEADER_LEN;
  tag = ct + pt_len;
  rc = be->seal(key, algo, NULL, 0U, aad, aad_len, pt, pt_len, hdr.nonce, sizeof(hdr.nonce),
                &nonce_len, ct, pt_len, &ct_len, tag, PLUNG_TAG_LEN, &tag_len);
  if (rc != PLUNG_OK) {
    return rc;
  }
  /* AEAD invariants: ct is exactly as long as pt, nonce/tag are the sizes
   * the header promises. A backend violating these fails closed. */
  if (ct_len != pt_len || nonce_len != PLUNG_NONCE_LEN || tag_len != PLUNG_TAG_LEN) {
    return PLUNG_ERR_STATE;
  }
  rc = plung_ct_header_serialize(&hdr, out, out_cap, &written);
  if (rc != PLUNG_OK) {
    return rc;
  }
  *out_len = need;
  return PLUNG_OK;
}

int plung_crypto_open(const plung_crypto_key_t *key, const uint8_t *blob, size_t blob_len,
                      const uint8_t *aad, size_t aad_len, uint8_t *out, size_t out_cap,
                      size_t *out_len, plung_ct_header_t *header_out) {
  const plung_crypto_backend_t *be;
  plung_ct_header_t hdr;
  size_t header_len = 0U;
  size_t ct_len = 0U;
  size_t tag_len = 0U;
  size_t pt_len = 0U;
  const uint8_t *ct;
  const uint8_t *tag;
  uint8_t *tmp;
  uint8_t dummy = 0U;
  int rc;

  if (key == NULL || blob == NULL || out == NULL || out_len == NULL ||
      (aad == NULL && aad_len > 0U)) {
    return PLUNG_ERR_ARG;
  }
  rc = plung_ct_blob_lengths(blob, blob_len, &header_len, &ct_len, &tag_len);
  if (rc != PLUNG_OK) {
    return rc;
  }
  rc = plung_ct_header_parse(blob, blob_len, &hdr, &header_len);
  if (rc != PLUNG_OK) {
    return rc;
  }
  be = plung_crypto_backend_for(hdr.algo);
  if (be == NULL) {
    return PLUNG_ERR_NO_BACKEND;
  }
  if (out_cap < ct_len) {
    return PLUNG_ERR_RANGE;
  }
  ct = blob + PLUNG_CT_HEADER_LEN;
  tag = ct + ct_len;

  /* Decrypt into scratch: on tag mismatch nothing may reach `out`
   * (I1 — tampering is detected, never partially accepted). */
  if (ct_len == 0U) {
    tmp = &dummy;
  } else {
    tmp = (uint8_t *)plung_malloc(ct_len);
    if (tmp == NULL) {
      return PLUNG_ERR_NOMEM;
    }
  }
  rc = be->open(key, hdr.algo, hdr.nonce, PLUNG_NONCE_LEN, aad, aad_len, ct, ct_len, tag,
                PLUNG_TAG_LEN, tmp, ct_len, &pt_len);
  if (rc == PLUNG_OK) {
    if (pt_len != ct_len) {
      rc = PLUNG_ERR_STATE;
    } else {
      if (ct_len > 0U) {
        memcpy(out, tmp, ct_len);
      }
      *out_len = pt_len;
      if (header_out != NULL) {
        *header_out = hdr;
      }
    }
  }
  if (tmp != &dummy) {
    plung_memzero(tmp, ct_len); /* plaintext never outlives a failed auth */
    plung_free(tmp);
  }
  return rc;
}

int plung_crypto_random_bytes(uint8_t *out, size_t len) {
  const plung_crypto_backend_t *be = plung_crypto_backend_with(PLUNG_CAP_RNG);

  if (out == NULL || len == 0U) {
    return PLUNG_ERR_ARG;
  }
  if (be == NULL || be->random_bytes == NULL) {
    return PLUNG_ERR_NO_BACKEND;
  }
  return be->random_bytes(out, len);
}

int plung_crypto_hkdf_sha256(const uint8_t *ikm, size_t ikm_len, const uint8_t *salt,
                             size_t salt_len, const uint8_t *info, size_t info_len,
                             uint8_t *out, size_t out_len) {
  const plung_crypto_backend_t *be = plung_crypto_backend_with(PLUNG_CAP_HKDF);

  if (ikm == NULL || ikm_len == 0U || out == NULL || out_len == 0U ||
      (salt == NULL && salt_len > 0U) || (info == NULL && info_len > 0U)) {
    return PLUNG_ERR_ARG;
  }
  if (be == NULL || be->hkdf_sha256 == NULL) {
    return PLUNG_ERR_NO_BACKEND;
  }
  return be->hkdf_sha256(ikm, ikm_len, salt, salt_len, info, info_len, out, out_len);
}

int plung_crypto_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *msg,
                             size_t msg_len, uint8_t out[32]) {
  const plung_crypto_backend_t *be = plung_crypto_backend_with(PLUNG_CAP_HMAC);

  if (key == NULL || key_len == 0U || out == NULL || (msg == NULL && msg_len > 0U)) {
    return PLUNG_ERR_ARG;
  }
  if (be == NULL || be->hmac_sha256 == NULL) {
    return PLUNG_ERR_NO_BACKEND;
  }
  return be->hmac_sha256(key, key_len, msg, msg_len, out);
}
