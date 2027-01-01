/*
 * Crypto facade: backend registry, DET gate, blob seal/open, associated data
 * and dispatch of the primitives (include/plung/plung_crypto.h). There is no
 * cryptography here; it checks arguments, so that backends need not, and
 * makes sure that a failure leaves no partial result behind.
 */
#include <plung/plung_alloc.h>
#include <plung/plung_bytes.h>
#include <plung/plung_crypto.h>
#include <plung/plung_mem.h>
#include <plung/plung_status.h>
#include <plung/plung_utf8.h>

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define CAPS_AEAD (PLUNG_CAP_AES_GCM | PLUNG_CAP_CHACHA | PLUNG_CAP_DET)

static plung_crypto_backend_t backends[PLUNG_CRYPTO_BACKEND_MAX];
static size_t backend_count;
static atomic_int det_enabled; /* invariant I4: 0 = off, the default */

static int is_valid(plung_bytes_t bytes) { return bytes.ptr != NULL || bytes.len == 0U; }

/* ------------------------------------------------------------------ */
/* Registry                                                            */
/* ------------------------------------------------------------------ */

static int keeps_promises(const plung_crypto_backend_t *backend) {
  uint32_t caps = backend->caps;

  return ((caps & CAPS_AEAD) == 0U || (backend->seal != NULL && backend->open != NULL)) &&
         ((caps & PLUNG_CAP_RNG) == 0U || backend->random_bytes != NULL) &&
         ((caps & PLUNG_CAP_HKDF) == 0U || backend->hkdf_sha256 != NULL) &&
         ((caps & PLUNG_CAP_HMAC) == 0U || backend->hmac_sha256 != NULL) &&
         ((caps & PLUNG_CAP_SHA256) == 0U || backend->sha256 != NULL);
}

int plung_crypto_register_backend(const plung_crypto_backend_t *backend) {
  size_t i;

  if (backend == NULL || backend->name == NULL || backend->name[0] == '\0' || backend->caps == 0U ||
      !keeps_promises(backend)) {
    return PLUNG_ERR_ARG;
  }
  if (backend_count >= PLUNG_CRYPTO_BACKEND_MAX) {
    return PLUNG_ERR_RANGE;
  }
  for (i = 0U; i < backend_count; i++) {
    if (strcmp(backends[i].name, backend->name) == 0) {
      return PLUNG_ERR_RANGE;
    }
  }
  if (backend->init != NULL) {
    int rc = backend->init();
    if (rc != PLUNG_OK) {
      return rc;
    }
  }
  backends[backend_count] = *backend;
  backend_count++;
  return PLUNG_OK;
}

const plung_crypto_backend_t *plung_crypto_backend_with(uint32_t cap) {
  size_t i;

  for (i = 0U; cap != 0U && i < backend_count; i++) {
    if ((backends[i].caps & cap) == cap) {
      return &backends[i];
    }
  }
  return NULL;
}

const plung_crypto_backend_t *plung_crypto_backend_for(uint8_t algo) {
  switch (algo) {
  case PLUNG_ALGO_AES_256_GCM:
    return plung_crypto_backend_with(PLUNG_CAP_AES_GCM);
  case PLUNG_ALGO_CHACHA20_POLY1305:
    return plung_crypto_backend_with(PLUNG_CAP_CHACHA);
  case PLUNG_ALGO_AES_256_SIV:
    return plung_crypto_backend_with(PLUNG_CAP_DET);
  default:
    return NULL;
  }
}

size_t plung_crypto_backend_count(void) { return backend_count; }

void plung_crypto_fini(void) {
  while (backend_count > 0U) {
    backend_count--;
    if (backends[backend_count].fini != NULL) {
      backends[backend_count].fini();
    }
  }
  memset(backends, 0, sizeof(backends));
}

/* ------------------------------------------------------------------ */
/* Associated data and DET gate                                        */
/* ------------------------------------------------------------------ */

void plung_crypto_set_det_enabled(int enabled) { atomic_store(&det_enabled, enabled != 0); }

int plung_crypto_det_enabled(void) { return atomic_load(&det_enabled); }

static int is_refused_by_gate(uint8_t algo) {
  return algo == PLUNG_ALGO_AES_256_SIV && !plung_crypto_det_enabled();
}

/* Appends name to the associated data; "a"."b.c" and "a.b"."c" must not be
 * able to give the same bytes, hence no dots. */
static int append_name(plung_aad_t *aad, const char *name) {
  size_t len = strlen(name);
  size_t i;

  if (len == 0U || !plung_utf8_valid((const uint8_t *)name, len)) {
    return PLUNG_ERR_ARG;
  }
  if (len > PLUNG_NAME_MAX) {
    return PLUNG_ERR_RANGE;
  }
  for (i = 0U; i < len; i++) {
    unsigned char c = (unsigned char)name[i];
    if (c < 0x20U || c == 0x7FU || (c >= 'A' && c <= 'Z') || strchr(".\"'`[]", c) != NULL) {
      return PLUNG_ERR_ARG;
    }
  }
  memcpy(aad->bytes + aad->len, name, len);
  aad->len += len;
  return PLUNG_OK;
}

int plung_crypto_aad(const char *table, const char *column, plung_aad_t *out) {
  int rc;

  if (out == NULL) {
    return PLUNG_ERR_ARG;
  }
  memset(out, 0, sizeof(*out));
  if (table == NULL || column == NULL) {
    return PLUNG_ERR_ARG;
  }
  rc = append_name(out, table);
  if (rc == PLUNG_OK) {
    out->bytes[out->len] = (uint8_t)'.';
    out->len++;
    rc = append_name(out, column);
  }
  if (rc != PLUNG_OK) {
    memset(out, 0, sizeof(*out)); /* len 0 is refused by seal and open */
  }
  return rc;
}

/* ------------------------------------------------------------------ */
/* Seal and open                                                       */
/* ------------------------------------------------------------------ */

static int is_usable(const plung_aad_t *aad) {
  return aad != NULL && aad->len > 0U && aad->len <= sizeof(aad->bytes);
}

int plung_crypto_seal(uint8_t algo, const plung_crypto_key_t *key, uint64_t key_id,
                      const plung_aad_t *aad, plung_bytes_t pt, plung_buf_t *out) {
  const plung_crypto_backend_t *backend;
  plung_ct_header_t header;
  plung_aead_t aead;
  size_t need;
  int rc;

  if (out == NULL) {
    return PLUNG_ERR_ARG;
  }
  out->len = 0U;
  if (key == NULL || !is_usable(aad) || !is_valid(pt) || out->ptr == NULL) {
    return PLUNG_ERR_ARG;
  }
  if (is_refused_by_gate(algo)) {
    return PLUNG_ERR_DISABLED;
  }
  backend = plung_crypto_backend_for(algo);
  if (backend == NULL) {
    return PLUNG_ERR_NO_BACKEND;
  }
  if (plung_size_add(PLUNG_CT_BLOB_MIN, pt.len, &need) != 0 || out->cap < need) {
    return PLUNG_ERR_RANGE;
  }
  memset(&aead, 0, sizeof(aead));
  aead.algo = algo;
  aead.aad = plung_bytes(aad->bytes, aad->len);
  rc = backend->seal(key, &aead, pt, out->ptr + PLUNG_CT_HEADER_LEN);
  if (rc == PLUNG_OK) {
    header.version = PLUNG_CT_VERSION;
    header.key_id = key_id;
    header.algo = algo;
    memcpy(header.nonce, aead.nonce, sizeof(header.nonce));
    memcpy(out->ptr + PLUNG_CT_HEADER_LEN + pt.len, aead.tag, sizeof(aead.tag));
    rc = plung_ct_header_serialize(&header, out->ptr);
  }
  if (rc != PLUNG_OK) {
    plung_memzero(out->ptr, need);
    return rc;
  }
  out->len = need;
  return PLUNG_OK;
}

int plung_crypto_open(const plung_crypto_key_t *key, uint64_t key_id, const plung_aad_t *aad,
                      plung_bytes_t blob, plung_buf_t *out, plung_ct_header_t *header_out) {
  const plung_crypto_backend_t *backend;
  plung_ct_header_t header;
  plung_aead_t aead;
  plung_bytes_t ct;
  uint8_t *scratch;
  int rc;

  if (out == NULL) {
    return PLUNG_ERR_ARG;
  }
  out->len = 0U;
  if (key == NULL || !is_usable(aad) || !is_valid(blob) || (out->ptr == NULL && out->cap > 0U)) {
    return PLUNG_ERR_ARG;
  }
  if (blob.len == 0U) {
    return PLUNG_ERR_FORMAT;
  }
  rc = plung_ct_header_parse(blob, &header);
  if (rc != PLUNG_OK) {
    return rc;
  }
  if (is_refused_by_gate(header.algo)) {
    return PLUNG_ERR_DISABLED;
  }
  if (header.key_id != key_id) {
    return PLUNG_ERR_AUTH;
  }
  backend = plung_crypto_backend_for(header.algo);
  if (backend == NULL) {
    return PLUNG_ERR_NO_BACKEND;
  }
  ct = plung_bytes(blob.ptr + PLUNG_CT_HEADER_LEN, blob.len - PLUNG_CT_BLOB_MIN);
  if (out->cap < ct.len) {
    return PLUNG_ERR_RANGE;
  }
  memset(&aead, 0, sizeof(aead));
  aead.algo = header.algo;
  aead.aad = plung_bytes(aad->bytes, aad->len);
  memcpy(aead.nonce, header.nonce, sizeof(aead.nonce));
  memcpy(aead.tag, ct.ptr + ct.len, sizeof(aead.tag));

  /* A cipher releases plaintext before it has seen the tag. Decrypt into
   * scratch memory, so that the caller's buffer never holds any of it. */
  scratch = (uint8_t *)plung_malloc(ct.len + 1U); /* never a zero-sized request */
  if (scratch == NULL) {
    return PLUNG_ERR_NOMEM;
  }
  rc = backend->open(key, &aead, ct, scratch);
  if (rc == PLUNG_OK) {
    if (ct.len > 0U) {
      memcpy(out->ptr, scratch, ct.len);
    }
    out->len = ct.len;
    if (header_out != NULL) {
      *header_out = header;
    }
  }
  plung_memzero(scratch, ct.len);
  plung_free(scratch);
  return rc;
}

/* ------------------------------------------------------------------ */
/* Primitives                                                          */
/* ------------------------------------------------------------------ */

int plung_crypto_random_bytes(uint8_t *out, size_t len) {
  const plung_crypto_backend_t *backend = plung_crypto_backend_with(PLUNG_CAP_RNG);
  int rc;

  if (out == NULL || len == 0U) {
    return PLUNG_ERR_ARG;
  }
  rc = (backend != NULL) ? backend->random_bytes(out, len) : PLUNG_ERR_NO_BACKEND;
  if (rc != PLUNG_OK) {
    plung_memzero(out, len);
  }
  return rc;
}

int plung_crypto_hkdf_sha256(const plung_hkdf_t *hkdf, uint8_t *out, size_t out_len) {
  const plung_crypto_backend_t *backend = plung_crypto_backend_with(PLUNG_CAP_HKDF);
  int rc;

  if (out == NULL || out_len == 0U) {
    return PLUNG_ERR_ARG;
  }
  if (hkdf == NULL || hkdf->ikm.ptr == NULL || hkdf->ikm.len == 0U || !is_valid(hkdf->salt) ||
      !is_valid(hkdf->info)) {
    rc = PLUNG_ERR_ARG;
  } else if (out_len > PLUNG_HKDF_MAX) {
    rc = PLUNG_ERR_RANGE;
  } else {
    rc = (backend != NULL) ? backend->hkdf_sha256(hkdf, out, out_len) : PLUNG_ERR_NO_BACKEND;
  }
  if (rc != PLUNG_OK) {
    plung_memzero(out, out_len);
  }
  return rc;
}

int plung_crypto_hmac_sha256(const uint8_t *key, size_t key_len, plung_bytes_t msg,
                             uint8_t out[PLUNG_HMAC_LEN]) {
  const plung_crypto_backend_t *backend = plung_crypto_backend_with(PLUNG_CAP_HMAC);
  int rc;

  if (out == NULL) {
    return PLUNG_ERR_ARG;
  }
  if (key == NULL || key_len == 0U || !is_valid(msg)) {
    rc = PLUNG_ERR_ARG;
  } else {
    rc = (backend != NULL) ? backend->hmac_sha256(key, key_len, msg, out) : PLUNG_ERR_NO_BACKEND;
  }
  if (rc != PLUNG_OK) {
    plung_memzero(out, PLUNG_HMAC_LEN);
  }
  return rc;
}

int plung_crypto_sha256(plung_bytes_t msg, uint8_t out[PLUNG_SHA256_LEN]) {
  const plung_crypto_backend_t *backend = plung_crypto_backend_with(PLUNG_CAP_SHA256);
  int rc;

  if (out == NULL) {
    return PLUNG_ERR_ARG;
  }
  if (!is_valid(msg)) {
    rc = PLUNG_ERR_ARG;
  } else {
    rc = (backend != NULL) ? backend->sha256(msg, out) : PLUNG_ERR_NO_BACKEND;
  }
  if (rc != PLUNG_OK) {
    plung_memzero(out, PLUNG_SHA256_LEN);
  }
  return rc;
}
