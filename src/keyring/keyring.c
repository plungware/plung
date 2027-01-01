/* Envelope keyring: key derivation, DEKs and values. The contract is in
 * include/plung/plung_keyring.h. */
#include <plung/plung_alloc.h>
#include <plung/plung_bytes.h>
#include <plung/plung_crypto.h>
#include <plung/plung_keyring.h>
#include <plung/plung_mem.h>
#include <plung/plung_serialize.h>
#include <plung/plung_status.h>

#include "../crypto/bytes_util.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* ------------------------------------------------------------------ */
/* Key derivation                                                      */
/* ------------------------------------------------------------------ */

static int derive_key(const uint8_t master_key[PLUNG_KEY_LEN], const char *info,
                      plung_crypto_key_t *out) {
  plung_hkdf_t hkdf;

  hkdf.ikm = plung_bytes(master_key, PLUNG_KEY_LEN);
  hkdf.salt = plung_bytes(NULL, 0U);
  hkdf.info = plung_bytes(info, strlen(info));
  return plung_crypto_hkdf_sha256(&hkdf, out->bytes, sizeof(out->bytes));
}

int plung_keyring_init(plung_keyring_t *kr, const uint8_t master_key[PLUNG_KEY_LEN]) {
  if (kr == NULL) {
    return PLUNG_ERR_ARG;
  }
  plung_memzero(kr, sizeof(*kr));
  return (master_key != NULL) ? derive_key(master_key, PLUNG_KEK_INFO, &kr->kek) : PLUNG_ERR_ARG;
}

void plung_keyring_destroy(plung_keyring_t *kr) {
  if (kr != NULL) {
    plung_memzero(kr, sizeof(*kr));
  }
}

int plung_policy_auth_key(const uint8_t master_key[PLUNG_KEY_LEN], plung_crypto_key_t *out) {
  if (out == NULL) {
    return PLUNG_ERR_ARG;
  }
  plung_memzero(out, sizeof(*out));
  return (master_key != NULL) ? derive_key(master_key, PLUNG_POLICY_AUTH_INFO, out) : PLUNG_ERR_ARG;
}

/* ------------------------------------------------------------------ */
/* Wrapped DEKs                                                        */
/* ------------------------------------------------------------------ */

#define WRAP_LABEL_LEN 9U
#define WRAP_AAD_LEN (WRAP_LABEL_LEN + 8U + 4U)

/* Fixed-width byte field, not a C string: no terminator is copied. */
static const uint8_t wrap_label[WRAP_LABEL_LEN] = {'p', 'l', 'u', 'n', 'g', '.', 'd', 'e', 'k'};

static void prepare_wrap(const plung_dek_t *entry, uint8_t aad[WRAP_AAD_LEN], plung_aead_t *aead) {
  memcpy(aad, wrap_label, sizeof(wrap_label));
  plung_put_u64_be(aad + WRAP_LABEL_LEN, entry->key_id);
  plung_put_u32_be(aad + WRAP_LABEL_LEN + 8U, entry->version);
  memset(aead, 0, sizeof(*aead));
  aead->algo = PLUNG_ALGO_AES_256_GCM;
  aead->aad = plung_bytes(aad, WRAP_AAD_LEN);
}

static int wrap_dek(const plung_crypto_key_t *kek, const plung_crypto_key_t *dek,
                    plung_dek_t *entry) {
  const plung_crypto_backend_t *backend = plung_crypto_backend_for(PLUNG_ALGO_AES_256_GCM);
  uint8_t aad[WRAP_AAD_LEN];
  plung_aead_t aead;
  int rc;

  if (backend == NULL) {
    return PLUNG_ERR_NO_BACKEND;
  }
  prepare_wrap(entry, aad, &aead);
  rc = backend->seal(kek, &aead, plung_bytes(dek->bytes, sizeof(dek->bytes)), entry->wrapped);
  if (rc == PLUNG_OK) {
    memcpy(entry->wrap_nonce, aead.nonce, sizeof(aead.nonce));
    memcpy(entry->wrapped + PLUNG_KEY_LEN, aead.tag, sizeof(aead.tag));
  }
  return rc;
}

static int unwrap_dek(const plung_crypto_key_t *kek, const plung_dek_t *entry,
                      plung_crypto_key_t *dek) {
  const plung_crypto_backend_t *backend = plung_crypto_backend_for(PLUNG_ALGO_AES_256_GCM);
  uint8_t aad[WRAP_AAD_LEN];
  plung_aead_t aead;

  if (backend == NULL) {
    return PLUNG_ERR_NO_BACKEND;
  }
  prepare_wrap(entry, aad, &aead);
  memcpy(aead.nonce, entry->wrap_nonce, sizeof(aead.nonce));
  memcpy(aead.tag, entry->wrapped + PLUNG_KEY_LEN, sizeof(aead.tag));
  return backend->open(kek, &aead, plung_bytes(entry->wrapped, PLUNG_KEY_LEN), dek->bytes);
}

/* Index of key_id, or dek_count if it is not in the ring. */
static uint32_t find_dek(const plung_keyring_t *kr, uint64_t key_id) {
  uint32_t i = 0U;

  while (i < kr->dek_count && kr->deks[i].key_id != key_id) {
    i++;
  }
  return i;
}

static int is_dek_algo(uint8_t algo) {
  return algo == PLUNG_ALGO_AES_256_GCM || algo == PLUNG_ALGO_CHACHA20_POLY1305 ||
         algo == PLUNG_ALGO_AES_256_SIV;
}

int plung_keyring_add_dek(plung_keyring_t *kr, const plung_dek_spec_t *spec) {
  plung_crypto_key_t dek;
  plung_dek_t entry;
  int rc;

  if (kr == NULL || spec == NULL || spec->key_id == 0U ||
      find_dek(kr, spec->key_id) < kr->dek_count) {
    return PLUNG_ERR_ARG;
  }
  if (kr->dek_count >= PLUNG_KEYRING_MAX_DEKS) {
    return PLUNG_ERR_RANGE;
  }
  memset(&entry, 0, sizeof(entry));
  entry.key_id = spec->key_id;
  entry.version = spec->version;
  entry.algo = (spec->algo != 0U) ? spec->algo : (uint8_t)PLUNG_ALGO_AES_256_GCM;
  entry.status = PLUNG_DEK_ACTIVE;
  if (!is_dek_algo(entry.algo)) {
    return PLUNG_ERR_ARG;
  }
  if (entry.algo == PLUNG_ALGO_AES_256_SIV && !plung_crypto_det_enabled()) {
    return PLUNG_ERR_DISABLED;
  }
  rc = plung_crypto_random_bytes(dek.bytes, sizeof(dek.bytes));
  if (rc == PLUNG_OK) {
    rc = wrap_dek(&kr->kek, &dek, &entry);
  }
  plung_memzero(&dek, sizeof(dek));
  if (rc != PLUNG_OK) {
    return rc;
  }
  kr->deks[kr->dek_count] = entry;
  kr->dek_count++;
  kr->generation++;
  if (kr->primary_key_id == 0U) {
    kr->primary_key_id = entry.key_id;
  }
  return PLUNG_OK;
}

int plung_keyring_set_primary(plung_keyring_t *kr, uint64_t key_id) {
  uint32_t i;

  if (kr == NULL) {
    return PLUNG_ERR_ARG;
  }
  i = find_dek(kr, key_id);
  if (i == kr->dek_count) {
    return PLUNG_ERR_NOT_FOUND;
  }
  if (kr->deks[i].status != PLUNG_DEK_ACTIVE) {
    return PLUNG_ERR_STATE;
  }
  kr->primary_key_id = key_id;
  kr->generation++;
  return PLUNG_OK;
}

int plung_keyring_retire_dek(plung_keyring_t *kr, uint64_t key_id) {
  uint32_t i;

  if (kr == NULL) {
    return PLUNG_ERR_ARG;
  }
  i = find_dek(kr, key_id);
  if (i == kr->dek_count) {
    return PLUNG_ERR_NOT_FOUND;
  }
  if (kr->deks[i].status == PLUNG_DEK_ACTIVE) {
    kr->deks[i].status = PLUNG_DEK_DECRYPT_ONLY;
    kr->generation++;
  }
  return PLUNG_OK;
}

/* The DEK that becomes primary when the one before is gone; 0 for an empty
 * ring. */
static uint64_t choose_primary(const plung_keyring_t *kr) {
  uint32_t i;

  for (i = 0U; i < kr->dek_count; i++) {
    if (kr->deks[i].status == PLUNG_DEK_ACTIVE) {
      return kr->deks[i].key_id;
    }
  }
  return (kr->dek_count > 0U) ? kr->deks[0].key_id : 0U;
}

int plung_keyring_remove_dek(plung_keyring_t *kr, uint64_t key_id) {
  uint32_t i;

  if (kr == NULL) {
    return PLUNG_ERR_ARG;
  }
  i = find_dek(kr, key_id);
  if (i == kr->dek_count) {
    return PLUNG_ERR_NOT_FOUND;
  }
  kr->dek_count--;
  memmove(&kr->deks[i], &kr->deks[i + 1U], (size_t)(kr->dek_count - i) * sizeof(kr->deks[0]));
  plung_memzero(&kr->deks[kr->dek_count], sizeof(kr->deks[0]));
  if (kr->primary_key_id == key_id) {
    kr->primary_key_id = choose_primary(kr);
  }
  kr->generation++;
  return PLUNG_OK;
}

int plung_keyring_lookup(const plung_keyring_t *kr, uint64_t key_id, plung_crypto_key_t *dek_out) {
  uint32_t i;

  if (dek_out == NULL) {
    return PLUNG_ERR_ARG;
  }
  plung_memzero(dek_out, sizeof(*dek_out));
  if (kr == NULL) {
    return PLUNG_ERR_ARG;
  }
  i = find_dek(kr, key_id);
  return (i < kr->dek_count) ? unwrap_dek(&kr->kek, &kr->deks[i], dek_out) : PLUNG_ERR_NOT_FOUND;
}

uint32_t plung_keyring_active_count(const plung_keyring_t *kr) {
  uint32_t count = 0U;
  uint32_t i;

  for (i = 0U; kr != NULL && i < kr->dek_count; i++) {
    if (kr->deks[i].status == PLUNG_DEK_ACTIVE) {
      count++;
    }
  }
  return count;
}

/* ------------------------------------------------------------------ */
/* Database values                                                     */
/* ------------------------------------------------------------------ */

/* Which DEK to seal with, and how. */
typedef struct seal_choice {
  uint64_t key_id;
  uint8_t algo; /* 0 = the one of the DEK */
} seal_choice_t;

static int seal_encoded(const plung_keyring_t *kr, const seal_choice_t *choice,
                        const plung_aad_t *aad, plung_bytes_t encoded, plung_buf_t *out) {
  uint32_t i = find_dek(kr, choice->key_id);
  plung_crypto_key_t dek;
  int rc;

  if (i == kr->dek_count) {
    return PLUNG_ERR_NOT_FOUND;
  }
  if (kr->deks[i].status != PLUNG_DEK_ACTIVE) {
    return PLUNG_ERR_STATE;
  }
  rc = plung_keyring_lookup(kr, choice->key_id, &dek);
  if (rc == PLUNG_OK) {
    rc = plung_crypto_seal((choice->algo != 0U) ? choice->algo : kr->deks[i].algo, &dek,
                           choice->key_id, aad, encoded, out);
  }
  plung_memzero(&dek, sizeof(dek));
  return rc;
}

static int seal_value(const plung_keyring_t *kr, const seal_choice_t *choice,
                      const plung_aad_t *aad, const plung_value_t *value, plung_buf_t *out) {
  plung_buf_t encoded;
  size_t size = 0U;
  uint8_t *mem;
  int rc;

  rc = plung_serialized_size(value, &size);
  if (rc != PLUNG_OK) {
    return rc;
  }
  if (value->tag == PLUNG_TAG_NULL) {
    return PLUNG_OK;
  }
  mem = (uint8_t *)plung_malloc(size);
  if (mem == NULL) {
    return PLUNG_ERR_NOMEM;
  }
  encoded = plung_buf(mem, size);
  rc = plung_serialize_value(value, &encoded);
  if (rc == PLUNG_OK) {
    rc = seal_encoded(kr, choice, aad, plung_bytes(encoded.ptr, encoded.len), out);
  }
  plung_memzero(mem, size);
  plung_free(mem);
  return rc;
}

int plung_keyring_seal(const plung_keyring_t *kr, uint8_t algo, const plung_aad_t *aad,
                       const plung_value_t *value, plung_buf_t *out) {
  seal_choice_t choice;

  if (out == NULL) {
    return PLUNG_ERR_ARG;
  }
  out->len = 0U;
  if (kr == NULL) {
    return PLUNG_ERR_ARG;
  }
  choice.key_id = kr->primary_key_id;
  choice.algo = algo;
  return seal_value(kr, &choice, aad, value, out);
}

int plung_keyring_seal_with(const plung_keyring_t *kr, uint64_t key_id, const plung_aad_t *aad,
                            const plung_value_t *value, plung_buf_t *out) {
  seal_choice_t choice = {key_id, 0U};

  if (out == NULL) {
    return PLUNG_ERR_ARG;
  }
  out->len = 0U;
  return (kr != NULL) ? seal_value(kr, &choice, aad, value, out) : PLUNG_ERR_ARG;
}

int plung_keyring_open(const plung_keyring_t *kr, const plung_aad_t *aad, plung_bytes_t blob,
                       plung_buf_t *plain, plung_value_t *value, plung_ct_header_t *header_out) {
  plung_ct_header_t header = {0};
  plung_crypto_key_t dek;
  size_t used = 0U;
  int rc;

  if (plain == NULL || value == NULL) {
    return PLUNG_ERR_ARG;
  }
  plain->len = 0U;
  memset(value, 0, sizeof(*value));
  rc = (kr != NULL) ? plung_ct_header_parse(blob, &header) : PLUNG_ERR_ARG;
  if (rc != PLUNG_OK) {
    return rc;
  }
  rc = plung_keyring_lookup(kr, header.key_id, &dek);
  if (rc == PLUNG_OK) {
    rc = plung_crypto_open(&dek, header.key_id, aad, blob, plain, NULL);
  }
  plung_memzero(&dek, sizeof(dek));
  if (rc != PLUNG_OK) {
    return rc;
  }
  rc = plung_deserialize_value(plung_bytes(plain->ptr, plain->len), value, &used);
  if (rc != PLUNG_OK || used != plain->len || value->tag == PLUNG_TAG_NULL) {
    plung_memzero(plain->ptr, plain->len);
    plain->len = 0U;
    memset(value, 0, sizeof(*value));
    return PLUNG_ERR_FORMAT;
  }
  if (header_out != NULL) {
    *header_out = header;
  }
  return PLUNG_OK;
}

/* ------------------------------------------------------------------ */
/* Export and import                                                   */
/* ------------------------------------------------------------------ */

#define EXPORT_VERSION 1U
#define EXPORT_HEAD_LEN 19U  /* magic(4) version(1) count(2) primary(8) generation(4) */
#define EXPORT_ENTRY_LEN 74U /* key_id(8) version(4) algo(1) status(1) nonce(12) wrapped(48) */
#define EXPORT_SEAL_LEN (PLUNG_NONCE_LEN + PLUNG_TAG_LEN)

_Static_assert(PLUNG_KEYRING_EXPORT_LEN(3) ==
                   EXPORT_HEAD_LEN + 3U * EXPORT_ENTRY_LEN + EXPORT_SEAL_LEN,
               "PLUNG_KEYRING_EXPORT_LEN matches the layout");
_Static_assert(14U + PLUNG_NONCE_LEN + PLUNG_KEY_LEN + PLUNG_TAG_LEN == EXPORT_ENTRY_LEN,
               "entry layout");

static const uint8_t export_magic[4] = {'P', 'K', 'R', '1'};

/* The seal over everything before it. Its associated data starts with the
 * magic, a DEK's with "plung.dek", so one can never stand in for the other. */
static int seal_export(const plung_crypto_key_t *kek, uint8_t *out, size_t body_len) {
  const plung_crypto_backend_t *backend = plung_crypto_backend_for(PLUNG_ALGO_AES_256_GCM);
  uint8_t none[1] = {0U};
  plung_aead_t aead;
  int rc;

  if (backend == NULL) {
    return PLUNG_ERR_NO_BACKEND;
  }
  memset(&aead, 0, sizeof(aead));
  aead.algo = PLUNG_ALGO_AES_256_GCM;
  aead.aad = plung_bytes(out, body_len);
  rc = backend->seal(kek, &aead, plung_bytes(NULL, 0U), none);
  if (rc == PLUNG_OK) {
    memcpy(out + body_len, aead.nonce, sizeof(aead.nonce));
    memcpy(out + body_len + sizeof(aead.nonce), aead.tag, sizeof(aead.tag));
  }
  return rc;
}

static int check_export(const plung_crypto_key_t *kek, plung_bytes_t exported) {
  const plung_crypto_backend_t *backend = plung_crypto_backend_for(PLUNG_ALGO_AES_256_GCM);
  size_t body_len = exported.len - EXPORT_SEAL_LEN;
  uint8_t none[1] = {0U};
  plung_aead_t aead;

  if (backend == NULL) {
    return PLUNG_ERR_NO_BACKEND;
  }
  memset(&aead, 0, sizeof(aead));
  aead.algo = PLUNG_ALGO_AES_256_GCM;
  aead.aad = plung_bytes(exported.ptr, body_len);
  memcpy(aead.nonce, exported.ptr + body_len, sizeof(aead.nonce));
  memcpy(aead.tag, exported.ptr + body_len + sizeof(aead.nonce), sizeof(aead.tag));
  return backend->open(kek, &aead, plung_bytes(NULL, 0U), none);
}

int plung_keyring_export(const plung_keyring_t *kr, plung_buf_t *out) {
  size_t need;
  uint8_t *p;
  uint32_t i;
  int rc;

  if (out == NULL) {
    return PLUNG_ERR_ARG;
  }
  out->len = 0U;
  if (kr == NULL || out->ptr == NULL || kr->dek_count > PLUNG_KEYRING_MAX_DEKS) {
    return PLUNG_ERR_ARG;
  }
  need = PLUNG_KEYRING_EXPORT_LEN(kr->dek_count);
  if (out->cap < need) {
    return PLUNG_ERR_RANGE;
  }
  p = out->ptr;
  memcpy(p, export_magic, sizeof(export_magic));
  p[4] = EXPORT_VERSION;
  plung_put_u16_be(p + 5U, (uint16_t)kr->dek_count);
  plung_put_u64_be(p + 7U, kr->primary_key_id);
  plung_put_u32_be(p + 15U, kr->generation);
  p += EXPORT_HEAD_LEN;
  for (i = 0U; i < kr->dek_count; i++) {
    const plung_dek_t *entry = &kr->deks[i];

    plung_put_u64_be(p, entry->key_id);
    plung_put_u32_be(p + 8U, entry->version);
    p[12] = entry->algo;
    p[13] = entry->status;
    memcpy(p + 14U, entry->wrap_nonce, sizeof(entry->wrap_nonce));
    memcpy(p + 14U + PLUNG_NONCE_LEN, entry->wrapped, sizeof(entry->wrapped));
    p += EXPORT_ENTRY_LEN;
  }
  rc = seal_export(&kr->kek, out->ptr, need - EXPORT_SEAL_LEN);
  if (rc == PLUNG_OK) {
    out->len = need;
  }
  return rc;
}

/* Append the entry at p, after checking everything a keyring relies on. */
static int import_entry(plung_keyring_t *kr, const uint8_t *p) {
  plung_dek_t *entry = &kr->deks[kr->dek_count];
  plung_crypto_key_t dek;
  int rc;

  entry->key_id = plung_get_u64_be(p);
  entry->version = plung_get_u32_be(p + 8U);
  entry->algo = p[12];
  entry->status = p[13];
  memcpy(entry->wrap_nonce, p + 14U, sizeof(entry->wrap_nonce));
  memcpy(entry->wrapped, p + 14U + PLUNG_NONCE_LEN, sizeof(entry->wrapped));
  if (entry->key_id == 0U || find_dek(kr, entry->key_id) < kr->dek_count ||
      !is_dek_algo(entry->algo) ||
      (entry->status != PLUNG_DEK_ACTIVE && entry->status != PLUNG_DEK_DECRYPT_ONLY)) {
    return PLUNG_ERR_FORMAT;
  }
  rc = unwrap_dek(&kr->kek, entry, &dek);
  plung_memzero(&dek, sizeof(dek));
  if (rc == PLUNG_OK) {
    kr->dek_count++;
  }
  return rc;
}

static int import_checked(plung_keyring_t *kr, plung_bytes_t exported) {
  uint32_t count;
  uint32_t i;
  int rc;

  if (exported.ptr == NULL || exported.len < PLUNG_KEYRING_EXPORT_LEN(0) ||
      memcmp(exported.ptr, export_magic, sizeof(export_magic)) != 0) {
    return PLUNG_ERR_FORMAT;
  }
  if (exported.ptr[4] != EXPORT_VERSION) {
    return PLUNG_ERR_UNSUPPORTED; /* nothing after this byte may be interpreted */
  }
  count = plung_get_u16_be(exported.ptr + 5U);
  if (count > PLUNG_KEYRING_MAX_DEKS || exported.len != PLUNG_KEYRING_EXPORT_LEN(count)) {
    return PLUNG_ERR_FORMAT;
  }
  rc = check_export(&kr->kek, exported);
  for (i = 0U; rc == PLUNG_OK && i < count; i++) {
    rc = import_entry(kr, exported.ptr + EXPORT_HEAD_LEN + (size_t)i * EXPORT_ENTRY_LEN);
  }
  if (rc != PLUNG_OK) {
    return rc;
  }
  kr->primary_key_id = plung_get_u64_be(exported.ptr + 7U);
  kr->generation = plung_get_u32_be(exported.ptr + 15U);
  /* A ring has a primary DEK exactly when it has any. */
  if ((count == 0U) ? (kr->primary_key_id != 0U) : (find_dek(kr, kr->primary_key_id) == count)) {
    return PLUNG_ERR_FORMAT;
  }
  return PLUNG_OK;
}

int plung_keyring_import(plung_keyring_t *kr, const uint8_t master_key[PLUNG_KEY_LEN],
                         plung_bytes_t exported) {
  int rc = plung_keyring_init(kr, master_key);

  if (rc == PLUNG_OK) {
    rc = import_checked(kr, exported);
  }
  if (rc != PLUNG_OK) {
    plung_keyring_destroy(kr);
  }
  return rc;
}
