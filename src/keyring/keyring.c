/*
 * Envelope keyring implementation — HKDF KEK derivation, DEK
 * wrap/unwrap (AES-256-GCM with identity-bound AAD), rotation-aware
 * lookup, export/import for the plunged_keyring table, the policy-auth
 * subkey, and the RCU-ready atomic snapshot swap.
 * See include/plung/plung_keyring.h for the contract.
 */
#include <plung/plung_alloc.h>
#include <plung/plung_crypto.h>
#include <plung/plung_keyring.h>
#include <plung/plung_mem.h>
#include <plung/plung_status.h>

#include "../crypto/bytes_util.h"

#include <stdatomic.h>
#include <stdint.h>
#include <string.h>

#define PLUNG_DEK_WRAP_AAD_LEN 21u /* "plung.dek"(9) + key_id(8) + version(4) */
#define PLUNG_KEYRING_EXPORT_VERSION 1u

/* Fixed-width byte fields, not C strings: no terminator is ever copied. */
static const uint8_t dek_wrap_aad_prefix[9] = {'p', 'l', 'u', 'n', 'g', '.', 'd', 'e', 'k'};
static const uint8_t keyring_export_magic[4] = {'P', 'K', 'R', '1'};

/* AAD binding the wrapped DEK to its identity (key_id + version): a
 * swapped key_id makes the unwrap fail instead of silently mislabeling. */
static void dek_wrap_aad(uint64_t key_id, uint8_t aad[PLUNG_DEK_WRAP_AAD_LEN], uint32_t version) {
  memcpy(aad, dek_wrap_aad_prefix, sizeof(dek_wrap_aad_prefix));
  plung_put_u64_be(aad + 9U, key_id);
  plung_put_u32_be(aad + 17U, version);
}

/* Index of the entry for key_id, or dek_count when it is not in the ring. */
static uint32_t dek_index(const plung_keyring_t *kr, uint64_t key_id) {
  uint32_t i;

  for (i = 0U; i < kr->dek_count; i++) {
    if (kr->deks[i].key_id == key_id) {
      break;
    }
  }
  return i;
}

static const plung_dek_t *find_dek(const plung_keyring_t *kr, uint64_t key_id) {
  uint32_t i = dek_index(kr, key_id);

  return (i < kr->dek_count) ? &kr->deks[i] : NULL;
}

static plung_dek_t *find_dek_mut(plung_keyring_t *kr, uint64_t key_id) {
  uint32_t i = dek_index(kr, key_id);

  return (i < kr->dek_count) ? &kr->deks[i] : NULL;
}

int plung_keyring_init(plung_keyring_t *kr, const uint8_t master_key[PLUNG_KEY_LEN]) {
  if (kr == NULL || master_key == NULL) {
    return PLUNG_ERR_ARG;
  }
  memset(kr, 0, sizeof(*kr));
  return plung_crypto_hkdf_sha256(master_key, PLUNG_KEY_LEN, NULL, 0U,
                                  (const uint8_t *)PLUNG_KEK_INFO, strlen(PLUNG_KEK_INFO),
                                  kr->kek.bytes, PLUNG_KEY_LEN);
}

int plung_keyring_add_dek(plung_keyring_t *kr, const plung_dek_spec_t *spec) {
  const plung_crypto_backend_t *be;
  plung_dek_t *entry;
  uint8_t dek_pt[PLUNG_KEY_LEN];
  uint8_t aad[PLUNG_DEK_WRAP_AAD_LEN];
  size_t nonce_len = 0U;
  size_t ct_len = 0U;
  size_t tag_len = 0U;
  int rc;

  if (kr == NULL || spec == NULL || spec->key_id == 0U) {
    return PLUNG_ERR_ARG; /* key_id 0 is reserved: "no primary" */
  }
  if (kr->dek_count >= PLUNG_KEYRING_MAX_DEKS) {
    return PLUNG_ERR_RANGE;
  }
  if (find_dek(kr, spec->key_id) != NULL) {
    return PLUNG_ERR_ARG;
  }
  be = plung_crypto_backend_for(PLUNG_ALGO_AES_256_GCM);
  if (be == NULL) {
    return PLUNG_ERR_NO_BACKEND;
  }
  entry = &kr->deks[kr->dek_count];
  memset(entry, 0, sizeof(*entry));
  entry->key_id = spec->key_id;
  entry->version = spec->version;
  entry->algo = spec->algo;
  entry->status = PLUNG_DEK_ACTIVE;

  rc = plung_crypto_random_bytes(dek_pt, PLUNG_KEY_LEN);
  if (rc != PLUNG_OK) {
    return rc;
  }
  dek_wrap_aad(spec->key_id, aad, spec->version);
  /* nonce_in = NULL: the backend draws a fresh random 96-bit wrap nonce
   * directly into the entry (nonce reuse is impossible by construction). */
  rc = be->seal(&kr->kek, PLUNG_ALGO_AES_256_GCM, NULL, 0U, aad, sizeof(aad), dek_pt, PLUNG_KEY_LEN,
                entry->wrap_nonce, PLUNG_NONCE_LEN, &nonce_len, entry->wrapped, PLUNG_KEY_LEN,
                &ct_len, entry->wrapped + PLUNG_KEY_LEN, PLUNG_TAG_LEN, &tag_len);
  plung_memzero(dek_pt, sizeof(dek_pt));
  if (rc != PLUNG_OK) {
    return rc;
  }
  if (nonce_len != PLUNG_NONCE_LEN || ct_len != PLUNG_KEY_LEN || tag_len != PLUNG_TAG_LEN) {
    return PLUNG_ERR_STATE;
  }
  kr->dek_count++;
  kr->active_count++;
  if (kr->primary_key_id == 0U) {
    kr->primary_key_id = spec->key_id; /* first DEK becomes primary */
  }
  kr->generation++;
  return PLUNG_OK;
}

int plung_keyring_set_primary(plung_keyring_t *kr, uint64_t key_id) {
  plung_dek_t *entry;

  if (kr == NULL || key_id == 0U) {
    return PLUNG_ERR_ARG;
  }
  entry = find_dek_mut(kr, key_id);
  if (entry == NULL) {
    return PLUNG_ERR_NOT_FOUND;
  }
  if (entry->status != PLUNG_DEK_ACTIVE) {
    return PLUNG_ERR_STATE; /* retired keys never receive new ciphertext */
  }
  kr->primary_key_id = key_id;
  kr->generation++;
  return PLUNG_OK;
}

int plung_keyring_retire_dek(plung_keyring_t *kr, uint64_t key_id) {
  plung_dek_t *entry;

  if (kr == NULL || key_id == 0U) {
    return PLUNG_ERR_ARG;
  }
  entry = find_dek_mut(kr, key_id);
  if (entry == NULL) {
    return PLUNG_ERR_NOT_FOUND;
  }
  if (entry->status == PLUNG_DEK_ACTIVE) {
    entry->status = PLUNG_DEK_DECRYPT_ONLY;
    kr->active_count--;
    kr->generation++;
  }
  return PLUNG_OK;
}

int plung_keyring_lookup(const plung_keyring_t *kr, uint64_t key_id, plung_crypto_key_t *dek_out,
                         uint8_t *status_out) {
  const plung_crypto_backend_t *be;
  const plung_dek_t *entry;
  uint8_t aad[PLUNG_DEK_WRAP_AAD_LEN];
  size_t pt_len = 0U;
  int rc;

  if (kr == NULL || dek_out == NULL) {
    return PLUNG_ERR_ARG;
  }
  entry = find_dek(kr, key_id);
  if (entry == NULL) {
    return PLUNG_ERR_NOT_FOUND;
  }
  be = plung_crypto_backend_for(PLUNG_ALGO_AES_256_GCM);
  if (be == NULL) {
    return PLUNG_ERR_NO_BACKEND;
  }
  dek_wrap_aad(entry->key_id, aad, entry->version);
  rc = be->open(&kr->kek, PLUNG_ALGO_AES_256_GCM, entry->wrap_nonce, PLUNG_NONCE_LEN, aad,
                sizeof(aad), entry->wrapped, PLUNG_KEY_LEN, entry->wrapped + PLUNG_KEY_LEN,
                PLUNG_TAG_LEN, dek_out->bytes, PLUNG_KEY_LEN, &pt_len);
  if (rc != PLUNG_OK) {
    return rc; /* wrong KEK or tampered entry: PLUNG_ERR_AUTH */
  }
  if (pt_len != PLUNG_KEY_LEN) {
    return PLUNG_ERR_STATE;
  }
  if (status_out != NULL) {
    *status_out = entry->status;
  }
  return PLUNG_OK;
}

uint32_t plung_keyring_active_count(const plung_keyring_t *kr) {
  return (kr != NULL) ? kr->active_count : 0U;
}

int plung_keyring_seal(const plung_keyring_t *kr, uint8_t algo, const uint8_t *aad, size_t aad_len,
                       const uint8_t *pt, size_t pt_len, uint8_t *out, size_t out_cap,
                       size_t *out_len) {
  const plung_dek_t *primary;
  plung_crypto_key_t dek;
  uint8_t use_algo;
  int rc;

  if (kr == NULL || out_len == NULL) {
    return PLUNG_ERR_ARG;
  }
  primary = find_dek(kr, kr->primary_key_id);
  if (primary == NULL) {
    return PLUNG_ERR_NOT_FOUND; /* empty ring: fail closed */
  }
  if (primary->status != PLUNG_DEK_ACTIVE) {
    return PLUNG_ERR_STATE;
  }
  use_algo = (algo != 0U) ? algo : ((primary->algo != 0U) ? primary->algo : PLUNG_ALGO_AES_256_GCM);
  rc = plung_keyring_lookup(kr, primary->key_id, &dek, NULL);
  if (rc != PLUNG_OK) {
    return rc;
  }
  rc = plung_crypto_seal(use_algo, &dek, primary->key_id, aad, aad_len, pt, pt_len, out, out_cap,
                         out_len);
  plung_memzero(&dek, sizeof(dek));
  return rc;
}

int plung_keyring_open(const plung_keyring_t *kr, uint64_t *key_id_out, const uint8_t *blob,
                       size_t blob_len, const uint8_t *aad, size_t aad_len, uint8_t *out,
                       size_t out_cap, size_t *out_len) {
  plung_ct_header_t hdr;
  plung_crypto_key_t dek;
  size_t header_len = 0U;
  int rc;

  if (kr == NULL || blob == NULL || out_len == NULL) {
    return PLUNG_ERR_ARG;
  }
  rc = plung_ct_header_parse(blob, blob_len, &hdr, &header_len);
  if (rc != PLUNG_OK) {
    return rc;
  }
  rc = plung_keyring_lookup(kr, hdr.key_id, &dek, NULL);
  if (rc != PLUNG_OK) {
    return rc; /* unknown key_id -> NOT_FOUND; wrong DEK -> AUTH */
  }
  rc = plung_crypto_open(&dek, blob, blob_len, aad, aad_len, out, out_cap, out_len, NULL);
  plung_memzero(&dek, sizeof(dek));
  if (rc == PLUNG_OK && key_id_out != NULL) {
    *key_id_out = hdr.key_id;
  }
  return rc;
}

int plung_keyring_export(const plung_keyring_t *kr, uint8_t *out, size_t cap, size_t *written) {
  size_t need;
  size_t off;
  uint32_t i;

  if (kr == NULL || out == NULL || written == NULL) {
    return PLUNG_ERR_ARG;
  }
  if (plung_size_mul((size_t)kr->dek_count, PLUNG_DEK_ENTRY_SIZE, &need) != 0 ||
      plung_size_add(need, PLUNG_KEYRING_EXPORT_HDR, &need) != 0) {
    return PLUNG_ERR_RANGE;
  }
  if (cap < need) {
    return PLUNG_ERR_RANGE;
  }
  memcpy(out, keyring_export_magic, sizeof(keyring_export_magic));
  out[4] = PLUNG_KEYRING_EXPORT_VERSION;
  {
    uint8_t *p = out + 5;
    uint32_t count16 = kr->dek_count; /* <= 64: fits u16 by construction */
    uint8_t tmp[8];
    size_t j;

    /* count u16 BE */
    p[0] = (uint8_t)((count16 >> 8) & 0xFFu);
    p[1] = (uint8_t)(count16 & 0xFFu);
    /* primary u64 BE */
    plung_put_u64_be(tmp, kr->primary_key_id);
    for (j = 0U; j < 8U; j++) {
      p[2U + j] = tmp[j];
    }
    /* generation u32 BE */
    plung_put_u32_be(tmp, kr->generation);
    for (j = 0U; j < 4U; j++) {
      p[10U + j] = tmp[j];
    }
  }
  off = PLUNG_KEYRING_EXPORT_HDR;
  for (i = 0U; i < kr->dek_count; i++) {
    const plung_dek_t *e = &kr->deks[i];
    uint8_t *p = out + off;

    plung_put_u64_be(p, e->key_id);
    plung_put_u32_be(p + 8U, e->version);
    p[12] = e->algo;
    p[13] = e->status;
    memcpy(p + 14U, e->wrap_nonce, PLUNG_NONCE_LEN);
    memcpy(p + 26U, e->wrapped, PLUNG_KEY_LEN + PLUNG_TAG_LEN);
    off += PLUNG_DEK_ENTRY_SIZE;
  }
  *written = need;
  return PLUNG_OK;
}

int plung_keyring_import(const uint8_t *buf, size_t len, const uint8_t master_key[PLUNG_KEY_LEN],
                         plung_keyring_t *kr) {
  size_t need;
  uint32_t count;
  uint32_t i;
  int rc;

  if (buf == NULL || master_key == NULL || kr == NULL) {
    return PLUNG_ERR_ARG;
  }
  if (len < PLUNG_KEYRING_EXPORT_HDR ||
      memcmp(buf, keyring_export_magic, sizeof(keyring_export_magic)) != 0 ||
      buf[4] != PLUNG_KEYRING_EXPORT_VERSION) {
    return PLUNG_ERR_FORMAT;
  }
  count = ((uint32_t)buf[5] << 8) | (uint32_t)buf[6];
  if (count > PLUNG_KEYRING_MAX_DEKS) {
    return PLUNG_ERR_FORMAT;
  }
  if (plung_size_mul((size_t)count, PLUNG_DEK_ENTRY_SIZE, &need) != 0 ||
      plung_size_add(need, PLUNG_KEYRING_EXPORT_HDR, &need) != 0) {
    return PLUNG_ERR_RANGE;
  }
  if (len != need) {
    return PLUNG_ERR_FORMAT; /* trailing bytes or truncation: fail closed */
  }
  rc = plung_keyring_init(kr, master_key);
  if (rc != PLUNG_OK) {
    return rc;
  }
  kr->primary_key_id = 0U;
  {
    uint8_t tmp[8];
    size_t j;
    const uint8_t *p = buf + 7;

    for (j = 0U; j < 8U; j++) {
      tmp[j] = p[j];
    }
    kr->primary_key_id = plung_get_u64_be(tmp);
    for (j = 0U; j < 4U; j++) {
      tmp[j] = p[8U + j];
    }
    kr->generation = plung_get_u32_be(tmp);
  }
  for (i = 0U; i < count; i++) {
    const uint8_t *p = buf + PLUNG_KEYRING_EXPORT_HDR + ((size_t)i * PLUNG_DEK_ENTRY_SIZE);
    plung_dek_t *e = &kr->deks[i];

    e->key_id = plung_get_u64_be(p);
    e->version = plung_get_u32_be(p + 8U);
    e->algo = p[12];
    e->status = p[13];
    if (e->status != PLUNG_DEK_ACTIVE && e->status != PLUNG_DEK_DECRYPT_ONLY) {
      memset(kr, 0, sizeof(*kr));
      return PLUNG_ERR_FORMAT;
    }
    memcpy(e->wrap_nonce, p + 14U, PLUNG_NONCE_LEN);
    memcpy(e->wrapped, p + 26U, PLUNG_KEY_LEN + PLUNG_TAG_LEN);
    kr->dek_count++;
    if (e->status == PLUNG_DEK_ACTIVE) {
      kr->active_count++;
    }
  }
  if (kr->dek_count > 0U) {
    /* Fail closed: every wrapped DEK must actually unwrap under the
     * derived KEK, and the declared primary must exist in the set. A
     * corrupt or tampered entry rejects the whole import. */
    plung_crypto_key_t scratch;
    uint8_t st = 0U;
    int verify = PLUNG_OK;

    for (i = 0U; i < kr->dek_count; i++) {
      verify = plung_keyring_lookup(kr, kr->deks[i].key_id, &scratch, &st);
      if (verify != PLUNG_OK) {
        break;
      }
    }
    plung_memzero(&scratch, sizeof(scratch));
    if (verify != PLUNG_OK || find_dek(kr, kr->primary_key_id) == NULL) {
      memset(kr, 0, sizeof(*kr));
      return (verify != PLUNG_OK) ? verify : PLUNG_ERR_FORMAT;
    }
  }
  return PLUNG_OK;
}

int plung_policy_auth_key(const uint8_t master_key[PLUNG_KEY_LEN], plung_crypto_key_t *out) {
  if (master_key == NULL || out == NULL) {
    return PLUNG_ERR_ARG;
  }
  return plung_crypto_hkdf_sha256(master_key, PLUNG_KEY_LEN, NULL, 0U,
                                  (const uint8_t *)PLUNG_POLICY_AUTH_INFO,
                                  strlen(PLUNG_POLICY_AUTH_INFO), out->bytes, PLUNG_KEY_LEN);
}

void plung_keyring_snapshot_init(plung_keyring_snapshot_t *snap, const plung_keyring_t *initial) {
  if (snap != NULL) {
    atomic_store(&snap->current, initial);
  }
}

const plung_keyring_t *plung_keyring_snapshot_read(const plung_keyring_snapshot_t *snap) {
  if (snap == NULL) {
    return NULL;
  }
  return atomic_load(&snap->current);
}

const plung_keyring_t *plung_keyring_snapshot_swap(plung_keyring_snapshot_t *snap,
                                                   const plung_keyring_t *next) {
  if (snap == NULL) {
    return NULL;
  }
  return atomic_exchange(&snap->current, next);
}
