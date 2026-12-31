/* See toy_crypto.h: NOT SECURE, for tests only. */
#include "toy_crypto.h"

#include <plung/plung_bytes.h>
#include <plung/plung_crypto.h>
#include <plung/plung_status.h>

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Four lanes that mix every byte they take in. */
typedef struct mixer {
  uint64_t lane[4];
} mixer_t;

static uint64_t scramble(uint64_t x) {
  x ^= x >> 30;
  x *= UINT64_C(0xbf58476d1ce4e5b9);
  x ^= x >> 27;
  x *= UINT64_C(0x94d049bb133111eb);
  return x ^ (x >> 31);
}

static void mix_word(mixer_t *m, uint64_t word) {
  size_t i;

  for (i = 0U; i < 4U; i++) {
    m->lane[i] = scramble(m->lane[i] + word + UINT64_C(0x9e3779b97f4a7c15) * (i + 1U));
    m->lane[(i + 1U) % 4U] ^= m->lane[i];
  }
}

/* Also mixes the length, so that "ab"+"c" and "a"+"bc" differ. */
static void mix(mixer_t *m, plung_bytes_t bytes) {
  uint64_t word = 0U;
  size_t i;

  for (i = 0U; i < bytes.len; i++) {
    word = (word << 8) | bytes.ptr[i];
    if (i % 8U == 7U) {
      mix_word(m, word);
      word = 0U;
    }
  }
  mix_word(m, word);
  mix_word(m, bytes.len);
}

static mixer_t start(plung_bytes_t key, uint64_t purpose) {
  mixer_t m = {{purpose, 2U, 3U, 4U}};
  mix(&m, key);
  return m;
}

static void output(const mixer_t *m, uint8_t *out, size_t len) {
  size_t i;

  for (i = 0U; i < len; i++) {
    out[i] = (uint8_t)(m->lane[(i / 8U) % 4U] >> (8U * (i % 8U)));
  }
}

/* XOR with a stream that depends on key and nonce or tag. */
static void apply_stream(const plung_crypto_key_t *key, plung_bytes_t iv, plung_bytes_t in,
                         uint8_t *out) {
  uint8_t block[32];
  size_t i;

  for (i = 0U; i < in.len; i++) {
    if (i % sizeof(block) == 0U) {
      mixer_t m = start(plung_bytes(key->bytes, sizeof(key->bytes)), 1U);
      mix(&m, iv);
      mix_word(&m, i);
      output(&m, block, sizeof(block));
    }
    out[i] = (uint8_t)(in.ptr[i] ^ block[i % sizeof(block)]);
  }
}

static void make_tag(const plung_crypto_key_t *key, const plung_aead_t *aead, plung_bytes_t pt,
                     uint8_t tag[PLUNG_TAG_LEN]) {
  mixer_t m = start(plung_bytes(key->bytes, sizeof(key->bytes)), 2U);

  mix_word(&m, aead->algo);
  mix(&m, plung_bytes(aead->nonce, sizeof(aead->nonce)));
  mix(&m, aead->aad);
  mix(&m, pt);
  output(&m, tag, PLUNG_TAG_LEN);
}

static int toy_random(uint8_t *out, size_t len) {
  static atomic_uint_fast64_t counter;
  mixer_t m = start(plung_bytes(NULL, 0U), 3U);
  size_t i;

  mix_word(&m, atomic_fetch_add(&counter, 1U));
  for (i = 0U; i < len; i += 32U) {
    mix_word(&m, i);
    output(&m, out + i, (len - i < 32U) ? len - i : 32U);
  }
  return PLUNG_OK;
}

static plung_bytes_t stream_iv(const plung_aead_t *aead) {
  return (aead->algo == PLUNG_ALGO_AES_256_SIV) ? plung_bytes(aead->tag, sizeof(aead->tag))
                                                : plung_bytes(aead->nonce, sizeof(aead->nonce));
}

static int toy_seal(const plung_crypto_key_t *key, plung_aead_t *aead, plung_bytes_t pt,
                    uint8_t *ct) {
  if (aead->algo == PLUNG_ALGO_AES_256_SIV) {
    memset(aead->nonce, 0, sizeof(aead->nonce));
  } else if (!aead->fixed_nonce) {
    (void)toy_random(aead->nonce, sizeof(aead->nonce));
  }
  make_tag(key, aead, pt, aead->tag);
  apply_stream(key, stream_iv(aead), pt, ct);
  return PLUNG_OK;
}

static int toy_open(const plung_crypto_key_t *key, const plung_aead_t *aead, plung_bytes_t ct,
                    uint8_t *pt) {
  uint8_t tag[PLUNG_TAG_LEN];

  apply_stream(key, stream_iv(aead), ct, pt);
  make_tag(key, aead, plung_bytes(pt, ct.len), tag);
  if (memcmp(tag, aead->tag, sizeof(tag)) != 0) {
    if (ct.len > 0U) {
      memset(pt, 0, ct.len);
    }
    return PLUNG_ERR_AUTH;
  }
  return PLUNG_OK;
}

static int toy_hkdf(const plung_hkdf_t *hkdf, uint8_t *out, size_t out_len) {
  mixer_t m = start(hkdf->ikm, 4U);
  size_t i;

  mix(&m, hkdf->salt);
  mix(&m, hkdf->info);
  for (i = 0U; i < out_len; i += 32U) {
    mix_word(&m, i);
    output(&m, out + i, (out_len - i < 32U) ? out_len - i : 32U);
  }
  return PLUNG_OK;
}

static int toy_hmac(const uint8_t *key, size_t key_len, plung_bytes_t msg,
                    uint8_t out[PLUNG_HMAC_LEN]) {
  mixer_t m = start(plung_bytes(key, key_len), 5U);

  mix(&m, msg);
  output(&m, out, PLUNG_HMAC_LEN);
  return PLUNG_OK;
}

int pt_register_toy_crypto(void) {
  static const plung_crypto_backend_t toy = {.name = "toy-insecure-tests-only",
                                             .caps = PLUNG_CAP_AES_GCM | PLUNG_CAP_CHACHA |
                                                     PLUNG_CAP_DET | PLUNG_CAP_RNG |
                                                     PLUNG_CAP_HKDF | PLUNG_CAP_HMAC,
                                             .seal = toy_seal,
                                             .open = toy_open,
                                             .random_bytes = toy_random,
                                             .hkdf_sha256 = toy_hkdf,
                                             .hmac_sha256 = toy_hmac};

  return plung_crypto_register_backend(&toy);
}

int pt_register_crypto(void) {
  int rc = plung_crypto_register_default_backends();
  return (rc == PLUNG_ERR_UNSUPPORTED) ? pt_register_toy_crypto() : rc;
}
