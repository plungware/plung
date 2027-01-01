/*
 * Published known-answer vectors through the default backends: AES-256-GCM
 * (NIST CAVP), ChaCha20-Poly1305 (RFC 8439), AES-256-SIV (Wycheproof), HKDF
 * (RFC 5869) and HMAC (RFC 4231). Every AEAD vector is also opened with one bit
 * changed.
 */
#include <plung/plung_bytes.h>
#include <plung/plung_crypto.h>
#include <plung/plung_status.h>

/* Private, but free of OpenSSL types. By path, so that clang-tidy finds it in a
 * build without OpenSSL, too. */
#include "../../../src/crypto/backends/openssl_backend.h"

#include "plung_test.h"
#include "test_hex.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* All fields are hex; a pt of "invalid" marks a vector that must not open. */
typedef struct aead_vector {
  const char *key;
  const char *nonce;
  const char *aad;
  const char *pt;
  const char *ct;
  const char *tag;
} aead_vector_t;

typedef struct siv_vector {
  const char *key; /* 64 bytes */
  const char *aad;
  const char *pt;
  const char *ct;
  const char *siv;
} siv_vector_t;

typedef struct hkdf_vector {
  const char *ikm;
  const char *salt;
  const char *info;
  const char *okm;
} hkdf_vector_t;

typedef struct hmac_vector {
  const char *key;
  const char *data;
  const char *mac;
} hmac_vector_t;

#include "kat_vectors.inc"

#define COUNT(array) (sizeof(array) / sizeof((array)[0]))
#define DATA_MAX 512U

typedef struct aead_case {
  plung_crypto_key_t key;
  plung_aead_t aead; /* with the expected nonce and tag */
  plung_bytes_t pt;
  plung_bytes_t ct;
  uint8_t aad_mem[DATA_MAX];
  uint8_t pt_mem[DATA_MAX];
  uint8_t ct_mem[DATA_MAX];
} aead_case_t;

static void load_case(uint8_t algo, const aead_vector_t *vector, aead_case_t *out) {
  memset(out, 0, sizeof(*out));
  out->aead.algo = algo;
  PT_CHECK_EQ_INT(PLUNG_KEY_LEN,
                  pt_unhex(vector->key, plung_buf(out->key.bytes, sizeof(out->key.bytes))).len);
  PT_CHECK_EQ_INT(PLUNG_NONCE_LEN,
                  pt_unhex(vector->nonce, plung_buf(out->aead.nonce, sizeof(out->aead.nonce))).len);
  PT_CHECK_EQ_INT(PLUNG_TAG_LEN,
                  pt_unhex(vector->tag, plung_buf(out->aead.tag, sizeof(out->aead.tag))).len);
  out->aead.aad = pt_unhex(vector->aad, plung_buf(out->aad_mem, sizeof(out->aad_mem)));
  out->ct = pt_unhex(vector->ct, plung_buf(out->ct_mem, sizeof(out->ct_mem)));
  if (strcmp(vector->pt, "invalid") != 0) {
    out->pt = pt_unhex(vector->pt, plung_buf(out->pt_mem, sizeof(out->pt_mem)));
    PT_CHECK_EQ_INT(out->ct.len, out->pt.len);
  }
}

static void check_seal(const aead_case_t *expected) {
  const plung_crypto_backend_t *backend = plung_crypto_backend_for(expected->aead.algo);
  uint8_t ct[DATA_MAX];
  plung_aead_t aead = expected->aead;

  memset(aead.tag, 0, sizeof(aead.tag));
  aead.fixed_nonce = 1U;
  PT_CHECK_EQ_INT(PLUNG_OK, backend->seal(&expected->key, &aead, expected->pt, ct));
  PT_CHECK(memcmp(ct, expected->ct_mem, expected->ct.len) == 0);
  PT_CHECK(memcmp(aead.tag, expected->aead.tag, sizeof(aead.tag)) == 0);
  PT_CHECK(memcmp(aead.nonce, expected->aead.nonce, sizeof(aead.nonce)) == 0);
}

/* The open has to fail and may not leave any plaintext in the output. */
static void check_does_not_open(const aead_case_t *input) {
  static const uint8_t zero[DATA_MAX] = {0};
  uint8_t pt[DATA_MAX];

  memset(pt, 0xEE, sizeof(pt));
  PT_CHECK_EQ_INT(
      PLUNG_ERR_AUTH,
      plung_crypto_backend_for(input->aead.algo)->open(&input->key, &input->aead, input->ct, pt));
  PT_CHECK(memcmp(pt, zero, input->ct.len) == 0);
}

static void check_open(aead_case_t *input) {
  uint8_t pt[DATA_MAX];

  PT_CHECK_EQ_INT(
      PLUNG_OK,
      plung_crypto_backend_for(input->aead.algo)->open(&input->key, &input->aead, input->ct, pt));
  PT_CHECK(memcmp(pt, input->pt_mem, input->pt.len) == 0);

  input->aead.tag[15] ^= 1U;
  check_does_not_open(input);
  input->aead.tag[15] ^= 1U;
  input->aead.nonce[0] ^= 0x80U;
  check_does_not_open(input);
  input->aead.nonce[0] ^= 0x80U;
  input->key.bytes[31] ^= 1U;
  check_does_not_open(input);
  input->key.bytes[31] ^= 1U;
  if (input->ct.len > 0U) {
    input->ct_mem[input->ct.len - 1U] ^= 1U;
    check_does_not_open(input);
    input->ct_mem[input->ct.len - 1U] ^= 1U;
  }
  if (input->aead.aad.len > 0U) {
    input->aad_mem[0] ^= 1U;
    check_does_not_open(input);
    input->aead.aad.len--;
    check_does_not_open(input);
  }
}

static void test_aes_256_gcm(void) {
  aead_case_t loaded;
  size_t i;

  for (i = 0U; i < COUNT(aes_gcm_seal); i++) {
    load_case(PLUNG_ALGO_AES_256_GCM, &aes_gcm_seal[i], &loaded);
    check_seal(&loaded);
    check_open(&loaded);
  }
  for (i = 0U; i < COUNT(aes_gcm_open); i++) {
    load_case(PLUNG_ALGO_AES_256_GCM, &aes_gcm_open[i], &loaded);
    if (strcmp(aes_gcm_open[i].pt, "invalid") == 0) {
      check_does_not_open(&loaded);
    } else {
      check_open(&loaded);
    }
  }
}

static void test_chacha20_poly1305(void) {
  aead_case_t loaded;
  size_t i;

  for (i = 0U; i < COUNT(chacha20_poly1305); i++) {
    load_case(PLUNG_ALGO_CHACHA20_POLY1305, &chacha20_poly1305[i], &loaded);
    check_seal(&loaded);
    check_open(&loaded);
  }
}

typedef struct siv_case {
  plung_siv_key_t key;
  plung_aead_t aead;
  plung_bytes_t ct;
  uint8_t aad_mem[DATA_MAX];
  uint8_t ct_mem[DATA_MAX];
} siv_case_t;

static void check_siv_does_not_open(const siv_case_t *input) {
  static const uint8_t zero[DATA_MAX] = {0};
  uint8_t pt[DATA_MAX];

  memset(pt, 0xEE, sizeof(pt));
  PT_CHECK_EQ_INT(PLUNG_ERR_AUTH, plung_openssl_siv_open(&input->key, &input->aead, input->ct, pt));
  PT_CHECK(memcmp(pt, zero, input->ct.len) == 0);
  PT_CHECK_EQ_INT(0xEE, pt[input->ct.len]);
}

static void check_siv(siv_case_t *input, plung_bytes_t pt) {
  uint8_t out[DATA_MAX];
  plung_aead_t aead = input->aead;
  size_t i;

  memset(aead.tag, 0, sizeof(aead.tag));
  PT_CHECK_EQ_INT(input->ct.len, pt.len);
  PT_CHECK_EQ_INT(PLUNG_OK, plung_openssl_siv_seal(&input->key, &aead, pt, out));
  PT_CHECK(memcmp(out, input->ct_mem, pt.len) == 0);
  PT_CHECK(memcmp(aead.tag, input->aead.tag, sizeof(aead.tag)) == 0);
  PT_CHECK_EQ_INT(PLUNG_OK, plung_openssl_siv_open(&input->key, &input->aead, input->ct, out));
  PT_CHECK(memcmp(out, pt.ptr, pt.len) == 0);

  for (i = 0U; i < input->ct.len; i++) {
    input->ct_mem[i] ^= 1U;
    check_siv_does_not_open(input);
    input->ct_mem[i] ^= 1U;
  }
  /* Without data nothing depends on the second half, the CTR key. */
  for (i = 0U; i < ((input->ct.len > 0U) ? 64U : 32U); i += 31U) {
    input->key.bytes[i] ^= 1U;
    check_siv_does_not_open(input);
    input->key.bytes[i] ^= 1U;
  }
  input->aad_mem[input->aead.aad.len] = 0U;
  input->aead.aad.len++;
  check_siv_does_not_open(input);
}

/* The 32-byte DEK of the backend cannot give the 64-byte keys of published
 * vectors, so they go to the function below the key derivation. */
static void test_aes_256_siv(void) {
  size_t i;

  for (i = 0U; i < COUNT(aes_256_siv); i++) {
    const siv_vector_t *vector = &aes_256_siv[i];
    uint8_t pt_mem[DATA_MAX];
    siv_case_t loaded = {0};

    PT_CHECK_EQ_INT(
        PLUNG_SIV_KEY_LEN,
        pt_unhex(vector->key, plung_buf(loaded.key.bytes, sizeof(loaded.key.bytes))).len);
    PT_CHECK_EQ_INT(PLUNG_TAG_LEN,
                    pt_unhex(vector->siv, plung_buf(loaded.aead.tag, sizeof(loaded.aead.tag))).len);
    loaded.aead.aad = pt_unhex(vector->aad, plung_buf(loaded.aad_mem, sizeof(loaded.aad_mem)));
    loaded.ct = pt_unhex(vector->ct, plung_buf(loaded.ct_mem, sizeof(loaded.ct_mem)));
    if (strcmp(vector->pt, "invalid") == 0) {
      check_siv_does_not_open(&loaded);
    } else {
      check_siv(&loaded, pt_unhex(vector->pt, plung_buf(pt_mem, sizeof(pt_mem))));
    }
  }
}

/* A NULL pointer means something else to OpenSSL than empty data. */
static void test_siv_of_nothing(void) {
  static const plung_bytes_t nothing = {NULL, 0U};
  const siv_vector_t *vector = &aes_256_siv[0];
  uint8_t expected[PLUNG_TAG_LEN];
  plung_siv_key_t key;
  plung_aead_t aead = {0};

  PT_CHECK_EQ_INT(0, strlen(vector->aad) + strlen(vector->pt)); /* it is the right one */
  PT_CHECK_EQ_INT(sizeof(key.bytes),
                  pt_unhex(vector->key, plung_buf(key.bytes, sizeof(key.bytes))).len);
  PT_CHECK_EQ_INT(sizeof(expected),
                  pt_unhex(vector->siv, plung_buf(expected, sizeof(expected))).len);
  PT_CHECK_EQ_INT(PLUNG_OK, plung_openssl_siv_seal(&key, &aead, nothing, NULL));
  PT_CHECK(memcmp(aead.tag, expected, sizeof(expected)) == 0);
  PT_CHECK_EQ_INT(PLUNG_OK, plung_openssl_siv_open(&key, &aead, nothing, NULL));
  aead.tag[0] ^= 1U;
  PT_CHECK_EQ_INT(PLUNG_ERR_AUTH, plung_openssl_siv_open(&key, &aead, nothing, NULL));
}

static void test_hkdf_sha256(void) {
  uint8_t mem[4][DATA_MAX];
  uint8_t okm[DATA_MAX];
  size_t i;

  for (i = 0U; i < COUNT(hkdf_sha256); i++) {
    const hkdf_vector_t *vector = &hkdf_sha256[i];
    plung_bytes_t expected = pt_unhex(vector->okm, plung_buf(mem[3], DATA_MAX));
    plung_hkdf_t hkdf;

    hkdf.ikm = pt_unhex(vector->ikm, plung_buf(mem[0], DATA_MAX));
    hkdf.salt = pt_unhex(vector->salt, plung_buf(mem[1], DATA_MAX));
    hkdf.info = pt_unhex(vector->info, plung_buf(mem[2], DATA_MAX));
    PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_hkdf_sha256(&hkdf, okm, expected.len));
    PT_CHECK(memcmp(okm, expected.ptr, expected.len) == 0);
  }
}

static void test_hmac_sha256(void) {
  uint8_t mem[3][DATA_MAX];
  uint8_t mac[PLUNG_HMAC_LEN];
  size_t i;

  for (i = 0U; i < COUNT(hmac_sha256); i++) {
    const hmac_vector_t *vector = &hmac_sha256[i];
    plung_bytes_t key = pt_unhex(vector->key, plung_buf(mem[0], DATA_MAX));
    plung_bytes_t data = pt_unhex(vector->data, plung_buf(mem[1], DATA_MAX));
    plung_bytes_t expected = pt_unhex(vector->mac, plung_buf(mem[2], DATA_MAX));

    /* RFC 4231 gives only the first 128 bits of test case 5. */
    PT_CHECK_EQ_INT((i == 4U) ? 16 : 32, expected.len);
    PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_hmac_sha256(key.ptr, key.len, data, mac));
    PT_CHECK(memcmp(mac, expected.ptr, expected.len) == 0);
  }
}

/* The examples NIST publishes for FIPS 180-4, and the empty message. */
static void test_sha256(void) {
  static const struct {
    const char *text;
    const char *digest;
  } vectors[] = {
      {"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
      {"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
      {"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
       "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"},
  };
  uint8_t mem[PLUNG_SHA256_LEN];
  uint8_t digest[PLUNG_SHA256_LEN];
  size_t i;

  for (i = 0U; i < COUNT(vectors); i++) {
    plung_bytes_t expected = pt_unhex(vectors[i].digest, plung_buf(mem, sizeof(mem)));

    PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_sha256(
                                  plung_bytes(vectors[i].text, strlen(vectors[i].text)), digest));
    PT_CHECK_EQ_INT(sizeof(digest), expected.len);
    PT_CHECK(memcmp(digest, expected.ptr, sizeof(digest)) == 0);
  }
}

int main(void) {
  PT_CHECK_EQ_INT(PLUNG_OK, plung_crypto_register_default_backends());
  PT_RUN(test_aes_256_gcm);
  PT_RUN(test_chacha20_poly1305);
  PT_RUN(test_aes_256_siv);
  PT_RUN(test_siv_of_nothing);
  PT_RUN(test_hkdf_sha256);
  PT_RUN(test_hmac_sha256);
  PT_RUN(test_sha256);
  plung_crypto_fini();
  return pt_report();
}
