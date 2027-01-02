/* See test_certs.h. The one file outside src/crypto/backends that may include
 * OpenSSL (tests/integration/openssl_boundary_check.cmake): the product itself never
 * makes a certificate. */
#include "test_certs.h"

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/types.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define DAY_S ((int64_t)86400)

static int add_extension(X509 *certificate, int nid, const char *value) {
  X509_EXTENSION *extension = X509V3_EXT_conf_nid(NULL, NULL, nid, value);
  const int ok = extension != NULL && X509_add_ext(certificate, extension, -1) == 1;

  X509_EXTENSION_free(extension);
  return ok;
}

static int set_name(X509 *certificate, const char *name) {
  return X509_NAME_add_entry_by_txt(X509_get_subject_name(certificate), "CN", MBSTRING_ASC,
                                    (const unsigned char *)name, -1, -1, 0) == 1;
}

static int set_fields(X509 *certificate, const pt_cert_spec_t *spec, EVP_PKEY *key) {
  uint8_t serial[8];
  uint64_t number;

  if (RAND_bytes(serial, (int)sizeof(serial)) != 1) {
    return 0;
  }
  memcpy(&number, serial, sizeof(number));
  return X509_set_version(certificate, X509_VERSION_3) == 1 &&
         ASN1_INTEGER_set_uint64(X509_get_serialNumber(certificate), number >> 1) == 1 &&
         X509_gmtime_adj(X509_getm_notBefore(certificate), (long)spec->starts_s) != NULL &&
         X509_gmtime_adj(X509_getm_notAfter(certificate), (long)spec->ends_s) != NULL &&
         X509_set_pubkey(certificate, key) == 1 && set_name(certificate, spec->name) &&
         add_extension(certificate, NID_basic_constraints,
                       spec->is_authority ? "critical,CA:TRUE" : "critical,CA:FALSE") &&
         add_extension(certificate, NID_key_usage,
                       spec->is_authority ? "critical,keyCertSign,cRLSign"
                                          : "critical,digitalSignature") &&
         (spec->alt_names == NULL ||
          add_extension(certificate, NID_subject_alt_name, spec->alt_names));
}

static int copy_text(BIO *from, char out[PT_PEM_MAX]) {
  const int len = BIO_read(from, out, (int)PT_PEM_MAX - 1);

  if (len <= 0 || BIO_pending(from) > 0) {
    return 0;
  }
  out[len] = '\0';
  return 1;
}

static int write_identity(X509 *certificate, EVP_PKEY *key, pt_identity_t *out) {
  BIO *text = BIO_new(BIO_s_mem());
  const int ok = text != NULL && PEM_write_bio_X509(text, certificate) == 1 &&
                 copy_text(text, out->certificate) &&
                 PEM_write_bio_PrivateKey(text, key, NULL, NULL, 0, NULL, NULL) == 1 &&
                 copy_text(text, out->key);

  (void)BIO_free(text);
  return ok;
}

static X509 *read_certificate(const pt_identity_t *identity) {
  BIO *text = BIO_new_mem_buf(identity->certificate, -1);
  X509 *certificate = (text != NULL) ? PEM_read_bio_X509(text, NULL, NULL, NULL) : NULL;

  (void)BIO_free(text);
  return certificate;
}

static EVP_PKEY *read_key(const pt_identity_t *identity) {
  BIO *text = BIO_new_mem_buf(identity->key, -1);
  EVP_PKEY *key = (text != NULL) ? PEM_read_bio_PrivateKey(text, NULL, NULL, NULL) : NULL;

  (void)BIO_free(text);
  return key;
}

int pt_make_identity(const pt_cert_spec_t *spec, const pt_identity_t *issuer, pt_identity_t *out) {
  EVP_PKEY *key = EVP_EC_gen("P-256");
  X509 *certificate = X509_new();
  X509 *signer = (issuer != NULL) ? read_certificate(issuer) : NULL;
  EVP_PKEY *signer_key = (issuer != NULL) ? read_key(issuer) : NULL;
  int ok = key != NULL && certificate != NULL && set_fields(certificate, spec, key);

  if (issuer != NULL) {
    ok = ok && signer != NULL && signer_key != NULL &&
         X509_set_issuer_name(certificate, X509_get_subject_name(signer)) == 1 &&
         X509_sign(certificate, signer_key, EVP_sha256()) > 0;
  } else {
    ok = ok && X509_set_issuer_name(certificate, X509_get_subject_name(certificate)) == 1 &&
         X509_sign(certificate, key, EVP_sha256()) > 0;
  }
  ok = ok && write_identity(certificate, key, out);
  EVP_PKEY_free(signer_key);
  X509_free(signer);
  X509_free(certificate);
  EVP_PKEY_free(key);
  return ok ? 0 : -1;
}

int pt_make_pki(pt_pki_t *out) {
  static const pt_cert_spec_t authority = {"plung test authority", NULL, 1, -DAY_S, 365 * DAY_S};
  static const pt_cert_spec_t server = {"plung test server", "IP:127.0.0.1,IP:::1,DNS:localhost", 0,
                                        -DAY_S, 365 * DAY_S};
  static const pt_cert_spec_t client = {"plung test client", NULL, 0, -DAY_S, 365 * DAY_S};

  return (pt_make_identity(&authority, NULL, &out->authority) == 0 &&
          pt_make_identity(&server, &out->authority, &out->server) == 0 &&
          pt_make_identity(&client, &out->authority, &out->client) == 0)
             ? 0
             : -1;
}
