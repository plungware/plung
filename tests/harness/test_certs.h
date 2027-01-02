/*
 * Certificates for the tests of TLS, made when they are needed. Nothing of this is
 * ever committed or part of a program that is shipped. Exists only in a build with
 * OpenSSL.
 */
#ifndef PLUNG_TEST_CERTS_H
#define PLUNG_TEST_CERTS_H

#include <stdint.h>

#define PT_PEM_MAX 4096U

/* A certificate with its key, both as PEM text. */
typedef struct pt_identity {
  char certificate[PT_PEM_MAX];
  char key[PT_PEM_MAX];
} pt_identity_t;

typedef struct pt_cert_spec {
  const char *name;      /* common name */
  const char *alt_names; /* as in "IP:127.0.0.1,DNS:localhost", or NULL */
  int is_authority;
  int64_t starts_s; /* relative to now */
  int64_t ends_s;
} pt_cert_spec_t;

/* Make a certificate; without an issuer it signs itself. Returns 0 or -1. */
int pt_make_identity(const pt_cert_spec_t *spec, const pt_identity_t *issuer, pt_identity_t *out);

/* What most tests need: an authority, a server on the loopback addresses and a
 * client. */
typedef struct pt_pki {
  pt_identity_t authority;
  pt_identity_t server;
  pt_identity_t client;
} pt_pki_t;

/* Returns 0 or -1. */
int pt_make_pki(pt_pki_t *out);

#endif /* PLUNG_TEST_CERTS_H */
