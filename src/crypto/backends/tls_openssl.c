/*
 * TLS 1.3 with OpenSSL, see include/plung/plung_tls.h for what is fixed and
 * docs/v1.2.0/transport.md §4 for why.
 *
 * A session writes to and reads from one half of a pair of memory BIOs of a fixed
 * size; the caller moves the bytes between the other half and the network.
 */
#include <plung/plung_alloc.h>
#include <plung/plung_bytes.h>
#include <plung/plung_status.h>
#include <plung/plung_tls.h>

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/pemerr.h>
#include <openssl/prov_ssl.h>
#include <openssl/ssl.h>
#include <openssl/ssl3.h>
#include <openssl/tls1.h>
#include <openssl/types.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>

#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

/* Largest piece of data in one record, and what encryption adds to it at most. */
#define RECORD_DATA ((size_t)SSL3_RT_MAX_PLAIN_LENGTH)
#define RECORD_EXTRA ((size_t)SSL3_RT_MAX_ENCRYPTED_OVERHEAD + (size_t)SSL3_RT_HEADER_LENGTH)
/* 112 bits: no RSA below 2048 bits, no SHA-1. */
#define SECURITY_LEVEL 2

typedef struct openssl_context {
  plung_tls_context_t base;
  SSL_CTX *ssl;
  int64_t expires;
} openssl_context_t;

struct plung_tls_session {
  SSL *ssl;
  BIO *inside; /* owned by ssl */
  BIO *network;
};

/* ------------------------------------------------------------------ */
/* Sessions                                                            */
/* ------------------------------------------------------------------ */

static int clamp(size_t len) { return (len > (size_t)INT_MAX) ? INT_MAX : (int)len; }

/* Every error is handled where it happens; the queue of the thread must not keep
 * it for the next call. */
static plung_tls_result_t judge(const plung_tls_session_t *session, int rc) {
  const int reason = SSL_get_error(session->ssl, rc);

  ERR_clear_error();
  switch (reason) {
  case SSL_ERROR_NONE:
    return PLUNG_TLS_OK;
  case SSL_ERROR_WANT_READ:
  case SSL_ERROR_WANT_WRITE:
    return PLUNG_TLS_MORE;
  case SSL_ERROR_ZERO_RETURN:
    return PLUNG_TLS_EOF;
  default:
    return PLUNG_TLS_FAILED;
  }
}

static void session_end(plung_tls_session_t *session) {
  if (session != NULL) {
    SSL_free(session->ssl);
    (void)BIO_free(session->network);
    plung_free(session);
  }
}

static int expect_server(SSL *ssl, const char *name) {
  X509_VERIFY_PARAM *rules = SSL_get0_param(ssl);

  X509_VERIFY_PARAM_set_hostflags(rules, X509_CHECK_FLAG_NO_WILDCARDS);
  if (X509_VERIFY_PARAM_set1_ip_asc(rules, name) == 1) {
    return 1;
  }
  ERR_clear_error(); /* not an address, so it is a name */
  return X509_VERIFY_PARAM_set1_host(rules, name, 0U) == 1 &&
         SSL_set_tlsext_host_name(ssl, name) == 1;
}

static plung_tls_session_t *session_begin(const plung_tls_context_t *base,
                                          const char *server_name) {
  const openssl_context_t *context = (const openssl_context_t *)base;
  plung_tls_session_t *session = (plung_tls_session_t *)plung_calloc(1U, sizeof(*session));

  if (session == NULL) {
    return NULL;
  }
  session->ssl = SSL_new(context->ssl);
  if (session->ssl == NULL || BIO_new_bio_pair(&session->inside, (size_t)PLUNG_TLS_BUFFER,
                                               &session->network, (size_t)PLUNG_TLS_BUFFER) != 1) {
    ERR_clear_error();
    session_end(session);
    return NULL;
  }
  SSL_set_bio(session->ssl, session->inside, session->inside);
  if (server_name == NULL) {
    SSL_set_accept_state(session->ssl);
  } else {
    SSL_set_connect_state(session->ssl);
    if (!expect_server(session->ssl, server_name)) {
      ERR_clear_error();
      session_end(session);
      return NULL;
    }
  }
  return session;
}

static size_t session_room(const plung_tls_session_t *session) {
  return BIO_ctrl_get_write_guarantee(session->network);
}

static size_t session_give(plung_tls_session_t *session, const uint8_t *data, size_t len) {
  const size_t room = session_room(session);
  const int taken = BIO_write(session->network, data, clamp((len < room) ? len : room));
  return (taken > 0) ? (size_t)taken : 0U;
}

static size_t session_take(plung_tls_session_t *session, uint8_t *out, size_t len) {
  const int given = BIO_read(session->network, out, clamp(len));
  return (given > 0) ? (size_t)given : 0U;
}

static int session_pending(const plung_tls_session_t *session) {
  return BIO_ctrl_pending(session->network) > 0U;
}

static plung_tls_result_t session_handshake(plung_tls_session_t *session) {
  ERR_clear_error();
  return judge(session, SSL_do_handshake(session->ssl));
}

static plung_tls_result_t session_read(plung_tls_session_t *session, uint8_t *out, size_t *len) {
  size_t got = 0U;
  int rc;

  ERR_clear_error();
  rc = SSL_read_ex(session->ssl, out, *len, &got);
  *len = got;
  return judge(session, rc);
}

/* One record at most, and only if it fits completely: an operation that OpenSSL has
 * begun would have to be repeated with the same data. */
static plung_tls_result_t session_write(plung_tls_session_t *session, plung_bytes_t data,
                                        size_t *len) {
  const size_t part = (data.len < RECORD_DATA) ? data.len : RECORD_DATA;
  size_t sent = 0U;
  int rc;

  *len = 0U;
  if (part == 0U) {
    return PLUNG_TLS_OK;
  }
  if (BIO_ctrl_get_write_guarantee(session->inside) < part + RECORD_EXTRA) {
    return PLUNG_TLS_MORE;
  }
  ERR_clear_error();
  rc = SSL_write_ex(session->ssl, data.ptr, part, &sent);
  *len = sent;
  return judge(session, rc);
}

static void session_finish(plung_tls_session_t *session) {
  ERR_clear_error();
  (void)SSL_shutdown(session->ssl); /* the answer is not waited for */
  ERR_clear_error();
}

/* ------------------------------------------------------------------ */
/* Contexts                                                            */
/* ------------------------------------------------------------------ */

static int64_t context_expires(const plung_tls_context_t *base) {
  return ((const openssl_context_t *)base)->expires;
}

static void context_destroy(plung_tls_context_t *base) {
  openssl_context_t *context = (openssl_context_t *)base;

  if (context != NULL) {
    SSL_CTX_free(context->ssl);
    plung_free(context);
  }
}

static const plung_tls_ops_t openssl_ops = {
    .begin = session_begin,
    .end = session_end,
    .give = session_give,
    .take = session_take,
    .room = session_room,
    .pending = session_pending,
    .handshake = session_handshake,
    .read = session_read,
    .write = session_write,
    .finish = session_finish,
    .expires = context_expires,
    .destroy = context_destroy,
};

/* A password that fits no key. Without one, OpenSSL asks for it on the terminal. */
static char no_password[] = "";

static int set_rules(SSL_CTX *ssl, plung_tls_role_t role) {
  SSL_CTX_set_security_level(ssl, SECURITY_LEVEL);
  SSL_CTX_set_verify(ssl, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
  SSL_CTX_set_max_cert_list(ssl, (long)PLUNG_TLS_MAX_CHAIN);
  (void)SSL_CTX_set_session_cache_mode(ssl, SSL_SESS_CACHE_OFF);
  /* Received data is wiped from the buffers of OpenSSL once it was read. */
  (void)SSL_CTX_set_options(ssl, SSL_OP_NO_TICKET | SSL_OP_CLEANSE_PLAINTEXT |
                                     SSL_OP_NO_RENEGOTIATION | SSL_OP_NO_COMPRESSION);
  (void)SSL_CTX_set_mode(ssl, SSL_MODE_RELEASE_BUFFERS);
  return SSL_CTX_set_min_proto_version(ssl, TLS1_3_VERSION) == 1 &&
         SSL_CTX_set_max_proto_version(ssl, TLS1_3_VERSION) == 1 &&
         SSL_CTX_set_max_early_data(ssl, 0U) == 1 &&
         (role == PLUNG_TLS_CLIENT || SSL_CTX_set_num_tickets(ssl, 0U) == 1);
}

/* Seconds since 1970, or -1. */
static int64_t expiry_of(const X509 *certificate) {
  int days = 0;
  int seconds = 0;

  if (ASN1_TIME_diff(&days, &seconds, NULL, X509_get0_notAfter(certificate)) != 1) {
    return -1;
  }
  return (int64_t)time(NULL) + (int64_t)days * 86400 + (int64_t)seconds;
}

static int is_valid_now(const X509 *certificate) {
  return X509_cmp_current_time(X509_get0_notBefore(certificate)) < 0 &&
         X509_cmp_current_time(X509_get0_notAfter(certificate)) > 0;
}

/* Whether the last read failed only because the text has no more objects. */
static int reached_end(void) {
  const unsigned long failure = ERR_peek_last_error();
  const int ended =
      ERR_GET_LIB(failure) == ERR_LIB_PEM && ERR_GET_REASON(failure) == PEM_R_NO_START_LINE;

  ERR_clear_error();
  return ended;
}

static BIO *open_text(plung_bytes_t text) {
  return (text.len > 0U && text.len <= (size_t)INT_MAX) ? BIO_new_mem_buf(text.ptr, (int)text.len)
                                                        : NULL;
}

/* The own certificate, then the ones between it and the authority. */
static int load_certificate(openssl_context_t *context, plung_bytes_t text) {
  BIO *source = open_text(text);
  X509 *own = (source != NULL) ? PEM_read_bio_X509(source, NULL, NULL, no_password) : NULL;
  X509 *next;
  int rc = PLUNG_ERR_FORMAT;

  if (own != NULL && SSL_CTX_use_certificate(context->ssl, own) == 1) {
    context->expires = expiry_of(own);
    rc = is_valid_now(own) ? PLUNG_OK : PLUNG_ERR_STATE;
  }
  X509_free(own);
  while (rc == PLUNG_OK && (next = PEM_read_bio_X509(source, NULL, NULL, no_password)) != NULL) {
    if (SSL_CTX_add1_chain_cert(context->ssl, next) != 1) {
      rc = PLUNG_ERR_FORMAT;
    }
    X509_free(next);
  }
  if (rc == PLUNG_OK && !reached_end()) {
    rc = PLUNG_ERR_FORMAT;
  }
  (void)BIO_free(source);
  return rc;
}

static int load_key(const openssl_context_t *context, plung_bytes_t text) {
  BIO *source = open_text(text);
  EVP_PKEY *key =
      (source != NULL) ? PEM_read_bio_PrivateKey(source, NULL, NULL, no_password) : NULL;
  const int ok = key != NULL && SSL_CTX_use_PrivateKey(context->ssl, key) == 1 &&
                 SSL_CTX_check_private_key(context->ssl) == 1;

  EVP_PKEY_free(key);
  (void)BIO_free(source);
  return ok ? PLUNG_OK : PLUNG_ERR_KEY;
}

/* Nothing else is trusted: the paths of the system are never added. */
static int load_authority(const openssl_context_t *context, plung_tls_role_t role,
                          plung_bytes_t text) {
  X509_STORE *store = SSL_CTX_get_cert_store(context->ssl);
  BIO *source = open_text(text);
  X509 *authority;
  int count = 0;
  int ok = source != NULL;

  while (ok && (authority = PEM_read_bio_X509(source, NULL, NULL, no_password)) != NULL) {
    /* A server names the authorities, so that a client can choose its certificate. */
    ok = X509_STORE_add_cert(store, authority) == 1 &&
         (role == PLUNG_TLS_CLIENT || SSL_CTX_add_client_CA(context->ssl, authority) == 1);
    X509_free(authority);
    count++;
  }
  ok = ok && reached_end() && count > 0;
  (void)BIO_free(source);
  return ok ? PLUNG_OK : PLUNG_ERR_AUTH;
}

int plung_tls_context_create(plung_tls_role_t role, const plung_tls_files_t *files,
                             plung_tls_context_t **out) {
  openssl_context_t *context;
  int rc;

  *out = NULL;
  /* As in openssl_backend.c: the configuration file of the machine stays unread. */
  if (OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG, NULL) != 1) {
    return PLUNG_ERR_NOMEM;
  }
  context = (openssl_context_t *)plung_calloc(1U, sizeof(*context));
  if (context == NULL) {
    return PLUNG_ERR_NOMEM;
  }
  context->base.ops = &openssl_ops;
  context->ssl =
      SSL_CTX_new((role == PLUNG_TLS_SERVER) ? TLS_server_method() : TLS_client_method());
  if (context->ssl == NULL || !set_rules(context->ssl, role)) {
    rc = PLUNG_ERR_NOMEM;
  } else {
    rc = load_certificate(context, files->certificate);
  }
  if (rc == PLUNG_OK) {
    rc = load_key(context, files->key);
  }
  if (rc == PLUNG_OK) {
    rc = load_authority(context, role, files->authority);
  }
  ERR_clear_error();
  if (rc != PLUNG_OK) {
    context_destroy(&context->base);
    return rc;
  }
  *out = &context->base;
  return PLUNG_OK;
}
