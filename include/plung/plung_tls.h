/**
 * @file
 * TLS 1.3 with certificates on both sides, over memory instead of a socket
 * (docs/v1.2.0/transport.md §4). Like the crypto facade, this header has no type
 * of OpenSSL in it; the implementation is in src/crypto/backends.
 *
 * Fixed for every context: TLS 1.3 only, a certificate of the other side is
 * required and must come from the given authority, the trust store of the system
 * is never used, no session tickets, no resumption and no early data.
 *
 * A context is never changed after it was made, so threads can share it. A
 * session belongs to one thread at a time.
 */
#ifndef PLUNG_TLS_H
#define PLUNG_TLS_H

#include <plung/plung_bytes.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Encrypted bytes that a session holds for each direction at most. A whole
 * record of 16 KiB fits. */
#define PLUNG_TLS_BUFFER (32u * 1024u)
/** Largest certificate chain that the other side may send. */
#define PLUNG_TLS_MAX_CHAIN (32u * 1024u)

/** Results of the calls of a session. */
typedef enum plung_tls_result {
  PLUNG_TLS_OK = 0, /**< done */
  PLUNG_TLS_MORE,   /**< needs bytes of the other side, or room for its own */
  PLUNG_TLS_EOF,    /**< the other side has ended the session */
  PLUNG_TLS_FAILED  /**< over; what plung_tls_ops_t::take() still gives is an alert */
} plung_tls_result_t;

/** One connection. Opaque. */
typedef struct plung_tls_session plung_tls_session_t;
/** Certificate, key and authority of one side. Opaque. */
typedef struct plung_tls_context plung_tls_context_t;

/** What can be done with a context and its sessions. A table of functions, so
 * that only programs that use TLS need the library behind it. */
typedef struct plung_tls_ops {
  /** Begin a session. A client gives the name or address that the certificate of
   * the server must have; a server gives NULL. Returns NULL on failure. */
  plung_tls_session_t *(*begin)(const plung_tls_context_t *context, const char *server_name);
  /** Free a session and wipe its keys. Accepts NULL. */
  void (*end)(plung_tls_session_t *session);
  /** Hand over bytes from the network. Returns how many were taken, 0 if the
   * buffer is full. */
  size_t (*give)(plung_tls_session_t *session, const uint8_t *data, size_t len);
  /** Fetch bytes for the network. Returns their number, at most `len`. */
  size_t (*take)(plung_tls_session_t *session, uint8_t *out, size_t len);
  /** How many bytes give() would take now. */
  size_t (*room)(const plung_tls_session_t *session);
  /** Whether take() would give something. */
  int (*pending)(const plung_tls_session_t *session);
  /** Go on with the handshake. The expensive part of a session. */
  plung_tls_result_t (*handshake)(plung_tls_session_t *session);
  /** Decrypt. *len is the size of the buffer, then the number of bytes. */
  plung_tls_result_t (*read)(plung_tls_session_t *session, uint8_t *out, size_t *len);
  /** Encrypt a part of `data`. *len receives how much was taken. */
  plung_tls_result_t (*write)(plung_tls_session_t *session, plung_bytes_t data, size_t *len);
  /** Say that nothing more will be written. */
  void (*finish)(plung_tls_session_t *session);
  /** When the own certificate expires, in seconds since 1970. */
  int64_t (*expires)(const plung_tls_context_t *context);
  /** Free a context without sessions. Accepts NULL. */
  void (*destroy)(plung_tls_context_t *context);
} plung_tls_ops_t;

/** First member of every implementation of a context. */
struct plung_tls_context {
  const plung_tls_ops_t *ops; /**< its functions */
};

/** Which side a context is for. */
typedef enum plung_tls_role {
  PLUNG_TLS_SERVER = 0, /**< the daemon */
  PLUNG_TLS_CLIENT      /**< plungctl */
} plung_tls_role_t;

/** Files of one side, as text in PEM format. */
typedef struct plung_tls_files {
  plung_bytes_t certificate; /**< its certificate, then any intermediate ones */
  plung_bytes_t key;         /**< private key of the first certificate, without password */
  plung_bytes_t authority;   /**< the authorities that the other side is checked with */
} plung_tls_files_t;

/**
 * Make a context. Fails closed: PLUNG_ERR_UNSUPPORTED (a build without OpenSSL),
 * PLUNG_ERR_FORMAT (no certificate can be read), PLUNG_ERR_KEY (no key, or not the
 * one of the certificate), PLUNG_ERR_STATE (the certificate has expired or is not
 * valid yet), PLUNG_ERR_AUTH (the authority cannot be read) or PLUNG_ERR_NOMEM.
 */
int plung_tls_context_create(plung_tls_role_t role, const plung_tls_files_t *files,
                             plung_tls_context_t **out);

/** Paths for plung_tls_context_load(). */
typedef struct plung_tls_paths {
  const char *certificate; /**< plung_tls_files_t::certificate */
  const char *key;         /**< plung_tls_files_t::key */
  const char *authority;   /**< plung_tls_files_t::authority */
} plung_tls_paths_t;

/**
 * The same from files. The key must be as private as the token file; nobody else
 * may be able to change the other two (PLUNG_ERR_PERM). *problem is set to a
 * sentence for the operator after a failure.
 */
int plung_tls_context_load(plung_tls_role_t role, const plung_tls_paths_t *paths,
                           plung_tls_context_t **out, const char **problem);

/** Free a context. Accepts NULL. */
void plung_tls_context_destroy(plung_tls_context_t *context);

#ifdef __cplusplus
}
#endif

#endif /* PLUNG_TLS_H */
