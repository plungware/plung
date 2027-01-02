/* Reads the files of a TLS context, see include/plung/plung_tls.h. */
#include <plung/plung_alloc.h>
#include <plung/plung_bytes.h>
#include <plung/plung_key_source.h>
#include <plung/plung_mem.h>
#include <plung/plung_status.h>
#include <plung/plung_tls.h>

#include <stddef.h>
#include <stdint.h>

/* Far more than a key or a few certificates have. */
#define KEY_FILE_MAX ((size_t)16U * 1024U)
#define CERTIFICATE_FILE_MAX ((size_t)64U * 1024U)

static const char *describe(int status) {
  switch (status) {
  case PLUNG_ERR_UNSUPPORTED:
    return "this build has no TLS (it was built without OpenSSL)";
  case PLUNG_ERR_FORMAT:
    return "the TLS certificate is not in PEM format";
  case PLUNG_ERR_KEY:
    return "the TLS key is not in PEM format, has a password, or is not the one of the "
           "certificate";
  case PLUNG_ERR_STATE:
    return "the TLS certificate has expired or is not valid yet";
  case PLUNG_ERR_AUTH:
    return "the file with the TLS authority has no certificate in PEM format";
  default:
    return "TLS cannot be set up";
  }
}

static int read_files(const plung_tls_paths_t *paths, plung_buf_t *certificate, plung_buf_t *key,
                      plung_buf_t *authority, const char **problem) {
  if (certificate->ptr == NULL || key->ptr == NULL || authority->ptr == NULL) {
    *problem = "out of memory";
    return PLUNG_ERR_NOMEM;
  }
  if (plung_secret_file_read(paths->key, key) != PLUNG_OK) {
    *problem = "the TLS key file is missing, too large, or readable by other users";
    return PLUNG_ERR_PERM;
  }
  if (plung_trusted_file_read(paths->certificate, certificate) != PLUNG_OK) {
    *problem = "the TLS certificate file is missing, too large, or other users can change it";
    return PLUNG_ERR_PERM;
  }
  if (plung_trusted_file_read(paths->authority, authority) != PLUNG_OK) {
    *problem = "the file with the TLS authority is missing, too large, or other users can "
               "change it";
    return PLUNG_ERR_PERM;
  }
  return PLUNG_OK;
}

int plung_tls_context_load(plung_tls_role_t role, const plung_tls_paths_t *paths,
                           plung_tls_context_t **out, const char **problem) {
  plung_buf_t certificate = plung_buf(plung_malloc(CERTIFICATE_FILE_MAX), CERTIFICATE_FILE_MAX);
  plung_buf_t authority = plung_buf(plung_malloc(CERTIFICATE_FILE_MAX), CERTIFICATE_FILE_MAX);
  plung_buf_t key = plung_buf(plung_secret_alloc(KEY_FILE_MAX), KEY_FILE_MAX);
  int rc = read_files(paths, &certificate, &key, &authority, problem);

  *out = NULL;
  if (rc == PLUNG_OK) {
    const plung_tls_files_t files = {plung_bytes(certificate.ptr, certificate.len),
                                     plung_bytes(key.ptr, key.len),
                                     plung_bytes(authority.ptr, authority.len)};

    rc = plung_tls_context_create(role, &files, out);
    if (rc != PLUNG_OK) {
      *problem = describe(rc);
    }
  }
  plung_secret_free(key.ptr, KEY_FILE_MAX);
  plung_free(certificate.ptr);
  plung_free(authority.ptr);
  return rc;
}

void plung_tls_context_destroy(plung_tls_context_t *context) {
  if (context != NULL) {
    context->ops->destroy(context);
  }
}
