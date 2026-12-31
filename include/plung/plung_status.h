/**
 * @file
 * Shared status codes for the plung core (docs/coding-standard.md §5).
 *
 * Contract: 0 = success, negative = error. No errno value ever crosses a
 * module boundary or reaches the wire — callers translate at the boundary.
 */
#ifndef PLUNG_STATUS_H
#define PLUNG_STATUS_H

/** Result of a core function: 0 or a negative code. */
typedef enum plung_status {
  PLUNG_OK = 0,               /**< success */
  PLUNG_ERR_ARG = -1,         /**< NULL or otherwise invalid argument */
  PLUNG_ERR_NOMEM = -2,       /**< allocation failed (fail closed) */
  PLUNG_ERR_RANGE = -3,       /**< buffer too small or length out of range */
  PLUNG_ERR_FORMAT = -4,      /**< malformed header / encoding (bounds check) */
  PLUNG_ERR_UNSUPPORTED = -5, /**< algorithm or format version this build lacks */
  PLUNG_ERR_DISABLED = -6,    /**< feature present but explicitly disabled */
  PLUNG_ERR_NO_BACKEND = -7,  /**< no registered backend provides the algo */
  PLUNG_ERR_AUTH = -8,        /**< AEAD authentication failed: tamper/wrong key */
  PLUNG_ERR_IO = -9,          /**< file I/O failed (incl. missing key file) */
  PLUNG_ERR_PERM = -10,       /**< key file permissions failed fail-closed check */
  PLUNG_ERR_KEY = -11,        /**< malformed key material (strict parse) */
  PLUNG_ERR_NOT_FOUND = -12,  /**< key_id not present in the keyring */
  PLUNG_ERR_STATE = -13,      /**< operation not valid in current state */
  PLUNG_ERR_DB = -14,         /**< the database reported an error */
  PLUNG_ERR_BUSY = -15,       /**< locked or overloaded; may work later */
  PLUNG_ERR_TAMPERED = -16    /**< stored metadata is missing, changed or not ours */
} plung_status_t;

#endif /* PLUNG_STATUS_H */
