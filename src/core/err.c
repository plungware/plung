/* Error-code table — see include/plung/plung_err.h (wire-spec §9.1). */
#include <plung/plung_err.h>

#include <stdint.h>

uint8_t plung_err_default_flags(plung_err_code_t code) {
  switch (code) {
  case PLUNG_ERR_AUTH_FAILED:
  case PLUNG_ERR_VERSION_MISMATCH:
  case PLUNG_ERR_FRAME_TOO_LARGE:
  case PLUNG_ERR_POLICY_TAMPERED:
    return PLUNG_ERR_FLAG_FATAL_CONN;
  case PLUNG_ERR_RATE_LIMITED:
  case PLUNG_ERR_DB_ERROR:
    return PLUNG_ERR_FLAG_RETRYABLE;
  case PLUNG_ERR_POLICY_MAP_UNAVAILABLE:
  case PLUNG_ERR_DECRYPT_FAILED:
  case PLUNG_ERR_NOT_SEARCHABLE:
  case PLUNG_ERR_INTERNAL:
  case PLUNG_ERR_CONSTRAINT_FAILED:
  case PLUNG_ERR_TXN_ROLLED_BACK:
    return 0U;
  }
  return PLUNG_ERR_FLAG_FATAL_CONN; /* not a spec code: fail closed */
}

const char *plung_err_name(plung_err_code_t code) {
  switch (code) {
  case PLUNG_ERR_AUTH_FAILED:
    return "AUTH_FAILED";
  case PLUNG_ERR_VERSION_MISMATCH:
    return "VERSION_MISMATCH";
  case PLUNG_ERR_FRAME_TOO_LARGE:
    return "FRAME_TOO_LARGE";
  case PLUNG_ERR_POLICY_TAMPERED:
    return "POLICY_TAMPERED";
  case PLUNG_ERR_RATE_LIMITED:
    return "RATE_LIMITED";
  case PLUNG_ERR_DB_ERROR:
    return "DB_ERROR";
  case PLUNG_ERR_POLICY_MAP_UNAVAILABLE:
    return "POLICY_MAP_UNAVAILABLE";
  case PLUNG_ERR_DECRYPT_FAILED:
    return "DECRYPT_FAILED";
  case PLUNG_ERR_NOT_SEARCHABLE:
    return "NOT_SEARCHABLE";
  case PLUNG_ERR_INTERNAL:
    return "INTERNAL";
  case PLUNG_ERR_CONSTRAINT_FAILED:
    return "CONSTRAINT_FAILED";
  case PLUNG_ERR_TXN_ROLLED_BACK:
    return "TXN_ROLLED_BACK";
  }
  return "UNKNOWN";
}
