/**
 * @file
 * plung error codes and flags — the single source of truth in code,
 * mirroring docs/v1/wire-spec.md §9 (the spec is LOCKED; if these ever
 * diverge, the spec wins and this header is a defect).
 *
 * Operator-safe rule (wire-spec §9): error messages built from these codes
 * are static strings plus numeric codes only — never input bytes, never SQL,
 * never plaintext. That rule is a fuzz gate (decisions.md #14).
 */
#ifndef PLUNG_ERR_H
#define PLUNG_ERR_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Wire error codes (wire-spec §9.1). All 12 are locked. */
typedef enum plung_err_code {
  PLUNG_ERR_AUTH_FAILED = 0x0001,            /**< token missing or wrong */
  PLUNG_ERR_VERSION_MISMATCH = 0x0002,       /**< no protocol version in common */
  PLUNG_ERR_FRAME_TOO_LARGE = 0x0003,        /**< frame above the 1 MiB cap */
  PLUNG_ERR_POLICY_TAMPERED = 0x0004,        /**< policy failed its integrity check */
  PLUNG_ERR_RATE_LIMITED = 0x0005,           /**< too many failed attempts */
  PLUNG_ERR_DB_ERROR = 0x0006,               /**< the database reported an error */
  PLUNG_ERR_POLICY_MAP_UNAVAILABLE = 0x0007, /**< a result column has no policy mapping */
  PLUNG_ERR_DECRYPT_FAILED = 0x0008,         /**< stored ciphertext did not authenticate */
  PLUNG_ERR_NOT_SEARCHABLE = 0x0009,         /**< the column mode does not allow the search */
  PLUNG_ERR_INTERNAL = 0x000A,               /**< any other failure */
  PLUNG_ERR_CONSTRAINT_FAILED = 0x000B,      /**< a constraint of the database refused it */
  PLUNG_ERR_TXN_ROLLED_BACK = 0x000C         /**< the open transaction is gone */
} plung_err_code_t;

/** Error-frame flag: the connection closes after this frame (wire-spec §9). */
#define PLUNG_ERR_FLAG_FATAL_CONN 0x01u
/** Error-frame flag: the same request may succeed later (wire-spec §9). */
#define PLUNG_ERR_FLAG_RETRYABLE 0x02u
/** Reserved flag bits; they must be sent as zero (wire-spec §9). */
#define PLUNG_ERR_FLAG_RESERVED_MASK 0xFCu

/** stmt_id carried when the error is not statement-scoped (wire-spec §9). */
#define PLUNG_ERR_STMT_NONE 0xFFFFFFFFu

/**
 * Default flag byte for a code (wire-spec §9.1 table). A connection-level
 * protocol violation that has no code of its own is sent as INTERNAL with
 * FATAL_CONN added, because the connection really is closed; the table flags
 * are defaults, not a ceiling. A value outside the table is FATAL_CONN.
 */
uint8_t plung_err_default_flags(plung_err_code_t code);

/**
 * Static identifier for a code ("AUTH_FAILED", "INTERNAL", ...). Never
 * NULL, never derived from input bytes; unknown codes map to "UNKNOWN".
 */
const char *plung_err_name(plung_err_code_t code);

#ifdef __cplusplus
}
#endif

#endif /* PLUNG_ERR_H */
