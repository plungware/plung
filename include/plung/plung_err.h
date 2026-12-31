/*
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

/* Wire error codes (wire-spec §9.1). All 10 are locked. */
typedef enum plung_err_code {
  PLUNG_ERR_AUTH_FAILED = 0x0001,
  PLUNG_ERR_VERSION_MISMATCH = 0x0002,
  PLUNG_ERR_FRAME_TOO_LARGE = 0x0003,
  PLUNG_ERR_POLICY_TAMPERED = 0x0004,
  PLUNG_ERR_RATE_LIMITED = 0x0005,
  PLUNG_ERR_DB_ERROR = 0x0006,
  PLUNG_ERR_POLICY_MAP_UNAVAILABLE = 0x0007,
  PLUNG_ERR_DECRYPT_FAILED = 0x0008,
  PLUNG_ERR_NOT_SEARCHABLE = 0x0009,
  PLUNG_ERR_INTERNAL = 0x000A
} plung_err_code_t;

/* Error-frame flags (wire-spec §9); every other bit is reserved and must
 * be sent as zero. */
#define PLUNG_ERR_FLAG_FATAL_CONN 0x01u
#define PLUNG_ERR_FLAG_RETRYABLE 0x02u
#define PLUNG_ERR_FLAG_RESERVED_MASK 0xFCu

/* stmt_id carried when the error is not statement-scoped (wire-spec §9). */
#define PLUNG_ERR_STMT_NONE 0xFFFFFFFFu

/*
 * Default flag byte for a code (wire-spec §9.1 table). Per-connection
 * instances may add FATAL_CONN to a default-per-statement code for
 * connection-level protocol violations; the table flags are defaults, not
 * a ceiling.
 */
uint8_t plung_err_default_flags(plung_err_code_t code);

/*
 * Static identifier for a code ("AUTH_FAILED", "INTERNAL", ...). Never
 * NULL, never derived from input bytes; unknown codes map to "UNKNOWN".
 */
const char *plung_err_name(plung_err_code_t code);

#ifdef __cplusplus
}
#endif

#endif /* PLUNG_ERR_H */
