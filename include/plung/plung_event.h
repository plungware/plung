/**
 * @file
 * Security events (docs/v1/security.md §7.2): the place where the parts of the
 * daemon report them. They end up in the audit log (plung_audit.h).
 *
 * A reporter calls the plung_event_fn it was given. Events carry names and
 * numbers only, never a value, a key or SQL.
 */
#ifndef PLUNG_EVENT_H
#define PLUNG_EVENT_H

#include <plung/plung_crypto.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** The event catalog of security.md §7.2. */
typedef enum plung_event_kind {
  PLUNG_EVENT_NONE = 0,        /**< nothing to report */
  PLUNG_EVENT_AUTH_OK,         /**< a client presented the right token */
  PLUNG_EVENT_AUTH_FAIL,       /**< a client presented a wrong token */
  PLUNG_EVENT_POLICY_LOADED,   /**< a policy is in force: at the start and after a change */
  PLUNG_EVENT_POLICY_TAMPERED, /**< the stored policy failed its check */
  PLUNG_EVENT_MAP_REJECTED,    /**< a statement was refused with POLICY_MAP_UNAVAILABLE */
  PLUNG_EVENT_ENCRYPT_FAIL,    /**< a parameter could not be encrypted */
  PLUNG_EVENT_DECRYPT_FAIL,    /**< a stored value could not be decrypted */
  PLUNG_EVENT_ROTATE_CHECK,    /**< plungctl looked for old keys */
  PLUNG_EVENT_ROTATE_RETIRE,   /**< plungctl removed a key */
  PLUNG_EVENT_AUDIT_OVERFLOW,  /**< events or old entries of the audit log were dropped */
  PLUNG_EVENT_RATE_LIMITED,    /**< failed attempts have just blocked authentication */
  PLUNG_EVENT_ROTATE_REENCRYPT /**< work on the values of a column began or ended; see `phase` */
} plung_event_kind_t;

/** What ROTATE_REENCRYPT reports. */
typedef enum plung_event_phase {
  PLUNG_PHASE_NOT_KNOWN = 0, /**< not such an event */
  PLUNG_PHASE_STARTED = 1,   /**< the work on the column began */
  PLUNG_PHASE_FINISHED = 2,  /**< every value has the key */
  PLUNG_PHASE_STOPPED = 3,   /**< stopped on request or with the daemon */
  PLUNG_PHASE_FAILED = 4     /**< ended with values left under old keys, or by a failure */
} plung_event_phase_t;

/** One event with what is known about it. */
typedef struct plung_event {
  plung_event_kind_t kind;         /**< what happened */
  uint32_t conn_id;                /**< connection, as in AUTH_OK; 0 = none */
  uint32_t stmt_id;                /**< statement, or PLUNG_ERR_STMT_NONE */
  uint8_t algo;                    /**< PLUNG_ALGO_*; 0 = not known */
  uint64_t key_id;                 /**< DEK; 0 = not known */
  size_t ct_len;                   /**< length of the ciphertext blob in bytes; 0 = not known */
  uint64_t count;                  /**< values or events this is about; 0 = not known */
  uint8_t phase;                   /**< plung_event_phase_t */
  char column[PLUNG_AAD_MAX + 1u]; /**< "table.column"; empty = not known */
} plung_event_t;

/** Receives an event, which is borrowed for the duration of the call. It must
 * not block, and may be called from any thread of the daemon. */
typedef void (*plung_event_fn)(void *user, const plung_event_t *event);

#ifdef __cplusplus
}
#endif

#endif /* PLUNG_EVENT_H */
