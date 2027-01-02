/**
 * @file
 * Messages between plungctl and a running daemon (docs/v1.1.0/control.md):
 * start, watch and stop a re-encryption. They belong to protocol version 1.1,
 * so a client that speaks 1.0 never meets them.
 *
 * Every client has the token, but only an operator has the master key. So a
 * request that changes something carries a proof made with the policy-auth key,
 * which is derived from the master key:
 *
 *   proof = HMAC(K, "plung.control.rq.v1" 00 | challenge(16) | request without the proof)
 *
 * The challenge is random. The daemon sends a new one with every answer, and it
 * is good for the next request on the same connection only.
 *
 *   CONTROL         op(1)
 *                   START:          flags(1) | rate(4) | tagged "table.column" or NULL
 *                   START and STOP: proof(32)
 *   CONTROL_ANSWER  result(1) | challenge(16) | state(1) | reason(1) | elapsed_ms(8)
 *                   count(2), then for each column:
 *                     tagged "table.column" | state(1) | reason(1) | key_id(8)
 *                     | values(8) | bytes(8) | failed(8)
 *                   count(2), then for each value that failed, as far as listed:
 *                     index of the column(2) | rowid(8)
 *
 * Integers are big-endian.
 */
#ifndef PLUNG_CONTROL_H
#define PLUNG_CONTROL_H

#include <plung/plung_bytes.h>
#include <plung/plung_crypto.h>
#include <plung/plung_wire.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** First protocol version with these messages. */
#define PLUNG_CONTROL_VERSION PLUNG_VER(1, 1)
/** Length of a challenge. */
#define PLUNG_CONTROL_CHALLENGE_LEN 16u
/** Length of a proof. */
#define PLUNG_CONTROL_PROOF_LEN PLUNG_HMAC_LEN
/** Longest request. */
#define PLUNG_CONTROL_REQUEST_MAX (1u + 1u + 4u + 5u + PLUNG_AAD_MAX + PLUNG_CONTROL_PROOF_LEN)
/** Most values that failed an answer lists; the counts are always complete. */
#define PLUNG_CONTROL_FAILED_MAX 100u

/** What is asked for. */
typedef enum plung_control_op {
  PLUNG_CONTROL_STATUS = 1, /**< tell how the job is doing */
  PLUNG_CONTROL_START = 2,  /**< start a job */
  PLUNG_CONTROL_STOP = 3    /**< stop it after the current batch */
} plung_control_op_t;

/** Flag of START: also give deterministic columns a new key. Writes wait
 * meanwhile. */
#define PLUNG_CONTROL_DETERMINISTIC 0x01u

/** A request. */
typedef struct plung_control_request {
  uint8_t op;                      /**< plung_control_op_t */
  uint8_t flags;                   /**< PLUNG_CONTROL_DETERMINISTIC or 0 */
  uint32_t rate;                   /**< most values per second; 0 = no limit */
  char column[PLUNG_AAD_MAX + 1u]; /**< "table.column"; empty = all */
} plung_control_request_t;

/** What became of a request. */
typedef enum plung_control_result {
  PLUNG_CONTROL_OK = 0,          /**< done */
  PLUNG_CONTROL_DENIED = 1,      /**< the proof is wrong */
  PLUNG_CONTROL_RUNNING = 2,     /**< a job is running already */
  PLUNG_CONTROL_NOT_RUNNING = 3, /**< there is nothing to stop */
  PLUNG_CONTROL_NO_COLUMN = 4,   /**< no encrypted column to work on */
  PLUNG_CONTROL_NEEDS_FLAG = 5,  /**< the column is deterministic */
  PLUNG_CONTROL_UNAVAILABLE = 6, /**< not possible now */
  PLUNG_CONTROL_RESULT_COUNT = 7 /**< number of results; not one itself */
} plung_control_result_t;

/** How a job, or its work on one column, is doing. */
typedef enum plung_job_state {
  PLUNG_JOB_NONE = 0,       /**< no job since the start; for a column: not begun */
  PLUNG_JOB_RUNNING = 1,    /**< at work */
  PLUNG_JOB_DONE = 2,       /**< every value has the key */
  PLUNG_JOB_STOPPED = 3,    /**< stopped on request or with the daemon */
  PLUNG_JOB_FAILED = 4,     /**< see the reason */
  PLUNG_JOB_STATE_COUNT = 5 /**< number of states; not one itself */
} plung_job_state_t;

/** Why a job failed. */
typedef enum plung_job_reason {
  PLUNG_JOB_REASON_NONE = 0,     /**< it did not */
  PLUNG_JOB_REASON_VALUES = 1,   /**< some values cannot be decrypted; they are unchanged */
  PLUNG_JOB_REASON_POLICY = 2,   /**< the rule of the column changed meanwhile */
  PLUNG_JOB_REASON_DATABASE = 3, /**< the database could not be read or written */
  PLUNG_JOB_REASON_KEYS = 4,     /**< the keyring is full */
  PLUNG_JOB_REASON_INTERNAL = 5, /**< no memory, or the cryptography failed */
  PLUNG_JOB_REASON_COUNT = 6     /**< number of reasons; not one itself */
} plung_job_reason_t;

/** One column of a job. */
typedef struct plung_control_column {
  char name[PLUNG_AAD_MAX + 1u]; /**< "table.column" */
  uint8_t state;                 /**< plung_job_state_t */
  uint8_t reason;                /**< plung_job_reason_t */
  uint64_t key_id;               /**< the key the values get; 0 = not made yet */
  uint64_t values;               /**< values rewritten */
  uint64_t bytes;                /**< bytes written for them */
  uint64_t failed;               /**< values that were left because they cannot be decrypted */
} plung_control_column_t;

/** A value that could not be decrypted. */
typedef struct plung_control_failed {
  uint16_t column; /**< index of the column in the answer */
  int64_t rowid;   /**< its row */
} plung_control_failed_t;

/** An answer without its two lists. */
typedef struct plung_control_answer {
  uint8_t result;                                 /**< plung_control_result_t */
  uint8_t challenge[PLUNG_CONTROL_CHALLENGE_LEN]; /**< for the next request */
  uint8_t state;                                  /**< plung_job_state_t */
  uint8_t reason;                                 /**< plung_job_reason_t */
  uint64_t elapsed_ms;                            /**< running time of the job */
  uint16_t column_count;                          /**< columns in `columns` */
  uint16_t failed_count;                          /**< values in `failed` */
  plung_bytes_t columns;                          /**< borrowed; see plung_control_next_column() */
  plung_bytes_t failed;                           /**< borrowed; see plung_control_next_failed() */
} plung_control_answer_t;

/** Encode a request with its proof. STATUS has none, and `auth_key` and
 * `challenge` may be NULL then. Returns PLUNG_ERR_ARG if the request is not
 * legal and PLUNG_ERR_RANGE if out->cap is below PLUNG_CONTROL_REQUEST_MAX. */
int plung_control_request_encode(const plung_control_request_t *request,
                                 const plung_crypto_key_t *auth_key, const uint8_t *challenge,
                                 plung_buf_t *out);
/** Read a request. `proof` receives its proof, which is not checked here, or
 * an empty view if it has none. Returns PLUNG_ERR_FORMAT if it is malformed. */
int plung_control_request_decode(plung_bytes_t payload, plung_control_request_t *request,
                                 plung_bytes_t *proof);
/** Whether the proof at the end of this payload is right; takes the same time
 * for every wrong one. */
int plung_control_request_verify(plung_bytes_t payload, const plung_crypto_key_t *auth_key,
                                 const uint8_t challenge[PLUNG_CONTROL_CHALLENGE_LEN]);

/** Room one column needs at most in an answer. */
#define PLUNG_CONTROL_COLUMN_MAX (5u + PLUNG_AAD_MAX + 2u + 32u)
/** Room an answer needs at most. */
#define PLUNG_CONTROL_ANSWER_MAX(columns, failed)                                                  \
  ((size_t)31u + (size_t)(columns) * PLUNG_CONTROL_COLUMN_MAX + (size_t)(failed) * 10u)

/** Encode an answer with these lists; the views in `answer` are not used. */
int plung_control_answer_encode(const plung_control_answer_t *answer,
                                const plung_control_column_t *columns,
                                const plung_control_failed_t *failed, plung_buf_t *out);
/** Read an answer and check all of it. Returns PLUNG_ERR_FORMAT if it is
 * malformed. */
int plung_control_answer_decode(plung_bytes_t payload, plung_control_answer_t *answer);
/** Take the next column off answer->columns. Returns 1, or 0 at the end. */
int plung_control_next_column(plung_bytes_t *columns, plung_control_column_t *out);
/** Take the next value off answer->failed. Returns 1, or 0 at the end. */
int plung_control_next_failed(plung_bytes_t *failed, plung_control_failed_t *out);

#ifdef __cplusplus
}
#endif

#endif /* PLUNG_CONTROL_H */
