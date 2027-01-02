/* Messages between plungctl and the daemon, see include/plung/plung_control.h. */
#include <plung/plung_bytes.h>
#include <plung/plung_control.h>
#include <plung/plung_crypto.h>
#include <plung/plung_mem.h>
#include <plung/plung_serialize.h>
#include <plung/plung_status.h>
#include <plung/plung_wire.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* As long as the labels of the policy signatures, which the same key makes, so
 * no message of one kind can be one of another. */
#define LABEL_LEN 20U
static const char label[LABEL_LEN] = "plung.control.rq.v1";

#define CHALLENGE_LEN ((size_t)PLUNG_CONTROL_CHALLENGE_LEN)
#define PROOF_LEN ((size_t)PLUNG_CONTROL_PROOF_LEN)
/* result, challenge, state, reason and elapsed_ms. */
#define ANSWER_HEAD (1U + CHALLENGE_LEN + 2U + 8U)
/* A column after its name. */
#define COLUMN_TAIL (2U + 32U)
#define FAILED_LEN 10U
#define COUNT_LEN 2U

/* ------------------------------------------------------------------ */
/* Names                                                               */
/* ------------------------------------------------------------------ */

static int append_name(const char *name, plung_buf_t *out) {
  plung_buf_t rest = plung_buf(out->ptr + out->len, out->cap - out->len);
  plung_value_t value;
  int rc;

  memset(&value, 0, sizeof(value));
  value.tag = (name[0] != '\0') ? (uint8_t)PLUNG_TAG_STRING : (uint8_t)PLUNG_TAG_NULL;
  if (name[0] != '\0') {
    value.as.blob.ptr = (const uint8_t *)name;
    value.as.blob.len = (uint32_t)strlen(name);
  }
  rc = plung_serialize_value(&value, &rest);
  out->len += rest.len;
  return rc;
}

static void skip(plung_bytes_t *in, size_t len) {
  in->ptr += len;
  in->len -= len;
}

/* "table.column", or NULL as the empty text. */
static int take_name(plung_bytes_t *in, char name[PLUNG_AAD_MAX + 1U]) {
  plung_value_t value;
  size_t used = 0U;

  name[0] = '\0';
  if (plung_deserialize_value(*in, &value, &used) != PLUNG_OK) {
    return PLUNG_ERR_FORMAT;
  }
  if (value.tag == (uint8_t)PLUNG_TAG_STRING) {
    if (value.as.blob.len == 0U || value.as.blob.len > PLUNG_AAD_MAX ||
        memchr(value.as.blob.ptr, 0, value.as.blob.len) != NULL) {
      return PLUNG_ERR_FORMAT;
    }
    memcpy(name, value.as.blob.ptr, value.as.blob.len);
    name[value.as.blob.len] = '\0';
  } else if (value.tag != (uint8_t)PLUNG_TAG_NULL) {
    return PLUNG_ERR_FORMAT;
  }
  skip(in, used);
  return PLUNG_OK;
}

/* ------------------------------------------------------------------ */
/* Requests                                                            */
/* ------------------------------------------------------------------ */

static int make_proof(const plung_crypto_key_t *auth_key, const uint8_t *challenge,
                      plung_bytes_t request, uint8_t out[PLUNG_CONTROL_PROOF_LEN]) {
  uint8_t message[LABEL_LEN + PLUNG_CONTROL_CHALLENGE_LEN + PLUNG_CONTROL_REQUEST_MAX];

  if (request.len > PLUNG_CONTROL_REQUEST_MAX) {
    return PLUNG_ERR_RANGE;
  }
  memcpy(message, label, LABEL_LEN);
  memcpy(message + LABEL_LEN, challenge, CHALLENGE_LEN);
  memcpy(message + LABEL_LEN + CHALLENGE_LEN, request.ptr, request.len);
  return plung_crypto_hmac_sha256(auth_key->bytes, sizeof(auth_key->bytes),
                                  plung_bytes(message, LABEL_LEN + CHALLENGE_LEN + request.len),
                                  out);
}

static int is_legal(const plung_control_request_t *request) {
  return request->op >= (uint8_t)PLUNG_CONTROL_STATUS &&
         request->op <= (uint8_t)PLUNG_CONTROL_STOP &&
         (request->flags & ~PLUNG_CONTROL_DETERMINISTIC) == 0U &&
         memchr(request->column, '\0', sizeof(request->column)) != NULL;
}

int plung_control_request_encode(const plung_control_request_t *request,
                                 const plung_crypto_key_t *auth_key, const uint8_t *challenge,
                                 plung_buf_t *out) {
  int rc = PLUNG_OK;

  out->len = 0U;
  if (out->cap < PLUNG_CONTROL_REQUEST_MAX) {
    return PLUNG_ERR_RANGE;
  }
  if (!is_legal(request)) {
    return PLUNG_ERR_ARG;
  }
  out->ptr[0] = request->op;
  out->len = 1U;
  if (request->op == (uint8_t)PLUNG_CONTROL_STATUS) {
    return PLUNG_OK;
  }
  if (auth_key == NULL || challenge == NULL) {
    return PLUNG_ERR_ARG;
  }
  if (request->op == (uint8_t)PLUNG_CONTROL_START) {
    out->ptr[1] = request->flags;
    plung_wire_put_u32(out->ptr + 2, request->rate);
    out->len = 6U;
    rc = append_name(request->column, out);
  }
  if (rc == PLUNG_OK) {
    rc = make_proof(auth_key, challenge, plung_bytes(out->ptr, out->len), out->ptr + out->len);
    out->len += PROOF_LEN;
  }
  return rc;
}

int plung_control_request_decode(plung_bytes_t payload, plung_control_request_t *request,
                                 plung_bytes_t *proof) {
  plung_bytes_t rest = payload;

  memset(request, 0, sizeof(*request));
  *proof = plung_bytes(NULL, 0U);
  if (rest.len < 1U) {
    return PLUNG_ERR_FORMAT;
  }
  request->op = rest.ptr[0];
  skip(&rest, 1U);
  if (request->op == (uint8_t)PLUNG_CONTROL_START) {
    if (rest.len < 5U) {
      return PLUNG_ERR_FORMAT;
    }
    request->flags = rest.ptr[0];
    request->rate = plung_wire_get_u32(rest.ptr + 1);
    skip(&rest, 5U);
    if (take_name(&rest, request->column) != PLUNG_OK) {
      return PLUNG_ERR_FORMAT;
    }
  }
  if (!is_legal(request) ||
      rest.len != ((request->op == (uint8_t)PLUNG_CONTROL_STATUS) ? 0U : PROOF_LEN)) {
    return PLUNG_ERR_FORMAT;
  }
  *proof = rest;
  return PLUNG_OK;
}

int plung_control_request_verify(plung_bytes_t payload, const plung_crypto_key_t *auth_key,
                                 const uint8_t challenge[PLUNG_CONTROL_CHALLENGE_LEN]) {
  uint8_t expected[PLUNG_CONTROL_PROOF_LEN];
  unsigned int difference = 0U;
  size_t i;

  if (payload.len <= PROOF_LEN ||
      make_proof(auth_key, challenge, plung_bytes(payload.ptr, payload.len - PROOF_LEN),
                 expected) != PLUNG_OK) {
    return 0;
  }
  for (i = 0U; i < PROOF_LEN; i++) {
    difference |= (unsigned int)(expected[i] ^ payload.ptr[payload.len - PROOF_LEN + i]);
  }
  plung_memzero(expected, sizeof(expected));
  return difference == 0U;
}

/* ------------------------------------------------------------------ */
/* Answers                                                             */
/* ------------------------------------------------------------------ */

static int append_column(const plung_control_column_t *column, plung_buf_t *out) {
  int rc = append_name(column->name, out);
  uint8_t *at = out->ptr + out->len;

  if (rc != PLUNG_OK) {
    return rc;
  }
  at[0] = column->state;
  at[1] = column->reason;
  plung_wire_put_u64(at + 2, column->key_id);
  plung_wire_put_u64(at + 10, column->values);
  plung_wire_put_u64(at + 18, column->bytes);
  plung_wire_put_u64(at + 26, column->failed);
  out->len += COLUMN_TAIL;
  return PLUNG_OK;
}

int plung_control_answer_encode(const plung_control_answer_t *answer,
                                const plung_control_column_t *columns,
                                const plung_control_failed_t *failed, plung_buf_t *out) {
  uint8_t *at = out->ptr;
  uint16_t i;
  int rc = PLUNG_OK;

  out->len = 0U;
  if (out->cap < PLUNG_CONTROL_ANSWER_MAX(answer->column_count, answer->failed_count)) {
    return PLUNG_ERR_RANGE;
  }
  at[0] = answer->result;
  memcpy(at + 1, answer->challenge, CHALLENGE_LEN);
  at[1U + CHALLENGE_LEN] = answer->state;
  at[2U + CHALLENGE_LEN] = answer->reason;
  plung_wire_put_u64(at + 3U + CHALLENGE_LEN, answer->elapsed_ms);
  plung_wire_put_u16(at + ANSWER_HEAD, answer->column_count);
  out->len = ANSWER_HEAD + COUNT_LEN;
  for (i = 0U; rc == PLUNG_OK && i < answer->column_count; i++) {
    rc = append_column(&columns[i], out);
  }
  if (rc != PLUNG_OK) {
    out->len = 0U;
    return rc;
  }
  plung_wire_put_u16(out->ptr + out->len, answer->failed_count);
  out->len += COUNT_LEN;
  for (i = 0U; i < answer->failed_count; i++) {
    plung_wire_put_u16(out->ptr + out->len, failed[i].column);
    plung_wire_put_u64(out->ptr + out->len + 2U, (uint64_t)failed[i].rowid);
    out->len += FAILED_LEN;
  }
  return PLUNG_OK;
}

static int take_column(plung_bytes_t *in, plung_control_column_t *out) {
  if (take_name(in, out->name) != PLUNG_OK || out->name[0] == '\0' || in->len < COLUMN_TAIL) {
    return PLUNG_ERR_FORMAT;
  }
  out->state = in->ptr[0];
  out->reason = in->ptr[1];
  out->key_id = plung_wire_get_u64(in->ptr + 2);
  out->values = plung_wire_get_u64(in->ptr + 10);
  out->bytes = plung_wire_get_u64(in->ptr + 18);
  out->failed = plung_wire_get_u64(in->ptr + 26);
  skip(in, COLUMN_TAIL);
  return (out->state < (uint8_t)PLUNG_JOB_STATE_COUNT &&
          out->reason < (uint8_t)PLUNG_JOB_REASON_COUNT)
             ? PLUNG_OK
             : PLUNG_ERR_FORMAT;
}

int plung_control_next_column(plung_bytes_t *columns, plung_control_column_t *out) {
  memset(out, 0, sizeof(*out));
  return columns->len > 0U && take_column(columns, out) == PLUNG_OK;
}

int plung_control_next_failed(plung_bytes_t *failed, plung_control_failed_t *out) {
  memset(out, 0, sizeof(*out));
  if (failed->len < FAILED_LEN) {
    return 0;
  }
  out->column = plung_wire_get_u16(failed->ptr);
  out->rowid = (int64_t)plung_wire_get_u64(failed->ptr + 2);
  skip(failed, FAILED_LEN);
  return 1;
}

static int take_columns(plung_bytes_t *in, plung_control_answer_t *answer) {
  plung_control_column_t column;
  const uint8_t *begin;
  uint16_t i;

  if (in->len < COUNT_LEN) {
    return PLUNG_ERR_FORMAT;
  }
  answer->column_count = plung_wire_get_u16(in->ptr);
  skip(in, COUNT_LEN);
  begin = in->ptr;
  for (i = 0U; i < answer->column_count; i++) {
    if (take_column(in, &column) != PLUNG_OK) {
      return PLUNG_ERR_FORMAT;
    }
  }
  answer->columns = plung_bytes(begin, (size_t)(in->ptr - begin));
  return PLUNG_OK;
}

static int take_failed(plung_bytes_t *in, plung_control_answer_t *answer) {
  plung_control_failed_t failed;
  plung_bytes_t rest;

  if (in->len < COUNT_LEN) {
    return PLUNG_ERR_FORMAT;
  }
  answer->failed_count = plung_wire_get_u16(in->ptr);
  skip(in, COUNT_LEN);
  if (in->len != (size_t)answer->failed_count * FAILED_LEN) {
    return PLUNG_ERR_FORMAT;
  }
  answer->failed = *in;
  rest = *in;
  while (plung_control_next_failed(&rest, &failed)) {
    if (failed.column >= answer->column_count) {
      return PLUNG_ERR_FORMAT;
    }
  }
  return PLUNG_OK;
}

int plung_control_answer_decode(plung_bytes_t payload, plung_control_answer_t *answer) {
  plung_bytes_t rest = payload;
  int rc;

  memset(answer, 0, sizeof(*answer));
  if (rest.len < ANSWER_HEAD) {
    return PLUNG_ERR_FORMAT;
  }
  answer->result = rest.ptr[0];
  memcpy(answer->challenge, rest.ptr + 1, CHALLENGE_LEN);
  answer->state = rest.ptr[1U + CHALLENGE_LEN];
  answer->reason = rest.ptr[2U + CHALLENGE_LEN];
  answer->elapsed_ms = plung_wire_get_u64(rest.ptr + 3U + CHALLENGE_LEN);
  skip(&rest, ANSWER_HEAD);
  if (answer->result >= (uint8_t)PLUNG_CONTROL_RESULT_COUNT ||
      answer->state >= (uint8_t)PLUNG_JOB_STATE_COUNT ||
      answer->reason >= (uint8_t)PLUNG_JOB_REASON_COUNT) {
    return PLUNG_ERR_FORMAT;
  }
  rc = take_columns(&rest, answer);
  return (rc == PLUNG_OK) ? take_failed(&rest, answer) : rc;
}
