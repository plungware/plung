/* The messages between plungctl and the daemon: what was encoded is read again,
 * everything else is refused, and the proof covers all of a request. */
#include <plung/plung_bytes.h>
#include <plung/plung_control.h>
#include <plung/plung_crypto.h>
#include <plung/plung_status.h>

#include "plung_test.h"
#include "toy_crypto.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

static const uint8_t challenge[PLUNG_CONTROL_CHALLENGE_LEN] = {1U, 2U, 3U, 4U, 5U, 6U, 7U, 8U};
static const plung_crypto_key_t key = {{9U, 8U, 7U}};

static plung_control_request_t make_request(uint8_t op, const char *column) {
  plung_control_request_t request;

  memset(&request, 0, sizeof(request));
  request.op = op;
  if (op == (uint8_t)PLUNG_CONTROL_START) {
    request.flags = PLUNG_CONTROL_DETERMINISTIC;
    request.rate = 0x01020304U;
  }
  memcpy(request.column, column, strlen(column) + 1U);
  return request;
}

static void check_request(const plung_control_request_t *request, size_t len) {
  uint8_t bytes[PLUNG_CONTROL_REQUEST_MAX];
  plung_buf_t out = plung_buf(bytes, sizeof(bytes));
  plung_control_request_t read;
  plung_bytes_t payload;
  plung_bytes_t proof;
  size_t i;

  PT_CHECK_EQ_INT(PLUNG_OK, plung_control_request_encode(request, &key, challenge, &out));
  PT_CHECK_EQ_INT(len, out.len);
  payload = plung_bytes(out.ptr, out.len);
  PT_CHECK_EQ_INT(PLUNG_OK, plung_control_request_decode(payload, &read, &proof));
  PT_CHECK_EQ_INT(request->op, read.op);
  PT_CHECK_EQ_INT(request->flags, read.flags);
  PT_CHECK_EQ_INT(request->rate, read.rate);
  PT_CHECK_STR_EQ(request->column, read.column);
  for (i = 0U; i < out.len; i++) { /* cut off anywhere */
    PT_CHECK_EQ_INT(PLUNG_ERR_FORMAT,
                    plung_control_request_decode(plung_bytes(out.ptr, i), &read, &proof));
  }
  if (request->op == (uint8_t)PLUNG_CONTROL_STATUS) {
    PT_CHECK_EQ_INT(0, proof.len);
    PT_CHECK(!plung_control_request_verify(payload, &key, challenge));
    return;
  }
  PT_CHECK(plung_control_request_verify(payload, &key, challenge));
  for (i = 0U; i < out.len; i++) { /* every byte counts */
    bytes[i] ^= 1U;
    PT_CHECK(!plung_control_request_verify(payload, &key, challenge));
    bytes[i] ^= 1U;
  }
}

static void test_requests(void) {
  plung_control_request_t request = make_request((uint8_t)PLUNG_CONTROL_STATUS, "");
  char longest[PLUNG_AAD_MAX + 1U];

  check_request(&request, 1U);
  request = make_request((uint8_t)PLUNG_CONTROL_STOP, "");
  check_request(&request, 1U + PLUNG_CONTROL_PROOF_LEN);
  request = make_request((uint8_t)PLUNG_CONTROL_START, "");
  check_request(&request, 7U + PLUNG_CONTROL_PROOF_LEN);
  request = make_request((uint8_t)PLUNG_CONTROL_START, "t.ssn");
  check_request(&request, 16U + PLUNG_CONTROL_PROOF_LEN);
  memset(longest, 'x', PLUNG_AAD_MAX);
  longest[PLUNG_AAD_MAX] = '\0';
  request = make_request((uint8_t)PLUNG_CONTROL_START, longest);
  check_request(&request, PLUNG_CONTROL_REQUEST_MAX);
}

/* A proof is for one challenge and one key. */
static void test_proof(void) {
  const plung_control_request_t request = make_request((uint8_t)PLUNG_CONTROL_STOP, "");
  plung_crypto_key_t other_key = key;
  uint8_t other_challenge[PLUNG_CONTROL_CHALLENGE_LEN];
  uint8_t bytes[PLUNG_CONTROL_REQUEST_MAX + 1U] = {0U};
  plung_buf_t out = plung_buf(bytes, PLUNG_CONTROL_REQUEST_MAX);

  memcpy(other_challenge, challenge, sizeof(other_challenge));
  other_challenge[15] ^= 0x80U;
  other_key.bytes[31] ^= 0x80U;
  PT_CHECK_EQ_INT(PLUNG_OK, plung_control_request_encode(&request, &key, challenge, &out));
  PT_CHECK(!plung_control_request_verify(plung_bytes(bytes, out.len), &key, other_challenge));
  PT_CHECK(!plung_control_request_verify(plung_bytes(bytes, out.len), &other_key, challenge));
  PT_CHECK(!plung_control_request_verify(plung_bytes(bytes, sizeof(bytes)), &key, challenge));
  PT_CHECK(!plung_control_request_verify(plung_bytes(bytes, 0U), &key, challenge));
}

static void test_bad_requests(void) {
  /* The bytes before the proof, if there is one. */
  static const struct {
    uint8_t bytes[16];
    size_t len;
    int has_proof;
  } cases[] = {
      {{0U}, 0U, 0},
      {{0U}, 1U, 0},                          /* no such request */
      {{4U}, 1U, 0},                          /* the same */
      {{1U, 0U}, 2U, 0},                      /* more than STATUS has */
      {{2U, 2U}, 7U, 1},                      /* an unknown flag */
      {{2U, 0U, 0U, 0U, 0U, 0U, 9U}, 7U, 1},  /* no such type */
      {{2U, 0U, 0U, 0U, 0U, 0U, 1U}, 15U, 1}, /* a name that is a number, */
      {{2U, 0U, 0U, 0U, 0U, 0U, 3U}, 11U, 1}, /* is empty, */
      {{2U, 0U, 0U, 0U, 0U, 0U, 3U, 0U, 0U, 0U, 3U, 't', 0U, 'a'}, 14U, 1}}; /* or has NUL */
  plung_control_request_t request = make_request((uint8_t)PLUNG_CONTROL_START, "t.a");
  uint8_t bytes[64U] = {0U};
  plung_buf_t out = plung_buf(bytes, sizeof(bytes));
  plung_bytes_t proof;
  size_t i;

  for (i = 0U; i < sizeof(cases) / sizeof(cases[0]); i++) {
    const size_t len = cases[i].len + (cases[i].has_proof ? PLUNG_HMAC_LEN : 0U);

    memcpy(bytes, cases[i].bytes, sizeof(cases[i].bytes));
    PT_CHECK_EQ_INT(PLUNG_ERR_FORMAT,
                    plung_control_request_decode(plung_bytes(bytes, len), &request, &proof));
  }
  /* What cannot be encoded. */
  request = make_request((uint8_t)PLUNG_CONTROL_STOP, "");
  PT_CHECK_EQ_INT(PLUNG_ERR_RANGE, plung_control_request_encode(&request, &key, challenge, &out));
  {
    uint8_t room[PLUNG_CONTROL_REQUEST_MAX];

    out = plung_buf(room, sizeof(room));
    PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_control_request_encode(&request, NULL, challenge, &out));
    PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_control_request_encode(&request, &key, NULL, &out));
    request.op = 4U;
    PT_CHECK_EQ_INT(PLUNG_ERR_ARG, plung_control_request_encode(&request, &key, challenge, &out));
  }
}

static void test_answers(void) {
  static const plung_control_failed_t failed[3] = {{0U, 1}, {1U, INT64_MIN}, {1U, INT64_MAX}};
  plung_control_column_t columns[2];
  plung_control_column_t column;
  plung_control_failed_t value;
  plung_control_answer_t answer;
  plung_control_answer_t read;
  uint8_t bytes[PLUNG_CONTROL_ANSWER_MAX(2U, 3U)];
  plung_buf_t out = plung_buf(bytes, sizeof(bytes));
  size_t i;

  memset(columns, 0, sizeof(columns));
  memcpy(columns[0].name, "t.ssn", 6U);
  columns[0].state = (uint8_t)PLUNG_JOB_FAILED;
  columns[0].reason = (uint8_t)PLUNG_JOB_REASON_VALUES;
  columns[0].key_id = UINT64_MAX;
  columns[0].values = 2U;
  columns[0].bytes = 3U;
  columns[0].failed = 4U;
  memset(columns[1].name, 'y', PLUNG_AAD_MAX);
  columns[1].state = (uint8_t)PLUNG_JOB_RUNNING;
  memset(&answer, 0, sizeof(answer));
  answer.result = (uint8_t)PLUNG_CONTROL_RUNNING;
  memcpy(answer.challenge, challenge, sizeof(challenge));
  answer.state = (uint8_t)PLUNG_JOB_RUNNING;
  answer.reason = (uint8_t)PLUNG_JOB_REASON_NONE;
  answer.elapsed_ms = 0x0102030405060708U;
  answer.column_count = 2U;
  answer.failed_count = 3U;
  PT_CHECK_EQ_INT(PLUNG_OK, plung_control_answer_encode(&answer, columns, failed, &out));
  PT_CHECK_EQ_INT(PLUNG_OK, plung_control_answer_decode(plung_bytes(bytes, out.len), &read));
  PT_CHECK_EQ_INT(answer.result, read.result);
  PT_CHECK_EQ_INT(0, memcmp(challenge, read.challenge, sizeof(challenge)));
  PT_CHECK_EQ_INT(answer.state, read.state);
  PT_CHECK_EQ_INT(answer.elapsed_ms, read.elapsed_ms);
  for (i = 0U; i < 2U; i++) {
    PT_CHECK_EQ_INT(1, plung_control_next_column(&read.columns, &column));
    PT_CHECK_STR_EQ(columns[i].name, column.name);
    PT_CHECK_EQ_INT(columns[i].state, column.state);
    PT_CHECK_EQ_INT(columns[i].reason, column.reason);
    PT_CHECK(columns[i].key_id == column.key_id);
    PT_CHECK_EQ_INT(columns[i].values, column.values);
    PT_CHECK_EQ_INT(columns[i].bytes, column.bytes);
    PT_CHECK_EQ_INT(columns[i].failed, column.failed);
  }
  PT_CHECK_EQ_INT(0, plung_control_next_column(&read.columns, &column));
  for (i = 0U; i < 3U; i++) {
    PT_CHECK_EQ_INT(1, plung_control_next_failed(&read.failed, &value));
    PT_CHECK_EQ_INT(failed[i].column, value.column);
    PT_CHECK_EQ_INT(failed[i].rowid, value.rowid);
  }
  PT_CHECK_EQ_INT(0, plung_control_next_failed(&read.failed, &value));
  for (i = 0U; i < out.len; i++) { /* cut off anywhere */
    PT_CHECK_EQ_INT(PLUNG_ERR_FORMAT, plung_control_answer_decode(plung_bytes(bytes, i), &read));
  }
  bytes[out.len - 9U] = 2U; /* a value of a third column */
  PT_CHECK_EQ_INT(PLUNG_ERR_FORMAT,
                  plung_control_answer_decode(plung_bytes(bytes, out.len), &read));
  bytes[out.len - 9U] = 1U;
  for (i = 0U; i < 3U; i++) { /* results, states and reasons that do not exist */
    const size_t at = (i == 0U) ? 0U : PLUNG_CONTROL_CHALLENGE_LEN + i;
    const uint8_t before = bytes[at];

    bytes[at] = 200U;
    PT_CHECK_EQ_INT(PLUNG_ERR_FORMAT,
                    plung_control_answer_decode(plung_bytes(bytes, out.len), &read));
    bytes[at] = before;
  }
  PT_CHECK_EQ_INT(PLUNG_OK, plung_control_answer_decode(plung_bytes(bytes, out.len), &read));
  out.cap--;
  PT_CHECK_EQ_INT(PLUNG_ERR_RANGE, plung_control_answer_encode(&answer, columns, failed, &out));
}

int main(void) {
  PT_CHECK_EQ_INT(PLUNG_OK, pt_register_crypto());
  PT_RUN(test_requests);
  PT_RUN(test_proof);
  PT_RUN(test_bad_requests);
  PT_RUN(test_answers);
  plung_crypto_fini();
  return pt_report();
}
