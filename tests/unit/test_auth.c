/* Token file loading, constant-time verification, rate limiter. */
#include <plung/plung_auth.h>

#include "plung_test.h"
#include "test_support.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifndef _WIN32
#include <sys/stat.h>
#include <unistd.h>
#endif

#define SECRET_PATH "test_auth_secret.tmp"
#define LINK_PATH "test_auth_link.tmp"

static void make_token(uint8_t token[PLUNG_TOKEN_BYTES]) {
  size_t i;
  for (i = 0U; i < PLUNG_TOKEN_BYTES; i++) {
    token[i] = (uint8_t)(i * 37U + 11U);
  }
}

static int is_zero(const plung_auth_t *auth) {
  static const uint8_t zero[PLUNG_TOKEN_BYTES] = {0};
  return memcmp(auth->token, zero, sizeof(zero)) == 0;
}

/* Write the content, expect the load to fail and to leave no token behind. */
static void check_refused(const void *data, size_t len) {
  plung_auth_t auth;

  memset(&auth, 0xEE, sizeof(auth));
  PT_CHECK_EQ_INT(0, pt_write_secret(SECRET_PATH, PT_ACCESS_OWNER_ONLY, data, len));
  PT_CHECK_EQ_INT(-1, plung_auth_load(&auth, SECRET_PATH));
  PT_CHECK(is_zero(&auth));
}

static void test_load(void) {
  uint8_t token[PLUNG_TOKEN_BYTES];
  char text[45];
  plung_auth_t auth;

  make_token(token);
  pt_base64_32(token, text);
  memset(&auth, 0, sizeof(auth));
  PT_CHECK_EQ_INT(0, pt_write_secret(SECRET_PATH, PT_ACCESS_OWNER_ONLY, text, 44U));
  PT_CHECK_EQ_INT(0, plung_auth_load(&auth, SECRET_PATH));
  PT_CHECK(memcmp(auth.token, token, sizeof(token)) == 0);
  plung_auth_destroy(&auth);
  PT_CHECK(is_zero(&auth));
  plung_auth_destroy(NULL);
}

static void test_load_refuses_bad_content(void) {
  uint8_t token[PLUNG_TOKEN_BYTES];
  char text[45];
  char bad[64];
  size_t i;

  make_token(token);
  pt_base64_32(token, text);
  check_refused("", 0U);               /* empty */
  check_refused(text, 43U);            /* short */
  check_refused(token, sizeof(token)); /* raw bytes */
  memset(bad, 'A', sizeof(bad));
  check_refused(bad, 40U); /* 30 bytes, well-formed */
  check_refused(bad, 44U); /* 33 bytes, well-formed */
  check_refused(bad, 48U); /* 36 bytes, well-formed */
  bad[43] = '=';
  bad[42] = 'B'; /* set trailing bits: not the canonical form */
  check_refused(bad, 44U);
  bad[42] = '='; /* 31 bytes, well-formed */
  check_refused(bad, 44U);
  memcpy(bad, text, 44U);
  bad[44] = '\n'; /* a trailing newline is not tolerated */
  check_refused(bad, 45U);
  memset(bad, 'A', sizeof(bad));
  check_refused(bad, sizeof(bad)); /* oversized */
  for (i = 0U; i < 44U; i++) {     /* a stray byte anywhere */
    memcpy(bad, text, 44U);
    bad[i] = '!';
    check_refused(bad, 44U);
  }
}

static void test_load_refuses_bad_files(void) {
  uint8_t token[PLUNG_TOKEN_BYTES];
  char text[45];
  plung_auth_t auth;

  make_token(token);
  pt_base64_32(token, text);
  pt_remove_file(SECRET_PATH);
  PT_CHECK_EQ_INT(-1, plung_auth_load(&auth, SECRET_PATH)); /* missing */
  PT_CHECK_EQ_INT(-1, plung_auth_load(&auth, "."));         /* a directory */
  PT_CHECK_EQ_INT(-1, plung_auth_load(&auth, ""));
  PT_CHECK_EQ_INT(-1, plung_auth_load(&auth, NULL));
  PT_CHECK_EQ_INT(-1, plung_auth_load(NULL, SECRET_PATH));

  memset(&auth, 0xEE, sizeof(auth));
  PT_CHECK_EQ_INT(0, pt_write_secret(SECRET_PATH, PT_ACCESS_EVERYONE, text, 44U));
  PT_CHECK_EQ_INT(-1, plung_auth_load(&auth, SECRET_PATH));
  PT_CHECK(is_zero(&auth));

#ifndef _WIN32
  {
    static const mode_t modes[] = {0400, 0601, 0604, 0610, 0620, 0640, 0660, 0666, 0700};
    size_t i;

    PT_CHECK_EQ_INT(0, pt_write_secret(SECRET_PATH, PT_ACCESS_OWNER_ONLY, text, 44U));
    for (i = 0U; i < sizeof(modes) / sizeof(modes[0]); i++) {
      PT_CHECK_EQ_INT(0, chmod(SECRET_PATH, modes[i]));
      PT_CHECK_EQ_INT(-1, plung_auth_load(&auth, SECRET_PATH));
    }
    /* A symlink to a perfectly good file. */
    PT_CHECK_EQ_INT(0, chmod(SECRET_PATH, 0600));
    pt_remove_file(LINK_PATH);
    PT_CHECK_EQ_INT(0, symlink(SECRET_PATH, LINK_PATH));
    PT_CHECK_EQ_INT(-1, plung_auth_load(&auth, LINK_PATH));
    PT_CHECK_EQ_INT(0, plung_auth_load(&auth, SECRET_PATH));
    pt_remove_file(LINK_PATH);
  }
#endif
  pt_remove_file(SECRET_PATH);
}

static void test_verify_every_bit(void) {
  uint8_t presented[PLUNG_TOKEN_BYTES + 1U] = {0U};
  plung_auth_t auth;
  size_t bit;
  int accepted = 0;

  make_token(auth.token);
  memcpy(presented, auth.token, PLUNG_TOKEN_BYTES);
  PT_CHECK_EQ_INT(1, plung_auth_verify(&auth, presented, PLUNG_TOKEN_BYTES));
  for (bit = 0U; bit < (size_t)PLUNG_TOKEN_BYTES * 8U; bit++) {
    presented[bit / 8U] ^= (uint8_t)(1U << (bit % 8U));
    accepted += plung_auth_verify(&auth, presented, PLUNG_TOKEN_BYTES);
    presented[bit / 8U] ^= (uint8_t)(1U << (bit % 8U));
  }
  PT_CHECK_EQ_INT(0, accepted);
  PT_CHECK_EQ_INT(0, plung_auth_verify(&auth, presented, PLUNG_TOKEN_BYTES - 1U));
  PT_CHECK_EQ_INT(0, plung_auth_verify(&auth, presented, PLUNG_TOKEN_BYTES + 1U));
  PT_CHECK_EQ_INT(0, plung_auth_verify(&auth, presented, 0U));
  PT_CHECK_EQ_INT(0, plung_auth_verify(&auth, NULL, PLUNG_TOKEN_BYTES));
  PT_CHECK_EQ_INT(0, plung_auth_verify(NULL, presented, PLUNG_TOKEN_BYTES));
}

static void test_limiter(void) {
  const plung_rate_limits_t limits = {.max_failures = 3, .backoff_ms = 100};
  plung_rate_limiter_t limiter;

  plung_rate_limiter_init(&limiter, &limits);
  plung_rate_limiter_fail(&limiter, 0U);
  plung_rate_limiter_fail(&limiter, 10U);
  PT_CHECK_EQ_INT(1, plung_rate_limiter_check(&limiter, 20U)); /* below the threshold */
  plung_rate_limiter_fail(&limiter, 20U);
  PT_CHECK_EQ_INT(0, plung_rate_limiter_check(&limiter, 20U)); /* tripped */
  plung_rate_limiter_fail(&limiter, 119U);                     /* does not extend the block */
  PT_CHECK_EQ_INT(0, plung_rate_limiter_check(&limiter, 119U));
  PT_CHECK_EQ_INT(1, plung_rate_limiter_check(&limiter, 120U)); /* recovered */
  /* The full allowance is back. */
  plung_rate_limiter_fail(&limiter, 120U);
  plung_rate_limiter_fail(&limiter, 120U);
  PT_CHECK_EQ_INT(1, plung_rate_limiter_check(&limiter, 120U));
  plung_rate_limiter_reset(&limiter); /* success clears the count */
  plung_rate_limiter_fail(&limiter, 121U);
  plung_rate_limiter_fail(&limiter, 121U);
  PT_CHECK_EQ_INT(1, plung_rate_limiter_check(&limiter, 121U));
}

static void test_limiter_cannot_be_disabled(void) {
  const plung_rate_limits_t off = {.max_failures = 0, .backoff_ms = -1};
  plung_rate_limiter_t limiter;
  int i;

  plung_rate_limiter_init(&limiter, &off);
  for (i = 0; i < PLUNG_AUTH_DEFAULT_MAX_FAILURES; i++) {
    PT_CHECK_EQ_INT(1, plung_rate_limiter_check(&limiter, 0U));
    plung_rate_limiter_fail(&limiter, 0U);
  }
  PT_CHECK_EQ_INT(0, plung_rate_limiter_check(&limiter, PLUNG_AUTH_DEFAULT_BACKOFF_MS - 1));
  PT_CHECK_EQ_INT(1, plung_rate_limiter_check(&limiter, PLUNG_AUTH_DEFAULT_BACKOFF_MS));
  PT_CHECK_EQ_INT(0, plung_rate_limiter_check(NULL, 0U));
}

/* ---- one counter for each user ---- */

static plung_peer_t user_number(uint32_t number) {
  plung_peer_t peer;

  memset(&peer, 0, sizeof(peer));
  peer.len = 4U;
  peer.id[2] = (uint8_t)(number >> 8);
  peer.id[3] = (uint8_t)number;
  return peer;
}

static void fail_times(uint32_t user, plung_rate_table_t *table, int times) {
  const plung_peer_t peer = user_number(user);
  int i;

  for (i = 0; i < times; i++) {
    plung_rate_table_fail(table, &peer, (uint64_t)user);
  }
}

static int may_try(uint32_t user, plung_rate_table_t *table, uint64_t now_ms) {
  const plung_peer_t peer = user_number(user);
  return plung_rate_table_check(table, &peer, now_ms);
}

static void test_users_are_counted_apart(void) {
  const plung_rate_limits_t limits = {.max_failures = 3, .backoff_ms = 1000};
  const plung_peer_t unknown = {0};
  const plung_peer_t first = user_number(1U);
  plung_rate_table_t table;
  plung_peer_t longer = first;
  int i;

  plung_rate_table_init(&table, &limits);
  PT_CHECK_EQ_INT(1, may_try(1U, &table, 0U));
  fail_times(1U, &table, 3);
  PT_CHECK_EQ_INT(0, may_try(1U, &table, 10U));
  PT_CHECK_EQ_INT(1, may_try(2U, &table, 10U)); /* not delayed by the other one */
  longer.len = 5U;                              /* begins like the blocked one */
  PT_CHECK_EQ_INT(1, plung_rate_table_check(&table, &longer, 10U));
  PT_CHECK_EQ_INT(1, plung_rate_table_check(&table, &unknown, 10U));
  /* Everybody without an identity shares one counter. */
  for (i = 0; i < 3; i++) {
    plung_rate_table_fail(&table, &unknown, 10U);
  }
  PT_CHECK_EQ_INT(0, plung_rate_table_check(&table, &unknown, 11U));
  PT_CHECK_EQ_INT(1, may_try(2U, &table, 11U));
  /* A success of one user says nothing about the others. */
  plung_rate_table_reset(&table, &unknown);
  PT_CHECK_EQ_INT(1, plung_rate_table_check(&table, &unknown, 12U));
  PT_CHECK_EQ_INT(0, may_try(1U, &table, 12U));
  PT_CHECK_EQ_INT(1, may_try(1U, &table, 1001U)); /* the time is over */
}

static void test_full_table(void) {
  const plung_rate_limits_t limits = {.max_failures = 2, .backoff_ms = 1000};
  const uint32_t stranger = 1000U;
  plung_rate_table_t table;
  uint32_t i;

  plung_rate_table_init(&table, &limits);
  for (i = 1U; i <= PLUNG_RATE_USERS; i++) {
    fail_times(i, &table, (i == 5U || i == 9U) ? 1 : 2);
  }
  /* The oldest one that is not blocked makes room, not the oldest one. */
  PT_CHECK_EQ_INT(1, may_try(stranger, &table, 100U));
  {
    const plung_peer_t peer = user_number(stranger);
    plung_rate_table_fail(&table, &peer, 100U);
    plung_rate_table_fail(&table, &peer, 100U);
  }
  PT_CHECK_EQ_INT(0, may_try(stranger, &table, 101U));
  PT_CHECK_EQ_INT(0, may_try(1U, &table, 101U));
  fail_times(9U, &table, 1); /* still there: this is the second failure */
  PT_CHECK_EQ_INT(0, may_try(9U, &table, 101U));
  /* Now all are blocked, so nobody new may try, until the first block is over. */
  PT_CHECK_EQ_INT(0, may_try(5U, &table, 101U));
  PT_CHECK_EQ_INT(0, may_try(stranger + 1U, &table, 101U));
  PT_CHECK_EQ_INT(1, may_try(stranger + 1U, &table, 1001U));
  fail_times(stranger + 1U, &table, 1);
}

int main(void) {
  PT_RUN(test_load);
  PT_RUN(test_load_refuses_bad_content);
  PT_RUN(test_load_refuses_bad_files);
  PT_RUN(test_verify_every_bit);
  PT_RUN(test_limiter);
  PT_RUN(test_limiter_cannot_be_disabled);
  PT_RUN(test_users_are_counted_apart);
  PT_RUN(test_full_table);
  return pt_report();
}
