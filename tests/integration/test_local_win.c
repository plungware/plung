/*
 * Named pipes against somebody who got there first, and against clients that are
 * not allowed (docs/v1.2.0/transport.md §3.2). Other users are played by threads
 * with a token that lacks the rights of this one, so no second account is needed;
 * CI runs the daemon against a real one as well (tests/python/sdk/test_transports.py).
 */
#ifdef _WIN32

#include <plung/plung_address.h>
#include <plung/plung_auth.h>
#include <plung/plung_io.h>
#include <plung/plung_stream.h>

#include "plung_test.h"
#include "test_support.h"

#include <windows.h>

#include <aclapi.h> /* needs the windows.h types */
#include <sddl.h>

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define EVERYONE "S-1-1-0"
#define LOCAL_SERVICE "S-1-5-19"

typedef union sid_buf {
  SID sid; /* for alignment */
  BYTE raw[SECURITY_MAX_SID_SIZE];
} sid_buf_t;

static plung_wakeup_t wakeup;
static plung_address_t address;
static char full_name[sizeof("\\\\.\\pipe\\") + PLUNG_ADDRESS_NAME_MAX];

/* Every test has a pipe of its own. */
static void choose_name(void) {
  PT_CHECK_EQ_INT(0, pt_local_address(&address));
  (void)snprintf(full_name, sizeof(full_name), "\\\\.\\pipe\\%s", address.name);
}

static plung_open_result_t listen_for(const char *account, plung_listener_t **out) {
  plung_listen_opts_t opts;

  memset(&opts, 0, sizeof(opts));
  opts.address = &address;
  opts.wakeup = &wakeup;
  opts.allowed = &account;
  opts.allowed_count = (account != NULL) ? 1U : 0U;
  *out = NULL;
  return plung_listener_open(&opts, out);
}

static plung_open_result_t connect_to(const char *server_user, plung_stream_t **out) {
  plung_connect_opts_t opts;

  memset(&opts, 0, sizeof(opts));
  opts.address = &address;
  opts.server_user = server_user;
  opts.wakeup = &wakeup;
  *out = NULL;
  return plung_stream_connect(&opts, out);
}

/* The next result of accepting: a client, or PLUNG_IO_WOULDBLOCK for one that was
 * turned away or never came. */
static int accept_next(plung_listener_t *listener, plung_stream_t **out) {
  const uint64_t give_up_ms = plung_now_ms() + 20000U;
  plung_pollfd_t fd = {wakeup.watched, PLUNG_POLLIN, 0U};

  *out = NULL;
  while (!plung_listener_ready(listener, 0U) && plung_now_ms() < give_up_ms) {
    (void)plung_poll(&fd, 1U, 100);
    plung_wakeup_clear(&wakeup);
  }
  return plung_listener_accept(listener, out);
}

static void own_sid(sid_buf_t *out) {
  union {
    TOKEN_USER user;
    BYTE raw[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
  } self;
  HANDLE token = NULL;
  DWORD len = 0U;

  PT_CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token));
  PT_CHECK(GetTokenInformation(token, TokenUser, &self, (DWORD)sizeof(self), &len));
  PT_CHECK(CopySid((DWORD)sizeof(*out), &out->sid, self.user.User.Sid));
  (void)CloseHandle(token);
}

/* ------------------------------------------------------------------ */
/* The name                                                            */
/* ------------------------------------------------------------------ */

static HANDLE make_instance(DWORD flags) {
  return CreateNamedPipeA(full_name, PIPE_ACCESS_DUPLEX | flags, PIPE_TYPE_BYTE,
                          PIPE_UNLIMITED_INSTANCES, 4096U, 4096U, 0U, NULL);
}

static void test_name_is_taken(void) {
  plung_listener_t *listener = NULL;
  plung_listener_t *second = NULL;
  plung_stream_t *client = NULL;
  plung_stream_t *server = NULL;
  HANDLE stranger;
  int i;

  choose_name();
  stranger = make_instance(0U); /* somebody waits for our clients */
  PT_CHECK(stranger != INVALID_HANDLE_VALUE);
  PT_CHECK_EQ_INT(PLUNG_OPEN_IN_USE, listen_for(NULL, &listener));
  PT_CHECK(listener == NULL);
  (void)CloseHandle(stranger);

  PT_CHECK_EQ_INT(PLUNG_OPEN_OK, listen_for(NULL, &listener));
  PT_CHECK_EQ_INT(PLUNG_OPEN_IN_USE, listen_for(NULL, &second));
  /* The name stays ours while clients come and go. */
  for (i = 0; i < 40; i++) {
    PT_CHECK_EQ_INT(PLUNG_OPEN_OK, connect_to(NULL, &client));
    PT_CHECK_EQ_INT(PLUNG_IO_OK, accept_next(listener, &server));
    plung_stream_close(server);
    plung_stream_close(client);
    stranger = make_instance(FILE_FLAG_FIRST_PIPE_INSTANCE);
    PT_CHECK(stranger == INVALID_HANDLE_VALUE);
  }
  plung_listener_close(listener);
  PT_CHECK_EQ_INT(PLUNG_OPEN_ABSENT, connect_to(NULL, &client));
  PT_CHECK_EQ_INT(PLUNG_OPEN_OK, listen_for(NULL, &listener)); /* again */
  plung_listener_close(listener);
}

/* ------------------------------------------------------------------ */
/* Access                                                              */
/* ------------------------------------------------------------------ */

static void test_access_list(void) {
  plung_listener_t *listener = NULL;
  plung_stream_t *client = NULL;
  PSECURITY_DESCRIPTOR descriptor = NULL;
  SECURITY_DESCRIPTOR_CONTROL control = 0U;
  PACL access = NULL;
  PSID owner = NULL;
  sid_buf_t me;
  DWORD revision = 0U;
  HANDLE pipe;
  WORD i;
  int found_everyone = 0;

  own_sid(&me);
  choose_name();
  PT_CHECK_EQ_INT(PLUNG_OPEN_OK, listen_for(EVERYONE, &listener));
  pipe = CreateFileA(full_name, READ_CONTROL | FILE_READ_ATTRIBUTES, 0U, NULL, OPEN_EXISTING, 0U,
                     NULL);
  PT_CHECK(pipe != INVALID_HANDLE_VALUE);
  PT_CHECK_EQ_INT(ERROR_SUCCESS,
                  GetSecurityInfo(pipe, SE_KERNEL_OBJECT,
                                  OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &owner,
                                  NULL, &access, NULL, &descriptor));
  PT_CHECK(owner != NULL && EqualSid(owner, &me.sid)); /* also in an elevated process */
  PT_CHECK(GetSecurityDescriptorControl(descriptor, &control, &revision));
  PT_CHECK((control & SE_DACL_PROTECTED) != 0U);
  PT_CHECK(access != NULL && access->AceCount == 4U); /* this user, SYSTEM, Administrators */
  for (i = 0U; access != NULL && i < access->AceCount; i++) {
    ACCESS_ALLOWED_ACE *entry = NULL;
    PSID who;

    PT_CHECK(GetAce(access, i, (LPVOID *)&entry));
    PT_CHECK_EQ_INT(ACCESS_ALLOWED_ACE_TYPE, entry->Header.AceType);
    who = (PSID)&entry->SidStart;
    /* Only the daemon itself may add an end to the pipe. */
    PT_CHECK_EQ_INT(EqualSid(who, &me.sid), (entry->Mask & FILE_CREATE_PIPE_INSTANCE) != 0U);
    PT_CHECK_EQ_INT(EqualSid(who, &me.sid), (entry->Mask & WRITE_DAC) != 0U);
    found_everyone += IsWellKnownSid(who, WinWorldSid);
  }
  PT_CHECK_EQ_INT(1, found_everyone);
  (void)LocalFree(descriptor);
  (void)CloseHandle(pipe);
  plung_listener_close(listener);

  choose_name();
  PT_CHECK_EQ_INT(PLUNG_OPEN_ACCOUNT, listen_for("no such account", &listener));
  PT_CHECK_EQ_INT(PLUNG_OPEN_ACCOUNT, listen_for("S-1-x", &listener));
  PT_CHECK_EQ_INT(PLUNG_OPEN_ACCOUNT, listen_for("", &listener));
  PT_CHECK_EQ_INT(PLUNG_OPEN_ABSENT, connect_to(NULL, &client));
}

/* A token in which this user and the administrators count for nothing, as if
 * somebody else had logged in. */
static HANDLE stranger_token(void) {
  SID_AND_ATTRIBUTES without[2];
  sid_buf_t me;
  sid_buf_t administrators;
  DWORD len = (DWORD)sizeof(administrators);
  HANDLE own = NULL;
  HANDLE restricted = NULL;
  HANDLE token = NULL;

  own_sid(&me);
  PT_CHECK(CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, &administrators.sid, &len));
  without[0].Sid = &me.sid;
  without[0].Attributes = 0U;
  without[1].Sid = &administrators.sid;
  without[1].Attributes = 0U;
  PT_CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &own));
  PT_CHECK(CreateRestrictedToken(own, DISABLE_MAX_PRIVILEGE, 2U, without, 0U, NULL, 0U, NULL,
                                 &restricted));
  PT_CHECK(DuplicateTokenEx(restricted, TOKEN_IMPERSONATE | TOKEN_QUERY, NULL,
                            SecurityImpersonation, TokenImpersonation, &token));
  (void)CloseHandle(restricted);
  (void)CloseHandle(own);
  return token;
}

static void test_strangers_cannot_connect(void) {
  const HANDLE stranger = stranger_token();
  plung_listener_t *listener = NULL;
  plung_stream_t *client = NULL;
  plung_stream_t *server = NULL;
  plung_open_result_t result;
  char *name = NULL;
  sid_buf_t me;

  own_sid(&me);
  PT_CHECK(ConvertSidToStringSidA(&me.sid, &name));
  choose_name();
  PT_CHECK_EQ_INT(PLUNG_OPEN_OK, listen_for(NULL, &listener));
  PT_CHECK(SetThreadToken(NULL, stranger));
  result = connect_to(name, &client);
  PT_CHECK(RevertToSelf());
  PT_CHECK_EQ_INT(PLUNG_OPEN_ABSENT, result);
  PT_CHECK(ImpersonateAnonymousToken(GetCurrentThread()));
  result = connect_to(name, &client);
  PT_CHECK(RevertToSelf());
  PT_CHECK_EQ_INT(PLUNG_OPEN_ABSENT, result);
  PT_CHECK_EQ_INT(0, plung_listener_ready(listener, 0U));

  /* The client of the daemon comes through, and the daemon knows who it is. */
  PT_CHECK_EQ_INT(PLUNG_OPEN_OK, connect_to(NULL, &client));
  PT_CHECK_EQ_INT(PLUNG_IO_OK, accept_next(listener, &server));
  PT_CHECK_EQ_INT(GetLengthSid(&me.sid), plung_stream_peer(server)->len);
  PT_CHECK(memcmp(&me.sid, plung_stream_peer(server)->id, GetLengthSid(&me.sid)) == 0);
  plung_stream_close(server);
  plung_stream_close(client);
  plung_listener_close(listener);

  /* The same stranger, with a group that is allowed. */
  choose_name();
  PT_CHECK_EQ_INT(PLUNG_OPEN_OK, listen_for(EVERYONE, &listener));
  PT_CHECK(SetThreadToken(NULL, stranger));
  result = connect_to(name, &client);
  PT_CHECK(RevertToSelf());
  PT_CHECK_EQ_INT(PLUNG_OPEN_OK, result);
  PT_CHECK_EQ_INT(PLUNG_IO_OK, accept_next(listener, &server));
  plung_stream_close(server);
  plung_stream_close(client);
  plung_listener_close(listener);
  (void)LocalFree(name);
  (void)CloseHandle(stranger);
}

/* A client that does not let the daemon ask who it is gets nothing. */
static void test_client_without_a_name(void) {
  plung_listener_t *listener = NULL;
  plung_stream_t *server = NULL;
  DWORD got = 0U;
  char byte;
  HANDLE pipe;

  choose_name();
  PT_CHECK_EQ_INT(PLUNG_OPEN_OK, listen_for(EVERYONE, &listener));
  pipe = CreateFileA(full_name, GENERIC_READ | FILE_WRITE_DATA, 0U, NULL, OPEN_EXISTING,
                     SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS, NULL);
  PT_CHECK(pipe != INVALID_HANDLE_VALUE);
  PT_CHECK_EQ_INT(PLUNG_IO_WOULDBLOCK, accept_next(listener, &server));
  PT_CHECK(server == NULL);
  PT_CHECK(!ReadFile(pipe, &byte, 1U, &got, NULL) && GetLastError() == ERROR_BROKEN_PIPE);
  (void)CloseHandle(pipe);
  plung_listener_close(listener);
}

/* ------------------------------------------------------------------ */
/* The side of the client                                              */
/* ------------------------------------------------------------------ */

static void test_client_checks_the_server(void) {
  plung_listener_t *listener = NULL;
  plung_stream_t *client = NULL;
  sid_buf_t me;
  char *text = NULL;

  own_sid(&me);
  PT_CHECK(ConvertSidToStringSidA(&me.sid, &text));
  choose_name();
  PT_CHECK_EQ_INT(PLUNG_OPEN_OK, listen_for(NULL, &listener));
  PT_CHECK_EQ_INT(PLUNG_OPEN_OK, connect_to(text, &client));
  plung_stream_close(client);
  PT_CHECK_EQ_INT(PLUNG_OPEN_STRANGER, connect_to(LOCAL_SERVICE, &client));
  PT_CHECK_EQ_INT(PLUNG_OPEN_ACCOUNT, connect_to("no such account", &client));
  PT_CHECK(client == NULL);
  (void)LocalFree(text);
  plung_listener_close(listener);
}

/* What was written arrives, also if the writer is gone by then. */
static void test_close_loses_nothing(void) {
  enum { PIECES = 3 };
  static uint8_t data[20000];
  static uint8_t back[sizeof(data) * PIECES];
  const uint64_t until_ms = plung_now_ms() + 20000U;
  plung_listener_t *listener = NULL;
  plung_stream_t *client = NULL;
  plung_stream_t *server = NULL;
  size_t total = 0U;
  size_t count = 0U;
  int rc;
  int i;

  memset(data, 7, sizeof(data));
  choose_name();
  PT_CHECK_EQ_INT(PLUNG_OPEN_OK, listen_for(NULL, &listener));
  PT_CHECK_EQ_INT(PLUNG_OPEN_OK, connect_to(NULL, &client));
  PT_CHECK_EQ_INT(PLUNG_IO_OK, accept_next(listener, &server));
  for (i = 0; i < PIECES; i++) {
    PT_CHECK_EQ_INT(PLUNG_IO_OK, plung_stream_write(server, data, sizeof(data), &count));
    PT_CHECK_EQ_INT(sizeof(data), count);
    PT_CHECK_EQ_INT(PLUNG_IO_OK, plung_stream_flush(server)); /* fits into the buffer */
  }
  plung_stream_finish(server);
  while ((rc = plung_stream_read(client, back + total, sizeof(back) - total, &count)) ==
             PLUNG_IO_OK ||
         (rc == PLUNG_IO_WOULDBLOCK &&
          plung_stream_wait(client, PLUNG_POLLIN, &wakeup, until_ms) > 0)) {
    total += count;
  }
  PT_CHECK_EQ_INT(PLUNG_IO_EOF, rc);
  PT_CHECK_EQ_INT(sizeof(back), total);
  PT_CHECK_EQ_INT(7, back[sizeof(back) - 1U]);
  plung_stream_close(server);
  plung_stream_close(client);
  plung_listener_close(listener);
}

int main(void) {
  PT_CHECK_EQ_INT(0, plung_io_init());
  PT_CHECK_EQ_INT(0, plung_wakeup_open(&wakeup));
  PT_RUN(test_name_is_taken);
  PT_RUN(test_access_list);
  PT_RUN(test_strangers_cannot_connect);
  PT_RUN(test_client_without_a_name);
  PT_RUN(test_client_checks_the_server);
  PT_RUN(test_close_loses_nothing);
  plung_wakeup_close(&wakeup);
  plung_io_cleanup();
  return pt_report();
}

#endif /* _WIN32 */
