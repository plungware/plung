/*
 * File key source: strict content, the kind, owner and permissions of real
 * files, and that the key is gone from memory afterwards. The token file of
 * the daemon goes through the same code.
 */
#include <plung/plung_bytes.h>
#include <plung/plung_crypto.h>
#include <plung/plung_key_source.h>
#include <plung/plung_status.h>

#include "plung_test.h"
#include "test_support.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef _WIN32
#include "key_file.h"

#include <windows.h>

#include <sddl.h>
#include <stdio.h>
#else
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>
#endif

#define KEY_PATH "test_key_file.tmp"
#define LINK_PATH "test_key_link.tmp"
#define DIR_PATH "test_key_dir.tmp"
#define TEXT_LEN 44U

/* Static, so that the stack scan below does not find them. */
static uint8_t secret[PLUNG_KEY_LEN];
static char secret_text[TEXT_LEN + 1U];
static uint8_t loaded[PLUNG_KEY_LEN];

static int is_all(uint8_t value, plung_bytes_t bytes) {
  size_t i;

  for (i = 0U; i < bytes.len; i++) {
    if (bytes.ptr[i] != value) {
      return 0;
    }
  }
  return 1;
}

/* Load `path` and expect the result; a failure has to zero the output. */
static void check_load(int expected, const char *path) {
  plung_key_source_t *source = plung_key_source_file_create(path);

  PT_CHECK(source != NULL);
  if (source == NULL) {
    return;
  }
  memset(loaded, 0xEE, sizeof(loaded));
  PT_CHECK_EQ_INT(expected, source->load(source, loaded));
  if (expected == PLUNG_OK) {
    PT_CHECK(memcmp(loaded, secret, sizeof(loaded)) == 0);
    PT_CHECK(source->lock_status(source) != PLUNG_KEY_LOCK_NONE);
  } else {
    PT_CHECK(is_all(0U, plung_bytes(loaded, sizeof(loaded))));
    PT_CHECK_EQ_INT(PLUNG_KEY_LOCK_NONE, source->lock_status(source));
  }
  source->unload(source, loaded);
  PT_CHECK(is_all(0U, plung_bytes(loaded, sizeof(loaded))));
  PT_CHECK_EQ_INT(PLUNG_KEY_LOCK_NONE, source->lock_status(source));
  plung_key_source_file_destroy(source);
}

static void check_content(int expected, const void *data, size_t len) {
  PT_CHECK_EQ_INT(0, pt_write_secret(KEY_PATH, PT_ACCESS_OWNER_ONLY, data, len));
  check_load(expected, KEY_PATH);
}

/* ---- content ---- */

/* Between them these keys have every base64 character in every position that
 * decodes to three bytes. */
static void test_accepts_every_character(void) {
  unsigned int first;
  size_t i;

  for (first = 0U; first < 64U; first++) {
    for (i = 0U; i < PLUNG_KEY_LEN; i += 3U) {
      uint32_t c = (first + (unsigned int)i) % 64U;
      uint32_t group =
          (c << 18) | (((c + 17U) % 64U) << 12) | (((c + 31U) % 64U) << 6) | ((c + 47U) % 64U);

      secret[i] = (uint8_t)(group >> 16);
      secret[i + 1U] = (uint8_t)(group >> 8);
      if (i + 2U < PLUNG_KEY_LEN) {
        secret[i + 2U] = (uint8_t)group;
      }
    }
    pt_base64_32(secret, secret_text);
    check_content(PLUNG_OK, secret_text, TEXT_LEN);
  }
}

static void test_refuses_every_other_byte(void) {
  static const size_t positions[] = {0U, 23U, 42U, 43U};
  static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  char text[TEXT_LEN + 1U];
  size_t p;
  unsigned int byte;

  for (p = 0U; p < sizeof(positions) / sizeof(positions[0]); p++) {
    size_t at = positions[p];

    for (byte = 0U; byte < 256U; byte++) {
      int in_alphabet = byte != 0U && strchr(alphabet, (int)byte) != NULL;

      memcpy(text, secret_text, sizeof(text));
      text[at] = (char)byte;
      if (byte == (unsigned char)secret_text[at] || (in_alphabet && at < 42U)) {
        continue; /* another valid key */
      }
      if (at == 42U && in_alphabet && (strchr(alphabet, (int)byte) - alphabet) % 4 == 0) {
        continue; /* the two unused bits are 0, so this is one as well */
      }
      check_content(PLUNG_ERR_KEY, text, TEXT_LEN);
    }
  }
}

static void test_refuses_other_lengths(void) {
  char text[128];
  size_t len;

  memset(text, 'A', sizeof(text));
  for (len = 0U; len < 60U; len++) {
    check_content(PLUNG_ERR_KEY, text, len); /* 44 is 33 bytes without padding */
  }
  check_content(PLUNG_ERR_KEY, text, sizeof(text));
  text[43] = '=';
  text[42] = '='; /* 31 bytes */
  check_content(PLUNG_ERR_KEY, text, TEXT_LEN);
  memcpy(text, secret_text, TEXT_LEN);
  text[TEXT_LEN] = '\n';
  check_content(PLUNG_ERR_KEY, text, TEXT_LEN + 1U);
  text[TEXT_LEN] = '\0';
  check_content(PLUNG_ERR_KEY, text, TEXT_LEN + 1U);
  memmove(text + 1, text, TEXT_LEN);
  text[0] = ' ';
  check_content(PLUNG_ERR_KEY, text, TEXT_LEN + 1U);
  check_content(PLUNG_ERR_KEY, secret, sizeof(secret)); /* raw bytes */
}

/* ---- the file ---- */

static void test_refuses_what_is_no_file(void) {
  pt_remove_file(KEY_PATH);
  check_load(PLUNG_ERR_IO, KEY_PATH);
  check_load(PLUNG_ERR_IO, "no such directory/key");
}

#ifdef _WIN32

/* Everything the loader trusts by SID; "*" stands for the current user. */
static void expand_sddl(const char *pattern, char *out, size_t size) {
  union {
    TOKEN_USER user;
    BYTE raw[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
  } self;
  HANDLE token = NULL;
  DWORD len = 0U;
  char *sid = NULL;
  size_t used = 0U;

  PT_CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token) != 0);
  PT_CHECK(GetTokenInformation(token, TokenUser, &self, (DWORD)sizeof(self), &len) != 0);
  (void)CloseHandle(token);
  PT_CHECK(ConvertSidToStringSidA(self.user.User.Sid, &sid) != 0);
  for (; *pattern != '\0' && used + 1U < size; pattern++) {
    int add = (*pattern == '*') ? snprintf(out + used, size - used, "%s", sid)
                                : snprintf(out + used, size - used, "%c", *pattern);
    used += (size_t)add;
  }
  PT_CHECK(used < size);
  (void)LocalFree(sid);
}

static void check_file_acl(int expected, const char *pattern) {
  char sddl[512];

  expand_sddl(pattern, sddl, sizeof(sddl));
  PT_CHECK_EQ_INT(0, pt_write_secret_sddl(KEY_PATH, sddl, secret_text, TEXT_LEN));
  check_load(expected, KEY_PATH);
}

static void test_real_acls(void) {
  static const char *const good[] = {
      "D:P(A;;FA;;;*)",
      "D:P(A;;FA;;;OW)",
      "D:P(A;;FA;;;*)(A;;FA;;;SY)(A;;FA;;;BA)",
      "D:P(D;;0x2;;;WD)(A;;FA;;;*)(A;;FA;;;SY)", /* a denial only takes away */
      /* the service plung, next to the administrator who runs plungctl */
      "D:P(A;;FA;;;*)(A;;FR;;;S-1-5-80-4003145614-3144128469-3096614958-3605932240-4085213954)",
  };
  /* Groups anybody can be in, and accounts that are none of ours. Each may
   * only read, next to an entry that keeps the file readable for the test. */
  static const char *const strangers[] = {
      "WD",                  /* Everyone */
      "BU",                  /* Users */
      "AU",                  /* Authenticated Users */
      "IU",                  /* INTERACTIVE */
      "NU",                  /* NETWORK */
      "SU",                  /* SERVICE */
      "BG",                  /* Guests */
      "AN",                  /* ANONYMOUS LOGON */
      "PU",                  /* Power Users */
      "BO",                  /* Backup Operators */
      "LS",                  /* LOCAL SERVICE */
      "NS",                  /* NETWORK SERVICE */
      "AC",                  /* ALL APPLICATION PACKAGES */
      "RC",                  /* RESTRICTED */
      "CO",                  /* CREATOR OWNER */
      "S-1-2-0",             /* LOCAL */
      "S-1-5-3",             /* BATCH */
      "S-1-5-80-0",          /* all services */
      "S-1-5-113",           /* local account */
      "S-1-5-21-1-2-3-1001", /* some user */
      "S-1-15-2-2",          /* restricted application packages */
      /* another service */
      "S-1-5-80-4003145614-3144128469-3096614958-3605932240-4085213953",
  };
  char sddl[256];
  size_t i;

  for (i = 0U; i < sizeof(good) / sizeof(good[0]); i++) {
    check_file_acl(PLUNG_OK, good[i]);
  }
  for (i = 0U; i < sizeof(strangers) / sizeof(strangers[0]); i++) {
    (void)snprintf(sddl, sizeof(sddl), "D:P(A;;FA;;;*)(A;;FR;;;%s)", strangers[i]);
    check_file_acl(PLUNG_ERR_PERM, sddl);
  }
  check_file_acl(PLUNG_ERR_PERM, "D:P(A;;0x1;;;WD)(A;;FA;;;*)"); /* a single right */
  check_file_acl(PLUNG_ERR_PERM, "D:P(D;;FR;;;BG)(A;;FA;;;*)(A;;FR;;;BG)");
  check_file_acl(PLUNG_ERR_PERM, "D:NO_ACCESS_CONTROL"); /* no DACL at all */
  /* Conditional and object entries are not evaluated, so they are refused. */
  check_file_acl(PLUNG_ERR_PERM, "D:P(A;;FA;;;*)(XA;;FR;;;WD;(1 == 1))");
  check_file_acl(PLUNG_ERR_PERM, "D:P(A;;FA;;;*)(XA;;FR;;;*;(1 == 1))");
}

static void check_descriptor(int expected, const char *pattern) {
  char sddl[512];
  PSECURITY_DESCRIPTOR descriptor = NULL;

  expand_sddl(pattern, sddl, sizeof(sddl));
  PT_CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA(sddl, SDDL_REVISION_1, &descriptor,
                                                                NULL) != 0);
  PT_CHECK_EQ_INT(expected, plung_key_descriptor_is_private(descriptor));
  (void)LocalFree(descriptor);
}

/* Without special privileges no file can be given a foreign owner, so the
 * owner rule is tested on descriptors alone. */
static void test_owner(void) {
  static const char *const strangers[] = {
      "WD",
      "BU",
      "AU",
      "LS",
      "NS",
      "OW",
      "S-1-5-21-1-2-3-1001",
      "S-1-5-80-4003145614-3144128469-3096614958-3605932240-4085213954"};
  char sddl[256];
  size_t i;

  check_descriptor(1, "O:*D:P(A;;FA;;;*)");
  check_descriptor(1, "O:SYD:P(A;;FA;;;*)");
  check_descriptor(1, "O:BAD:P(A;;FA;;;*)(A;;FA;;;OW)");
  check_descriptor(1, "O:*D:P"); /* an empty DACL lets nobody in */
  for (i = 0U; i < sizeof(strangers) / sizeof(strangers[0]); i++) {
    (void)snprintf(sddl, sizeof(sddl), "O:%sD:P(A;;FA;;;*)", strangers[i]);
    check_descriptor(0, sddl);
  }
  check_descriptor(0, "D:P(A;;FA;;;*)"); /* no owner */
  check_descriptor(0, "O:*");            /* no DACL */
  check_descriptor(0, "O:*D:NO_ACCESS_CONTROL");
  check_descriptor(0, "O:*D:P(OA;;FR;;bf967aba-0de6-11d0-a285-00aa003049e2;*)");
}

static void test_refuses_other_kinds(void) {
  char system_file[MAX_PATH];
  UINT len = GetWindowsDirectoryA(system_file, MAX_PATH);

  check_load(PLUNG_ERR_IO, "."); /* a directory does not even open */
  check_load(PLUNG_ERR_PERM, "NUL");
  PT_CHECK(len > 0U && len + sizeof("\\win.ini") <= MAX_PATH);
  memcpy(system_file + len, "\\win.ini", sizeof("\\win.ini"));
  check_load(PLUNG_ERR_PERM, system_file); /* readable for Users */

  /* A link to a perfectly good file. Creating one needs a privilege or
   * developer mode, which CI machines have. */
  PT_CHECK_EQ_INT(0, pt_write_secret(KEY_PATH, PT_ACCESS_OWNER_ONLY, secret_text, TEXT_LEN));
  (void)DeleteFileA(LINK_PATH);
  if (CreateSymbolicLinkA(LINK_PATH, KEY_PATH, SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE)) {
    check_load(PLUNG_ERR_PERM, LINK_PATH);
    (void)DeleteFileA(LINK_PATH);
  } else {
    (void)puts("note: this account may not create symbolic links, that check did not run");
  }
}

#else /* POSIX */

static void test_modes(void) {
  unsigned int mode;

  PT_CHECK_EQ_INT(0, pt_write_secret(KEY_PATH, PT_ACCESS_OWNER_ONLY, secret_text, TEXT_LEN));
  for (mode = 0U; mode <= 07777U; mode++) {
    if ((mode & 0400U) == 0U && geteuid() != 0) {
      continue; /* open() itself fails, see below */
    }
    PT_CHECK_EQ_INT(0, chmod(KEY_PATH, (mode_t)mode));
    check_load((mode == 0600U) ? PLUNG_OK : PLUNG_ERR_PERM, KEY_PATH);
  }
  if (geteuid() != 0) {
    PT_CHECK_EQ_INT(0, chmod(KEY_PATH, 0200));
    check_load(PLUNG_ERR_IO, KEY_PATH);
  }
  PT_CHECK_EQ_INT(0, chmod(KEY_PATH, 0600));
}

static void test_owner(void) {
  if (geteuid() != 0) {
    return; /* only root can give a file away; the container jobs are root */
  }
  PT_CHECK_EQ_INT(0, pt_write_secret(KEY_PATH, PT_ACCESS_OWNER_ONLY, secret_text, TEXT_LEN));
  PT_CHECK_EQ_INT(0, chown(KEY_PATH, 12345, (gid_t)-1));
  check_load(PLUNG_ERR_PERM, KEY_PATH);
  PT_CHECK_EQ_INT(0, chown(KEY_PATH, 0, 12345)); /* the group has no access */
  check_load(PLUNG_OK, KEY_PATH);
}

static void test_refuses_other_kinds(void) {
  struct sockaddr_un address;
  int sock;

  /* Links to a perfectly good file, to a link, and to nothing. */
  PT_CHECK_EQ_INT(0, pt_write_secret(KEY_PATH, PT_ACCESS_OWNER_ONLY, secret_text, TEXT_LEN));
  pt_remove_file(LINK_PATH);
  PT_CHECK_EQ_INT(0, symlink(KEY_PATH, LINK_PATH));
  check_load(PLUNG_ERR_IO, LINK_PATH);
  pt_remove_file(LINK_PATH);
  PT_CHECK_EQ_INT(0, symlink("nowhere", LINK_PATH));
  check_load(PLUNG_ERR_IO, LINK_PATH);
  pt_remove_file(LINK_PATH);

  /* A FIFO nobody writes to must not block the start. */
  pt_remove_file(KEY_PATH);
  PT_CHECK_EQ_INT(0, mkfifo(KEY_PATH, 0600));
  PT_CHECK_EQ_INT(0, chmod(KEY_PATH, 0600));
  check_load(PLUNG_ERR_PERM, KEY_PATH);
  pt_remove_file(KEY_PATH);

  PT_CHECK_EQ_INT(0, mkdir(DIR_PATH, 0700));
  PT_CHECK_EQ_INT(0, chmod(DIR_PATH, 0600));
  check_load(PLUNG_ERR_PERM, DIR_PATH);
  PT_CHECK_EQ_INT(0, rmdir(DIR_PATH));
  check_load(PLUNG_ERR_PERM, "/dev/null");

  sock = socket(AF_UNIX, SOCK_STREAM, 0);
  PT_CHECK(sock >= 0);
  if (sock >= 0) {
    memset(&address, 0, sizeof(address));
    address.sun_family = AF_UNIX;
    memcpy(address.sun_path, KEY_PATH, sizeof(KEY_PATH));
    PT_CHECK_EQ_INT(0, bind(sock, (const struct sockaddr *)&address, sizeof(address)));
    PT_CHECK_EQ_INT(0, chmod(KEY_PATH, 0600));
    check_load(PLUNG_ERR_IO, KEY_PATH);
    (void)close(sock);
  }
  pt_remove_file(KEY_PATH);
}

#endif

/* ---- memory ---- */

typedef struct load_call {
  plung_key_source_t *source;
  int result;
} load_call_t;

static void call_load(void *arg) {
  load_call_t *call = (load_call_t *)arg;
  call->result = call->source->load(call->source, loaded);
}

/* After unload() neither the key nor its text may be left in the buffer or
 * in the stack frames the loader used. */
static void test_key_is_wiped(void) {
  plung_key_source_t *source = plung_key_source_file_create(KEY_PATH);
  load_call_t call = {source, PLUNG_ERR_STATE};
  size_t i;

  PT_CHECK_EQ_INT(1, pt_stack_scan_works());
  /* A new key: the tests before this one had the other in their frames. */
  for (i = 0U; i < sizeof(secret); i++) {
    secret[i] = (uint8_t)(i * 37U + 11U);
  }
  pt_base64_32(secret, secret_text);
  PT_CHECK_EQ_INT(0, pt_write_secret(KEY_PATH, PT_ACCESS_OWNER_ONLY, secret_text, TEXT_LEN));
  PT_CHECK(source != NULL);
  if (source == NULL) {
    return;
  }
  pt_call_deep(call_load, &call);
  PT_CHECK_EQ_INT(0, pt_stack_contains(secret, 8U));
  PT_CHECK_EQ_INT(0, pt_stack_contains(secret + 24, 8U));
  PT_CHECK_EQ_INT(0, pt_stack_contains(secret_text, 8U));
  PT_CHECK_EQ_INT(0, pt_stack_contains(secret_text + 32, 8U));
  PT_CHECK_EQ_INT(PLUNG_OK, call.result);
  PT_CHECK(memcmp(loaded, secret, sizeof(loaded)) == 0);
  PT_CHECK_EQ_INT(PLUNG_KEY_LOCK_OK, source->lock_status(source));
  source->unload(source, loaded);
  PT_CHECK(is_all(0U, plung_bytes(loaded, sizeof(loaded))));

  /* A key that is refused only for its last character was decoded by then. */
  secret_text[TEXT_LEN - 2U]++;
  PT_CHECK_EQ_INT(0, pt_write_secret(KEY_PATH, PT_ACCESS_OWNER_ONLY, secret_text, TEXT_LEN));
  secret_text[TEXT_LEN - 2U]--;
  pt_call_deep(call_load, &call);
  PT_CHECK_EQ_INT(0, pt_stack_contains(secret, 8U));
  PT_CHECK_EQ_INT(0, pt_stack_contains(secret_text, 8U));
  PT_CHECK_EQ_INT(PLUNG_ERR_KEY, call.result);
  PT_CHECK(is_all(0U, plung_bytes(loaded, sizeof(loaded))));
  plung_key_source_file_destroy(source);
}

static void test_arguments(void) {
  plung_key_source_t *source;

  PT_CHECK(plung_key_source_file_create(NULL) == NULL);
  PT_CHECK(plung_key_source_file_create("") == NULL);
  plung_key_source_file_destroy(NULL);
  PT_CHECK_EQ_INT(0, pt_write_secret(KEY_PATH, PT_ACCESS_OWNER_ONLY, secret_text, TEXT_LEN));
  source = plung_key_source_file_create(KEY_PATH);
  PT_CHECK(source != NULL);
  if (source == NULL) {
    return;
  }
  PT_CHECK_STR_EQ("file", source->name);
  PT_CHECK_EQ_INT(PLUNG_KEYCAP_FILE, source->caps);
  PT_CHECK_EQ_INT(PLUNG_KEY_LOCK_NONE, source->lock_status(source));
  PT_CHECK_EQ_INT(PLUNG_KEY_LOCK_NONE, source->lock_status(NULL));
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, source->load(source, NULL));
  memset(loaded, 0xEE, sizeof(loaded));
  PT_CHECK_EQ_INT(PLUNG_ERR_ARG, source->load(NULL, loaded));
  PT_CHECK(is_all(0U, plung_bytes(loaded, sizeof(loaded))));
  memset(loaded, 0xEE, sizeof(loaded));
  source->unload(NULL, loaded); /* still wipes */
  PT_CHECK(is_all(0U, plung_bytes(loaded, sizeof(loaded))));
  source->unload(source, NULL);
  source->destroy(NULL);

  /* Loading again works, and a failure afterwards forgets the first one. */
  PT_CHECK_EQ_INT(PLUNG_OK, source->load(source, loaded));
  source->unload(source, loaded);
  PT_CHECK_EQ_INT(PLUNG_OK, source->load(source, loaded));
  pt_remove_file(KEY_PATH);
  PT_CHECK_EQ_INT(PLUNG_ERR_IO, source->load(source, loaded));
  PT_CHECK_EQ_INT(PLUNG_KEY_LOCK_NONE, source->lock_status(source));
  source->destroy(source);
}

int main(void) {
  PT_RUN(test_accepts_every_character);
  PT_RUN(test_refuses_every_other_byte);
  PT_RUN(test_refuses_other_lengths);
  PT_RUN(test_refuses_what_is_no_file);
#ifdef _WIN32
  PT_RUN(test_real_acls);
#else
  PT_RUN(test_modes);
#endif
  PT_RUN(test_owner);
  PT_RUN(test_refuses_other_kinds);
  PT_RUN(test_key_is_wiped);
  PT_RUN(test_arguments);
  pt_remove_file(KEY_PATH);
  return pt_report();
}
