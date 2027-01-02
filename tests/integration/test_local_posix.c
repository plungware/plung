/*
 * Unix domain sockets against somebody who got there first, and against other users
 * (docs/v1.2.0/transport.md §3.1). The tests with other users need root, which CI
 * has; without it they are left out with a message.
 */
#include <plung/plung_address.h>
#include <plung/plung_auth.h>
#include <plung/plung_io.h>
#include <plung/plung_stream.h>

#include "plung_test.h"
#include "test_support.h"

#include <grp.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

/* Ids that no account of the system needs to have. */
#define OTHER_USER 54321U
#define OTHER_GROUP 54322U

static char directory[64];
static plung_wakeup_t wakeup;

static const char *in_directory(const char *name) {
  static char paths[32][128];
  static size_t next;
  char *path = paths[next];

  next = (next + 1U) % 32U;
  (void)snprintf(path, sizeof(paths[0]), "%s/%s", directory, name);
  return path;
}

static plung_address_t address_of(const char *path) {
  plung_address_t address;

  memset(&address, 0, sizeof(address));
  address.transport = PLUNG_TRANSPORT_UNIX;
  (void)snprintf(address.name, sizeof(address.name), "%s", path);
  return address;
}

static plung_open_result_t listen_at(const char *path, plung_listener_t **out, const char *group) {
  const plung_address_t address = address_of(path);
  plung_listen_opts_t opts;

  memset(&opts, 0, sizeof(opts));
  opts.address = &address;
  opts.wakeup = &wakeup;
  opts.allowed = &group;
  opts.allowed_count = (group != NULL) ? 1U : 0U;
  return plung_listener_open(&opts, out);
}

static plung_open_result_t connect_to(const char *path, plung_stream_t **out,
                                      const char *server_user) {
  const plung_address_t address = address_of(path);
  plung_connect_opts_t opts;

  memset(&opts, 0, sizeof(opts));
  opts.address = &address;
  opts.server_user = server_user;
  opts.wakeup = &wakeup;
  *out = NULL;
  return plung_stream_connect(&opts, out);
}

/* Nobody can listen there, and nothing is changed by trying. */
static void check_refused(const char *path, plung_open_result_t expected) {
  plung_listener_t *listener = NULL;

  PT_CHECK_EQ_INT(expected, listen_at(path, &listener, NULL));
  PT_CHECK(listener == NULL);
  plung_listener_close(listener);
}

static void check_works(const char *path) {
  plung_listener_t *listener = NULL;
  plung_stream_t *client = NULL;
  plung_stream_t *server = NULL;

  PT_CHECK_EQ_INT(PLUNG_OPEN_OK, listen_at(path, &listener, NULL));
  if (listener == NULL) {
    return;
  }
  PT_CHECK_EQ_INT(PLUNG_OPEN_OK, connect_to(path, &client, NULL));
  PT_CHECK_EQ_INT(PLUNG_IO_OK, plung_listener_accept(listener, &server));
  plung_stream_close(client);
  plung_stream_close(server);
  plung_listener_close(listener);
}

static unsigned int mode_of(const char *path) {
  struct stat st;
  return (lstat(path, &st) == 0) ? (unsigned int)(st.st_mode & 07777U) : 0xFFFFU;
}

static int exists(const char *path) {
  struct stat st;
  return lstat(path, &st) == 0;
}

/* A socket file, with or without somebody behind it. Returns the descriptor. */
static int bind_raw(const char *path) {
  const int sock = socket(AF_UNIX, SOCK_STREAM, 0);
  struct sockaddr_un place;

  if (sock < 0) {
    abort();
  }
  memset(&place, 0, sizeof(place));
  place.sun_family = AF_UNIX;
  (void)snprintf(place.sun_path, sizeof(place.sun_path), "%s", path);
  PT_CHECK(bind(sock, (const struct sockaddr *)&place, (socklen_t)sizeof(place)) == 0);
  return sock;
}

/* ------------------------------------------------------------------ */
/* One user                                                            */
/* ------------------------------------------------------------------ */

static void test_life_of_a_socket(void) {
  const char *path = in_directory("plung.sock");
  plung_listener_t *listener = NULL;
  plung_listener_t *second = NULL;
  plung_stream_t *client = NULL;
  plung_stream_t *server = NULL;
  const plung_peer_t *peer;
  const uint32_t me = (uint32_t)geteuid();

  PT_CHECK_EQ_INT(PLUNG_OPEN_OK, listen_at(path, &listener, NULL));
  PT_CHECK_EQ_INT(0600, mode_of(path)); /* without a group, only this user */
  PT_CHECK_EQ_INT(0600, mode_of(in_directory("plung.sock.lock")));
  PT_CHECK_EQ_INT(PLUNG_OPEN_OK, connect_to(path, &client, NULL));
  PT_CHECK_EQ_INT(PLUNG_IO_OK, plung_listener_accept(listener, &server));
  peer = plung_stream_peer(server);
  PT_CHECK_EQ_INT(4, peer->len);
  PT_CHECK_EQ_INT(me, ((uint32_t)peer->id[0] << 24) | ((uint32_t)peer->id[1] << 16) |
                          ((uint32_t)peer->id[2] << 8) | peer->id[3]);

  /* A second daemon is refused, also if somebody has tidied up the lock file, and
   * does not disturb the first one. */
  PT_CHECK_EQ_INT(PLUNG_OPEN_IN_USE, listen_at(path, &second, NULL));
  PT_CHECK_EQ_INT(0, unlink(in_directory("plung.sock.lock")));
  PT_CHECK_EQ_INT(PLUNG_OPEN_IN_USE, listen_at(path, &second, NULL));
  plung_stream_close(client);
  plung_stream_close(server);
  PT_CHECK_EQ_INT(PLUNG_OPEN_OK, connect_to(path, &client, NULL));
  plung_stream_close(client);

  plung_listener_close(listener);
  PT_CHECK(!exists(path));
  PT_CHECK_EQ_INT(PLUNG_OPEN_ABSENT, connect_to(path, &client, NULL));
  check_works(path); /* again */
}

static void test_leftover_socket(void) {
  const char *path = in_directory("killed.sock");
  int sock = bind_raw(path);

  PT_CHECK_EQ_INT(0, listen(sock, 1));
  check_refused(path, PLUNG_OPEN_IN_USE); /* another program answers there */
  PT_CHECK(exists(path));
  (void)close(sock);
  PT_CHECK(exists(path)); /* as after the daemon was killed */
  check_works(path);
}

static void test_something_else_at_the_path(void) {
  const char *path = in_directory("taken.sock");
  const char *target = in_directory("target");
  int sock;

  PT_CHECK_EQ_INT(0, pt_write_secret(path, PT_ACCESS_OWNER_ONLY, "data", 4U)); /* a file */
  check_refused(path, PLUNG_OPEN_OCCUPIED);
  PT_CHECK_EQ_INT(0, unlink(path)); /* it was still there */

  PT_CHECK_EQ_INT(0, symlink(target, path)); /* a link to nothing */
  check_refused(path, PLUNG_OPEN_OCCUPIED);
  PT_CHECK(!exists(target));
  sock = bind_raw(target); /* a link to an old socket */
  (void)close(sock);
  check_refused(path, PLUNG_OPEN_OCCUPIED);
  PT_CHECK(exists(target));
  PT_CHECK_EQ_INT(0, unlink(path));
  PT_CHECK_EQ_INT(0, unlink(target));

  PT_CHECK_EQ_INT(0, mkdir(path, 0700)); /* a directory */
  check_refused(path, PLUNG_OPEN_OCCUPIED);
  PT_CHECK_EQ_INT(0, rmdir(path));
  check_works(path);
  check_refused(in_directory("."), PLUNG_OPEN_OCCUPIED);
  check_refused(in_directory(".."), PLUNG_OPEN_OCCUPIED);
}

static void test_something_else_at_the_lock(void) {
  const char *path = in_directory("a.sock");
  const char *lock = in_directory("a.sock.lock");
  const char *target = in_directory("target");

  PT_CHECK_EQ_INT(0, symlink(target, lock));
  check_refused(path, PLUNG_OPEN_OCCUPIED);
  PT_CHECK(!exists(target));
  PT_CHECK_EQ_INT(0, unlink(lock));
  PT_CHECK_EQ_INT(0, mkfifo(lock, 0600)); /* must not hang either */
  check_refused(path, PLUNG_OPEN_OCCUPIED);
  PT_CHECK_EQ_INT(0, unlink(lock));
  PT_CHECK_EQ_INT(0, mkdir(lock, 0700));
  check_refused(path, PLUNG_OPEN_OCCUPIED);
  PT_CHECK_EQ_INT(0, rmdir(lock));
  check_works(path);
}

static void test_directory_that_others_can_change(void) {
  static const mode_t bad[] = {0770, 0720, 0702, 0777, 01777};
  const char *outer = in_directory("outer");
  const char *inner = in_directory("outer/inner");
  const char *path = in_directory("outer/inner/plung.sock");
  size_t i;

  check_refused(in_directory("missing/plung.sock"), PLUNG_OPEN_DIRECTORY);
  PT_CHECK_EQ_INT(0, mkdir(outer, 0755));
  PT_CHECK_EQ_INT(0, mkdir(inner, 0755));
  check_works(path);
  for (i = 0U; i < sizeof(bad) / sizeof(bad[0]); i++) {
    PT_CHECK_EQ_INT(0, chmod(inner, bad[i]));
    check_refused(path, PLUNG_OPEN_DIRECTORY);
  }
  PT_CHECK_EQ_INT(0, chmod(inner, 0755));
  /* Whoever can rename the directory can put another one in its place. */
  PT_CHECK_EQ_INT(0, chmod(outer, 0777));
  check_refused(path, PLUNG_OPEN_DIRECTORY);
  PT_CHECK_EQ_INT(0, chmod(outer, 01777)); /* but not in one like /tmp */
  check_works(path);

  /* A link is followed once, and what it leads to has to be safe. */
  PT_CHECK_EQ_INT(0, symlink(inner, in_directory("link")));
  check_works(in_directory("link/plung.sock"));
  PT_CHECK_EQ_INT(0, chmod(inner, 0777));
  check_refused(in_directory("link/plung.sock"), PLUNG_OPEN_DIRECTORY);
  PT_CHECK_EQ_INT(0, unlink(in_directory("link")));
  (void)unlink(in_directory("outer/inner/plung.sock.lock"));
  PT_CHECK_EQ_INT(0, rmdir(in_directory("outer/inner")));
  PT_CHECK_EQ_INT(0, rmdir(in_directory("outer")));
}

static void test_group(void) {
  static const char *const two[] = {"0", "1"};
  const char *path = in_directory("group.sock");
  const plung_address_t address = address_of(path);
  plung_listener_t *listener = NULL;
  plung_listen_opts_t opts;
  char own[16];
  struct stat st;

  (void)snprintf(own, sizeof(own), "%u", (unsigned int)getegid());
  PT_CHECK_EQ_INT(PLUNG_OPEN_OK, listen_at(path, &listener, own));
  PT_CHECK_EQ_INT(0660, mode_of(path));
  PT_CHECK(lstat(path, &st) == 0 && st.st_gid == getegid());
  plung_listener_close(listener);
  listener = NULL;

  PT_CHECK_EQ_INT(PLUNG_OPEN_ACCOUNT, listen_at(path, &listener, "no such group"));
  PT_CHECK_EQ_INT(PLUNG_OPEN_ACCOUNT, listen_at(path, &listener, "4294967295"));
  PT_CHECK_EQ_INT(PLUNG_OPEN_ACCOUNT, listen_at(path, &listener, ""));
  memset(&opts, 0, sizeof(opts));
  opts.address = &address;
  opts.wakeup = &wakeup;
  opts.allowed = two;
  opts.allowed_count = 2U; /* a file has one group */
  PT_CHECK_EQ_INT(PLUNG_OPEN_ACCOUNT, plung_listener_open(&opts, &listener));
  PT_CHECK(listener == NULL && !exists(path));
}

static void test_client_checks_the_server(void) {
  const char *path = in_directory("server.sock");
  plung_listener_t *listener = NULL;
  plung_stream_t *client = NULL;
  char me[16];

  (void)snprintf(me, sizeof(me), "%u", (unsigned int)geteuid());
  PT_CHECK_EQ_INT(PLUNG_OPEN_OK, listen_at(path, &listener, NULL));
  PT_CHECK_EQ_INT(PLUNG_OPEN_OK, connect_to(path, &client, me));
  plung_stream_close(client);
  PT_CHECK_EQ_INT(PLUNG_OPEN_STRANGER, connect_to(path, &client, "54321"));
  PT_CHECK_EQ_INT(PLUNG_OPEN_ACCOUNT, connect_to(path, &client, "no such user"));
  PT_CHECK(client == NULL);
  plung_listener_close(listener);
}

/* ------------------------------------------------------------------ */
/* Two users                                                           */
/* ------------------------------------------------------------------ */

typedef struct account {
  uid_t user;
  gid_t group;      /* primary */
  gid_t additional; /* 0 = none */
} account_t;

/* Call body(path) in a process of another user. Returns what it returned. */
static int run_as(const account_t *who, int (*body)(const char *path), const char *path) {
  int result = -1;
  int answer[2] = {-1, -1};
  int status = 0;
  pid_t child;

  PT_CHECK_EQ_INT(0, pipe(answer));
  child = fork();
  if (child == 0) {
    if (setgroups((who->additional != 0U) ? 1U : 0U, &who->additional) == 0 &&
        setgid(who->group) == 0 && setuid(who->user) == 0) {
      result = body(path);
    }
    if (write(answer[1], &result, sizeof(result)) != (ssize_t)sizeof(result)) {
      _exit(1);
    }
    /* If it ended by itself, valgrind would count the memory of the parent as lost. */
    for (;;) {
      (void)pause();
    }
  }
  PT_CHECK_EQ_INT(0, close(answer[1]));
  PT_CHECK_EQ_INT((int)sizeof(result), read(answer[0], &result, sizeof(result)));
  PT_CHECK_EQ_INT(0, close(answer[0]));
  PT_CHECK(child > 0 && kill(child, SIGKILL) == 0 && waitpid(child, &status, 0) == child);
  return result;
}

/* Returns the plung_open_result_t. */
static int try_to_connect(const char *path) {
  plung_stream_t *stream = NULL;
  const plung_open_result_t result = connect_to(path, &stream, "0");

  plung_stream_close(stream);
  return (int)result;
}

static int try_to_listen(const char *path) {
  plung_listener_t *listener = NULL;
  return (int)listen_at(path, &listener, NULL);
}

/* Returns what the listener made of the client: a PLUNG_IO_* code. */
static int accept_from(plung_listener_t *listener, const account_t *who, const char *path) {
  plung_stream_t *stream = NULL;
  int rc;

  PT_CHECK_EQ_INT(PLUNG_OPEN_OK, run_as(who, try_to_connect, path));
  rc = plung_listener_accept(listener, &stream);
  PT_CHECK_EQ_INT(rc == PLUNG_IO_OK, stream != NULL);
  plung_stream_close(stream);
  return rc;
}

static void test_other_users_connect(void) {
  static const account_t other = {OTHER_USER, OTHER_USER, 0U};
  static const account_t member = {OTHER_USER, OTHER_GROUP, 0U};
  static const account_t additional = {OTHER_USER, OTHER_USER, OTHER_GROUP};
  const char *path = in_directory("users.sock");
  plung_listener_t *listener = NULL;

  PT_CHECK_EQ_INT(PLUNG_OPEN_OK, listen_at(path, &listener, NULL));
  PT_CHECK_EQ_INT(PLUNG_OPEN_ABSENT, run_as(&other, try_to_connect, path));
  PT_CHECK_EQ_INT(PLUNG_OPEN_ABSENT, run_as(&member, try_to_connect, path));
  plung_listener_close(listener);

  PT_CHECK_EQ_INT(PLUNG_OPEN_OK, listen_at(path, &listener, "54322"));
  PT_CHECK_EQ_INT(PLUNG_OPEN_ABSENT, run_as(&other, try_to_connect, path));
  PT_CHECK_EQ_INT(PLUNG_IO_OK, accept_from(listener, &member, path));
  PT_CHECK_EQ_INT(PLUNG_IO_OK, accept_from(listener, &additional, path));
  /* If somebody opens the file to everybody, the daemon still asks the system. */
  PT_CHECK_EQ_INT(0, chmod(path, 0666));
  PT_CHECK_EQ_INT(PLUNG_IO_WOULDBLOCK, accept_from(listener, &other, path));
  PT_CHECK_EQ_INT(PLUNG_IO_OK, accept_from(listener, &member, path));
  plung_listener_close(listener);
}

static void test_things_of_other_users(void) {
  static const account_t other = {OTHER_USER, OTHER_USER, 0U};
  const char *path = in_directory("foreign.sock");
  const char *lock = in_directory("foreign.sock.lock");
  const char *home = in_directory("home");
  const int sock = bind_raw(path);

  (void)close(sock);
  PT_CHECK_EQ_INT(0, lchown(path, OTHER_USER, OTHER_USER));
  check_refused(path, PLUNG_OPEN_OCCUPIED);
  PT_CHECK(exists(path));
  PT_CHECK_EQ_INT(0, unlink(path));
  PT_CHECK_EQ_INT(0, lchown(lock, OTHER_USER, OTHER_USER));
  check_refused(path, PLUNG_OPEN_OCCUPIED);
  PT_CHECK_EQ_INT(0, unlink(lock));

  /* A directory of root is good for everybody, one of another user for nobody. */
  PT_CHECK_EQ_INT(0, mkdir(home, 0755));
  PT_CHECK_EQ_INT(PLUNG_OPEN_OCCUPIED, run_as(&other, try_to_listen, in_directory("home/a")));
  PT_CHECK_EQ_INT(0, lchown(home, OTHER_USER, OTHER_USER));
  check_refused(in_directory("home/a"), PLUNG_OPEN_DIRECTORY);
  PT_CHECK_EQ_INT(PLUNG_OPEN_OK, run_as(&other, try_to_listen, in_directory("home/a")));
  PT_CHECK_EQ_INT(0, unlink(in_directory("home/a")));
  PT_CHECK_EQ_INT(0, unlink(in_directory("home/a.lock")));
  PT_CHECK_EQ_INT(0, rmdir(home));
}

/* A user who listens where the daemon should be does not get the token. */
static void test_false_server(void) {
  const char *path = in_directory("false.sock");
  plung_stream_t *client = NULL;
  int ready[2] = {-1, -1};
  char byte = '\0';
  int status = 0;
  pid_t child;

  PT_CHECK_EQ_INT(0, pipe(ready));
  PT_CHECK_EQ_INT(0, chmod(directory, 01777));
  child = fork();
  if (child == 0) {
    if (setgid(OTHER_USER) != 0 || setuid(OTHER_USER) != 0 || listen(bind_raw(path), 5) != 0 ||
        write(ready[1], "", 1U) != 1) {
      _exit(1);
    }
    for (;;) {
      (void)pause();
    }
  }
  PT_CHECK_EQ_INT(0, close(ready[1]));
  PT_CHECK_EQ_INT(1, read(ready[0], &byte, 1U)); /* it listens now */
  PT_CHECK_EQ_INT(0, close(ready[0]));
  PT_CHECK_EQ_INT(0, chmod(path, 0666));
  PT_CHECK_EQ_INT(PLUNG_OPEN_STRANGER, connect_to(path, &client, NULL));
  PT_CHECK_EQ_INT(PLUNG_OPEN_STRANGER, connect_to(path, &client, "0"));
  PT_CHECK_EQ_INT(PLUNG_OPEN_OK, connect_to(path, &client, "54321"));
  plung_stream_close(client);
  PT_CHECK_EQ_INT(0, kill(child, SIGKILL));
  PT_CHECK_EQ_INT(child, waitpid(child, &status, 0));
  PT_CHECK_EQ_INT(0, unlink(path));
  PT_CHECK_EQ_INT(0, chmod(directory, 0755));
}

int main(void) {
  static const char *const locks[] = {"plung.sock.lock", "killed.sock.lock", "taken.sock.lock",
                                      "a.sock.lock",     "group.sock.lock",  "server.sock.lock",
                                      "users.sock.lock", "foreign.sock.lock"};
  size_t i;

  (void)snprintf(directory, sizeof(directory), "/tmp/plung-test-XXXXXX");
  if (mkdtemp(directory) == NULL || chmod(directory, 0755) != 0 || plung_io_init() != 0 ||
      plung_wakeup_open(&wakeup) != 0) {
    pt_give_up();
  }
  PT_RUN(test_life_of_a_socket);
  PT_RUN(test_leftover_socket);
  PT_RUN(test_something_else_at_the_path);
  PT_RUN(test_something_else_at_the_lock);
  PT_RUN(test_directory_that_others_can_change);
  PT_RUN(test_group);
  PT_RUN(test_client_checks_the_server);
  if (geteuid() == 0U) {
    PT_RUN(test_other_users_connect);
    PT_RUN(test_things_of_other_users);
    PT_RUN(test_false_server);
  } else {
    (void)puts("without root: no tests with other users");
  }
  for (i = 0U; i < sizeof(locks) / sizeof(locks[0]); i++) {
    (void)unlink(in_directory(locks[i]));
  }
  PT_CHECK_EQ_INT(0, rmdir(directory)); /* nothing else was left behind */
  plung_wakeup_close(&wakeup);
  plung_io_cleanup();
  return pt_report();
}
