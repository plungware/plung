/*
 * plung daemon entry point: parse options, load the secrets and the policy,
 * run the reactor until a stop signal or console event arrives. Whatever is
 * missing or looks wrong keeps it from starting; --init is the only way to set
 * up a database.
 */
#include <plung/plung_auditor.h>
#include <plung/plung_auth.h>
#include <plung/plung_crypto.h>
#include <plung/plung_db.h>
#include <plung/plung_engine.h>
#include <plung/plung_io.h>
#include <plung/plung_key_source.h>
#include <plung/plung_keyring.h>
#include <plung/plung_mem.h>
#include <plung/plung_policy.h>
#include <plung/plung_reactor.h>
#include <plung/plung_status.h>
#include <plung/plung_store.h>
#include <plung/plung_version.h>

#ifdef _WIN32
#include "service_win.h"
#endif
#include "stop_signal.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Longest wait before a stop signal is noticed. */
#define STOP_POLL_MS 100

typedef struct daemon_options {
  const char *token_file;
  const char *master_key_file;
  const char *database;
  const char *service_log; /* not NULL: run as a Windows service */
  plung_loopback_t family;
  uint16_t port;
  int port_set;
  int family_set;
  int init;
} daemon_options_t;

/* What serving needs besides the options. */
typedef struct daemon_state {
  plung_auth_t auth;
  plung_crypto_key_t auth_key;
  plung_policy_t *policy;
  plung_auditor_t *auditor;
  plung_wakeup_t wakeup;
  plung_engine_t *engine;
  plung_reactor_t *reactor;
} daemon_state_t;

/* ------------------------------------------------------------------ */
/* Messages                                                            */
/* ------------------------------------------------------------------ */

/* `text` is always a literal of this program. */
static void log_warning(void *user, const char *text) {
  (void)user;
  (void)fprintf(stderr, "plung: warning: %s\n", text);
}

static int refuse(const char *text) {
  (void)fprintf(stderr, "plung: refusing to start: %s\n", text);
  return -1;
}

static void print_usage(FILE *stream) {
  (void)fputs("usage: plung --database PATH --master-key-file PATH --token-file PATH --port PORT\n"
              "             [--bind 127.0.0.1|::1]\n"
              "       plung --init --database PATH --master-key-file PATH\n"
              "       plung --version | --help\n"
              "\n"
              "  --database PATH         the SQLite database\n"
              "  --master-key-file PATH  file holding the 256-bit master key\n"
              "  --token-file PATH       file holding the 256-bit client token\n"
              "  --port PORT             TCP port to listen on (0 = pick a free one)\n"
              "  --bind ADDRESS          loopback address to listen on (default 127.0.0.1)\n"
              "  --init                  add plung's tables to the database, which is created if\n"
              "                          it does not exist, and stop\n"
#ifdef _WIN32
              "  --service-log PATH      run as a Windows service and append all messages to PATH\n"
#endif
              "\n"
              "Both files hold the base64 encoding of exactly 32 bytes and nothing else, and are\n"
              "readable by the owner only.\n",
              stream);
}

/* Strict decimal port, 0..65535. Returns 0 or -1. */
static int parse_port(const char *text, uint16_t *port) {
  uint32_t value = 0U;
  size_t i;

  if (text[0] == '\0') {
    return -1;
  }
  for (i = 0U; text[i] != '\0'; i++) {
    if (text[i] < '0' || text[i] > '9') {
      return -1;
    }
    value = value * 10U + (uint32_t)(text[i] - '0');
    if (value > UINT16_MAX) {
      return -1;
    }
  }
  *port = (uint16_t)value;
  return 0;
}

static int parse_bind(const char *text, plung_loopback_t *family) {
  if (strcmp(text, "127.0.0.1") == 0) {
    *family = PLUNG_LOOPBACK_V4;
  } else if (strcmp(text, "::1") == 0) {
    *family = PLUNG_LOOPBACK_V6;
  } else {
    return -1;
  }
  return 0;
}

/* `args` points to the name of an option; behind it is its value, or the NULL
 * that ends the arguments. Returns 0, or -1 after reporting what is wrong.
 * Argument values are not echoed. */
static int parse_option(char *const *args, daemon_options_t *opts) {
  const char *name = args[0];
  const char *value = args[1];

  if (value == NULL) {
    (void)fputs("plung: unknown option or missing value\n", stderr);
    return -1;
  }
  if (strcmp(name, "--token-file") == 0) {
    opts->token_file = value;
  } else if (strcmp(name, "--master-key-file") == 0) {
    opts->master_key_file = value;
  } else if (strcmp(name, "--database") == 0) {
    opts->database = value;
#ifdef _WIN32
  } else if (strcmp(name, "--service-log") == 0) {
    opts->service_log = value;
#endif
  } else if (strcmp(name, "--port") == 0) {
    if (parse_port(value, &opts->port) != 0) {
      (void)fputs("plung: --port must be a number from 0 to 65535\n", stderr);
      return -1;
    }
    opts->port_set = 1;
  } else if (strcmp(name, "--bind") == 0) {
    if (parse_bind(value, &opts->family) != 0) {
      (void)fputs("plung: --bind accepts only 127.0.0.1 or ::1\n", stderr);
      return -1;
    }
    opts->family_set = 1;
  } else {
    (void)fputs("plung: unknown option\n", stderr);
    return -1;
  }
  return 0;
}

static int parse_options(int argc, char **argv, daemon_options_t *opts) {
  int i = 1;

  memset(opts, 0, sizeof(*opts));
  opts->family = PLUNG_LOOPBACK_V4;
  while (i < argc) {
    if (strcmp(argv[i], "--init") == 0) {
      opts->init = 1;
      i++;
      continue;
    }
    if (parse_option(&argv[i], opts) != 0) {
      return -1;
    }
    i += 2;
  }
  if (opts->database == NULL || opts->master_key_file == NULL) {
    (void)fputs("plung: --database and --master-key-file are required\n", stderr);
    return -1;
  }
  if (opts->init) {
    if (opts->token_file != NULL || opts->port_set || opts->family_set ||
        opts->service_log != NULL) {
      (void)fputs("plung: --init only takes --database and --master-key-file\n", stderr);
      return -1;
    }
  } else if (opts->token_file == NULL || !opts->port_set) {
    (void)fputs("plung: --token-file and --port are required\n", stderr);
    return -1;
  }
  return 0;
}

/* ------------------------------------------------------------------ */
/* Database                                                            */
/* ------------------------------------------------------------------ */

static const char *store_problem(int status) {
  switch (status) {
  case PLUNG_ERR_NOT_FOUND:
    return "the database has not been set up for plung (see --init)";
  case PLUNG_ERR_UNSUPPORTED:
    return "the database was written by a newer version of plung";
  case PLUNG_ERR_TAMPERED:
    return "the stored policy failed verification: it was changed, or this is not its master key";
  case PLUNG_ERR_STATE:
    return "no free name for the backup before the upgrade";
  case PLUNG_ERR_BUSY:
    return "another program keeps the database locked";
  case PLUNG_ERR_NOMEM:
    return "out of memory";
  default:
    return "the database cannot be opened, backed up or upgraded";
  }
}

typedef int (*with_key_fn)(const uint8_t master_key[PLUNG_KEY_LEN], const char *database,
                           daemon_state_t *state);

/* Load the master key, call `body`, and wipe the key again: only keys derived
 * from it stay in memory. */
static int with_master_key(const daemon_options_t *opts, with_key_fn body, daemon_state_t *state) {
  plung_key_source_t *source = plung_key_source_file_create(opts->master_key_file);
  uint8_t master_key[PLUNG_KEY_LEN];
  int rc;

  if (source == NULL) {
    return refuse("the master key file is missing or malformed");
  }
  if (source->load(source, master_key) != PLUNG_OK) {
    rc = refuse("the master key file is missing, malformed, or readable by other users");
  } else {
    if (source->lock_status(source) == PLUNG_KEY_LOCK_FAILED) {
      log_warning(NULL, "the master key could not be locked in memory and may reach the swap file");
    }
    rc = body(master_key, opts->database, state);
    source->unload(source, master_key);
  }
  source->destroy(source);
  return rc;
}

static int set_up_store(const uint8_t master_key[PLUNG_KEY_LEN], const char *database,
                        daemon_state_t *state) {
  int rc = plung_store_create(database, master_key);

  (void)state;
  if (rc == PLUNG_OK) {
    return (puts("plung: the database is set up") >= 0) ? 0 : -1;
  }
  (void)fputs((rc == PLUNG_ERR_STATE)
                  ? "plung: the database is set up already; nothing was changed\n"
                  : "plung: the database cannot be set up; nothing was changed\n",
              stderr);
  return -1;
}

static int open_store(const uint8_t master_key[PLUNG_KEY_LEN], const char *database,
                      daemon_state_t *state) {
  int rc = plung_store_open(database, master_key, plung_schema_current(), &state->policy);

  if (rc != PLUNG_OK) {
    return refuse(store_problem(rc));
  }
  return (plung_policy_auth_key(master_key, &state->auth_key) == PLUNG_OK)
             ? 0
             : refuse("a key cannot be derived");
}

/* ------------------------------------------------------------------ */
/* Serving                                                             */
/* ------------------------------------------------------------------ */

static int start_auditor(const daemon_options_t *opts, daemon_state_t *state) {
  plung_auditor_opts_t auditor_opts;
  int rc;

  memset(&auditor_opts, 0, sizeof(auditor_opts));
  auditor_opts.path = opts->database;
  auditor_opts.log = log_warning;
  rc = plung_auditor_create(&auditor_opts, &state->auditor);
  if (rc == PLUNG_ERR_TAMPERED) {
    return refuse("the end of the audit log is not recorded (see plungctl doctor)");
  }
  return (rc == PLUNG_OK) ? 0 : refuse("the audit log cannot be opened");
}

static void on_output(void *user) { plung_wakeup_signal((const plung_wakeup_t *)user); }

static int start_engine(const daemon_options_t *opts, daemon_state_t *state) {
  plung_engine_opts_t engine_opts;
  int rc;

  memset(&engine_opts, 0, sizeof(engine_opts));
  engine_opts.path = opts->database;
  engine_opts.auth_key = &state->auth_key;
  engine_opts.policy = state->policy;
  engine_opts.wake = on_output;
  engine_opts.wake_user = &state->wakeup;
  engine_opts.log = log_warning;
  engine_opts.event = plung_auditor_report;
  engine_opts.event_user = state->auditor;
  engine_opts.auditor = state->auditor;
  rc = plung_engine_create(&engine_opts, &state->engine);
  if (rc != PLUNG_OK) {
    return refuse((rc == PLUNG_ERR_STATE)
                      ? "another program has just changed the policy; start again"
                      : "the database connections or threads cannot be created");
  }
  state->policy = NULL; /* the engine has it now */
  return 0;
}

static int start_reactor(const daemon_options_t *opts, daemon_state_t *state) {
  plung_reactor_opts_t reactor_opts;

  memset(&reactor_opts, 0, sizeof(reactor_opts));
  reactor_opts.auth = &state->auth;
  reactor_opts.bind_family = opts->family;
  reactor_opts.bind_port = opts->port;
  reactor_opts.ready_handler = plung_engine_submit;
  reactor_opts.ready_pull = plung_engine_pull;
  reactor_opts.closed_handler = plung_engine_closed;
  reactor_opts.ready_user = state->engine;
  reactor_opts.wakeup = &state->wakeup;
  reactor_opts.event = plung_auditor_report;
  reactor_opts.event_user = state->auditor;
  state->reactor = plung_reactor_create(&reactor_opts);
  if (state->reactor == NULL) {
    (void)fputs("plung: cannot listen on the requested loopback address and port\n", stderr);
    return -1;
  }
  return 0;
}

static int run(const daemon_options_t *opts, plung_reactor_t *reactor) {
  int rc = 0;

  if (printf("plung %s listening on %s port %u\n", plung_version(),
             (opts->family == PLUNG_LOOPBACK_V6) ? "::1" : "127.0.0.1",
             (unsigned int)plung_reactor_port(reactor)) < 0 ||
      fflush(stdout) != 0) {
    rc = -1;
  }
#ifdef _WIN32
  if (rc == 0) {
    plung_service_ready();
  }
#endif
  while (rc == 0 && !plung_stop_signal_requested()) {
    rc = plung_reactor_run_once(reactor, STOP_POLL_MS);
  }
  if (rc != 0) {
    (void)fputs("plung: stopping after a fatal listener error\n", stderr);
  }
  return rc;
}

static int serve(const daemon_options_t *opts) {
  daemon_state_t state;
  int rc = 0;

  memset(&state, 0, sizeof(state));
  if (plung_auth_load(&state.auth, opts->token_file) != 0) {
    return refuse("the token file is missing, malformed, or readable by other users");
  }
  if (plung_wakeup_open(&state.wakeup) != 0) {
    plung_auth_destroy(&state.auth);
    return refuse("cannot create sockets");
  }
  rc = with_master_key(opts, open_store, &state);
  if (rc == 0) {
    rc = start_auditor(opts, &state);
  }
  if (rc == 0) {
    rc = start_engine(opts, &state);
  }
  if (rc == 0) {
    rc = start_reactor(opts, &state);
  }
  /* The engine and the reactor keep their own copies. */
  plung_memzero(&state.auth_key, sizeof(state.auth_key));
  plung_auth_destroy(&state.auth);
  if (rc == 0 && !plung_secret_all_locked()) {
    log_warning(NULL, "keys could not be locked in memory and may reach the swap file");
  }
  if (rc == 0) {
    rc = run(opts, state.reactor);
  }
  plung_reactor_destroy(state.reactor);
  plung_engine_destroy(state.engine);
  plung_auditor_destroy(state.auditor); /* writes the last events */
  plung_policy_destroy(state.policy);
  plung_wakeup_close(&state.wakeup);
  return rc;
}

/* ------------------------------------------------------------------ */
/* Main                                                                */
/* ------------------------------------------------------------------ */

/* Everything after the options. Returns 0 or -1. */
static int run_daemon(const void *arg) {
  const daemon_options_t *opts = (const daemon_options_t *)arg;
  int rc;

  plung_forbid_core_dumps();
  if (plung_crypto_register_default_backends() != PLUNG_OK) {
    return refuse("this build has no cryptography (it was built without OpenSSL)");
  }
  if (plung_stop_signal_install() != 0 || plung_io_init() != 0) {
    (void)fputs("plung: cannot initialize signals or sockets\n", stderr);
    plung_crypto_fini();
    return -1;
  }
  rc = opts->init ? with_master_key(opts, set_up_store, NULL) : serve(opts);
  plung_io_cleanup();
  plung_crypto_fini();
  plung_stop_signal_finished();
  return rc;
}

int main(int argc, char **argv) {
  daemon_options_t opts;
  int rc;

  if (argc == 2 && strcmp(argv[1], "--version") == 0) {
    return (printf("plung %s\n", plung_version()) < 0) ? 1 : 0;
  }
  if (argc == 2 && strcmp(argv[1], "--help") == 0) {
    print_usage(stdout);
    return 0;
  }
  if (parse_options(argc, argv, &opts) != 0) {
    print_usage(stderr);
    return 2;
  }
#ifdef _WIN32
  if (opts.service_log != NULL) {
    return (plung_service_run(opts.service_log, run_daemon, &opts) == 0) ? 0 : 1;
  }
#endif
  rc = run_daemon(&opts);
  return (rc == 0) ? 0 : 1;
}
