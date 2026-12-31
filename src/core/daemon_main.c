/*
 * plung daemon entry point: parse options, load the token (fail closed), run
 * the reactor until a stop signal or console event arrives.
 *
 * There is no storage, policy or statement engine yet, so authenticated
 * clients get an explicit error for every statement.
 */
#include <plung/plung_auth.h>
#include <plung/plung_io.h>
#include <plung/plung_reactor.h>
#include <plung/plung_version.h>

#include "stop_signal.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Longest wait before a stop signal is noticed. */
#define STOP_POLL_MS 100

typedef struct daemon_options {
  const char *token_file;
  plung_loopback_t family;
  uint16_t port;
  int port_set;
} daemon_options_t;

static void print_usage(FILE *stream) {
  (void)fputs("usage: plung --token-file PATH --port PORT [--bind 127.0.0.1|::1]\n"
              "       plung --version | --help\n"
              "\n"
              "  --token-file PATH  file holding the 256-bit client token: base64 of exactly\n"
              "                     32 bytes, nothing else, readable by the owner only\n"
              "  --port PORT        TCP port to listen on (0 = pick a free one)\n"
              "  --bind ADDRESS     loopback address to listen on (default 127.0.0.1)\n",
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

/* Returns 0, or -1 after reporting what is wrong. Argument values are not
 * echoed. */
static int parse_options(int argc, char **argv, daemon_options_t *opts) {
  int i;

  opts->token_file = NULL;
  opts->family = PLUNG_LOOPBACK_V4;
  opts->port = 0U;
  opts->port_set = 0;
  for (i = 1; i < argc; i += 2) {
    const char *value = (i + 1 < argc) ? argv[i + 1] : NULL;

    if (value == NULL) {
      (void)fputs("plung: unknown option or missing value\n", stderr);
      return -1;
    }
    if (strcmp(argv[i], "--token-file") == 0) {
      opts->token_file = value;
    } else if (strcmp(argv[i], "--port") == 0) {
      if (parse_port(value, &opts->port) != 0) {
        (void)fputs("plung: --port must be a number from 0 to 65535\n", stderr);
        return -1;
      }
      opts->port_set = 1;
    } else if (strcmp(argv[i], "--bind") == 0) {
      if (strcmp(value, "127.0.0.1") == 0) {
        opts->family = PLUNG_LOOPBACK_V4;
      } else if (strcmp(value, "::1") == 0) {
        opts->family = PLUNG_LOOPBACK_V6;
      } else {
        (void)fputs("plung: --bind accepts only 127.0.0.1 or ::1\n", stderr);
        return -1;
      }
    } else {
      (void)fputs("plung: unknown option\n", stderr);
      return -1;
    }
  }
  if (opts->token_file == NULL || !opts->port_set) {
    (void)fputs("plung: --token-file and --port are required\n", stderr);
    return -1;
  }
  return 0;
}

static int serve(const daemon_options_t *opts) {
  plung_reactor_opts_t reactor_opts;
  plung_reactor_t *reactor;
  plung_auth_t auth;
  int rc = 0;

  if (plung_auth_load(&auth, opts->token_file) != 0) {
    (void)fputs("plung: refusing to start: the token file is missing, malformed, or readable by "
                "other users\n",
                stderr);
    return -1;
  }
  memset(&reactor_opts, 0, sizeof(reactor_opts));
  reactor_opts.auth = &auth;
  reactor_opts.bind_family = opts->family;
  reactor_opts.bind_port = opts->port;
  reactor = plung_reactor_create(&reactor_opts);
  plung_auth_destroy(&auth); /* the reactor keeps its own copy */
  if (reactor == NULL) {
    (void)fputs("plung: cannot listen on the requested loopback address and port\n", stderr);
    return -1;
  }
  if (printf("plung %s listening on %s port %u\n", plung_version(),
             (opts->family == PLUNG_LOOPBACK_V6) ? "::1" : "127.0.0.1",
             (unsigned int)plung_reactor_port(reactor)) < 0 ||
      fflush(stdout) != 0) {
    rc = -1;
  }
  while (rc == 0 && !plung_stop_signal_requested()) {
    rc = plung_reactor_run_once(reactor, STOP_POLL_MS);
  }
  if (rc != 0) {
    (void)fputs("plung: stopping after a fatal listener error\n", stderr);
  }
  plung_reactor_destroy(reactor);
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
  if (plung_stop_signal_install() != 0 || plung_io_init() != 0) {
    (void)fputs("plung: cannot initialize signals or sockets\n", stderr);
    return 1;
  }
  rc = serve(&opts);
  plung_io_cleanup();
  plung_stop_signal_finished();
  return (rc == 0) ? 0 : 1;
}
