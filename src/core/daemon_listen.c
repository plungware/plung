/* Where the daemon listens, see daemon_listen.h. */
#include "daemon_listen.h"

#include <plung/plung_address.h>
#include <plung/plung_io.h>
#include <plung/plung_reactor.h>
#include <plung/plung_status.h>
#include <plung/plung_stream.h>
#include <plung/plung_tls.h>
#include <plung/plung_version.h>

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#define DAY_S INT64_C(86400)
#define DAY_MS UINT64_C(86400000)
/* How long before the end of a certificate the warnings begin. */
#define WARNING_DAYS 30

/* ------------------------------------------------------------------ */
/* Options                                                             */
/* ------------------------------------------------------------------ */

/* Values of arguments are not repeated. */
static int reject(const char *text) {
  (void)fprintf(stderr, "plung: %s\n", text);
  return -1;
}

static int parse_bind(const char *text, plung_loopback_t *family) {
  if (strcmp(text, "127.0.0.1") == 0) {
    *family = PLUNG_LOOPBACK_V4;
  } else if (strcmp(text, "::1") == 0) {
    *family = PLUNG_LOOPBACK_V6;
  } else {
    return reject("--bind accepts only 127.0.0.1 or ::1");
  }
  return 0;
}

static int add_address(const char *text, listen_options_t *opts) {
  if (opts->count == PLUNG_REACTOR_MAX_LISTENERS) {
    return reject("too many addresses to listen on");
  }
  if (plung_address_parse(text, &opts->addresses[opts->count]) != 0) {
    return reject("--listen needs an address such as unix:/run/plung/plung.sock, pipe:plung, "
                  "tcp:127.0.0.1:7000 or tls:127.0.0.1:7443");
  }
  opts->count++;
  return 0;
}

static int allow(const char *account, listen_options_t *opts) {
  if (opts->allowed_count == PLUNG_ALLOWED_MAX) {
    return reject("too many accounts after --allow");
  }
  opts->allowed[opts->allowed_count] = account;
  opts->allowed_count++;
  return 0;
}

int listen_option(char *const *args, listen_options_t *opts) {
  const char *name = args[0];
  const char *value = args[1];
  int rc = 0;

  if (strcmp(name, "--listen") == 0) {
    rc = add_address(value, opts);
  } else if (strcmp(name, "--port") == 0) {
    opts->port_set = 1;
    if (plung_port_parse(value, &opts->port.port) != 0) {
      rc = reject("--port must be a number from 0 to 65535");
    }
  } else if (strcmp(name, "--bind") == 0) {
    opts->family_set = 1;
    rc = parse_bind(value, &opts->port.family);
  } else if (strcmp(name, "--allow") == 0) {
    rc = allow(value, opts);
  } else if (strcmp(name, "--tls-cert") == 0) {
    opts->tls.certificate = value;
  } else if (strcmp(name, "--tls-key") == 0) {
    opts->tls.key = value;
  } else if (strcmp(name, "--tls-client-ca") == 0) {
    opts->tls.authority = value;
  } else {
    return 0;
  }
  return (rc == 0) ? 1 : -1;
}

static int tls_any(const listen_options_t *opts) {
  return opts->tls.certificate != NULL || opts->tls.key != NULL || opts->tls.authority != NULL;
}

int listen_any(const listen_options_t *opts) {
  return opts->count > 0U || opts->port_set || opts->family_set || opts->allowed_count > 0U ||
         tls_any(opts);
}

static int has_transport(const listen_options_t *opts, plung_transport_t transport) {
  size_t i;

  for (i = 0U; i < opts->count; i++) {
    if (opts->addresses[i].transport == transport) {
      return 1;
    }
  }
  return 0;
}

int listen_complete(listen_options_t *opts) {
  const int tls_files =
      opts->tls.certificate != NULL && opts->tls.key != NULL && opts->tls.authority != NULL;
  int tls;

  if (opts->family_set && !opts->port_set) {
    return reject("--bind needs --port");
  }
  if (opts->port_set) {
    if (opts->count == PLUNG_REACTOR_MAX_LISTENERS) {
      return reject("too many addresses to listen on");
    }
    opts->port.transport = PLUNG_TRANSPORT_TCP;
    if (!opts->family_set) {
      opts->port.family = PLUNG_LOOPBACK_V4;
    }
    opts->addresses[opts->count] = opts->port;
    opts->count++;
  }
  if (opts->count == 0U) {
    return reject("--listen or --port is required");
  }
  tls = has_transport(opts, PLUNG_TRANSPORT_TLS);
  if (tls && !tls_files) {
    return reject("an address with tls: needs --tls-cert, --tls-key and --tls-client-ca");
  }
  if (!tls && tls_any(opts)) {
    return reject("--tls-cert, --tls-key and --tls-client-ca need an address with tls:");
  }
  if (opts->allowed_count > 0U && !has_transport(opts, PLUNG_TRANSPORT_UNIX) &&
      !has_transport(opts, PLUNG_TRANSPORT_PIPE)) {
    return reject("--allow needs an address with unix: or pipe:");
  }
  return 0;
}

/* ------------------------------------------------------------------ */
/* Listening                                                           */
/* ------------------------------------------------------------------ */

int listen_load(const listen_options_t *opts, listen_state_t *state) {
  const char *problem = "";

  if (opts->tls.certificate == NULL) {
    return 0;
  }
  if (plung_tls_context_load(PLUNG_TLS_SERVER, &opts->tls, &state->tls, &problem) != PLUNG_OK) {
    (void)fprintf(stderr, "plung: refusing to start: %s\n", problem);
    return -1;
  }
  return 0;
}

int listen_open(const listen_options_t *opts, const plung_wakeup_t *wakeup, listen_state_t *state) {
  size_t i;

  for (i = 0U; i < opts->count; i++) {
    plung_listen_opts_t one;
    plung_open_result_t result;

    memset(&one, 0, sizeof(one));
    one.address = &opts->addresses[i];
    one.allowed = opts->allowed;
    one.allowed_count = opts->allowed_count;
    one.tls = state->tls;
    one.wakeup = wakeup;
    result = plung_listener_open(&one, &state->listeners[i]);
    if (result != PLUNG_OPEN_OK) {
      char text[PLUNG_ADDRESS_TEXT_MAX];

      plung_address_format(one.address, text);
      (void)fprintf(stderr, "plung: refusing to start: cannot listen on %s: %s\n", text,
                    plung_open_problem(result));
      while (i > 0U) {
        i--;
        plung_listener_close(state->listeners[i]);
        state->listeners[i] = NULL;
      }
      return -1;
    }
  }
  state->count = opts->count;
  return 0;
}

int listen_announce(const plung_reactor_t *reactor) {
  const plung_address_t *address;
  size_t i;

  for (i = 0U; (address = plung_reactor_address(reactor, i)) != NULL; i++) {
    char text[PLUNG_ADDRESS_TEXT_MAX];
    int rc;

    if (address->transport == PLUNG_TRANSPORT_TCP) { /* as in v1.0: scripts read it */
      rc = printf("plung %s listening on %s port %u\n", plung_version(),
                  (address->family == PLUNG_LOOPBACK_V6) ? "::1" : "127.0.0.1",
                  (unsigned int)address->port);
    } else {
      plung_address_format(address, text);
      rc = printf("plung %s listening on %s\n", plung_version(), text);
    }
    if (rc < 0) {
      return -1;
    }
  }
  return (fflush(stdout) == 0) ? 0 : -1;
}

/* ------------------------------------------------------------------ */
/* Certificate                                                         */
/* ------------------------------------------------------------------ */

void listen_check_certificate(listen_state_t *state) {
  const uint64_t now_ms = plung_now_ms();
  int64_t left;

  if (state->tls == NULL || now_ms < state->next_check_ms) {
    return;
  }
  state->next_check_ms = now_ms + DAY_MS;
  left = state->tls->ops->expires(state->tls) - (int64_t)time(NULL);
  if (left <= 0) {
    (void)fputs("plung: warning: the TLS certificate has expired, clients refuse it\n", stderr);
  } else if (left < WARNING_DAYS * DAY_S) {
    (void)fprintf(stderr, "plung: warning: the TLS certificate expires in %d days\n",
                  (int)(left / DAY_S));
  }
}

void listen_finish(listen_state_t *state) { plung_tls_context_destroy(state->tls); }
