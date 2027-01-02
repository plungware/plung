/*
 * Where the daemon listens: the options about it, opening all listeners or none
 * (docs/v1.2.0/transport.md §2), and the age of the TLS certificate. Private to
 * the plung executable.
 */
#ifndef PLUNG_DAEMON_LISTEN_H
#define PLUNG_DAEMON_LISTEN_H

#include <plung/plung_address.h>
#include <plung/plung_io.h>
#include <plung/plung_reactor.h>
#include <plung/plung_stream.h>
#include <plung/plung_tls.h>

#include <stddef.h>
#include <stdint.h>

/* What the command line says. All zero before the first option. */
typedef struct listen_options {
  plung_address_t addresses[PLUNG_REACTOR_MAX_LISTENERS];
  size_t count;
  plung_address_t port; /* of --port and --bind */
  int port_set;
  int family_set;
  const char *allowed[PLUNG_ALLOWED_MAX];
  size_t allowed_count;
  plung_tls_paths_t tls;
} listen_options_t;

/* An option and its value. Returns 1 if it is one of these, 0 if not, or -1 after
 * reporting what is wrong with the value. */
int listen_option(char *const *args, listen_options_t *opts);
/* Whether any of these options was given. */
int listen_any(const listen_options_t *opts);
/* After the last option. Returns 0, or -1 after reporting what does not fit
 * together. */
int listen_complete(listen_options_t *opts);

typedef struct listen_state {
  plung_tls_context_t *tls;
  plung_listener_t *listeners[PLUNG_REACTOR_MAX_LISTENERS];
  size_t count;
  uint64_t next_check_ms; /* of the certificate */
} listen_state_t;

/* Read the files for TLS, if an address needs them. Returns 0, or -1 after
 * reporting the problem. */
int listen_load(const listen_options_t *opts, listen_state_t *state);
/* Open all listeners. Returns 0, or -1 with none open after reporting the problem.
 * From then on they belong to whoever takes them out of `state`. */
int listen_open(const listen_options_t *opts, const plung_wakeup_t *wakeup, listen_state_t *state);
/* One line for each listener. Returns 0 or -1. */
int listen_announce(const plung_reactor_t *reactor);
/* Once a day, warn if the certificate expires soon. Cheap enough to be called all
 * the time. */
void listen_check_certificate(listen_state_t *state);
/* Free what is left. The listeners that were taken must be closed. */
void listen_finish(listen_state_t *state);

#endif /* PLUNG_DAEMON_LISTEN_H */
