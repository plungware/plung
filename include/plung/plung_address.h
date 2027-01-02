/**
 * @file
 * Addresses of a daemon (docs/v1.2.0/transport.md §2):
 *
 *     tcp:127.0.0.1:7000    tcp:[::1]:7000      loopback TCP
 *     tls:127.0.0.1:7443    tls:[::1]:7443      the same with TLS 1.3
 *     unix:/run/plung/plung.sock                Unix domain socket (Linux)
 *     pipe:plung                                named pipe (Windows)
 *
 * Two slashes may follow the colon, as in a URL: unix:///run/plung/plung.sock.
 * There is no way to name a machine, and an address is never turned into
 * another one.
 */
#ifndef PLUNG_ADDRESS_H
#define PLUNG_ADDRESS_H

#include <plung/plung_io.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Kinds of connections. */
typedef enum plung_transport {
  PLUNG_TRANSPORT_TCP = 1, /**< loopback TCP */
  PLUNG_TRANSPORT_TLS,     /**< loopback TCP with TLS 1.3 */
  PLUNG_TRANSPORT_UNIX,    /**< Unix domain socket */
  PLUNG_TRANSPORT_PIPE     /**< named pipe of Windows */
} plung_transport_t;

/** Longest path of a socket in bytes: what fits into a sockaddr_un. Names of pipes
 * have the same limit. */
#define PLUNG_ADDRESS_NAME_MAX 107u
/** Room for any address as text, with the NUL. */
#define PLUNG_ADDRESS_TEXT_MAX (PLUNG_ADDRESS_NAME_MAX + 6u)

/** One address. Fields that the kind does not use are zero. */
typedef struct plung_address {
  plung_transport_t transport;           /**< which of the fields count */
  plung_loopback_t family;               /**< TCP and TLS */
  uint16_t port;                         /**< TCP and TLS; 0 = any free one */
  char name[PLUNG_ADDRESS_NAME_MAX + 1]; /**< path of the socket or name of the pipe */
} plung_address_t;

/** Read an address. Returns 0, or -1 if the text is not exactly one of the forms
 * above. A path must be absolute; the name of a pipe has letters, digits, "-", "_"
 * and ".". */
int plung_address_parse(const char *text, plung_address_t *out);

/** Write an address in its short form, such as "tcp:127.0.0.1:7000". */
void plung_address_format(const plung_address_t *address, char out[PLUNG_ADDRESS_TEXT_MAX]);

/** Read a number from 0 to 65535 that has nothing around it. Returns 0 or -1. */
int plung_port_parse(const char *text, uint16_t *port);

#ifdef __cplusplus
}
#endif

#endif /* PLUNG_ADDRESS_H */
