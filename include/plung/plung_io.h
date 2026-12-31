/*
 * Platform I/O shim — the ONLY place POSIX sockets / poll() and WinSock /
 * WSAPoll() appear (docs/v1/architecture.md §2, roadmap phase-1 risk table).
 *
 * Known deltas, documented per the roadmap risk table:
 *  - WSAPoll uses different event bit values (POLLRDNORM/POLLWRNORM); the
 *    shim maps them to the abstract PLUNG_POLLIN/PLUNG_POLLOUT bits here.
 *  - WSAPoll does not reliably report failed/reset sockets as readable
 *    (WSAECONNRESET granularity gap); the shim maps a reported error to
 *    readability and lets recv()/WSARecv() surface the actual condition,
 *    where both platforms agree.
 *  - EOF is reported as PLUNG_IO_EOF on recv()==0 on both platforms;
 *    WSAECONNRESET/ECONNRESET are mapped to PLUNG_IO_EOF as well (an
 *    orderly-vs-reset close is indistinguishable to the protocol: in both
 *    cases the peer is gone).
 */
#ifndef PLUNG_IO_H
#define PLUNG_IO_H

#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
/* winsock2.h must precede windows.h; including this header first in any
 * translation unit that also needs windows.h keeps that ordering safe. */
#include <winsock2.h>
typedef SOCKET plung_sock_t;
#define PLUNG_INVALID_SOCK INVALID_SOCKET
#else
typedef int plung_sock_t;
#define PLUNG_INVALID_SOCK (-1)
#endif

/* Abstract poll events (shim maps to POLLIN/POLLOUT or WSAPoll bits). */
#define PLUNG_POLLIN 0x0001u
#define PLUNG_POLLOUT 0x0004u

typedef struct plung_pollfd {
  plung_sock_t fd;
  uint16_t events;
  uint16_t revents;
} plung_pollfd_t;

/* Result codes from the read/write/accept helpers. */
#define PLUNG_IO_OK 0
#define PLUNG_IO_EOF 1         /* peer closed (recv == 0 or reset) */
#define PLUNG_IO_WOULDBLOCK 2  /* no data / would block */
#define PLUNG_IO_ERROR (-1)    /* fatal socket error */

/* Process-wide socket-layer init/cleanup (WSAStartup refcount on Windows).
 * Both return 0 on success; fail closed (-1) on failure. */
int plung_io_init(void);
void plung_io_cleanup(void);

/* Put a socket in non-blocking mode. Returns 0 or -1. */
int plung_socket_set_nonblocking(plung_sock_t sock);

/*
 * Bind+listen on IPv4 loopback only (wire-spec §1: any other bind address
 * is a configuration error — fail closed). port 0 requests an ephemeral
 * port; the actual port is stored in *bound_port. Returns 0 or -1.
 */
int plung_socket_listen_loopback(plung_sock_t *out_sock, uint16_t port, uint16_t *bound_port);

/* Accept one pending connection (listener must be non-blocking).
 * Returns PLUNG_IO_OK (*out set), PLUNG_IO_WOULDBLOCK, or PLUNG_IO_ERROR. */
int plung_socket_accept(plung_sock_t listener, plung_sock_t *out);

/* Read up to len bytes. *nread is set on PLUNG_IO_OK (may be 0 only when
 * returning EOF). Returns PLUNG_IO_* codes above. */
int plung_socket_read(plung_sock_t sock, void *buf, size_t len, size_t *nread);

/* Write up to len bytes (non-blocking: may send fewer).
 * *nsent is always set (0 when would-block). Returns PLUNG_IO_* codes. */
int plung_socket_write(plung_sock_t sock, const void *buf, size_t len, size_t *nsent);

/* Close a socket; PLUNG_INVALID_SOCK becomes a no-op. */
void plung_socket_close(plung_sock_t sock);

/*
 * poll shim over poll() (POSIX) / WSAPoll() (Windows). Timeout in ms
 * (<0 = infinite). Returns the number of fds with revents != 0, 0 on
 * timeout, -1 on error (with revents cleared on failure).
 */
int plung_poll(plung_pollfd_t *fds, size_t nfds, int timeout_ms);

/* Monotonic milliseconds (CLOCK_MONOTONIC / GetTickCount64). */
uint64_t plung_now_ms(void);

#ifdef __cplusplus
}
#endif

#endif /* PLUNG_IO_H */
