/**
 * @file
 * Platform I/O shim — the ONLY place POSIX sockets / poll() and WinSock /
 * WSAPoll() appear (docs/v1/architecture.md §2), except for what is special about
 * Unix domain sockets, which is in src/transport/local_posix.c.
 *
 * Known deltas, hidden behind this header:
 *  - WSAPoll uses different event bit values (POLLRDNORM/POLLWRNORM); the
 *    shim maps them to the abstract PLUNG_POLLIN/PLUNG_POLLOUT bits.
 *  - Hang-up reporting differs: Windows raises POLLHUP as soon as the peer
 *    half-closes, Linux has POLLRDHUP for that and POLLHUP for both
 *    directions. Any error or hang-up condition, including the half-close, is
 *    reported as PLUNG_POLLERR *and* PLUNG_POLLIN, and the caller learns the
 *    real condition from plung_socket_read(), where both platforms agree. Like poll() itself,
 * PLUNG_POLLERR is reported even when it was not requested.
 *  - EOF is PLUNG_IO_EOF on both platforms. A connection reset is mapped to
 *    PLUNG_IO_EOF as well: the protocol cannot tell an orderly close from a
 *    reset, and in both cases the peer is gone.
 *  - Writing to a closed peer never raises SIGPIPE on POSIX; it returns
 *    PLUNG_IO_EOF as on Windows.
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
/** Native socket handle. */
typedef SOCKET plung_sock_t;
/** Value of a plung_sock_t that holds no socket. */
#define PLUNG_INVALID_SOCK INVALID_SOCKET
#else
/** Native socket handle. */
typedef int plung_sock_t;
/** Value of a plung_sock_t that holds no socket. */
#define PLUNG_INVALID_SOCK (-1)
#endif

#ifdef __cplusplus
extern "C" {
#endif

/** Loopback address families (wire-spec §1). There is deliberately no way to
 * name any other address: a non-loopback bind cannot be expressed. */
typedef enum plung_loopback {
  PLUNG_LOOPBACK_V4 = 4, /**< 127.0.0.1 */
  PLUNG_LOOPBACK_V6 = 6  /**< ::1 */
} plung_loopback_t;

/* Abstract poll events; the shim maps them to POLLIN/POLLOUT or WSAPoll bits. */
#define PLUNG_POLLIN 0x0001u  /**< readable, or a new connection on a listener */
#define PLUNG_POLLOUT 0x0004u /**< writable */
#define PLUNG_POLLERR 0x0008u /**< revents only: error or hang-up */

/** Hard bound on the descriptors in one plung_poll() call (fail closed above
 * it instead of allocating). The reactor sizes its table against this. */
#define PLUNG_POLL_MAX_FDS 136u

/** One entry of a plung_poll() call. */
typedef struct plung_pollfd {
  plung_sock_t fd;  /**< socket to watch */
  uint16_t events;  /**< requested PLUNG_POLL* bits */
  uint16_t revents; /**< reported PLUNG_POLL* bits */
} plung_pollfd_t;

/* Result codes of the read/write/accept helpers. */
#define PLUNG_IO_OK 0         /**< success */
#define PLUNG_IO_EOF 1        /**< peer closed (recv == 0 or reset) */
#define PLUNG_IO_WOULDBLOCK 2 /**< no data / would block */
#define PLUNG_IO_EXHAUSTED 3  /**< accept only: out of descriptors/buffers, retry later */
#define PLUNG_IO_ERROR (-1)   /**< fatal socket error */

/** Initialize the socket layer (WSAStartup on Windows). Returns 0 or -1. */
int plung_io_init(void);
/** Undo one successful plung_io_init(). */
void plung_io_cleanup(void);

/** Put a socket in non-blocking mode. Returns 0 or -1. */
int plung_socket_set_nonblocking(plung_sock_t sock);

/**
 * Bind and listen on the loopback address of `family` (wire-spec §1). *port
 * is the requested port on entry (0 = ephemeral) and the bound port on
 * return. The listener is non-blocking. Returns 0 or -1.
 */
int plung_socket_listen_loopback(plung_loopback_t family, plung_sock_t *out_sock, uint16_t *port);

/** Connect to a loopback listener; the returned socket is non-blocking.
 * Returns 0 or -1. */
int plung_socket_connect_loopback(plung_loopback_t family, plung_sock_t *out_sock, uint16_t port);

/**
 * Accept one pending connection, over TCP or a Unix domain socket, as a
 * non-blocking socket. Returns:
 *   PLUNG_IO_OK          *out is set
 *   PLUNG_IO_WOULDBLOCK  nothing pending, or the pending peer already left
 *   PLUNG_IO_EXHAUSTED   out of descriptors/buffers: back off, then retry
 *   PLUNG_IO_ERROR       the listener itself is broken
 */
int plung_socket_accept(plung_sock_t listener, plung_sock_t *out);

/** Read up to len bytes. *nread is set on PLUNG_IO_OK (may be 0 only when
 * returning EOF). Returns PLUNG_IO_* codes above. */
int plung_socket_read(plung_sock_t sock, void *buf, size_t len, size_t *nread);

/** Write up to len bytes (non-blocking: may send fewer).
 * *nsent is always set (0 when would-block). Returns PLUNG_IO_* codes. */
int plung_socket_write(plung_sock_t sock, const void *buf, size_t len, size_t *nsent);

/** Half-close: signal EOF to the peer, keep receiving. Errors are ignored
 * (the peer may already be gone). */
void plung_socket_shutdown_write(plung_sock_t sock);

/** Close a socket; PLUNG_INVALID_SOCK becomes a no-op. */
void plung_socket_close(plung_sock_t sock);

/**
 * poll shim over poll() (POSIX) / WSAPoll() (Windows). Timeout in ms
 * (<0 = infinite; rejected when nfds == 0, which would never return).
 * Returns the number of fds with revents != 0, 0 on timeout or signal
 * interruption, -1 on error.
 */
int plung_poll(plung_pollfd_t *fds, size_t nfds, int timeout_ms);

/** Lets another thread end a plung_poll(): a connected pair of sockets, one to
 * watch and one to signal through. */
typedef struct plung_wakeup {
  plung_sock_t watched; /**< becomes readable after plung_wakeup_signal() */
  plung_sock_t sender;  /**< written by plung_wakeup_signal() */
} plung_wakeup_t;

/** Create the pair. Returns 0 or -1; plung_wakeup_close() is safe either way. */
int plung_wakeup_open(plung_wakeup_t *wakeup);
/** Close both ends. No thread may signal any more. */
void plung_wakeup_close(plung_wakeup_t *wakeup);
/** Make the watched end readable. Never blocks; callable from any thread. */
void plung_wakeup_signal(const plung_wakeup_t *wakeup);
/** Take all signals that have arrived so far. */
void plung_wakeup_clear(const plung_wakeup_t *wakeup);

/** Monotonic milliseconds (CLOCK_MONOTONIC / GetTickCount64). */
uint64_t plung_now_ms(void);

#ifdef __cplusplus
}
#endif

#endif /* PLUNG_IO_H */
