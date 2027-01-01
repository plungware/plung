/*
 * Process-wide stop request for the daemon: SIGINT and SIGTERM on POSIX,
 * console control events (Ctrl+C, Ctrl+Break, window close, logoff, shutdown)
 * on Windows. Private to the plung executable.
 */
#ifndef PLUNG_STOP_SIGNAL_H
#define PLUNG_STOP_SIGNAL_H

/* Install the handlers. Returns 0 or -1. Call once, before serving. */
int plung_stop_signal_install(void);

/* The same as a signal. May be called from any thread. */
void plung_stop_signal_request(void);

/* 1 once a stop was requested. */
int plung_stop_signal_requested(void);

/* Tell a waiting Windows close/logoff/shutdown event that cleanup is done;
 * Windows ends the process as soon as that event has been handled. */
void plung_stop_signal_finished(void);

#endif /* PLUNG_STOP_SIGNAL_H */
