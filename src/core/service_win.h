/*
 * Running the daemon as a Windows service. Windows ends a program that it has
 * started as a service unless the program registers with it. Private to the
 * plung executable, and empty on other systems.
 */
#ifndef PLUNG_SERVICE_WIN_H
#define PLUNG_SERVICE_WIN_H

#ifdef _WIN32

/* Name of the service in docs/services.md. Windows ignores it for a service that
 * has a process of its own, so another name works, too. */
#define PLUNG_SERVICE_NAME "plung"

typedef int (*plung_service_body_fn)(const void *arg);

/* Register with Windows, send all output to the end of the file `log_path`, and
 * call `body`, whose result becomes the one of the service. Returns when the
 * service has stopped: 0, or -1 after a message if Windows has not started this
 * process as a service. */
int plung_service_run(const char *log_path, plung_service_body_fn body, const void *arg);

/* Tell Windows that the daemon listens: only now has the start succeeded. Does
 * nothing if the process is not a service. */
void plung_service_ready(void);

/* Connect stdout and stderr, which a service does not have, to the end of a file
 * that others may read meanwhile. Returns 0 or -1. */
int plung_service_redirect(const char *log_path);

#endif /* _WIN32 */

#endif /* PLUNG_SERVICE_WIN_H */
