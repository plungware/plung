/* Running the daemon as a Windows service, see service_win.h. */
#ifdef _WIN32

#include "service_win.h"

#include "stop_signal.h"

#include <windows.h>

#include <fcntl.h>
#include <io.h>
#include <share.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

/* How long Windows should expect a start and a stop to take. A start can include
 * the backup before an upgrade, a stop rolls transactions back. */
#define START_HINT_MS 120000U
#define STOP_HINT_MS 30000U

/* One service in one process, and ServiceMain has no argument for a context.
 * Written before the dispatcher starts the thread that reads them. */
static const char *g_log_path;
static plung_service_body_fn g_body;
static const void *g_arg;
static SERVICE_STATUS_HANDLE g_handle; /* NULL while this is no service */

static void report(DWORD state, DWORD hint_ms, DWORD failure) {
  SERVICE_STATUS status;

  memset(&status, 0, sizeof(status));
  status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
  status.dwCurrentState = state;
  status.dwControlsAccepted =
      (state == SERVICE_RUNNING) ? SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN : 0U;
  status.dwWin32ExitCode = (failure == 0U) ? NO_ERROR : ERROR_SERVICE_SPECIFIC_ERROR;
  status.dwServiceSpecificExitCode = failure;
  status.dwWaitHint = hint_ms;
  (void)SetServiceStatus(g_handle, &status);
}

static DWORD WINAPI on_control(DWORD control, DWORD event, void *data, void *context) {
  (void)event;
  (void)data;
  (void)context;
  switch (control) {
  case SERVICE_CONTROL_STOP:
  case SERVICE_CONTROL_SHUTDOWN:
    report(SERVICE_STOP_PENDING, STOP_HINT_MS, 0U);
    plung_stop_signal_request();
    return NO_ERROR;
  case SERVICE_CONTROL_INTERROGATE:
    return NO_ERROR;
  default:
    return ERROR_CALL_NOT_IMPLEMENTED;
  }
}

static int redirect(FILE *stream, int log) {
  FILE *opened = NULL;

  /* The stream of a service has no descriptor that could be replaced, so it gets
   * one first. */
  if (freopen_s(&opened, "NUL", "w", stream) != 0 || _dup2(log, _fileno(stream)) != 0) {
    return -1;
  }
  return setvbuf(stream, NULL, _IONBF, 0U);
}

int plung_service_redirect(const char *log_path) {
  int log = -1;
  int rc;

  if (_sopen_s(&log, log_path, _O_WRONLY | _O_APPEND | _O_CREAT | _O_TEXT, _SH_DENYWR,
               _S_IREAD | _S_IWRITE) != 0) {
    return -1;
  }
  rc = (redirect(stdout, log) == 0 && redirect(stderr, log) == 0) ? 0 : -1;
  (void)_close(log);
  return rc;
}

static void WINAPI service_main(DWORD argc, char **argv) {
  int rc = -1;

  (void)argc;
  (void)argv;
  g_handle = RegisterServiceCtrlHandlerExA(PLUNG_SERVICE_NAME, on_control, NULL);
  if (g_handle == NULL) {
    return;
  }
  report(SERVICE_START_PENDING, START_HINT_MS, 0U);
  if (plung_service_redirect(g_log_path) == 0) {
    rc = g_body(g_arg);
  }
  report(SERVICE_STOPPED, 0U, (rc == 0) ? 0U : 1U);
}

void plung_service_ready(void) {
  if (g_handle != NULL) {
    report(SERVICE_RUNNING, 0U, 0U);
  }
}

int plung_service_run(const char *log_path, plung_service_body_fn body, const void *arg) {
  char name[] = PLUNG_SERVICE_NAME;
  const SERVICE_TABLE_ENTRYA table[] = {{name, service_main}, {NULL, NULL}};

  g_log_path = log_path;
  g_body = body;
  g_arg = arg;
  if (!StartServiceCtrlDispatcherA(table)) {
    (void)fputs("plung: --service-log is only for a start by Windows as a service\n", stderr);
    return -1;
  }
  return 0;
}

#endif /* _WIN32 */
