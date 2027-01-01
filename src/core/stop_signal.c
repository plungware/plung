/* Stop request from signals or console events — see stop_signal.h. */
#include "stop_signal.h"

#include <stdatomic.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <signal.h>
#include <stddef.h>
#include <string.h>
#endif

/* Lock-free, so it may be written from a signal handler and, on Windows,
 * from the separate thread that delivers console events. */
static atomic_int g_stop_requested;

void plung_stop_signal_request(void) { atomic_store(&g_stop_requested, 1); }

int plung_stop_signal_requested(void) { return atomic_load(&g_stop_requested); }

#ifdef _WIN32

/* Windows ends the process about five seconds after a close event. */
#define CLOSE_EVENT_WAIT_MS 4500U

static HANDLE g_finished; /* lives until the process ends */

static BOOL WINAPI on_console_event(DWORD event) {
  if (event == CTRL_LOGOFF_EVENT) {
    return TRUE; /* only a service gets it, and for any user who logs off */
  }
  atomic_store(&g_stop_requested, 1);
  if (event != CTRL_C_EVENT && event != CTRL_BREAK_EVENT) {
    /* Returning ends the process, so let main() finish its cleanup first. */
    (void)WaitForSingleObject(g_finished, CLOSE_EVENT_WAIT_MS);
  }
  return TRUE;
}

int plung_stop_signal_install(void) {
  g_finished = CreateEventA(NULL, TRUE, FALSE, NULL);
  if (g_finished == NULL) {
    return -1;
  }
  return SetConsoleCtrlHandler(on_console_event, TRUE) ? 0 : -1;
}

void plung_stop_signal_finished(void) {
  if (g_finished != NULL) {
    (void)SetEvent(g_finished);
  }
}

#else /* POSIX */

static void on_signal(int signum) {
  (void)signum;
  atomic_store(&g_stop_requested, 1);
}

int plung_stop_signal_install(void) {
  struct sigaction action;

  memset(&action, 0, sizeof(action));
  action.sa_handler = on_signal; /* no SA_RESTART: poll() must return */
  if (sigaction(SIGINT, &action, NULL) != 0 || sigaction(SIGTERM, &action, NULL) != 0) {
    return -1;
  }
  return 0;
}

void plung_stop_signal_finished(void) {}

#endif /* _WIN32 */
