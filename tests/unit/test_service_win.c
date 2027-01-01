/* Output of the daemon as a Windows service: a process without a console and
 * without handles for stdout and stderr, which is what Windows starts. Whether
 * Windows accepts it as a service is tested with docs/services.md in CI. */
#ifdef _WIN32

#include "service_win.h"

#include "plung_test.h"

#include <windows.h>

#include <stdio.h>
#include <string.h>

#define LOG_FILE "test_service_win.log"

/* In the process without handles. */
static int write_output(void) {
  if (plung_service_redirect(LOG_FILE) != 0) {
    return 1;
  }
  return (fputs("to stdout\n", stdout) >= 0 && fputs("to stderr\n", stderr) >= 0) ? 0 : 1;
}

static DWORD run_detached(void) {
  char command[MAX_PATH + 16];
  char program[MAX_PATH];
  PROCESS_INFORMATION process;
  STARTUPINFOA startup;
  DWORD status = 1U;

  memset(&startup, 0, sizeof(startup));
  startup.cb = sizeof(startup);
  PT_CHECK(GetModuleFileNameA(NULL, program, sizeof(program)) < sizeof(program));
  (void)snprintf(command, sizeof(command), "\"%s\" child", program);
  PT_CHECK(CreateProcessA(program, command, NULL, NULL, FALSE, DETACHED_PROCESS, NULL, NULL,
                          &startup, &process) != 0);
  PT_CHECK(WaitForSingleObject(process.hProcess, 30000U) == WAIT_OBJECT_0);
  PT_CHECK(GetExitCodeProcess(process.hProcess, &status) != 0);
  (void)CloseHandle(process.hThread);
  (void)CloseHandle(process.hProcess);
  return status;
}

static void test_output_goes_to_the_log(void) {
  static const char expected[] = "to stdout\r\nto stderr\r\nto stdout\r\nto stderr\r\n";
  char text[sizeof(expected) + 1U];
  FILE *file = NULL;
  size_t length;

  memset(text, 0, sizeof(text));
  (void)remove(LOG_FILE);
  PT_CHECK_EQ_INT(0, run_detached());
  PT_CHECK_EQ_INT(0, run_detached()); /* the second start keeps what is there */
  PT_CHECK(fopen_s(&file, LOG_FILE, "rb") == 0);
  length = fread(text, 1U, sizeof(text), file);
  (void)fclose(file);
  PT_CHECK_EQ_INT(sizeof(expected) - 1U, length);
  PT_CHECK(memcmp(text, expected, sizeof(expected) - 1U) == 0);
  (void)remove(LOG_FILE);
}

static void test_no_log_no_service(void) {
  PT_CHECK_EQ_INT(-1, plung_service_redirect("no such directory/log"));
}

int main(int argc, char **argv) {
  if (argc == 2 && strcmp(argv[1], "child") == 0) {
    return write_output();
  }
  PT_RUN(test_output_goes_to_the_log);
  PT_RUN(test_no_log_no_service);
  return pt_report();
}

#endif /* _WIN32 */
