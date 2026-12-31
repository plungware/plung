/* Windows half of the database files, see db_file.h and plung_db.h. */
#ifdef _WIN32

#include <plung/plung_alloc.h>
#include <plung/plung_db.h>
#include <plung/plung_status.h>

#include "db_file.h"

#include <windows.h>

#include <aclapi.h> /* needs the windows.h types */

#include <stddef.h>

/* Command-line arguments and the file functions used here have the ANSI code
 * page; SQLite wants UTF-8. */
char *plung_db_path_utf8(const char *path) {
  int wide_len = MultiByteToWideChar(CP_ACP, MB_ERR_INVALID_CHARS, path, -1, NULL, 0);
  WCHAR *wide = NULL;
  char *utf8 = NULL;
  int len = 0;

  if (wide_len > 0) {
    wide = (WCHAR *)plung_calloc((size_t)wide_len, sizeof(*wide));
  }
  if (wide != NULL &&
      MultiByteToWideChar(CP_ACP, MB_ERR_INVALID_CHARS, path, -1, wide, wide_len) == wide_len) {
    len = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide, -1, NULL, 0, NULL, NULL);
  }
  if (len > 0) {
    utf8 = (char *)plung_calloc((size_t)len, 1U);
  }
  if (utf8 != NULL &&
      WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide, -1, utf8, len, NULL, NULL) != len) {
    plung_free(utf8);
    utf8 = NULL;
  }
  plung_free(wide);
  return utf8;
}

static HANDLE create_new(const char *path, SECURITY_ATTRIBUTES *attributes) {
  return CreateFileA(path, GENERIC_WRITE, 0U, attributes, CREATE_NEW,
                     FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
}

/* The new file gets the entries of the other one and no others: "protected"
 * stops the directory from adding its own. */
static HANDLE create_like(const plung_db_new_file_t *names) {
  PSECURITY_DESCRIPTOR source = NULL;
  SECURITY_DESCRIPTOR wanted;
  SECURITY_ATTRIBUTES attributes = {0};
  HANDLE file = INVALID_HANDLE_VALUE;
  DWORD error = ERROR_INVALID_SECURITY_DESCR;
  PACL dacl = NULL;

  if (GetNamedSecurityInfoA(names->like, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL,
                            &dacl, NULL, &source) != ERROR_SUCCESS) {
    return INVALID_HANDLE_VALUE;
  }
  attributes.nLength = (DWORD)sizeof(attributes);
  attributes.lpSecurityDescriptor = &wanted;
  if (dacl != NULL && InitializeSecurityDescriptor(&wanted, SECURITY_DESCRIPTOR_REVISION) &&
      SetSecurityDescriptorDacl(&wanted, TRUE, dacl, FALSE) &&
      SetSecurityDescriptorControl(&wanted, SE_DACL_PROTECTED, SE_DACL_PROTECTED)) {
    file = create_new(names->path, &attributes);
    error = GetLastError();
  }
  (void)LocalFree(source);
  SetLastError(error); /* for the caller */
  return file;
}

int plung_db_create_file(const plung_db_new_file_t *file) {
  HANDLE handle;

  if (file->path == NULL) {
    return PLUNG_ERR_ARG;
  }
  handle = (file->like != NULL) ? create_like(file) : create_new(file->path, NULL);
  if (handle == INVALID_HANDLE_VALUE) {
    return (GetLastError() == ERROR_FILE_EXISTS) ? PLUNG_ERR_STATE : PLUNG_ERR_IO;
  }
  (void)CloseHandle(handle);
  return PLUNG_OK;
}

void plung_db_remove_file(const char *path) { (void)DeleteFileA(path); }

#endif /* _WIN32 */
