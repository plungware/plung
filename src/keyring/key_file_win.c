/*
 * Windows half of the file key source, see key_file.h.
 *
 * The DACL is checked against a list of accounts that may have access, not
 * against a list of broad groups that may not: a group nobody thought of is
 * then refused, not accepted. Everything that cannot be read or is not
 * understood counts as a refusal.
 */
#ifdef _WIN32

#include <plung/plung_bytes.h>
#include <plung/plung_status.h>

#include "key_file.h"

#include <windows.h>

#include <aclapi.h> /* needs the windows.h types */

#include <stddef.h>
#include <stdint.h>

/* Everything but reading the file, its attributes and its access list. */
#define CHANGE_ACCESS                                                                              \
  (FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES | DELETE |           \
   WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL | MAXIMUM_ALLOWED)
#define ANY_ACCESS 0xFFFFFFFFU

typedef union sid_buf {
  SID sid; /* for alignment */
  BYTE raw[SECURITY_MAX_SID_SIZE];
} sid_buf_t;

typedef union token_user_buf {
  TOKEN_USER user;
  BYTE raw[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
} token_user_buf_t;

/* Accounts that may own the file and have access to it (decisions.md #10). */
typedef struct trusted {
  token_user_buf_t self; /* the account the daemon runs as */
  sid_buf_t system;
  sid_buf_t admins;
  sid_buf_t owner_rights; /* "whoever owns the file"; valid in the DACL only */
  sid_buf_t service;      /* NT SERVICE\plung; valid in the DACL only */
} trusted_t;

/* The account of a service that is called "plung" (sc.exe showsid plung), which
 * only an administrator can create. Administrators run plungctl on the files of
 * that service. Windows derives the numbers from the name. */
static const DWORD service_sid[] = {
    SECURITY_SERVICE_ID_BASE_RID, 4003145614U, 3144128469U, 3096614958U, 3605932240U, 4085213954U};

static int make_service_sid(sid_buf_t *out) {
  static const SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
  const BYTE count = (BYTE)(sizeof(service_sid) / sizeof(service_sid[0]));
  BYTE i;

  if (!InitializeSid(&out->sid, (PSID_IDENTIFIER_AUTHORITY)&nt, count)) {
    return 0;
  }
  for (i = 0U; i < count; i++) {
    *GetSidSubAuthority(&out->sid, i) = service_sid[i];
  }
  return 1;
}

static int well_known(WELL_KNOWN_SID_TYPE type, sid_buf_t *out) {
  DWORD len = (DWORD)sizeof(*out);
  return CreateWellKnownSid(type, NULL, &out->sid, &len) != 0;
}

static int load_trusted(trusted_t *out) {
  HANDLE token = NULL;
  DWORD len = 0U;
  BOOL ok;

  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
    return 0;
  }
  ok = GetTokenInformation(token, TokenUser, &out->self, (DWORD)sizeof(out->self), &len);
  (void)CloseHandle(token);
  return ok && well_known(WinLocalSystemSid, &out->system) &&
         well_known(WinBuiltinAdministratorsSid, &out->admins) &&
         well_known(WinCreatorOwnerRightsSid, &out->owner_rights) &&
         make_service_sid(&out->service);
}

static int may_own(const trusted_t *trusted, PSID sid) {
  return IsValidSid(sid) &&
         (EqualSid(sid, trusted->self.user.User.Sid) || EqualSid(sid, (PSID)&trusted->system.sid) ||
          EqualSid(sid, (PSID)&trusted->admins.sid));
}

static int may_access(const trusted_t *trusted, PSID sid) {
  return may_own(trusted, sid) ||
         (IsValidSid(sid) && (EqualSid(sid, (PSID)&trusted->owner_rights.sid) ||
                              EqualSid(sid, (PSID)&trusted->service.sid)));
}

/* Whether only trusted accounts have any of the rights in `mask`. */
static int dacl_is_private(PACL dacl, const trusted_t *trusted, DWORD mask) {
  ACL_SIZE_INFORMATION info;
  DWORD i;

  if (dacl == NULL || !GetAclInformation(dacl, &info, (DWORD)sizeof(info), AclSizeInformation)) {
    return 0; /* no DACL means full access for everyone */
  }
  for (i = 0U; i < info.AceCount; i++) {
    void *entry = NULL;
    ACE_HEADER *head;

    if (!GetAce(dacl, i, &entry)) {
      return 0;
    }
    head = (ACE_HEADER *)entry;
    if (head->AceType == ACCESS_DENIED_ACE_TYPE) {
      continue; /* can only take access away */
    }
    /* Conditional, object and unknown entries are refused unread. */
    if (head->AceType != ACCESS_ALLOWED_ACE_TYPE ||
        ((((ACCESS_ALLOWED_ACE *)entry)->Mask & mask) != 0U &&
         !may_access(trusted, (PSID) & ((ACCESS_ALLOWED_ACE *)entry)->SidStart))) {
      return 0;
    }
  }
  return 1;
}

static int descriptor_is_private(void *descriptor, DWORD mask) {
  trusted_t trusted;
  PSID owner = NULL;
  PACL dacl = NULL;
  BOOL present = FALSE;
  BOOL defaulted = FALSE;

  return load_trusted(&trusted) && GetSecurityDescriptorOwner(descriptor, &owner, &defaulted) &&
         owner != NULL && may_own(&trusted, owner) &&
         GetSecurityDescriptorDacl(descriptor, &present, &dacl, &defaulted) && present &&
         dacl_is_private(dacl, &trusted, mask);
}

int plung_key_descriptor_is_private(void *descriptor) {
  return descriptor_is_private(descriptor, ANY_ACCESS);
}

static int is_private_file(HANDLE file, DWORD mask) {
  FILE_ATTRIBUTE_TAG_INFO attributes;
  PSECURITY_DESCRIPTOR descriptor = NULL;
  int ok;

  if (GetFileType(file) != FILE_TYPE_DISK ||
      !GetFileInformationByHandleEx(file, FileAttributeTagInfo, &attributes,
                                    (DWORD)sizeof(attributes)) ||
      (attributes.FileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) !=
          0U ||
      GetSecurityInfo(file, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                      NULL, NULL, NULL, NULL, &descriptor) != ERROR_SUCCESS) {
    return 0;
  }
  ok = descriptor_is_private(descriptor, mask);
  (void)LocalFree(descriptor);
  return ok;
}

static int read_all(HANDLE file, plung_buf_t *raw) {
  raw->len = 0U;
  while (raw->len < raw->cap) {
    DWORD got = 0U;

    if (!ReadFile(file, raw->ptr + raw->len, (DWORD)(raw->cap - raw->len), &got, NULL)) {
      return PLUNG_ERR_IO;
    }
    if (got == 0U) {
      return PLUNG_OK;
    }
    raw->len += (size_t)got;
  }
  return PLUNG_ERR_KEY; /* the buffer is full, so the file is too long */
}

static int read_checked(const char *path, DWORD mask, plung_buf_t *raw) {
  /* Opens a link itself instead of its target, and tells the server end that
   * it may not act as us in case the path names a pipe. */
  HANDLE file = CreateFileA(
      path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
      FILE_FLAG_OPEN_REPARSE_POINT | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, NULL);
  int rc;

  if (file == INVALID_HANDLE_VALUE) {
    return PLUNG_ERR_IO;
  }
  rc = is_private_file(file, mask) ? read_all(file, raw) : PLUNG_ERR_PERM;
  (void)CloseHandle(file);
  return rc;
}

int plung_key_file_read(const char *path, plung_buf_t *raw) {
  return read_checked(path, ANY_ACCESS, raw);
}

int plung_key_public_file_read(const char *path, plung_buf_t *raw) {
  return read_checked(path, CHANGE_ACCESS, raw);
}

int plung_key_memory_lock(uint8_t *mem, size_t len) { return VirtualLock(mem, len) != 0; }

void plung_key_memory_unlock(uint8_t *mem, size_t len) { (void)VirtualUnlock(mem, len); }

#endif /* _WIN32 */
