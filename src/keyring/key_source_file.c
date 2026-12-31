/*
 * Hardened file-backed master-key source (security.md §5.1, decision #10).
 *
 * Strict contract:
 *   - exactly 44 RFC 4648 base64 chars decoding to exactly 32 bytes;
 *     NO whitespace (a trailing newline is a violation, not a convenience),
 *     no non-alphabet bytes, canonical trailing bits ("XYZ=" only).
 *   - POSIX: open(O_RDONLY|O_NOFOLLOW|O_CLOEXEC) — a symlink is refused by
 *     the kernel (ELOOP), then fstat: regular file with mode EXACTLY 0600.
 *   - Windows: open with FILE_FLAG_OPEN_REPARSE_POINT (never follows a
 *     reparse point), reject reparse points/directories from the handle's
 *     own attributes, then a BEST-EFFORT DACL scan that rejects
 *     broad-access ACEs (Everyone/Users/AuthenticatedUsers). The scan is
 *     honest about its limits: it does not model inheritance, canonical
 *     ACE order, or object ACEs — reported as PLUNG_PERM_BEST_EFFORT, and
 *     a DACL that cannot be read at all fails closed.
 *   - best-effort mlock() of the decoded key; the result is REPORTED
 *     through mlock_status()/caps, never assumed.
 *   - unload() explicitly zeroes the caller's buffer; the internal read
 *     buffer is zeroed before load() returns.
 */
#include <plung/plung_alloc.h>
#include <plung/plung_crypto.h>
#include <plung/plung_key_source.h>
#include <plung/plung_mem.h>
#include <plung/plung_status.h>

#include <stdint.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>

#include <aclapi.h> /* needs the windows.h types */
#else
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

/* 32 bytes -> ceil(32/3)*4 = 44 chars; anything else is rejected. */
#define PLUNG_KEY_B64_LEN 44u
#define PLUNG_KEY_FILE_BUF 64u /* read cap: bigger files can never match */

typedef struct key_file_ctx {
  char *path; /* owned, NUL-terminated */
  int mlock_status;
  plung_perm_check_t perm;
} key_file_ctx_t;

static int b64_value(uint8_t c) {
  if (c >= (uint8_t)'A' && c <= (uint8_t)'Z') {
    return (int)c - (int)'A';
  }
  if (c >= (uint8_t)'a' && c <= (uint8_t)'z') {
    return (int)c - (int)'a' + 26;
  }
  if (c >= (uint8_t)'0' && c <= (uint8_t)'9') {
    return (int)c - (int)'0' + 52;
  }
  if (c == (uint8_t)'+') {
    return 62;
  }
  if (c == (uint8_t)'/') {
    return 63;
  }
  return -1; /* rejects whitespace, '=', and every stray byte */
}

/*
 * Strict decode of exactly 44 chars -> 32 bytes.
 * Returns 0 on success, -1 on ANY deviation (length, alphabet, padding,
 * non-canonical trailing bits).
 */
static int strict_b64_32(const uint8_t *in, size_t len, uint8_t out[PLUNG_KEY_LEN]) {
  size_t i;
  size_t o = 0U;
  int a;
  int b;
  int c;
  int d;

  if (len != PLUNG_KEY_B64_LEN) {
    return -1;
  }
  /* Ten full groups: no padding may appear here. */
  for (i = 0U; i < 40U; i += 4U) {
    a = b64_value(in[i]);
    b = b64_value(in[i + 1U]);
    c = b64_value(in[i + 2U]);
    d = b64_value(in[i + 3U]);
    if (a < 0 || b < 0 || c < 0 || d < 0) {
      return -1;
    }
    out[o++] = (uint8_t)((a << 2) | (b >> 4));
    out[o++] = (uint8_t)((b << 4) | (c >> 2));
    out[o++] = (uint8_t)((c << 6) | d);
  }
  /* Final quantum: 32 = 10 * 3 + 2 bytes, so three chars + "=" and canonical
   * zero trailing bits — a non-canonical encoding (set low bits) is rejected
   * so each key has exactly one legal textual form. */
  a = b64_value(in[40]);
  b = b64_value(in[41]);
  c = b64_value(in[42]);
  if (a < 0 || b < 0 || c < 0 || in[43] != (uint8_t)'=') {
    return -1;
  }
  if ((c & 0x03) != 0) {
    return -1;
  }
  out[o++] = (uint8_t)((a << 2) | (b >> 4));
  out[o++] = (uint8_t)((b << 4) | (c >> 2));
  return (o == PLUNG_KEY_LEN) ? 0 : -1;
}

#ifdef _WIN32

/* Best-effort DACL scan: 1 = allowed, 0 = broad access found, -1 = the
 * DACL could not be read (both non-1 outcomes fail closed, but at
 * different reported depths). */
static int win_dacl_check(const char *path, plung_perm_check_t *depth) {
  PACL dacl = NULL;
  PSECURITY_DESCRIPTOR sd = NULL;
  DWORD err;
  ACL_SIZE_INFORMATION info;
  DWORD i;
  int result = 1;
  uint8_t world_buf[SECURITY_MAX_SID_SIZE];
  uint8_t users_buf[SECURITY_MAX_SID_SIZE];
  uint8_t auth_buf[SECURITY_MAX_SID_SIZE];
  SID *world = (SID *)world_buf;
  SID *users = (SID *)users_buf;
  SID *auth = (SID *)auth_buf;
  DWORD sid_len;

  *depth = PLUNG_PERM_UNAVAILABLE;
  err = GetNamedSecurityInfoA(path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, &dacl,
                              NULL, &sd);
  if (err != ERROR_SUCCESS) {
    if (sd != NULL) {
      LocalFree(sd);
    }
    return -1;
  }
  *depth = PLUNG_PERM_BEST_EFFORT;
  if (dacl == NULL) {
    result = 0; /* NULL DACL: everyone full control */
    if (sd != NULL) {
      LocalFree(sd);
    }
    return result;
  }
  sid_len = sizeof(world_buf);
  if (!CreateWellKnownSid(WinWorldSid, NULL, world, &sid_len)) {
    if (sd != NULL) {
      LocalFree(sd);
    }
    return -1;
  }
  sid_len = sizeof(users_buf);
  (void)CreateWellKnownSid(WinBuiltinUsersSid, NULL, users, &sid_len);
  sid_len = sizeof(auth_buf);
  (void)CreateWellKnownSid(WinAuthenticatedUserSid, NULL, auth, &sid_len);
  if (GetAclInformation(dacl, &info, sizeof(info), AclSizeInformation)) {
    for (i = 0U; i < info.AceCount; i++) {
      ACE_HEADER *ace = NULL;
      if (!GetAce(dacl, i, (void **)&ace) || ace == NULL) {
        continue;
      }
      if (ace->AceType == ACCESS_ALLOWED_ACE_TYPE) {
        ACCESS_ALLOWED_ACE *allow = (ACCESS_ALLOWED_ACE *)ace;
        SID *sid = (SID *)&allow->SidStart;
        if (EqualSid(sid, world) || EqualSid(sid, users) || EqualSid(sid, auth)) {
          result = 0; /* any allow-ACE for a broad SID = too loose */
          break;
        }
      }
    }
  } else {
    result = -1;
  }
  if (sd != NULL) {
    LocalFree(sd);
  }
  return result;
}

/* 0 = ok, -1 = wrong length/format, -2 = read failure. */
static int key_file_read(HANDLE h, uint8_t *buf, size_t cap, size_t *total) {
  uint8_t raw[PLUNG_KEY_FILE_BUF];
  DWORD size_hi = 0U;
  DWORD size_lo;
  DWORD got = 0U;

  *total = 0U;
  size_lo = GetFileSize(h, &size_hi);
  if (size_lo == INVALID_FILE_SIZE && GetLastError() != NO_ERROR) {
    return -2;
  }
  if (size_hi != 0U || size_lo != PLUNG_KEY_B64_LEN) {
    return -1; /* 31/33 bytes, newline, truncated or oversized file */
  }
  if (!ReadFile(h, raw, (DWORD)sizeof(raw), &got, NULL)) {
    memset(raw, 0, sizeof(raw));
    return -2;
  }
  if ((size_t)got != PLUNG_KEY_B64_LEN || (size_t)got > cap) {
    memset(raw, 0, sizeof(raw));
    return -1;
  }
  memcpy(buf, raw, got);
  *total = (size_t)got;
  memset(raw, 0, sizeof(raw));
  return 0;
}

static int file_load(struct plung_key_source *source, uint8_t out[PLUNG_KEY_LEN]) {
  key_file_ctx_t *ctx = (key_file_ctx_t *)source->ctx;
  uint8_t raw[PLUNG_KEY_FILE_BUF];
  size_t total = 0U;
  HANDLE h;
  plung_perm_check_t depth = PLUNG_PERM_UNAVAILABLE;
  int rd;
  int rc = PLUNG_ERR_IO;

  if (ctx == NULL || out == NULL) {
    return PLUNG_ERR_ARG;
  }
  source->caps &= ~PLUNG_KEYCAP_MLOCK;
  ctx->mlock_status = -1;
  ctx->perm = PLUNG_PERM_UNAVAILABLE;

  /* FILE_FLAG_OPEN_REPARSE_POINT: never follow a symlink/junction. */
  h = CreateFileA(ctx->path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                  FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
  if (h == INVALID_HANDLE_VALUE) {
    return PLUNG_ERR_IO; /* missing/unreadable -> fail closed */
  }
  do {
    FILE_BASIC_INFO basic;
    if (!GetFileInformationByHandleEx(h, FileBasicInfo, &basic, sizeof(basic))) {
      rc = PLUNG_ERR_IO;
      break;
    }
    if ((basic.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0U ||
        (basic.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0U) {
      rc = PLUNG_ERR_PERM; /* we opened the link itself, not a key file */
      break;
    }
    if (win_dacl_check(ctx->path, &depth) != 1) {
      ctx->perm = depth;
      rc = PLUNG_ERR_PERM; /* loose or unverifiable DACL -> fail closed */
      break;
    }
    ctx->perm = depth;
    rd = key_file_read(h, raw, sizeof(raw), &total);
    if (rd == -2) {
      rc = PLUNG_ERR_IO;
      break;
    }
    if (rd != 0 || strict_b64_32(raw, total, out) != 0) {
      rc = PLUNG_ERR_KEY;
      break;
    }
    rc = PLUNG_OK;
  } while (0);
  CloseHandle(h);
  plung_memzero(raw, sizeof(raw));
  if (rc != PLUNG_OK) {
    return rc;
  }
  ctx->mlock_status = VirtualLock(out, PLUNG_KEY_LEN) ? 1 : 0;
  if (ctx->mlock_status == 1) {
    source->caps |= PLUNG_KEYCAP_MLOCK;
  }
  return PLUNG_OK;
}

#else /* POSIX */

/* 0 = ok, -1 = wrong length/format (also read failure — POSIX reads of a
 * regular file this small are all-or-nothing). */
static int key_file_read(int fd, uint8_t *buf, size_t cap, size_t *total) {
  uint8_t raw[PLUNG_KEY_FILE_BUF];
  size_t got = 0U;

  *total = 0U;
  while (got < sizeof(raw)) {
    ssize_t n = read(fd, raw + got, sizeof(raw) - got);
    if (n < 0) {
      memset(raw, 0, sizeof(raw));
      return -1;
    }
    if (n == 0) {
      break;
    }
    got += (size_t)n;
  }
  if (got != PLUNG_KEY_B64_LEN || got > cap) {
    memset(raw, 0, sizeof(raw));
    return -1; /* 31/33 bytes, newline, truncated or oversized file */
  }
  memcpy(buf, raw, got);
  *total = got;
  memset(raw, 0, sizeof(raw));
  return 0;
}

static int file_load(struct plung_key_source *source, uint8_t out[PLUNG_KEY_LEN]) {
  key_file_ctx_t *ctx = (key_file_ctx_t *)source->ctx;
  uint8_t raw[PLUNG_KEY_FILE_BUF];
  size_t total = 0U;
  struct stat st;
  int fd;
  int rc = PLUNG_ERR_IO;

  if (ctx == NULL || out == NULL) {
    return PLUNG_ERR_ARG;
  }
  source->caps &= ~PLUNG_KEYCAP_MLOCK;
  ctx->mlock_status = -1;
  ctx->perm = PLUNG_PERM_UNAVAILABLE;

  /* O_NOFOLLOW: a symlinked key file is refused by the kernel (ELOOP). */
  fd = open(ctx->path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0) {
    return PLUNG_ERR_IO; /* ENOENT (missing) and ELOOP (symlink) both fail */
  }
  do {
    if (fstat(fd, &st) != 0) {
      break; /* rc stays PLUNG_ERR_IO */
    }
    if (!S_ISREG(st.st_mode) || (st.st_mode & 0777) != 0600) {
      rc = PLUNG_ERR_PERM; /* fifo/device/world-readable/mode drift */
      break;
    }
    ctx->perm = PLUNG_PERM_EXACT;
    if (key_file_read(fd, raw, sizeof(raw), &total) != 0 || strict_b64_32(raw, total, out) != 0) {
      rc = PLUNG_ERR_KEY;
      break;
    }
    rc = PLUNG_OK;
  } while (0);
  close(fd);
  plung_memzero(raw, sizeof(raw));
  if (rc != PLUNG_OK) {
    return rc;
  }
  ctx->mlock_status = (mlock(out, PLUNG_KEY_LEN) == 0) ? 1 : 0;
  if (ctx->mlock_status == 1) {
    source->caps |= PLUNG_KEYCAP_MLOCK;
  }
  return PLUNG_OK;
}

#endif /* _WIN32 */

static int file_mlock_status(const struct plung_key_source *source) {
  const key_file_ctx_t *ctx = (const key_file_ctx_t *)source->ctx;
  return (ctx != NULL) ? ctx->mlock_status : -1;
}

static plung_perm_check_t file_perm_check(const struct plung_key_source *source) {
  const key_file_ctx_t *ctx = (const key_file_ctx_t *)source->ctx;
  return (ctx != NULL) ? ctx->perm : PLUNG_PERM_UNAVAILABLE;
}

static void file_unload(struct plung_key_source *source, uint8_t key[PLUNG_KEY_LEN]) {
  key_file_ctx_t *ctx;

  if (source == NULL || key == NULL) {
    return;
  }
  ctx = (key_file_ctx_t *)source->ctx;
  if (ctx != NULL && ctx->mlock_status == 1) {
#ifdef _WIN32
    (void)VirtualUnlock(key, PLUNG_KEY_LEN);
#else
    (void)munlock(key, PLUNG_KEY_LEN);
#endif
    ctx->mlock_status = -1;
  }
  plung_memzero(key, PLUNG_KEY_LEN); /* explicit zero, optimizer-proof */
}

static void file_destroy(struct plung_key_source *source) {
  key_file_ctx_t *ctx;

  if (source == NULL) {
    return;
  }
  ctx = (key_file_ctx_t *)source->ctx;
  if (ctx != NULL) {
    if (ctx->path != NULL) {
      plung_memzero(ctx->path, strlen(ctx->path));
      plung_free(ctx->path);
    }
    plung_free(ctx);
    source->ctx = NULL;
  }
  plung_free(source);
}

plung_key_source_t *plung_key_source_file_create(const char *path) {
  plung_key_source_t *src;
  key_file_ctx_t *ctx;
  size_t len;

  if (path == NULL || path[0] == '\0') {
    return NULL; /* missing/unset path -> caller fails closed */
  }
  len = strlen(path);
  src = (plung_key_source_t *)plung_calloc(1U, sizeof(*src));
  ctx = (key_file_ctx_t *)plung_calloc(1U, sizeof(*ctx));
  if (src == NULL || ctx == NULL) {
    plung_free(src);
    plung_free(ctx);
    return NULL;
  }
  ctx->path = (char *)plung_malloc(len + 1U);
  if (ctx->path == NULL) {
    plung_free(src);
    plung_free(ctx);
    return NULL;
  }
  memcpy(ctx->path, path, len + 1U);
  ctx->mlock_status = -1;
  ctx->perm = PLUNG_PERM_UNAVAILABLE;

  src->name = "file";
  src->caps = PLUNG_KEYCAP_FILE;
  src->load = file_load;
  src->mlock_status = file_mlock_status;
  src->perm_check = file_perm_check;
  src->unload = file_unload;
  src->destroy = file_destroy;
  src->ctx = ctx;
  return src;
}

void plung_key_source_file_destroy(plung_key_source_t *source) {
  if (source == NULL) {
    return;
  }
  if (source->destroy != NULL) {
    source->destroy(source); /* frees the struct itself */
  }
}
