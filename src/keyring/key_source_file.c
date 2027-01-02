/*
 * File key source (include/plung/plung_key_source.h): strict base64 decoding
 * and the source vtable. Opening the file is in key_file_posix.c and
 * key_file_win.c.
 */
#include <plung/plung_alloc.h>
#include <plung/plung_bytes.h>
#include <plung/plung_crypto.h>
#include <plung/plung_key_source.h>
#include <plung/plung_mem.h>
#include <plung/plung_status.h>

#include "key_file.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* 32 bytes in base64: ten groups of four characters, then "xyz=". */
#define KEY_TEXT_LEN 44U

typedef struct key_file_ctx {
  char *path; /* owned, NUL-terminated */
  plung_key_lock_t lock;
} key_file_ctx_t;

/* 1 if low <= c <= high, else 0. */
static int in_range(int c, char low, char high) {
  unsigned int outside = (unsigned int)(c - (int)low) | (unsigned int)((int)high - c);
  return (int)(1U ^ (outside >> 31));
}

/* Value of a base64 character, or -1. There is no branch or table lookup, so
 * timing does not depend on the secret. */
static int base64_value(uint8_t byte) {
  int c = (int)byte;
  int value = -1;

  value += in_range(c, 'A', 'Z') * (c - 'A' + 1);
  value += in_range(c, 'a', 'z') * (c - 'a' + 27);
  value += in_range(c, '0', '9') * (c - '0' + 53);
  value += in_range(c, '+', '+') * 63;
  value += in_range(c, '/', '/') * 64;
  return value;
}

/* Returns 0, or -1 if text is not the canonical encoding of 32 bytes. */
static int decode_key(plung_bytes_t text, uint8_t out[PLUNG_KEY_LEN]) {
  int bad = 0; /* negative once anything was wrong */
  size_t written = 0U;
  size_t i;

  if (text.len != KEY_TEXT_LEN || text.ptr[KEY_TEXT_LEN - 1U] != (uint8_t)'=') {
    return -1;
  }
  for (i = 0U; i < KEY_TEXT_LEN; i += 4U) {
    int last = (i == KEY_TEXT_LEN - 4U);
    int a = base64_value(text.ptr[i]);
    int b = base64_value(text.ptr[i + 1U]);
    int c = base64_value(text.ptr[i + 2U]);
    int d = last ? 0 : base64_value(text.ptr[i + 3U]);
    uint32_t group;

    bad |= a | b | c | d;
    group = ((uint32_t)(a & 63) << 18) | ((uint32_t)(b & 63) << 12) | ((uint32_t)(c & 63) << 6) |
            (uint32_t)(d & 63);
    out[written++] = (uint8_t)(group >> 16);
    out[written++] = (uint8_t)(group >> 8);
    if (!last) {
      out[written++] = (uint8_t)group;
    } else if ((group & 0xFFU) != 0U) {
      bad = -1; /* unused bits: two texts would mean the same key */
    }
  }
  return (bad < 0) ? -1 : 0;
}

static int file_load(plung_key_source_t *source, uint8_t out[PLUNG_KEY_LEN]) {
  key_file_ctx_t *ctx;
  uint8_t text[KEY_TEXT_LEN + 1U]; /* one more, to notice a longer file */
  plung_buf_t raw = plung_buf(text, sizeof(text));
  int rc;

  if (out == NULL) {
    return PLUNG_ERR_ARG;
  }
  plung_memzero(out, PLUNG_KEY_LEN);
  if (source == NULL || source->ctx == NULL) {
    return PLUNG_ERR_ARG;
  }
  ctx = (key_file_ctx_t *)source->ctx;
  ctx->lock = PLUNG_KEY_LOCK_NONE;
  rc = plung_key_file_read(ctx->path, &raw);
  if (rc == PLUNG_OK) {
    /* Locked before the key is in it. */
    ctx->lock =
        plung_key_memory_lock(out, PLUNG_KEY_LEN) ? PLUNG_KEY_LOCK_OK : PLUNG_KEY_LOCK_FAILED;
    if (decode_key(plung_bytes(text, raw.len), out) != 0) {
      rc = PLUNG_ERR_KEY;
      source->unload(source, out);
    }
  }
  plung_memzero(text, sizeof(text));
  return rc;
}

static plung_key_lock_t file_lock_status(const plung_key_source_t *source) {
  const key_file_ctx_t *ctx =
      (source != NULL) ? (const key_file_ctx_t *)source->ctx : (const key_file_ctx_t *)NULL;
  return (ctx != NULL) ? ctx->lock : PLUNG_KEY_LOCK_NONE;
}

static void file_unload(plung_key_source_t *source, uint8_t key[PLUNG_KEY_LEN]) {
  key_file_ctx_t *ctx;

  if (key == NULL) {
    return;
  }
  plung_memzero(key, PLUNG_KEY_LEN); /* while it is still locked */
  if (source == NULL || source->ctx == NULL) {
    return;
  }
  ctx = (key_file_ctx_t *)source->ctx;
  if (ctx->lock == PLUNG_KEY_LOCK_OK) {
    plung_key_memory_unlock(key, PLUNG_KEY_LEN);
  }
  ctx->lock = PLUNG_KEY_LOCK_NONE;
}

static void file_destroy(plung_key_source_t *source) {
  key_file_ctx_t *ctx;

  if (source == NULL) {
    return;
  }
  ctx = (key_file_ctx_t *)source->ctx;
  if (ctx != NULL) {
    plung_free(ctx->path);
    plung_free(ctx);
  }
  plung_free(source);
}

plung_key_source_t *plung_key_source_file_create(const char *path) {
  plung_key_source_t *source;
  key_file_ctx_t *ctx;
  size_t size;

  if (path == NULL || path[0] == '\0') {
    return NULL;
  }
  source = (plung_key_source_t *)plung_calloc(1U, sizeof(*source));
  ctx = (key_file_ctx_t *)plung_calloc(1U, sizeof(*ctx));
  size = strlen(path) + 1U;
  if (ctx != NULL) {
    ctx->path = (char *)plung_malloc(size);
  }
  if (source == NULL || ctx == NULL || ctx->path == NULL) {
    if (ctx != NULL) {
      plung_free(ctx->path);
    }
    plung_free(ctx);
    plung_free(source);
    return NULL;
  }
  memcpy(ctx->path, path, size);
  ctx->lock = PLUNG_KEY_LOCK_NONE;
  source->name = "file";
  source->caps = PLUNG_KEYCAP_FILE;
  source->load = file_load;
  source->lock_status = file_lock_status;
  source->unload = file_unload;
  source->destroy = file_destroy;
  source->ctx = ctx;
  return source;
}

void plung_key_source_file_destroy(plung_key_source_t *source) {
  if (source != NULL) {
    source->destroy(source);
  }
}

static int read_or_wipe(int rc, plung_buf_t *out) {
  if (rc != PLUNG_OK) {
    plung_memzero(out->ptr, out->cap);
    out->len = 0U;
  }
  return rc;
}

int plung_secret_file_read(const char *path, plung_buf_t *out) {
  return read_or_wipe(plung_key_file_read(path, out), out);
}

int plung_trusted_file_read(const char *path, plung_buf_t *out) {
  return read_or_wipe(plung_key_public_file_read(path, out), out);
}
