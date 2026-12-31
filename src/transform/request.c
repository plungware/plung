/* Contents of PREPARE frames, see include/plung/plung_statement.h. */
#include <plung/plung_bytes.h>
#include <plung/plung_serialize.h>
#include <plung/plung_statement.h>
#include <plung/plung_status.h>
#include <plung/plung_utf8.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>

static uint32_t read_u32(const uint8_t *p) {
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

/* Returns the length of the first entry, or 0. */
static size_t read_entry(plung_bytes_t map, plung_bytes_t *name) {
  plung_value_t value;
  size_t used = 0U;

  *name = plung_bytes(NULL, 0U);
  if (map.len == 0U || plung_deserialize_value(map, &value, &used) != PLUNG_OK) {
    return 0U;
  }
  if (value.tag == PLUNG_TAG_STRING) {
    *name = plung_bytes(value.as.blob.ptr, value.as.blob.len);
  }
  return used;
}

int plung_request_next(plung_bytes_t *map, plung_bytes_t *name) {
  size_t used = read_entry(*map, name);

  if (used == 0U) {
    return 0;
  }
  map->ptr += used;
  map->len -= used;
  return 1;
}

static int check_map(plung_bytes_t map, uint16_t count) {
  uint16_t i;

  for (i = 0U; i < count; i++) {
    plung_bytes_t name;
    int is_string = map.len > 0U && map.ptr[0] == PLUNG_TAG_STRING;
    int is_null = map.len > 0U && map.ptr[0] == PLUNG_TAG_NULL;

    if ((!is_string && !is_null) || !plung_request_next(&map, &name) ||
        (is_string && name.len == 0U)) {
      return PLUNG_ERR_FORMAT;
    }
  }
  return (map.len == 0U) ? PLUNG_OK : PLUNG_ERR_FORMAT;
}

int plung_request_parse(plung_bytes_t payload, plung_request_t *out) {
  uint32_t sql_len;
  const uint8_t *behind;

  memset(out, 0, sizeof(*out));
  if (payload.len < 6U) {
    return PLUNG_ERR_FORMAT;
  }
  sql_len = read_u32(payload.ptr);
  if (sql_len > payload.len - 6U || !plung_utf8_valid(payload.ptr + 4U, sql_len)) {
    return PLUNG_ERR_FORMAT;
  }
  behind = payload.ptr + 4U + sql_len;
  out->sql = plung_bytes(payload.ptr + 4U, sql_len);
  out->map_count = (uint16_t)(((uint32_t)behind[0] << 8) | (uint32_t)behind[1]);
  out->map = plung_bytes(behind + 2U, payload.len - 6U - sql_len);
  return check_map(out->map, out->map_count);
}
