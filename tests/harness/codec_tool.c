/*
 * Runs bytes through the daemon's codec, so that the vectors in
 * tests/conformance can be compared with it. Reads one request per line, a
 * command and the bytes in lowercase hex, and answers each with one line:
 *
 *   value HEX      TAG HEX      the value encoded again, or "refused"
 *   frames HEX     TYPE:LEN...  all frames, or "refused"; "+" if more is needed
 *   error HEX      HEX          the payload of ERR encoded again, or "refused"
 *   versions HEX   HEX          four uint16, the client's range and the daemon's:
 *                               the version they agree on, or "refused"
 */
#include <plung/plung_bytes.h>
#include <plung/plung_serialize.h>
#include <plung/plung_status.h>
#include <plung/plung_wire.h>

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* One frame of the largest size, and some more. */
#define INPUT_MAX (2U * 1024U * 1024U)

static uint8_t input[INPUT_MAX];
static uint8_t output[INPUT_MAX];

static void print_hex(const uint8_t *data, size_t len) {
  size_t i;
  for (i = 0U; i < len; i++) {
    (void)printf("%02x", (unsigned int)data[i]);
  }
}

static void refused(void) { (void)fputs("refused", stdout); }

static void do_value(size_t len) {
  plung_value_t value;
  plung_buf_t again;
  size_t used = 0U;

  again.ptr = output;
  again.cap = sizeof(output);
  again.len = 0U;
  if (plung_deserialize_value(plung_bytes(input, len), &value, &used) != PLUNG_OK || used != len ||
      plung_serialize_value(&value, &again) != PLUNG_OK) {
    refused();
    return;
  }
  (void)printf("%u ", (unsigned int)value.tag);
  print_hex(again.ptr, again.len);
}

static void do_frames(size_t len) {
  plung_frame_reader_t reader;
  plung_frame_view_t view;
  plung_frame_err_t err = PLUNG_FRAME_ERR_NONE;
  const char *space = "";
  size_t at = 0U;
  size_t left = 0U;
  int rc = 0;

  plung_frame_reader_init(&reader);
  while (rc == 0 && at < len) {
    const size_t most = (size_t)PLUNG_READER_CHUNK;
    size_t piece = (len - at < most) ? len - at : most;
    if (plung_frame_reader_feed(&reader, input + at, piece) != 0) {
      rc = -1;
      break;
    }
    at += piece;
    left += piece;
    while ((rc = plung_frame_reader_next(&reader, &view, &err)) == 1) {
      (void)printf("%s%u:%zu", space, (unsigned int)view.type, view.payload_len);
      space = " ";
      left -= view.payload_len + PLUNG_FRAME_OVERHEAD;
    }
    plung_frame_reader_trim(&reader);
  }
  plung_frame_reader_free(&reader);
  if (rc != 0) {
    (void)fputs(space, stdout);
    refused();
  } else if (left != 0U) {
    (void)printf("%s+", space);
  }
}

static void do_error(size_t len) {
  plung_error_frame_t frame;
  size_t written = 0U;

  if (plung_error_frame_decode(input, len, &frame) != 0 ||
      plung_error_frame_encode(&frame, output, sizeof(output), &written) != 0) {
    refused();
    return;
  }
  print_hex(output, written);
}

static void do_versions(size_t len) {
  uint16_t chosen = 0U;

  if (len != 8U || plung_version_negotiate(plung_wire_get_u16(input), plung_wire_get_u16(input + 2),
                                           plung_wire_get_u16(input + 4),
                                           plung_wire_get_u16(input + 6), &chosen) != 0) {
    refused();
    return;
  }
  (void)printf("%04x", (unsigned int)chosen);
}

/* Reads hex up to the end of the line. Returns 0, or -1 if it is malformed. */
static int read_hex(size_t *len) {
  static const char digits[] = "0123456789abcdef";
  size_t count = 0U; /* digits read */
  int c;

  while ((c = getchar()) != EOF && c != '\n') {
    const char *found = (c != 0 && c != '\r') ? strchr(digits, c) : NULL;
    if (c == '\r') {
      continue;
    }
    if (found == NULL || count / 2U >= sizeof(input)) {
      return -1;
    }
    if (count % 2U == 0U) {
      input[count / 2U] = (uint8_t)((unsigned int)(found - digits) << 4U);
    } else {
      input[count / 2U] |= (uint8_t)(found - digits);
    }
    count++;
  }
  *len = count / 2U;
  return (count % 2U == 0U) ? 0 : -1;
}

/* Reads a command and the space behind it. Returns 1, 0 at the end of the
 * input, or -1 if it is malformed. */
static int read_command(char *command, size_t cap) {
  size_t len = 0U;
  int c = getchar();

  if (c == EOF) {
    return 0;
  }
  while (c != ' ') {
    if (c == EOF || c == '\n' || len + 1U >= cap) {
      return -1;
    }
    command[len++] = (char)c;
    c = getchar();
  }
  command[len] = '\0';
  return 1;
}

int main(void) {
  char command[16];
  size_t len = 0U;
  int rc;

  while ((rc = read_command(command, sizeof(command))) != 0) {
    if (rc < 0 || read_hex(&len) != 0) {
      (void)fputs("plung_test_codec: malformed request\n", stderr);
      return 2;
    }
    if (strcmp(command, "value") == 0) {
      do_value(len);
    } else if (strcmp(command, "frames") == 0) {
      do_frames(len);
    } else if (strcmp(command, "error") == 0) {
      do_error(len);
    } else if (strcmp(command, "versions") == 0) {
      do_versions(len);
    } else {
      (void)fputs("plung_test_codec: unknown command\n", stderr);
      return 2;
    }
    (void)putchar('\n');
  }
  return 0;
}
