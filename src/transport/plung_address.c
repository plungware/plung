/* Addresses of a daemon, see include/plung/plung_address.h. */
#include <plung/plung_address.h>
#include <plung/plung_io.h>

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

int plung_port_parse(const char *text, uint16_t *port) {
  uint32_t value = 0U;
  size_t i;

  if (text[0] == '\0') {
    return -1;
  }
  for (i = 0U; text[i] != '\0'; i++) {
    if (text[i] < '0' || text[i] > '9') {
      return -1;
    }
    value = value * 10U + (uint32_t)(text[i] - '0');
    if (value > UINT16_MAX) {
      return -1;
    }
  }
  *port = (uint16_t)value;
  return 0;
}

/* The rest of `text` behind `prefix`, or NULL if it starts differently. */
static const char *behind(const char *text, const char *prefix) {
  const size_t len = strlen(prefix);
  return (strncmp(text, prefix, len) == 0) ? text + len : NULL;
}

static int parse_loopback(const char *text, plung_address_t *out) {
  const char *port = behind(text, "127.0.0.1:");

  out->family = PLUNG_LOOPBACK_V4;
  if (port == NULL) {
    port = behind(text, "[::1]:");
    out->family = PLUNG_LOOPBACK_V6;
  }
  return (port != NULL) ? plung_port_parse(port, &out->port) : -1;
}

static int is_pipe_character(char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' ||
         c == '_' || c == '.';
}

static int parse_name(const char *text, plung_address_t *out) {
  const size_t len = strlen(text);
  size_t i;

  if (len == 0U || len > PLUNG_ADDRESS_NAME_MAX) {
    return -1;
  }
  for (i = 0U; i < len; i++) {
    /* A control character in a path could only hide something from a reader. */
    const int fits = (out->transport == PLUNG_TRANSPORT_PIPE)
                         ? is_pipe_character(text[i])
                         : (unsigned char)text[i] >= 0x20U && text[i] != 0x7F;
    if (!fits) {
      return -1;
    }
  }
  if (out->transport == PLUNG_TRANSPORT_UNIX && (text[0] != '/' || text[len - 1U] == '/')) {
    return -1;
  }
  memcpy(out->name, text, len + 1U);
  return 0;
}

static const char *const schemes[] = {
    [PLUNG_TRANSPORT_TCP] = "tcp:",
    [PLUNG_TRANSPORT_TLS] = "tls:",
    [PLUNG_TRANSPORT_UNIX] = "unix:",
    [PLUNG_TRANSPORT_PIPE] = "pipe:",
};

int plung_address_parse(const char *text, plung_address_t *out) {
  const char *rest = NULL;
  const char *after_slashes;
  int kind = 0;
  int rc;

  memset(out, 0, sizeof(*out));
  while (rest == NULL && kind < (int)PLUNG_TRANSPORT_PIPE) {
    kind++;
    rest = behind(text, schemes[kind]);
  }
  if (rest == NULL) {
    return -1;
  }
  after_slashes = behind(rest, "//");
  if (after_slashes != NULL) {
    rest = after_slashes;
  }
  out->transport = (plung_transport_t)kind;
  rc = (out->transport == PLUNG_TRANSPORT_TCP || out->transport == PLUNG_TRANSPORT_TLS)
           ? parse_loopback(rest, out)
           : parse_name(rest, out);
  if (rc != 0) {
    memset(out, 0, sizeof(*out));
  }
  return rc;
}

void plung_address_format(const plung_address_t *address, char out[PLUNG_ADDRESS_TEXT_MAX]) {
  const char *scheme = schemes[address->transport];

  if (address->transport == PLUNG_TRANSPORT_UNIX || address->transport == PLUNG_TRANSPORT_PIPE) {
    (void)snprintf(out, PLUNG_ADDRESS_TEXT_MAX, "%s%s", scheme, address->name);
  } else {
    (void)snprintf(out, PLUNG_ADDRESS_TEXT_MAX, "%s%s:%u", scheme,
                   (address->family == PLUNG_LOOPBACK_V6) ? "[::1]" : "127.0.0.1",
                   (unsigned int)address->port);
  }
}
