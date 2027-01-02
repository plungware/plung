/* Addresses of a daemon (docs/v1.2.0/transport.md §2). */
#include <plung/plung_address.h>
#include <plung/plung_io.h>

#include "plung_test.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

static plung_address_t parse(const char *text) {
  plung_address_t address;

  PT_CHECK_EQ_INT(0, plung_address_parse(text, &address));
  return address;
}

static void check_text(const plung_address_t *address, const char *expected) {
  char out[PLUNG_ADDRESS_TEXT_MAX];

  plung_address_format(address, out);
  PT_CHECK_STR_EQ(expected, out);
}

static void test_good_addresses(void) {
  plung_address_t address = parse("tcp:127.0.0.1:7000");

  check_text(&address, "tcp:127.0.0.1:7000");
  PT_CHECK_EQ_INT(PLUNG_TRANSPORT_TCP, address.transport);
  PT_CHECK_EQ_INT(PLUNG_LOOPBACK_V4, address.family);
  PT_CHECK_EQ_INT(7000, address.port);
  address = parse("tls://[::1]:65535");
  check_text(&address, "tls:[::1]:65535");
  PT_CHECK_EQ_INT(PLUNG_TRANSPORT_TLS, address.transport);
  PT_CHECK_EQ_INT(PLUNG_LOOPBACK_V6, address.family);
  PT_CHECK_EQ_INT(65535, address.port);
  address = parse("tcp:[::1]:0");
  check_text(&address, "tcp:[::1]:0");
  address = parse("unix:/run/plung/plung.sock");
  check_text(&address, "unix:/run/plung/plung.sock");
  PT_CHECK_EQ_INT(PLUNG_TRANSPORT_UNIX, address.transport);
  PT_CHECK_STR_EQ("/run/plung/plung.sock", address.name);
  address = parse("unix:///run/with space");
  check_text(&address, "unix:/run/with space");
  address = parse("pipe://plung");
  check_text(&address, "pipe:plung");
  PT_CHECK_EQ_INT(PLUNG_TRANSPORT_PIPE, address.transport);
  PT_CHECK_STR_EQ("plung", address.name);
  address = parse("pipe:My-App_2.test");
  check_text(&address, "pipe:My-App_2.test");
}

static void test_bad_addresses(void) {
  static const char *const bad[] = {
      "",
      "tcp",
      "tcp:",
      "TCP:127.0.0.1:1",
      " tcp:127.0.0.1:1",
      "127.0.0.1:1",
      "/run/plung.sock",
      "http://127.0.0.1:1",
      /* only this machine, and only by its address */
      "tcp:0.0.0.0:1",
      "tcp:127.0.0.2:1",
      "tcp:localhost:1",
      "tcp:::1:1",
      "tcp:[::]:1",
      "tls:192.168.0.1:1",
      /* ports */
      "tcp:127.0.0.1",
      "tcp:127.0.0.1:",
      "tcp:127.0.0.1:65536",
      "tcp:127.0.0.1:99999999999999999999",
      "tcp:127.0.0.1:-1",
      "tcp:127.0.0.1:+1",
      "tcp:127.0.0.1: 1",
      "tcp:127.0.0.1:1 ",
      "tcp:127.0.0.1:0x10",
      "tcp:127.0.0.1:1/",
      /* paths */
      "unix:",
      "unix:run/plung.sock",
      "unix://run/plung.sock",
      "unix:@plung",
      "unix:/run/plung/",
      "unix:/run/a\nb",
      "unix:/run/a\x7f",
      /* pipes: a name, not a path to somewhere else */
      "pipe:",
      "pipe:a\\b",
      "pipe:\\\\other\\pipe\\plung",
      "pipe:a/b",
      "pipe:a b",
      "pipe:pl\xc3\xbcng",
  };
  plung_address_t address;
  size_t i;

  for (i = 0U; i < sizeof(bad) / sizeof(bad[0]); i++) {
    memset(&address, 0xEE, sizeof(address));
    if (plung_address_parse(bad[i], &address) == 0) {
      PT_CHECK_STR_EQ("refused", bad[i]);
    }
    PT_CHECK_EQ_INT(0, address.transport); /* nothing is left for a caller that ignores it */
  }
}

static void test_longest_name(void) {
  char text[sizeof("unix:") + PLUNG_ADDRESS_NAME_MAX + 1U];
  char out[PLUNG_ADDRESS_TEXT_MAX];
  plung_address_t address;

  memset(text, 'a', sizeof(text));
  memcpy(text, "unix:/", 6U);
  text[5U + PLUNG_ADDRESS_NAME_MAX + 1U] = '\0';
  PT_CHECK_EQ_INT(-1, plung_address_parse(text, &address)); /* 108 bytes */
  text[5U + PLUNG_ADDRESS_NAME_MAX] = '\0';
  PT_CHECK_EQ_INT(0, plung_address_parse(text, &address));
  plung_address_format(&address, out);
  PT_CHECK_STR_EQ(text, out);
}

int main(void) {
  PT_RUN(test_good_addresses);
  PT_RUN(test_bad_addresses);
  PT_RUN(test_longest_name);
  return pt_report();
}
