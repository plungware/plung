/*
 * Writes certificates and keys for the Python tests into an existing directory:
 *
 *     plung_test_certs DIRECTORY
 *
 * ca, server, client            what works
 * old-server, old-client        expired yesterday
 * soon-server                   expires in ten days
 * future-client                 not valid yet
 * other-ca, other-server, other-client     from an authority nobody trusts
 * wrong-server                  for another address than the one of the daemon
 *
 * Each as NAME.pem and NAME.key. The caller sets the permissions of the keys.
 */
#include "test_certs.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define DAY_S ((int64_t)86400)
#define HERE "IP:127.0.0.1,IP:::1,DNS:localhost"

typedef struct entry {
  const char *file;
  int issuer; /* index of its authority, -1 for an authority */
  pt_cert_spec_t spec;
} entry_t;

static const entry_t entries[] = {
    {"ca", -1, {"plung test authority", NULL, 1, -40 * DAY_S, 365 * DAY_S}},
    {"other-ca", -1, {"another authority", NULL, 1, -40 * DAY_S, 365 * DAY_S}},
    {"server", 0, {"plung", HERE, 0, -DAY_S, 365 * DAY_S}},
    {"client", 0, {"application", NULL, 0, -DAY_S, 365 * DAY_S}},
    {"old-server", 0, {"plung", HERE, 0, -30 * DAY_S, -DAY_S}},
    {"old-client", 0, {"application", NULL, 0, -30 * DAY_S, -DAY_S}},
    {"soon-server", 0, {"plung", HERE, 0, -30 * DAY_S, 10 * DAY_S}},
    {"future-client", 0, {"application", NULL, 0, 10 * DAY_S, 30 * DAY_S}},
    {"wrong-server", 0, {"plung", "DNS:elsewhere.example", 0, -DAY_S, 365 * DAY_S}},
    {"other-server", 1, {"plung", HERE, 0, -DAY_S, 365 * DAY_S}},
    {"other-client", 1, {"application", NULL, 0, -DAY_S, 365 * DAY_S}},
};

#define ENTRIES (sizeof(entries) / sizeof(entries[0]))

typedef struct target {
  const char *directory;
  const char *file;
  const char *suffix;
} target_t;

static int write_text(const target_t *target, const char *text) {
  char path[1024];
  FILE *file;
  int ok;
  const int len =
      snprintf(path, sizeof(path), "%s/%s%s", target->directory, target->file, target->suffix);

  if (len <= 0 || (size_t)len >= sizeof(path)) {
    return -1;
  }
  file = fopen(path, "wb");
  if (file == NULL) {
    return -1;
  }
  ok = fputs(text, file) >= 0;
  return (fclose(file) == 0 && ok) ? 0 : -1;
}

int main(int argc, char **argv) {
  static pt_identity_t made[ENTRIES];
  size_t i;

  if (argc != 2) {
    (void)fputs("usage: plung_test_certs DIRECTORY\n", stderr);
    return 2;
  }
  for (i = 0U; i < ENTRIES; i++) {
    const pt_identity_t *issuer = (entries[i].issuer < 0) ? NULL : &made[entries[i].issuer];
    const target_t certificate = {argv[1], entries[i].file, ".pem"};
    const target_t key = {argv[1], entries[i].file, ".key"};

    if (pt_make_identity(&entries[i].spec, issuer, &made[i]) != 0 ||
        write_text(&certificate, made[i].certificate) != 0 || write_text(&key, made[i].key) != 0) {
      (void)fputs("plung_test_certs: cannot make or write a certificate\n", stderr);
      return 1;
    }
  }
  return 0;
}
