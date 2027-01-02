/* The command line of plungctl. */
#include <plung/plung_address.h>
#include <plung/plung_alloc.h>
#include <plung/plung_crypto.h>
#include <plung/plung_io.h>
#include <plung/plung_policy.h>
#include <plung/plung_status.h>

#include "../db/db_file.h"
#include "ctl.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Options a command can have. */
#define OPT_DATABASE (1U << 0)
#define OPT_KEY (1U << 1)
#define OPT_TOKEN (1U << 2)
#define OPT_PORT (1U << 3)
#define OPT_BIND (1U << 4)
#define OPT_SNAPSHOT (1U << 5)
#define OPT_LAST (1U << 6)
#define OPT_PLAINTEXT (1U << 7)
#define OPT_COLUMN (1U << 8)
#define OPT_RATE (1U << 9)
#define OPT_DETERMINISTIC (1U << 10)
#define OPT_DRY_RUN (1U << 11)
#define OPT_CONNECT (1U << 12)
#define OPT_SERVER_USER (1U << 13)
#define OPT_SERVER_NAME (1U << 14)
#define OPT_TLS_CERT (1U << 15)
#define OPT_TLS_KEY (1U << 16)
#define OPT_TLS_CA (1U << 17)
#define OPT_TLS_FILES (OPT_TLS_CERT | OPT_TLS_KEY | OPT_TLS_CA)
/* Where the daemon is, in one of two ways. */
#define OPT_ADDRESS (OPT_PORT | OPT_CONNECT)
/* All about reaching it. */
#define OPT_DAEMON                                                                                 \
  (OPT_TOKEN | OPT_ADDRESS | OPT_BIND | OPT_SERVER_USER | OPT_SERVER_NAME | OPT_TLS_FILES)
/* These have no value. */
#define OPT_SWITCHES (OPT_PLAINTEXT | OPT_DETERMINISTIC | OPT_DRY_RUN)

typedef struct command {
  const char *group;
  const char *action;    /* NULL if there is only one */
  unsigned int words;    /* arguments: TABLE.COLUMN, then the mode */
  unsigned int required; /* OPT_* bits */
  unsigned int optional;
  ctl_exit_t (*run)(const ctl_options_t *options);
} command_t;

static const command_t commands[] = {
    {"policy", "set", 2U, OPT_DATABASE | OPT_KEY, OPT_PLAINTEXT, ctl_policy_set},
    {"rotate", "--check", 0U, OPT_DATABASE | OPT_KEY, 0U, ctl_rotate_check},
    {"rotate", "--add", 1U, OPT_DATABASE | OPT_KEY, 0U, ctl_rotate_add},
    {"rotate", "--retire", 0U, OPT_DATABASE | OPT_KEY, 0U, ctl_rotate_retire},
    {"rotate", "--reencrypt", 0U, OPT_KEY,
     OPT_DATABASE | OPT_DAEMON | OPT_COLUMN | OPT_RATE | OPT_DETERMINISTIC | OPT_DRY_RUN,
     ctl_rotate_reencrypt},
    {"rotate", "--status", 0U, OPT_TOKEN, OPT_DAEMON, ctl_rotate_status},
    {"rotate", "--stop", 0U, OPT_KEY | OPT_TOKEN, OPT_DAEMON, ctl_rotate_stop},
    {"audit", "--verify", 0U, OPT_DATABASE, 0U, ctl_audit_verify},
    {"audit", "--list", 0U, OPT_DATABASE, OPT_LAST, ctl_audit_list},
    {"inspect", NULL, 0U, OPT_DATABASE | OPT_KEY, 0U, ctl_inspect},
    {"doctor", "--restore", 0U, OPT_DATABASE | OPT_KEY | OPT_SNAPSHOT, 0U, ctl_doctor_restore},
    {"doctor", NULL, 0U, OPT_DATABASE | OPT_KEY, OPT_DAEMON, ctl_doctor},
};

static void print_usage(FILE *stream) {
  (void)fputs("usage: plungctl COMMAND --database PATH [--master-key-file PATH] [OPTIONS]\n"
              "\n"
              "These work while the daemon runs:\n"
              "  inspect                   show the policy and the keys, after verifying them\n"
              "  rotate --check            count the values under each key\n"
              "  audit --verify            verify the audit log (needs no master key)\n"
              "  audit --list [--last N]   show the audit log (needs no master key)\n"
              "  doctor [--token-file PATH DAEMON]\n"
              "                            check everything, with an address also the daemon\n"
              "  rotate --reencrypt --dry-run [--column TABLE.COLUMN] [--include-deterministic]\n"
              "                            count what a re-encryption would do\n"
              "\n"
              "These ask the running daemon, and need --token-file PATH DAEMON in place of\n"
              "--database:\n"
              "  rotate --reencrypt [--column TABLE.COLUMN] [--max-rows-per-second N]\n"
              "                     [--include-deterministic]\n"
              "                            give old values the current key of their column\n"
              "  rotate --status           show how that is going (needs no master key)\n"
              "  rotate --stop             stop it\n"
              "\n"
              "For these no other program may use the database:\n"
              "  policy set TABLE.COLUMN random|deterministic|plaintext [--allow-plaintext]\n"
              "                            protect a column, with the values it has\n"
              "  rotate --add TABLE.COLUMN use a new key for new values of a column\n"
              "  rotate --retire           remove the keys that no value needs any more\n"
              "  doctor --restore --from PATH\n"
              "                            repair plung's own data with a copy of the database\n"
              "\n"
              "DAEMON is the address that the daemon listens on, one of:\n"
              "  --port PORT [--bind 127.0.0.1|::1]\n"
              "  --connect tcp:127.0.0.1:PORT\n"
              "  --connect unix:/PATH | pipe:NAME [--server-user NAME]\n"
              "                            NAME is the user that the daemon runs as; without it,\n"
              "                            you, root, SYSTEM or the administrators\n"
              "  --connect tls:127.0.0.1:PORT --tls-cert PATH --tls-key PATH --tls-ca PATH\n"
              "            [--server-name NAME]\n"
              "                            NAME is the one in the certificate of the daemon, if\n"
              "                            it is not the address\n"
              "\n"
              "Exit codes: 0 done, 1 failed, 2 wrong arguments, 3 values still use an old key,\n"
              "4 verification failed, 5 the database is in use, 6 the daemon refuses logins for a\n"
              "while.\n",
              stream);
}

/* Arguments are not repeated: a secret may have got there by mistake. */
static int refuse(const char *text) {
  (void)fprintf(stderr, "plungctl: %s (see plungctl --help)\n", text);
  return -1;
}

/* Strict decimal number from 0 to `limit`. Returns 0 or -1. */
static int parse_number(const char *text, uint64_t limit, uint64_t *out) {
  uint64_t value = 0U;
  size_t i;

  if (text[0] == '\0') {
    return -1;
  }
  for (i = 0U; text[i] != '\0'; i++) {
    const uint64_t digit = (uint64_t)((unsigned char)text[i] - (unsigned int)'0');

    if (digit > 9U || value > (limit - digit) / 10U) {
      return -1;
    }
    value = value * 10U + digit;
  }
  *out = value;
  return 0;
}

static int split_column(const char *text, plung_policy_entry_t *rule) {
  const char *dot = strchr(text, '.');
  plung_aad_t checked;
  size_t table_len;

  if (dot == NULL) {
    return -1;
  }
  table_len = (size_t)(dot - text);
  if (table_len >= sizeof(rule->table) || strlen(dot + 1) >= sizeof(rule->column)) {
    return -1;
  }
  memcpy(rule->table, text, table_len);
  rule->table[table_len] = '\0';
  memcpy(rule->column, dot + 1, strlen(dot + 1) + 1U);
  return (plung_crypto_aad(rule->table, rule->column, &checked) == PLUNG_OK) ? 0 : -1;
}

static int parse_column(const char *text, plung_policy_entry_t *rule) {
  /* The command line has the code page of the system on Windows. */
  char *utf8 = plung_db_path_utf8(text);
  int rc = (utf8 != NULL) ? split_column(utf8, rule) : -1;

  plung_free(utf8);
  return (rc == 0) ? 0
                   : refuse("the column must be given as TABLE.COLUMN, in lower case and without "
                            "quotes");
}

static int parse_mode(const char *text, plung_policy_entry_t *rule) {
  static const uint8_t modes[] = {PLUNG_MODE_PLAINTEXT, PLUNG_MODE_RANDOM,
                                  PLUNG_MODE_DETERMINISTIC};
  size_t i;

  for (i = 0U; i < sizeof(modes); i++) {
    if (strcmp(text, ctl_mode_name(modes[i])) == 0) {
      rule->mode = modes[i];
      return 0;
    }
  }
  return refuse("the mode must be random, deterministic or plaintext");
}

static int parse_bind(const char *text, plung_loopback_t *family) {
  if (strcmp(text, "127.0.0.1") == 0) {
    *family = PLUNG_LOOPBACK_V4;
  } else if (strcmp(text, "::1") == 0) {
    *family = PLUNG_LOOPBACK_V6;
  } else {
    return refuse("--bind accepts only 127.0.0.1 or ::1");
  }
  return 0;
}

/* The bit of an option, or 0. */
static unsigned int option_bit(const char *name) {
  static const struct {
    const char *name;
    unsigned int bit;
  } known[] = {{"--database", OPT_DATABASE},
               {"--master-key-file", OPT_KEY},
               {"--token-file", OPT_TOKEN},
               {"--port", OPT_PORT},
               {"--bind", OPT_BIND},
               {"--from", OPT_SNAPSHOT},
               {"--last", OPT_LAST},
               {"--allow-plaintext", OPT_PLAINTEXT},
               {"--column", OPT_COLUMN},
               {"--max-rows-per-second", OPT_RATE},
               {"--include-deterministic", OPT_DETERMINISTIC},
               {"--dry-run", OPT_DRY_RUN},
               {"--connect", OPT_CONNECT},
               {"--server-user", OPT_SERVER_USER},
               {"--server-name", OPT_SERVER_NAME},
               {"--tls-cert", OPT_TLS_CERT},
               {"--tls-key", OPT_TLS_KEY},
               {"--tls-ca", OPT_TLS_CA}};
  size_t i;

  for (i = 0U; i < sizeof(known) / sizeof(known[0]); i++) {
    if (strcmp(name, known[i].name) == 0) {
      return known[i].bit;
    }
  }
  return 0U;
}

static int parse_address(const char *text, plung_address_t *address) {
  const int has_port =
      plung_address_parse(text, address) == 0 &&
      (address->transport == PLUNG_TRANSPORT_TCP || address->transport == PLUNG_TRANSPORT_TLS);

  return (address->transport == 0 || (has_port && address->port == 0U))
             ? refuse("--connect needs an address such as unix:/run/plung/plung.sock, pipe:plung, "
                      "tcp:127.0.0.1:7000 or tls:127.0.0.1:7443")
             : 0;
}

static int set_option(unsigned int bit, const char *value, ctl_options_t *options) {
  uint64_t number = 0U;

  switch (bit) {
  case OPT_CONNECT:
    return parse_address(value, &options->address);
  case OPT_SERVER_USER:
    options->server_user = value;
    return 0;
  case OPT_SERVER_NAME:
    options->server_name = value;
    return 0;
  case OPT_TLS_CERT:
    options->tls.certificate = value;
    return 0;
  case OPT_TLS_KEY:
    options->tls.key = value;
    return 0;
  case OPT_TLS_CA:
    options->tls.authority = value;
    return 0;
  case OPT_DATABASE:
    options->database = value;
    return 0;
  case OPT_KEY:
    options->master_key_file = value;
    return 0;
  case OPT_TOKEN:
    options->token_file = value;
    return 0;
  case OPT_SNAPSHOT:
    options->snapshot = value;
    return 0;
  case OPT_BIND:
    return parse_bind(value, &options->port.family);
  case OPT_PORT:
    if (parse_number(value, UINT16_MAX, &number) != 0 || number == 0U) {
      return refuse("--port must be a number from 1 to 65535");
    }
    options->port.port = (uint16_t)number;
    return 0;
  case OPT_COLUMN:
    return parse_column(value, &options->rule);
  case OPT_RATE:
    if (parse_number(value, UINT32_MAX, &number) != 0 || number == 0U) {
      return refuse("--max-rows-per-second must be a number from 1");
    }
    options->rate = (uint32_t)number;
    return 0;
  default: /* OPT_LAST */
    if (parse_number(value, INT64_MAX, &options->last) != 0 || options->last == 0U) {
      return refuse("--last must be a number from 1");
    }
    return 0;
  }
}

static void set_switch(unsigned int bit, ctl_options_t *options) {
  if (bit == OPT_PLAINTEXT) {
    options->allow_plaintext = 1;
  } else if (bit == OPT_DETERMINISTIC) {
    options->allow_deterministic = 1;
  } else {
    options->dry_run = 1;
  }
}

/* The command of the first arguments; *used is how many they are. */
static const command_t *find_command(int argc, char **argv, int *used) {
  size_t i;

  for (i = 0U; argc > 1 && i < sizeof(commands) / sizeof(commands[0]); i++) {
    const command_t *command = &commands[i];

    if (strcmp(argv[1], command->group) != 0) {
      continue;
    }
    if (command->action == NULL) {
      *used = 2;
      return command;
    }
    if (argc > 2 && strcmp(argv[2], command->action) == 0) {
      *used = 3;
      return command;
    }
  }
  return NULL;
}

static int parse_word(unsigned int index, const char *text, ctl_options_t *options) {
  return (index == 0U) ? parse_column(text, &options->rule) : parse_mode(text, &options->rule);
}

/* What the options about the daemon need from each other. */
static int check_daemon(unsigned int given, ctl_options_t *options) {
  const unsigned int address = given & OPT_ADDRESS;
  const unsigned int files = given & OPT_TLS_FILES;
  plung_transport_t transport;

  if (address == OPT_ADDRESS) {
    return refuse("--connect and --port exclude each other");
  }
  if ((given & OPT_BIND) != 0U && address != OPT_PORT) {
    return refuse("--bind needs --port");
  }
  if (((given & OPT_TOKEN) != 0U) != (address != 0U)) {
    return refuse("--token-file and the address of the daemon belong together");
  }
  if (address == OPT_PORT) {
    options->address = options->port;
  }
  transport = options->address.transport;
  if ((given & OPT_SERVER_USER) != 0U && transport != PLUNG_TRANSPORT_UNIX &&
      transport != PLUNG_TRANSPORT_PIPE) {
    return refuse("--server-user needs an address with unix: or pipe:");
  }
  if (transport == PLUNG_TRANSPORT_TLS) {
    return (files == OPT_TLS_FILES)
               ? 0
               : refuse("an address with tls: needs --tls-cert, --tls-key and --tls-ca");
  }
  return (files != 0U || (given & OPT_SERVER_NAME) != 0U)
             ? refuse("--tls-cert, --tls-key, --tls-ca and --server-name need an address with tls:")
             : 0;
}

static int parse_arguments(const command_t *command, char **args, ctl_options_t *options) {
  const unsigned int allowed = command->required | command->optional;
  unsigned int given = 0U;
  unsigned int words = 0U;
  size_t i = 0U;

  while (args[i] != NULL) {
    const unsigned int bit = option_bit(args[i]);

    if (strncmp(args[i], "--", 2U) != 0) {
      if (words == command->words) {
        return refuse("too many arguments");
      }
      if (parse_word(words, args[i], options) != 0) {
        return -1;
      }
      words++;
      i++;
      continue;
    }
    if ((bit & allowed) == 0U) {
      return refuse("this command does not have such an option");
    }
    if ((bit & given) != 0U) {
      return refuse("an option was given twice");
    }
    given |= bit;
    if ((bit & OPT_SWITCHES) != 0U) {
      set_switch(bit, options);
      i++;
      continue;
    }
    if (args[i + 1U] == NULL) {
      return refuse("the last option has no value");
    }
    if (set_option(bit, args[i + 1U], options) != 0) {
      return -1;
    }
    i += 2U;
  }
  if (words != command->words) {
    return refuse("an argument is missing");
  }
  if ((command->required & ~given) != 0U) {
    return refuse("a required option is missing");
  }
  return check_daemon(given, options);
}

ctl_exit_t ctl_run(int argc, char **argv) {
  const command_t *command;
  ctl_options_t options;
  int used = 0;

  if (argc == 2 && strcmp(argv[1], "--help") == 0) {
    print_usage(stdout);
    return CTL_OK;
  }
  command = find_command(argc, argv, &used);
  if (command == NULL) {
    print_usage(stderr);
    return CTL_USAGE;
  }
  memset(&options, 0, sizeof(options));
  options.port.transport = PLUNG_TRANSPORT_TCP;
  options.port.family = PLUNG_LOOPBACK_V4;
  if (parse_arguments(command, argv + used, &options) != 0) {
    return CTL_USAGE;
  }
  return command->run(&options);
}
