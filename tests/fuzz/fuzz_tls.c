/*
 * Fuzz target for the TLS sessions of plung_tls.h: records, handshake messages and
 * encrypted data as somebody on the same machine can send or change them
 * (docs/v1.2.0/README.md, release gate 7). Only in a build with OpenSSL.
 *
 * Input: byte 0 chooses what happens. Bit 0: 0 = the rest of the input is what the
 * attacked side receives; 1 = a real daemon and a real client talk to each other,
 * and the attacker in between changes what the attacked side receives. Bit 1:
 * which side that is, 0 = the daemon, 1 = the client. Byte 1 is the size of the
 * pieces in which bytes arrive, 0 = as large as possible. With bit 0, byte 2 is
 * the number of changes of 4 bytes each: an offset (2 bytes), what to do, and a
 * value. The rest is what the other side sends after the handshake.
 *
 * Checked besides memory safety:
 *   - without the keys of a certificate no handshake is ever finished;
 *   - what the attacked side reads is the beginning of what was sent, whatever
 *     was changed on the way;
 *   - without a change, all of it arrives.
 */
#include <plung/plung_bytes.h>
#include <plung/plung_status.h>
#include <plung/plung_tls.h>

#include "fuzz_input.h"
#include "fuzz_target.h"
#include "test_certs.h"

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define EDITS_MAX 16U
#define DATA_MAX 4096U
/* Far more turns than any input needs. */
#define TURNS_MAX 20000U

typedef struct edit {
  size_t offset;
  uint8_t what;
  uint8_t value;
} edit_t;

typedef struct side {
  plung_tls_session_t *session;
  int open;
  int over;
  uint8_t received[DATA_MAX];
  size_t received_len;
  const uint8_t *data; /* still to be sent */
  size_t data_len;
} side_t;

/* What lies on the way to the attacked side. */
typedef struct way {
  edit_t edits[EDITS_MAX];
  size_t edit_count;
  size_t piece;
  size_t offset;
  int changed;
  int cut; /* nothing more arrives */
} way_t;

static plung_tls_context_t *contexts[2];

static plung_bytes_t text(const char *pem) { return plung_bytes(pem, strlen(pem)); }

static void remove_contexts(void) {
  contexts[PLUNG_TLS_SERVER]->ops->destroy(contexts[PLUNG_TLS_SERVER]);
  contexts[PLUNG_TLS_CLIENT]->ops->destroy(contexts[PLUNG_TLS_CLIENT]);
}

static void prepare(void) {
  static pt_pki_t pki;

  if (contexts[0] == NULL) {
    REQUIRE(pt_make_pki(&pki) == 0);
    {
      const plung_tls_files_t server = {text(pki.server.certificate), text(pki.server.key),
                                        text(pki.authority.certificate)};
      const plung_tls_files_t client = {text(pki.client.certificate), text(pki.client.key),
                                        text(pki.authority.certificate)};

      REQUIRE(plung_tls_context_create(PLUNG_TLS_SERVER, &server, &contexts[PLUNG_TLS_SERVER]) ==
              PLUNG_OK);
      REQUIRE(plung_tls_context_create(PLUNG_TLS_CLIENT, &client, &contexts[PLUNG_TLS_CLIENT]) ==
              PLUNG_OK);
      REQUIRE(atexit(remove_contexts) == 0);
    }
  }
}

static plung_tls_session_t *begin(plung_tls_role_t role) {
  plung_tls_session_t *session =
      contexts[role]->ops->begin(contexts[role], (role == PLUNG_TLS_CLIENT) ? "127.0.0.1" : NULL);

  REQUIRE(session != NULL);
  return session;
}

/* ------------------------------------------------------------------ */
/* Bytes from nowhere                                                  */
/* ------------------------------------------------------------------ */

static void run_raw(plung_tls_role_t role, input_t input, size_t piece) {
  const plung_tls_ops_t *ops = contexts[role]->ops;
  plung_tls_session_t *session = begin(role);
  plung_tls_result_t result = ops->handshake(session);
  uint8_t out[1024];

  while (input.size > 0U && result == PLUNG_TLS_MORE) {
    const size_t want = (piece > 0U && piece < input.size) ? piece : input.size;
    const size_t taken = ops->give(session, input.data, want);

    REQUIRE(taken <= want);
    input.data += taken;
    input.size -= taken;
    result = ops->handshake(session);
    REQUIRE(result != PLUNG_TLS_OK);
    while (ops->take(session, out, sizeof(out)) > 0U) {
    }
    if (taken == 0U) {
      break; /* more than any message may have */
    }
  }
  ops->end(session);
}

/* ------------------------------------------------------------------ */
/* Somebody in between                                                 */
/* ------------------------------------------------------------------ */

static void turn(const plung_tls_ops_t *ops, side_t *side) {
  if (side->over) {
    return;
  }
  if (!side->open) {
    const plung_tls_result_t result = ops->handshake(side->session);

    side->open = result == PLUNG_TLS_OK;
    side->over = result != PLUNG_TLS_OK && result != PLUNG_TLS_MORE;
  }
  while (side->open && !side->over) {
    size_t len = sizeof(side->received) - side->received_len;
    const plung_tls_result_t result =
        ops->read(side->session, side->received + side->received_len, &len);

    if (result != PLUNG_TLS_OK) {
      side->over = result != PLUNG_TLS_MORE;
      break;
    }
    REQUIRE(len <= sizeof(side->received) - side->received_len);
    side->received_len += len;
    if (side->received_len == sizeof(side->received)) {
      break;
    }
  }
  while (side->open && !side->over && side->data_len > 0U) {
    size_t len = 0U;

    if (ops->write(side->session, plung_bytes(side->data, side->data_len), &len) != PLUNG_TLS_OK) {
      break;
    }
    REQUIRE(len > 0U && len <= side->data_len);
    side->data += len;
    side->data_len -= len;
  }
}

/* Apply the changes to one byte. Returns the number of bytes that arrive. */
static size_t change(way_t *way, uint8_t byte, uint8_t out[EDITS_MAX + 1U]) {
  size_t count = 0U;
  int dropped = 0;
  size_t i;

  for (i = 0U; i < way->edit_count; i++) {
    const edit_t *edit = &way->edits[i];

    if (edit->offset != way->offset) {
      continue;
    }
    switch (edit->what & 3U) {
    case 0U:
      way->changed |= edit->value != 0U;
      byte ^= edit->value;
      break;
    case 1U:
      way->changed = 1;
      dropped = 1;
      break;
    case 2U:
      way->changed = 1;
      out[count] = edit->value;
      count++;
      break;
    default:
      way->changed = 1;
      way->cut = 1;
      break;
    }
  }
  way->offset++;
  if (!dropped) {
    out[count] = byte;
    count++;
  }
  return way->cut ? 0U : count;
}

/* Move encrypted bytes. `way` is NULL if nobody touches them. Returns their number. */
static size_t move(const plung_tls_ops_t *ops, side_t *from, side_t *to, way_t *way) {
  uint8_t bytes[512];
  uint8_t changed[EDITS_MAX + 1U];
  size_t len = (way != NULL && way->piece > 0U) ? way->piece : sizeof(bytes);
  size_t i;

  if (ops->room(to->session) < len + sizeof(changed) * EDITS_MAX) {
    return 0U;
  }
  len = ops->take(from->session, bytes, len);
  for (i = 0U; i < len; i++) {
    if (way == NULL) {
      REQUIRE(ops->give(to->session, &bytes[i], 1U) == 1U);
    } else if (!way->cut) {
      const size_t count = change(way, bytes[i], changed);
      REQUIRE(ops->give(to->session, changed, count) == count);
    }
  }
  return len;
}

static void run_session(plung_tls_role_t role, input_t input, size_t piece) {
  const plung_tls_ops_t *ops = contexts[role]->ops;
  static side_t attacked;
  static side_t other;
  way_t way;
  size_t turns;
  size_t i;

  memset(&attacked, 0, sizeof(attacked));
  memset(&other, 0, sizeof(other));
  memset(&way, 0, sizeof(way));
  way.piece = piece;
  way.edit_count = take_byte(&input) % (EDITS_MAX + 1U);
  for (i = 0U; i < way.edit_count; i++) {
    way.edits[i].offset = (size_t)take_byte(&input) << 8;
    way.edits[i].offset |= take_byte(&input);
    way.edits[i].what = take_byte(&input);
    way.edits[i].value = take_byte(&input);
  }
  input.size = (input.size < DATA_MAX) ? input.size : DATA_MAX - 1U;
  attacked.session = begin(role);
  other.session = begin((role == PLUNG_TLS_SERVER) ? PLUNG_TLS_CLIENT : PLUNG_TLS_SERVER);
  other.data = input.data;
  other.data_len = input.size;

  for (turns = 0U; turns < TURNS_MAX; turns++) {
    size_t moved;

    turn(ops, &attacked);
    turn(ops, &other);
    moved = move(ops, &other, &attacked, &way);
    moved += move(ops, &attacked, &other, NULL);
    if (moved == 0U) {
      break;
    }
  }
  REQUIRE(turns < TURNS_MAX);
  turn(ops, &attacked);
  REQUIRE(attacked.received_len <= input.size);
  REQUIRE(attacked.received_len == 0U ||
          memcmp(attacked.received, input.data, attacked.received_len) == 0);
  REQUIRE(way.changed || (attacked.open && attacked.received_len == input.size));
  ops->end(attacked.session);
  ops->end(other.session);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  input_t input = {data, size};
  const uint8_t mode = take_byte(&input);
  const size_t piece = take_byte(&input);
  const plung_tls_role_t role = ((mode & 2U) != 0U) ? PLUNG_TLS_CLIENT : PLUNG_TLS_SERVER;

  prepare();
  if ((mode & 1U) != 0U) {
    run_session(role, input, piece);
  } else {
    run_raw(role, input, piece);
  }
  return 0;
}
