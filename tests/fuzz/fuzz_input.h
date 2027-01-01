/* Taking the input of a fuzz target apart, and the check that replaces an
 * assertion. */
#ifndef PLUNG_FUZZ_INPUT_H
#define PLUNG_FUZZ_INPUT_H

#include <plung/plung_bytes.h>

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

#define REQUIRE(cond)                                                                              \
  do {                                                                                             \
    if (!(cond)) {                                                                                 \
      abort();                                                                                     \
    }                                                                                              \
  } while (0)

typedef struct input {
  const uint8_t *data;
  size_t size;
} input_t;

/* The next byte, or 0 at the end. */
static inline uint8_t take_byte(input_t *input) {
  if (input->size == 0U) {
    return 0U;
  }
  input->size--;
  return *input->data++;
}

/* A length byte and as many bytes, or what is left. */
static inline plung_bytes_t take_bytes(input_t *input) {
  size_t len = take_byte(input);
  plung_bytes_t bytes;

  if (len > input->size) {
    len = input->size;
  }
  bytes = plung_bytes(input->data, len);
  input->data += len;
  input->size -= len;
  return bytes;
}

#endif /* PLUNG_FUZZ_INPUT_H */
