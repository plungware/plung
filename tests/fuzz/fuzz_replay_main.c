/*
 * Driver for builds without libFuzzer: runs a fuzz target over the files
 * given as arguments, then over a fixed sequence of pseudo-random inputs. It
 * keeps the corpus working on every compiler and platform.
 */
#include "fuzz_target.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#define MAX_INPUT ((size_t)64U * 1024U)
#ifndef RANDOM_INPUTS
#define RANDOM_INPUTS 5000
#endif

static uint8_t input[MAX_INPUT];

static int run_file(const char *path) {
  FILE *file = fopen(path, "rb");
  size_t len;
  int bad;

  if (file == NULL) {
    return -1;
  }
  len = fread(input, 1U, sizeof(input), file);
  bad = ferror(file) != 0 || len == sizeof(input);
  if (fclose(file) != 0 || bad) {
    return -1;
  }
  (void)LLVMFuzzerTestOneInput(input, len);
  return 0;
}

static uint32_t next_random(uint32_t *state) {
  *state ^= *state << 13;
  *state ^= *state >> 17;
  *state ^= *state << 5;
  return *state;
}

/* Raw noise rarely gets past a frame header, so most inputs are a chain of
 * plausible headers with random bodies. */
static size_t make_input(uint32_t *random) {
  size_t len = next_random(random) % 600U;
  size_t at;

  for (at = 0U; at < len; at++) {
    input[at] = (uint8_t)next_random(random);
  }
  if ((next_random(random) & 3U) != 0U) {
    at = 1U;
    while (at + 6U <= len) {
      size_t body = next_random(random) % 40U;

      input[at] = 0U;
      input[at + 1U] = 0U;
      input[at + 2U] = 0U;
      input[at + 3U] = (uint8_t)(body + 2U);
      input[at + 4U] = 1U;
      input[at + 5U] = (uint8_t)(1U + next_random(random) % 10U);
      at += 6U + body;
    }
  }
  return len;
}

int main(int argc, char **argv) {
  uint32_t random = 0x2F6E2B1U;
  int i;

  if (argc < 2) {
    (void)fputs("no corpus files given\n", stderr);
    return 1;
  }
  for (i = 1; i < argc; i++) {
    if (run_file(argv[i]) != 0) {
      (void)fprintf(stderr, "cannot read %s\n", argv[i]);
      return 1;
    }
  }
  for (i = 0; i < RANDOM_INPUTS; i++) {
    (void)LLVMFuzzerTestOneInput(input, make_input(&random));
  }
  printf("%d corpus files and %d generated inputs: ok\n", argc - 1, RANDOM_INPUTS);
  return 0;
}
