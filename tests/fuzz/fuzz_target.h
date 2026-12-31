/* Entry point every fuzz target defines; the name is fixed by libFuzzer. */
#ifndef PLUNG_FUZZ_TARGET_H
#define PLUNG_FUZZ_TARGET_H

#include <stddef.h>
#include <stdint.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

#endif /* PLUNG_FUZZ_TARGET_H */
