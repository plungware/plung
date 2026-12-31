/**
 * @file
 * UTF-8 validation (wire-spec §5: invalid UTF-8 in a string is a protocol
 * error).
 */
#ifndef PLUNG_UTF8_H
#define PLUNG_UTF8_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** UTF-8 structural validation (overlongs, surrogates, > U+10FFFF rejected).
 * Returns 1 when [data, data+len) is valid UTF-8 (empty is valid). */
int plung_utf8_valid(const uint8_t *data, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* PLUNG_UTF8_H */
