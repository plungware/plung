/**
 * @file
 * Public API: version string and compile-time version constants.
 */
#ifndef PLUNG_VERSION_H
#define PLUNG_VERSION_H

/** Major version of the plung release line. */
#define PLUNG_VERSION_MAJOR 1
/** Minor version of the plung release line. */
#define PLUNG_VERSION_MINOR 0
/** Patch version of the plung release line. */
#define PLUNG_VERSION_PATCH 0

/** Development version of the 1.0.0 line; bumped per release. */
#define PLUNG_VERSION_STRING "1.0.0-dev"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Returns PLUNG_VERSION_STRING. Never NULL, never fails, safe to call from
 * any thread.
 */
const char *plung_version(void);

#ifdef __cplusplus
}
#endif

#endif /* PLUNG_VERSION_H */
