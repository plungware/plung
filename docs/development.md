# Status, usage and development

## Status

plung cannot protect any data yet: it has no encryption in the data path, no
storage and no SQL support.

- **Phase 0 (foundation)** is in place: build system, CI, coding standards and
  test harness, and the pipeline for the API documentation and the container
  image, which publishes only stable releases from v1.0.0 on.
- **Phase 1 (wire protocol)** is implemented. `plung` loads a token file,
  listens on loopback, and handles version negotiation, authentication with
  rate limiting, and error frames. An authenticated client can connect, but
  every statement it sends is answered with an `INTERNAL` error, because there
  is no statement engine behind the connection.
- **Phase 2 (crypto and keys)** is implemented as a library: AES-256-GCM,
  ChaCha20-Poly1305 and the experimental deterministic mode (AES-256-SIV)
  through OpenSSL, type serialization, the key file loader, and the keyring
  with rotation and export. The daemon uses only the key file loader, for its
  token. It does not load a master key or encrypt anything until Phase 3.

`plungctl` has no commands yet. The policy engine, SQL parser, audit log, and
SDKs have no implementation; they arrive in Phases 3–5
([roadmap](v1/roadmap/README.md)).

## Running the daemon

```sh
plung --token-file PATH --port PORT [--bind 127.0.0.1|::1]
```

The token file holds the base64 encoding of exactly 32 random bytes, without a
trailing newline, and only its owner may have access. On Linux:

```sh
(umask 077 && head -c 32 /dev/urandom | base64 | tr -d '\n' > plung.token)
build/release/src/core/plung --token-file plung.token --port 7000
```

plung refuses to start if the file is missing, malformed or accessible to
others. It stops on SIGINT or SIGTERM, and on Windows on Ctrl+C, Ctrl+Break or
when the console closes. `plung --help` lists the options.

## Building

You need CMake ≥ 3.25 and a C11 compiler (MSVC 2022+, GCC, or Clang).

```sh
# configure + build + test (works on Windows and Linux)
cmake --preset release
cmake --build build/release --config Release
ctest --test-dir build/release --build-config Release --output-on-failure
```

The presets are `debug`, `release`, (Linux only) `sanitize-asan-ubsan`,
`sanitize-tsan` and `fuzz`, and the OpenSSL presets below. They are defined in
[CMakePresets.json](../CMakePresets.json).

### Dependencies (vcpkg, static)

The default build needs no external libraries; without OpenSSL, plung refuses
all crypto operations. The SQLite amalgamation is vendored under [`third_party/sqlite/`](../third_party/sqlite/README.md) to keep the daemon
a single binary ([decisions.md #5](v1/decisions.md#5-storage-engine)).

OpenSSL 3.x is pinned in the [vcpkg.json](../vcpkg.json) manifest and linked
statically. Falling back to a system OpenSSL is forbidden by
[decisions.md #6](v1/decisions.md#6-crypto-backend). Set `VCPKG_ROOT` to a
vcpkg checkout that contains the pinned baseline, then:

```sh
cmake --preset openssl-linux      # or: openssl-windows
cmake --build build/openssl-linux --config Release
ctest --test-dir build/openssl-linux --build-config Release --output-on-failure
```

The CMake configure step fails with a clear error if a dynamic Windows triplet
is used, if `PLUNG_WITH_OPENSSL=ON` is set outside vcpkg, or if CMake finds an
OpenSSL that vcpkg did not build.

### API documentation

The site is generated with [Doxygen](https://www.doxygen.nl) from the public
headers, the README and `docs/`:

```sh
mkdir -p build/docs
doxygen docs/doxygen/Doxyfile
python3 docs/doxygen/check_links.py build/docs/html
```

Any undocumented public item, malformed comment or broken link is an error.

### Container image

See [container.md](container.md).

### Sanitizers (Linux)

```sh
cmake --preset sanitize-asan-ubsan   # AddressSanitizer + UndefinedBehaviorSanitizer
cmake --preset sanitize-tsan         # ThreadSanitizer (reactor/worker suite)
```

They run with the real crypto in the presets `openssl-asan-ubsan` and
`openssl-tsan`; `openssl-debug` is the build for valgrind. All three need
`VCPKG_ROOT`.

Zero sanitizer findings are required to merge
([release-clearance gate 6](v1/release-clearance.md)).

### Fuzzing (Linux, Clang)

```sh
cmake --preset fuzz && cmake --build --preset fuzz
mkdir -p build/fuzz/work
build/fuzz/tests/fuzz/fuzz_frame_parser -max_total_time=60 \
  -dict=tests/fuzz/frame_parser.dict build/fuzz/work tests/fuzz/corpus/frame_parser
```

CI does this for every change. All other builds replay the committed corpus
with CTest.

## Repository layout

| Path | Contents |
| --- | --- |
| `src/core` | Daemon entry point, reactor, error model, version + alloc helpers |
| `src/transform` | Minimal C SQL parser, column-map resolution (Phase 3) |
| `src/policy` | Policy engine, RCU snapshots, signed rows (Phase 3) |
| `src/crypto/backends` | OpenSSL + DET backends behind a facade vtable (Phase 2) |
| `src/keyring` | Master key source, HKDF keyring (Phase 2) |
| `src/db` | SQLite embed, WAL, single-writer queue (Phase 3) |
| `src/transport` | Loopback sockets, frame codec, token auth, connection state machine (Phase 1) |
| `src/ctl` | `plungctl` CLI (Phase 5) |
| `include/plung` | Public headers |
| `sdk/python` | First SDK, PEP 249 (Phase 4) |
| `tests` | CTest unit/integration, conformance, fuzz, perf |
| `docs/v1` | Normative v1 documentation and roadmap |
