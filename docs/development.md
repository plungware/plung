# Status, usage and development

## Status

plung is not ready for real data. The daemon runs statements and encrypts
columns, but an operator has no command yet to say which columns, there is no
audit log and no SDK, and nothing has been released.

- **Phase 0 (foundation)**: build system, CI, coding standards and test
  harness, and the pipeline for the API documentation and the container image,
  which publishes only stable releases from v1.0.0 on.
- **Phase 1 (wire protocol)**: loopback listener, version negotiation,
  authentication with rate limiting, and error frames.
- **Phase 2 (crypto and keys)**: AES-256-GCM, ChaCha20-Poly1305 and the
  experimental deterministic mode (AES-256-SIV) through OpenSSL, type
  serialization, the key file loader, and the keyring with rotation and export.
- **Phase 3 (policy and transform)**: the daemon keeps its data in an SQLite
  database, verifies the signed policy at the start, runs the statements of its
  clients on worker threads, encrypts parameters and decrypts results of
  protected columns, and refuses every statement whose use of a protected
  column it cannot tell for certain.

Two parts of plung have no implementation yet
([roadmap](v1/roadmap/README.md)): the Python SDK (Phase 4), and the audit log
and `plungctl` (Phase 5). Until Phase 5 a policy can only be set by the test
tool described [below](#a-daemon-for-tests).

## Running the daemon

The [installation guide](installation.md) creates the secrets and the database
and starts the daemon, on Linux and Windows.

### What clients can do

Clients speak the [wire protocol](v1/wire-spec.md). Statements that touch no
protected column run as SQLite has them. On a table with protected columns:

- INSERT, UPDATE, DELETE and SELECT on that one table work without a column
  map. Every value for a protected column has to be a parameter or `NULL`.
- Other queries, such as joins, need a column map that names the protected
  columns among the results.
- `=`, `<>`, `IN (?, ?)` and `IS` with a parameter work on deterministic
  columns; on randomly encrypted ones only `IS NULL` does. Anything else is
  answered with `NOT_SEARCHABLE` or `POLICY_MAP_UNAVAILABLE`.
- Dropping, renaming or rebuilding a protected table or column is refused.

Clients cannot reach plung's own tables, attach other databases, load
extensions or change settings of the database.

Limits, so that one client cannot block the others:

| What | Limit |
| --- | --- |
| computing time of a statement | 30 s |
| transaction without a statement | 5 s, then it is rolled back |
| transaction in total | 30 s, then it is rolled back |
| waiting for the writer or a worker | 30 s, then `DB_ERROR`, which may be retried |
| one row, encoded | 64 KiB |
| rows returned by one INSERT, UPDATE or DELETE | 1 MiB |
| prepared statements per connection | 256; the one used least recently goes first |

There is one writer. `BEGIN` of any kind takes it until the end of the
transaction, so other clients can read meanwhile but not write.

### A daemon for tests

[tests/python/plung_daemon.py](../tests/python/plung_daemon.py) creates the
secrets and the database, sets the policy and starts the daemon, always in the
same way. Tests of an SDK should use it, too. It finds the programs through
environment variables; to use it outside CTest:

```sh
export PLUNG_DAEMON_BIN=$PWD/build/openssl-linux/src/core/plung
export PLUNG_POLICY_BIN=$PWD/build/openssl-linux/tests/plung_test_policy
```

`plung_test_policy DATABASE MASTER_KEY_FILE TABLE.COLUMN MODE` sets the rule of
one column (`random`, `deterministic` or `plaintext`) and encrypts or decrypts
the values that are there. It is for tests, with the daemon stopped. The table
and the column must exist.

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
vcpkg checkout that contains the pinned baseline (the
[installation guide](installation.md#build-on-linux) shows how to get one), then:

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

The other targets are `sql_parser` and `policy_loader`. CI runs each of them
for every change. All other builds replay the committed corpus with CTest.

## Repository layout

| Path | Contents |
| --- | --- |
| `src/core` | Daemon entry point, reactor, worker threads and writer, error model, threads, version + alloc helpers |
| `src/transform` | SQL parser, check of statements, encryption of parameters and decryption of rows, policy changes |
| `src/policy` | Signed policy and its storage, snapshots, setting up and upgrading the database |
| `src/crypto/backends` | OpenSSL + DET backends behind a facade vtable (Phase 2) |
| `src/keyring` | Master key source, HKDF keyring (Phase 2) |
| `src/db` | SQLite connections, meta tables, backup |
| `src/transport` | Loopback sockets, frame codec, token auth, connection state machine (Phase 1) |
| `src/ctl` | `plungctl` CLI (Phase 5) |
| `include/plung` | Public headers |
| `sdk/python` | First SDK, PEP 249 (Phase 4) |
| `tests` | CTest unit/integration, conformance, fuzz, perf |
| `docs/v1` | Normative v1 documentation and roadmap |
