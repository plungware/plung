# Status, usage and development

## Status

plung has the daemon, its tool `plungctl` and the Python SDK. This is what each phase has
built for v1.0.0. v1.1.0 adds [re-encryption after a key change](v1.1.0/README.md). The
[backlog](backlog.md) says what may come next.

- **Phase 0 (foundation)**: build system, CI, coding standards and test
  harness, and the pipeline for the API documentation and the container image,
  which publishes stable releases only.
- **Phase 1 (wire protocol)**: loopback listener, version negotiation,
  authentication with rate limiting, and error frames.
- **Phase 2 (crypto and keys)**: AES-256-GCM, ChaCha20-Poly1305 and the
  experimental deterministic mode (AES-256-SIV) through OpenSSL, type
  serialization, the key file loader, and the keyring with rotation and export.
  `plungctl` uses AES-256-GCM for the mode `random` and has no option for
  ChaCha20-Poly1305.
- **Phase 3 (policy and transform)**: the daemon keeps its data in an SQLite
  database, verifies the signed policy at the start, runs the statements of its
  clients on worker threads, encrypts parameters and decrypts results of
  protected columns, and refuses every statement whose use of a protected
  column it cannot tell for certain.
- **Phase 4 (Python SDK)**: a PEP 249 driver, SQLAlchemy and Django support, and
  test vectors of the protocol for every later SDK. The
  [guide](python.md) shows how to use it.
- **Phase 5 (audit log and plungctl)**: security events in a hash-chained log
  in the database, and the commands for operators: `policy`, `rotate`, `audit`,
  `inspect` and `doctor`.
- **Phase 6 (hardening and conformance)**: a suite that compares every byte
  between the SDK and the daemon on Linux and Windows, fuzzing on both, tests of
  load and isolation, and a [security review](security-review.md).
- **Phase 7 (release)**: archives for Linux and Windows, [services](services.md),
  an [example with containers](container.md#example-with-an-application), the
  [withdrawal of a release](rollback.md) and the checks before one.

## Running the daemon

The [installation guide](installation.md) creates the secrets and the database
and starts the daemon, on Linux and Windows. It also describes `plungctl`.
[Running plung as a service](services.md) is about systemd and Windows services.

### What clients can do

Clients speak the [wire protocol](v1/wire-spec.md). Statements that touch no
protected column run as SQLite has them. On a table with protected columns:

- INSERT, UPDATE, DELETE and SELECT on that one table work without a column
  map. Every value for a protected column has to be a parameter or `NULL`.
- `INSERT ... SELECT` and `ON CONFLICT` on such a table are refused.
  `INSERT OR REPLACE` works.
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
| one row, encoded | 1 MiB |
| rows returned by one INSERT, UPDATE or DELETE | 1 MiB |
| connections | 64; others wait until one is free |
| connection without a request | 30 s, then it is closed |
| memory of SQLite, for all clients together | 1 GiB, then `DB_ERROR` |
| prepared statements per connection | 256; the one used least recently goes first |

There is one writer. `BEGIN` of any kind takes it until the end of the
transaction, so other clients can read meanwhile but not write.

### Events

Every part of the daemon reports security events through a `plung_event_fn`
([plung_event.h](../include/plung/plung_event.h)). It puts them into a queue in
memory ([plung_auditor.h](../include/plung/plung_auditor.h)) and returns at
once. The writer thread takes them out between two statements of clients, never
during a client's transaction, and appends them to the chain in a transaction of
their own ([plung_audit.h](../include/plung/plung_audit.h) describes its format).
`plungctl` appends to the same chain. Both read the last hash inside the
transaction that writes the next one, so they can work side by side.

An event has no field for a value.
[tests/python/test_canary.py](../tests/python/test_canary.py) searches
everything that plung prints, answers and logs for values it was given.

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
the values that are there. It is for tests; operators use `plungctl policy set`.
The table and the column must exist, and the daemon must be stopped.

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

### Python SDK

The package is pure Python and can be used without a build; the
[guide](python.md#2-install-the-package) says how. Its tests run through CTest as
`python.conformance`, `python.sdk` and `python.sdk_daemon`, with the daemon of the
same build. They need Python 3.11 or newer and skip a framework that is not
installed, so install everything in a virtual environment and let CMake use it:

```sh
python -m venv build/venv && . build/venv/bin/activate
pip install --require-hashes -r sdk/python/requirements/test.txt \
  -r sdk/python/requirements/check.txt
cmake --preset openssl-linux -DPython3_EXECUTABLE="$(which python)"
cmake --build build/openssl-linux
PLUNG_REQUIRE_ALL=1 ctest --test-dir build/openssl-linux -R '^python\.'
```

`PLUNG_REQUIRE_ALL=1` turns a missing package into a failure, as in CI. The
checks that CI runs besides:

```sh
ruff check sdk/python tests/python/sdk
ruff check --config tests/python/sdk/ruff.toml tests/conformance tests/perf .github/scripts packaging
ruff format --check sdk/python tests/python/sdk
ruff format --check --config tests/python/sdk/ruff.toml tests/conformance tests/perf .github/scripts packaging
cd sdk/python && mypy --platform linux && mypy --platform win32
```

`-DPLUNG_BUILD_SDK_PYTHON=ON` also builds the wheel and the source archive, into
`sdk/python/dist` of the build tree. That needs the packages in
`sdk/python/requirements/build.txt`.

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

### Archives of a release

[release_files.py](../.github/scripts/release_files.py) packs the two programs with
the licenses and checks the result: that exactly the expected files are in it, and
that the programs report the right version and need no library but those of every
system. CI does this for every change, with the programs that it has tested.
[Reproducible builds](reproducible-builds.md) has the commands.

### Scripts of the release pipeline

The decisions are in scripts in [.github/scripts](../.github/scripts), so that they
can be tested without releasing anything:

| Script | Decides | Tests |
| --- | --- | --- |
| `release-gate.sh` | whether a tag may publish, and which image tags it gets | `test-release-gate.sh` |
| `publish-files.sh`, `move-image-tags.sh`, `image-digest.sh`, `verify-provenance.sh` | what is published already, and that it is never replaced | `test-publishing.sh` |
| `rollback.sh` | what moves back when a release is withdrawn | `test-rollback.sh` |

The tests need Bash, Git and the GNU tools, and run on Linux and in Git Bash. They
use no network: programs such as `gh` are replaced by small ones that give prepared
answers.

These run what the documentation says, each on something that may be thrown away:

| Script | Runs |
| --- | --- |
| `smoke-test-image.sh IMAGE` | the image, without network and rights, and looks for secrets in all its layers |
| `check-build-context.sh` | a build with files planted that have the names of secrets |
| `test-compose.sh IMAGE` | the [example with an application](container.md#example-with-an-application) |
| `test-systemd.sh ARCHIVE` | [services.md](services.md#systemd) on Linux; changes the machine |
| `test-windows-service.ps1 ARCHIVE` | [services.md](services.md#windows-service) on Windows; changes the machine |

The last two refuse to run unless `PLUNG_THROWAWAY_MACHINE=1` is set.

### Making a release

Only a maintainer does this. The pipeline publishes as soon as the tag is there, and
nothing that it has published is replaced later.

1. In one change, set the version, also in the commands of the documentation, and
   correct every sentence that is only true before
   the release: in the documentation, the changelog and `docs/releases/`. CI refuses
   the change while a known one is left.
2. Run everything for that commit on `main`, also what otherwise runs at night:
   `gh workflow run ci.yml --ref main`. Fill in the
   [release clearance](v1/release-clearance.md) for it, with links to the runs, and sign.
   Only this file may change between the commit that was checked and the tag.
3. Make the signed tag `vMAJOR.MINOR.PATCH` on `main` and push it. The pipeline runs
   all checks again, then the [gate](container.md#when-images-are-published), and
   publishes the documentation, the image and the files.
4. Check the release as its users do: [verify the files](installation.md#use-a-release)
   and the image, and follow the quickstart.

If it turns out to be bad: [Withdrawn releases](rollback.md).

### Security review

The [security review](security-review.md) says for each promise of the security
model which code keeps it and which test checks it, and which risks stay. A change
of that code or of those tests has to keep it true.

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

The other targets are `sql_parser`, `policy_loader` and `audit_log`. CI runs each
of them for every change. All other builds replay the committed corpus with CTest.
[tests/fuzz/README.md](../tests/fuzz/README.md) shows how to run them on Windows and
what to do when one fails.

## Repository layout

| Path | Contents |
| --- | --- |
| `src/core` | Daemon entry point, reactor, worker threads and writer, queue of the audit log, error model, threads, version + alloc helpers |
| `src/transform` | SQL parser, check of statements, encryption of parameters and decryption of rows, policy changes |
| `src/policy` | Signed policy and its storage, snapshots, setting up and upgrading the database |
| `src/crypto/backends` | OpenSSL + DET backends behind a facade vtable (Phase 2) |
| `src/keyring` | Master key source, HKDF keyring (Phase 2) |
| `src/db` | SQLite connections, meta tables, audit log, backup |
| `src/transport` | Loopback sockets, frame codec, token auth, connection state machine (Phase 1) |
| `src/ctl` | `plungctl`: one file per group of commands, and `options.c` for the command line |
| `include/plung` | Public headers |
| `sdk/python` | Python SDK: PEP 249 driver, SQLAlchemy dialect, Django backend (Phase 4) |
| `tests` | CTest unit/integration, conformance, fuzz, perf |
| `packaging` | systemd unit, examples for Docker Compose and Kubernetes, text in the archives |
| `.github` | Workflows and their scripts, list of withdrawn releases |
| `docs/v1` | Normative v1 documentation and roadmap |
