# Development

This guide describes the components of plung, the repository layout, and the procedures
for building, testing and releasing it. The [installation guide](installation.md) covers
the setup and operation of the daemon, and [CONTRIBUTING.md](../CONTRIBUTING.md) the
requirements for a change.

## Components

A release contains the following components:

| Component | Description |
| --- | --- |
| Transport | Listeners on loopback, Unix domain sockets and named pipes, TLS, version negotiation, token authentication with rate limiting, error frames, and the [control messages](v1.1.0/control.md) of `plungctl` |
| Cryptography | AES-256-GCM, ChaCha20-Poly1305 and the experimental deterministic mode (AES-256-SIV) through OpenSSL, and the serialization of typed values. `plungctl` uses AES-256-GCM for the mode `random` and has no option for ChaCha20-Poly1305. |
| Key management | Loader for the master key file, the keyring with key rotation, and the [re-encryption](v1.1.0/reencrypt.md) of stored values after a key change. Re-encryption runs in the daemon while clients are connected. |
| Policy | Signed policy in the SQLite database, verified at every start |
| Statement processing | Execution of client statements on worker threads, encryption of parameters and decryption of results of protected columns. A statement whose use of a protected column cannot be determined with certainty is refused. |
| Audit log | Security events in a hash-chained log in the database |
| `plungctl` | Operator commands `policy`, `rotate`, `audit`, `inspect` and `doctor` |
| [Python SDK](python.md) | PEP 249 driver, SQLAlchemy dialect and Django backend |
| Conformance suite | [Protocol test vectors](../tests/conformance/README.md) for every SDK, and a byte-level comparison of the SDK and the daemon on Linux and Windows |
| Packaging | Archives for Linux and Windows, [service installation](services.md), and a [container image](container.md) with examples for Docker Compose and Kubernetes |

[Supported statements and limits](statements.md) specifies the SQL that the daemon
accepts.

## Repository layout

| Path | Contents |
| --- | --- |
| `src/core` | Daemon entry point, reactor, worker threads and writer, queue of the audit log, re-encryption, error model, threads, version + alloc helpers |
| `src/transform` | SQL parser, check of statements, encryption of parameters and decryption of rows, policy changes |
| `src/policy` | Signed policy and its storage, snapshots, setting up and upgrading the database |
| `src/crypto/backends` | OpenSSL + DET backends behind a facade vtable |
| `src/keyring` | Master key source, HKDF keyring |
| `src/db` | SQLite connections, meta tables, audit log, backup |
| `src/transport` | Listeners and connections of every kind, frame codec, token auth, connection state machine |
| `src/ctl` | `plungctl`: one file per group of commands, and `options.c` for the command line |
| `include/plung` | Public headers |
| `sdk/python` | Python SDK: PEP 249 driver, SQLAlchemy dialect, Django backend |
| `tests` | CTest unit/integration, conformance, fuzz, perf |
| `docs` | Guides, release notes, and the sources of the documentation site |
| `docs/v1` | Normative v1 documents |
| `docs/v1.1.0` | Design of re-encryption and specification of the control messages |
| `docs/v1.2.0` | Design of Unix domain sockets, named pipes and TLS |
| `packaging` | systemd unit, examples for Docker Compose and Kubernetes, text in the archives |
| `.github` | Workflows and their scripts, list of withdrawn releases |

## Building

Building plung requires CMake 3.25 or newer and a C11 compiler: GCC, Clang, or MSVC from
Visual Studio 2022 or newer.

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

The suites that need a daemon run once for each way to connect: `python.golden`,
`python.keys` and `python.sdk_daemon` over a port, and with `.local` and `.tls` at the end
over a socket or pipe and over TLS. So do the integration tests in C. `python.transports`
tests the connections themselves. Two of its tests need another user: on Linux they run if
you are root, on Windows with an account in `PLUNG_TEST_OTHER_ACCOUNT` and
`PLUNG_TEST_OTHER_PASSWORD`. CI does both.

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

The documentation site is generated with [Doxygen](https://www.doxygen.nl) from the
public headers in `include/plung`, the guides, the normative v1 documents and the pages
in [docs/doxygen](doxygen):

```sh
mkdir -p build/docs
doxygen docs/doxygen/Doxyfile
python3 docs/doxygen/check_links.py build/docs/html
```

Any undocumented public item, malformed comment or broken link is an error.

The start page and the landing page of each section are Markdown files in `docs/doxygen`.
To add a document to the site:

1. Add the file to `INPUT` in [Doxyfile](doxygen/Doxyfile) and to `PAGES` in
   [md_filter.py](doxygen/md_filter.py). Links to files that are not in `PAGES` are
   rewritten to the repository on GitHub.
2. Add an entry to the table on the landing page of exactly one section, in the form of
   the existing entries. It determines the position of the document in the navigation tree.

Planning documents are not part of the site.

### Container image

See [container.md](container.md).

## Testing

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

### Sanitizers (Linux)

```sh
cmake --preset sanitize-asan-ubsan   # AddressSanitizer + UndefinedBehaviorSanitizer
cmake --preset sanitize-tsan         # ThreadSanitizer (reactor/worker suite)
```

They run with the real crypto in the presets `openssl-asan-ubsan` and
`openssl-tsan`; `openssl-debug` is the build for valgrind. All three need
`VCPKG_ROOT`.

`tests/tsan.supp` and `tests/valgrind.supp` list the reports that are wrong, each
with its reason. They are only for code of others, never for plung's own.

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

## Audit events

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

## Security review

The [security review](security-review.md) states, for each guarantee of the
security model, the code that implements it and the test that verifies it, and lists the
remaining risks. A change to that code or to those tests must keep the review accurate.

## Release process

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

Only a maintainer performs this procedure. The pipeline publishes as soon as the tag is there, and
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
   all checks again, then the [gate](container.md#publication-rules), and
   publishes the documentation, the image and the files.
4. Verify the release in the same way as its users: [verify the files](installation.md#use-a-release)
   and the image, and follow the quickstart.

To withdraw a defective release, follow [Withdrawn releases](rollback.md).
