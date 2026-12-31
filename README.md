# plung

plung is open-source security middleware that sits between your application
and your database. It provides transparent bidirectional field-level
encryption: every sensitive value is encrypted before it reaches storage and
decrypted automatically on read. A single daemon process owns all crypto and
policy. The per-language SDKs are small drop-in database drivers that do no
crypto.

The documentation index is [docs/v1/README.md](docs/v1/README.md). Start with
[architecture.md](docs/v1/architecture.md), then read
[decisions.md](docs/v1/decisions.md).

## Three principles

1. **OPEN SOURCE.** The core is Apache-2.0 licensed and the SDKs are MIT.
   Everything that protects your data can be read, audited, and forked.
2. **SECURE.** plung fails closed everywhere. A missing key, a tampered
   policy, failed AEAD verification, or an ambiguous column map causes a
   refusal; the daemon never degrades to plaintext
   (see [security.md](docs/v1/security.md)).
3. **POINTLESS.** The C core is memory-hardened. A mandatory safe-C subset,
   compile-time hardening flags, sanitizers, and fuzzing are release gates
   (see [decisions.md §14](docs/v1/decisions.md#14-memory-safety-hardening-standard-principle-pointless)).

## Status

Phase 0 (foundation) is in progress. The repository skeleton, build system,
CI, coding standards, and test harness are in place. Some source for the next
two phases is also in the tree, without unit tests so far:

- **Phase 1:** the frame codec and socket shim in `src/transport`, which are
  not part of the CMake build yet, and the public headers for auth and the
  reactor.
- **Phase 2:** the crypto facade, type serialization, the OpenSSL and DET
  backends, the master key file source, and the keyring.

The `plung` and `plungctl` executables are placeholders. The policy engine,
SQL parser, audit log, and SDKs have no implementation yet; they arrive in
Phases 3–5 ([roadmap](docs/v1/roadmap/README.md)).

## Building

You need CMake ≥ 3.25 and a C11 compiler (MSVC 2022+, GCC, or Clang).

```sh
# configure + build + test (works on Windows and Linux)
cmake --preset release
cmake --build build/release --config Release
ctest --test-dir build/release --build-config Release --output-on-failure
```

The presets are `debug`, `release`, and (Linux only) `sanitize-asan-ubsan` and
`sanitize-tsan`. They are defined in [CMakePresets.json](CMakePresets.json).

### Dependencies (vcpkg, static)

Phase 0 consumes no external libraries. The SQLite amalgamation is vendored
under [`third_party/sqlite/`](third_party/sqlite/README.md) to keep the daemon
a single binary ([decisions.md #5](docs/v1/decisions.md#5-storage-engine)).

OpenSSL 3.x is pinned in the [vcpkg.json](vcpkg.json) manifest and is first
consumed in Phase 2. A build that uses it must use the vcpkg toolchain with a
static triplet. Falling back to a system OpenSSL is forbidden by
[decisions.md #6](docs/v1/decisions.md#6-crypto-backend). Configure with:

```sh
# Windows (MSVC), static CRT + static OpenSSL:
cmake -S . -B build -A x64 ^
  -DCMAKE_TOOLCHAIN_FILE=%VCPKG_ROOT%\scripts\buildsystems\vcpkg.cmake ^
  -DVCPKG_TARGET_TRIPLET=x64-windows-static

# Linux, static linkage:
cmake -S . -B build \
  -DCMAKE_TOOLCHAIN_FILE=$VCPKG_ROOT/scripts/buildsystems/vcpkg.cmake \
  -DVCPKG_TARGET_TRIPLET=x64-linux
```

The CMake configure step fails with a clear error if a dynamic Windows triplet
is used or if `PLUNG_WITH_OPENSSL=ON` is set outside vcpkg.

### Sanitizers (Linux)

```sh
cmake --preset sanitize-asan-ubsan   # AddressSanitizer + UndefinedBehaviorSanitizer
cmake --preset sanitize-tsan         # ThreadSanitizer (reactor/worker suite)
```

Zero sanitizer findings are required to merge
([release-clearance gate 6](docs/v1/release-clearance.md)).

## Repository layout

| Path | Contents |
| --- | --- |
| `src/core` | Reactor, framing, auth, config, error model, version + alloc helpers |
| `src/transform` | Minimal C SQL parser, column-map resolution (Phase 3) |
| `src/policy` | Policy engine, RCU snapshots, signed rows (Phase 3) |
| `src/crypto/backends` | OpenSSL + DET backends behind a facade vtable (Phase 2) |
| `src/keyring` | Master key source, HKDF keyring (Phase 2) |
| `src/db` | SQLite embed, WAL, single-writer queue (Phase 3) |
| `src/transport` | Loopback listener, token auth, frame codec (Phase 1) |
| `src/ctl` | `plungctl` CLI (Phase 5) |
| `include/plung` | Public headers |
| `sdk/python` | First SDK, PEP 249 (Phase 4) |
| `tests` | CTest unit/integration, conformance, fuzz, perf |
| `docs/v1` | Normative v1 documentation and roadmap |

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) for the safe-C coding standard. DCO
sign-off is required, with a `Signed-off-by:` line on every commit. Report
security issues via [SECURITY.md](SECURITY.md), never in public issues.

## License

Apache-2.0 for the core ([LICENSE](LICENSE)); MIT for the language SDKs under
`sdk/`. See [NOTICE](NOTICE) for third-party attributions (OpenSSL,
Apache-2.0; SQLite, public domain).
