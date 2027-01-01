# Phase 0 — Foundation

## Objective

Stand up the repository skeleton, build system, CI pipeline, coding standards,
licensing files and test harness so that every later phase lands on a green,
reproducible Windows + Linux baseline with statically linked OpenSSL 3.x.

## Entry criteria

- None. This is the first phase.
- The project root exists and is under version control with a
  single `main` branch and clean history policy agreed (DCO sign-off).

## Tasks by module

### Repository layout (`src/`, `sdk/`, `include/plung/`, `tests/`, `docs/`)

- [x] Create the directory tree exactly as consumed by later phases:
  - `src/core/`: reactor, framing, auth, error frames (Phase 1)
  - `src/transform/`: transform engine, SQL parser fallback, stmt cache (Phase 3)
  - `src/policy/`: policy registry (Phase 3)
  - `src/crypto/backends/`: OpenSSL + DET backends (Phase 2)
  - `src/keyring/`: master key source, HKDF keyring (Phase 2)
  - `src/db/sqlite/`: SQLite embed, meta tables, single-writer queue (Phase 3)
  - `src/ctl/`: `plungctl` (Phase 5)
  - `sdk/`: SDKs, Python first (`sdk/python/` in Phase 4)
  - `include/plung/`: public headers (crypto facade, IO shim, error codes)
  - `tests/`: `unit/`, `conformance/`, `fuzz/`, `perf/`, `integration/`
  - `docs/`: `docs/v1/` and roadmap (this directory)
- [x] Add a stub `CMakeLists.txt` per directory defining target skeletons:
  `plung_core`, `plung_transform`, `plung_policy`, `plung_crypto_openssl`,
  `plung_keyring`, `plung_db`, `plungctl`. All link nothing yet and build empty.
- [x] Add `.gitignore` (build dirs, vcpkg artifacts, Python `__pycache__`,
  `.venv/`, IDE files).

### Build & dependencies (root `CMakeLists.txt`, `CMakePresets.json`, `vcpkg.json`)

- [x] CMake ≥ 3.25 with `CMakePresets.json` for `debug` / `release` on both
  Windows (MSVC) and Linux (gcc/clang); warnings-as-errors on project code.
- [x] `vcpkg.json` manifest mode pinning OpenSSL 3.x **static** via a committed
  vcpkg baseline (triplets: `x64-windows-static`, `x64-linux` static linkage);
  verify no system-OpenSSL fallback exists.
- [x] Options: `PLUNG_BUILD_TESTS`, `PLUNG_BUILD_CTL`, `PLUNG_BUILD_SDK_PYTHON`
  (off until Phase 4), static CRT on Windows.
- [x] Compiler/linker hardening flags for the core (both compilers). For
  GCC/Clang: `-Wall -Wextra -Werror`, `-fstack-protector-strong`,
  `-D_FORTIFY_SOURCE`, `-fstack-clash-protection`,
  `-Wl,-z,relro,-z,now`, C11. For MSVC: `/GS`, `/sdl`, `/guard:cf`.
- [x] Sanitizer build type in CMake (e.g. `PLUNG_SANITIZE=address,undefined`
  mapping to `-fsanitize=address,undefined -fno-omit-frame-pointer`) selectable
  on the Linux presets.
- [x] Top-level target `plung` (server) and `plungctl` wired into CTest later.

### CI skeleton (`.github/workflows/ci.yml`)

- [x] Matrix job on Windows (MSVC) and Linux (gcc + clang) that configures,
  builds, and runs `ctest` on every push/PR; vcpkg binary cache restored per
  job.
- [x] Format job: `clang-format --dry-run -Werror` over `src/`, `include/`,
  `tests/`.
- [x] Tidy job: `clang-tidy` on `src/` with the committed `.clang-tidy` config.
- [x] Sanitizer job: ASan + UBSan build (`PLUNG_SANITIZE=address,undefined`)
  runs `ctest` on every push/PR (Linux). Zero findings required to merge.
- [x] Nightly valgrind job: full test run under valgrind memcheck on a
  daily schedule; failures filed as blocking issues.
- [x] Artifacts: upload test logs on failure; badge-ready green `main`.

### Coding standards & governance (`docs/`, repo root)

- [x] Coding standard doc: C11, naming (`plung_` prefix, `snake_case`),
  ownership/lifetime rules for buffers, error-handling convention (return
  codes, no `errno` leakage across the wire), "no OpenSSL outside
  `src/crypto/backends/`" rule, plus the safe-C coding standard for the
  **pointless (memory security)** principle: bounded functions only
  (`snprintf`, explicit-length `memcpy`, `strlcpy`-style; no
  `strcpy`/`sprintf`/`strcat`/`gets`/`alloca`/VLAs), overflow-checked size
  arithmetic before every allocation, parser recursion-depth caps, no
  unchecked format strings (`-Wformat-security`). Referenced from
  `CONTRIBUTING.md`'s PR checklist (see [../decisions.md](../decisions.md)
  §14).
- [x] Root `LICENSE` is **Apache-2.0** for the core; note in `docs/` that
  `sdk/` is **MIT** (dual-license statement recorded for Phase 7 NOTICE).
- [x] `NOTICE` seed file (Apache-2.0 attribution placeholder; filled in
  Phase 7).
- [x] `CONTRIBUTING.md` with DCO sign-off requirement
  (`Signed-off-by:` enforced by a CI check) and PR checklist.
- [x] `SECURITY.md` contact pointer (full policy later in `docs/v1/`).

### Tooling config (repo root)

- [x] `.clang-format` (based on a mainstream style, 100-col limit) applied to
  the scaffold so `main` starts format-clean.
- [x] `.clang-tidy` (the `bugprone-*` and `cert-*` check sets plus
  concurrency checks, no false-positive-heavy sets) with a suppression list
  kept empty by default.
  *One check is off: it asks for the functions of C11 Annex K, such as `memcpy_s`, which
  glibc does not have.*

### Test harness (`tests/`)

- [x] **Choice (locked for v1):** CTest as the runner; a single-header,
  vendored C unit framework under `tests/unit/third_party/` (spike Unity vs a
  minimal assert-based harness first, and decide by end of week 1); Python side
  uses pytest for `sdk/python`.
- [x] Thin wrapper header `tests/harness/plung_test.h` so the framework can be
  swapped without touching test bodies (mitigates harness lock-in).
- [x] One smoke unit test per OS job proving the harness executes and reports
  through `ctest`.

## Deliverables / artifacts

- Complete directory tree with stub CMake targets that build.
- `CMakePresets.json` + `vcpkg.json` with pinned static OpenSSL 3.x.
- CI workflow green on `main` for Windows and Linux (build + test + format +
  tidy + sanitizer jobs) plus the nightly valgrind job.
- `LICENSE` (Apache-2.0), `NOTICE` seed, `CONTRIBUTING.md` (DCO), coding
  standard doc, `.clang-format`, `.clang-tidy`.
- Test harness (CTest + vendored C framework + pytest wiring) with smoke test.

## Exit criteria / acceptance tests

1. From a fresh clone and an empty cache, `cmake --preset release`, the build,
   and `ctest` all pass on both Windows and Linux CI jobs (proves vcpkg manifest
   is self-sufficient).
2. Build log shows OpenSSL 3.x linked **statically**; `ldd`/`dumpbin` show no
   runtime dependency on `libssl`/`libcrypto` or `libcrypto-3_*.dll`.
3. `clang-format --dry-run -Werror` and `clang-tidy` jobs are green on the
   scaffold code.
4. DCO check rejects a commit without `Signed-off-by:` and accepts one with it.
5. At least one unit test runs via `ctest` on each OS; pytest runs a trivial
   test under `tests/`.
6. All directories listed above exist with their stub targets. A scripted
   `tests/integration/layout_check` (or CI step) asserts the expected paths.
7. The ASan+UBSan CI job and the nightly valgrind job run and are green on the
   scaffold (memory-safety baseline established from Phase 0).

## Risks & mitigations

| Risk | Mitigation |
|------|------------|
| vcpkg static triplet mismatch (dynamic CRT vs static CRT link errors on MSVC) | Lock triplet + `VCPKG_LIBRARY_LINKAGE` in manifest; CI builds from cold cache weekly to catch drift |
| GCC/Clang/MSVC warning divergence breaks warnings-as-errors later | Turn on warnings-as-errors in Phase 0 across all three compilers, not later |
| Harness choice locks out future needs (fuzzing, threads) | Thin `plung_test.h` wrapper; fuzzing uses libFuzzer/AFL++ separately from the unit harness |
| CI cache hides broken cold builds | Scheduled weekly cold-cache build job |
| Licensing mistake (core Apache-2.0 vs SDK MIT) propagates | Record dual-license intent in `docs/decisions.md` immediately; NOTICE review re-done in Phase 7 |

## Estimated relative effort

**M**: one engineer, roughly 1–2 weeks. Tree, build, CI, and standards are
mechanical, but vcpkg static pinning across two OSes usually absorbs a few days
of iteration.
