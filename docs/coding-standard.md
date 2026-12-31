# plung Coding Standard

This is the normative coding standard for the C core. It implements the three
principles (**CLASSIFIED**, **SECURE**, **POINTLESS**) and the locked
decisions in [docs/v1/decisions.md](../docs/v1/decisions.md), especially #14,
the memory-safety hardening standard. Rationale and rejected alternatives are
recorded there; use this file as the checklist when writing and reviewing code.

## 1. Language and toolchain

- **C11** (the `gnu11` dialect on GCC/Clang, so POSIX/WinSock APIs stay
  reachable behind the platform shims). No compiler extensions outside the
  documented dialect without a comment justifying them.
- Warnings are errors: `-Wall -Wextra -Werror -Wformat-security` (GCC/Clang),
  `/W4 /WX /sdl /GS` (MSVC). Code must build clean on **all three**.
- `clang-format` (LLVM-based, 100 columns; see `.clang-format`) and
  `clang-tidy` (`.clang-tidy`) are mandatory and enforced in CI.

## 2. Naming and layout

- Prefix everything public with `plung_`; types `plung_snake_case_t` if a
  typedef is used; macros `PLUNG_SNAKE_CASE`.
- Functions, variables, files: `snake_case`. One concept per file; file name
  matches the primary symbol.
- Module layout follows
  [docs/v1/architecture.md](../docs/v1/architecture.md). Code lives in the
  directory owning that responsibility, never a grab-bag `util.c`.

## 3. Safe-C subset (principle: pointless) — MANDATORY for all of `src/`

1. **Bounded functions only.**
   - Allowed: `snprintf`, `memcpy` with an explicit, checked length,
     `memmove`, `memcmp`, `strlcpy`-style bounded copies (a checked helper
     where the platform lacks `strlcpy`).
   - **Forbidden:** `strcpy`, `sprintf`, `strcat`, `gets`, `alloca`,
     variable-length arrays (VLAs). These are rejected in review and by
     compiler flags where possible (`/sdl` on MSVC).
2. **Checked size arithmetic before every allocation.**
   - All allocation goes through `include/plung/plung_alloc.h`:
     `plung_malloc`, `plung_calloc` (explicit `count * size` overflow check
     performed before allocating), `plung_free`, plus `plung_size_mul` /
     `plung_size_add` for any size computation feeding an allocation or a
     wire length.
   - Wrappers **fail closed**: overflow, zero-sized request, or OOM ⇒
     `NULL`, never a wrapped-around allocation.
   - No implicit size wraps anywhere: every `a * b` or `a + b` that can
     overflow is routed through the checked helpers.
3. **No unchecked format strings.**
   - `-Wformat-security` is on. Format strings are always literals; never
     pass a variable, input, or translated string as a format argument.
4. **Parser recursion depth caps** on every recursive path (frame parser,
   SQL fallback parser, policy loader). The cap is a named constant, and
   exceeding it is a hard error rather than a truncation.
5. **Memory hygiene:** key material is zeroized (`explicit_bzero` /
   `SecureZeroMemory`) on release; secrets live in files with restrictive
   permissions, never in environment variables
   ([decisions.md #10](../docs/v1/decisions.md#10-master-key-source)); the
   1 MiB frame cap is a hard allocation bound
   ([security.md §8.5](../docs/v1/security.md)).

## 4. Ownership, buffers, and lifetimes

- Every buffer has an owner: the allocator of a buffer frees it. No
  cross-module frees of borrowed pointers.
- Functions that return allocated memory document ownership in their header
  comment (`/* caller frees with plung_free() */`); out-parameters document
  the buffer's required size and who provides it.
- Lengths are `size_t` on the wire-facing boundary; conversions to smaller
  types are explicit and range-checked.
- Bounded per-connection buffers only, with no unbounded growth of in-memory
  queues, logs, or caches. The model is the bounded worker queue and audit caps
  in [decisions.md #8](../docs/v1/decisions.md#8-concurrency-model).

## 5. Errors

- Functions return a `plung_`-prefixed status enum / `int`; `0` = success
  unless a header says otherwise, negative = error. No `errno` value is ever
  sent on the wire or stored. Translate it at the boundary.
- Error and log messages are **operator-safe**: never input bytes, never
  plaintext values, never SQL text
  ([wire-spec §9](../docs/v1/wire-spec.md), gate 4). Fixed strings or
  literal formats only. This is part of the classified principle
  ([security.md §1.1](../docs/v1/security.md)).
- Fail closed: ambiguity, a missing key, a tampered signature, or failed
  verification produces an explicit error, never a permissive fallback.

## 6. Crypto boundaries

- **No OpenSSL includes or calls outside `src/crypto/backends/`** (and the
  facade). No hand-rolled cryptography anywhere. Use AEAD only, via the
  facade vtable ([decisions.md #6](../docs/v1/decisions.md#6-crypto-backend)).
- The SDKs do no crypto at all ([decisions.md #2](../docs/v1/decisions.md#2-sdk-does-no-crypto)).

## 7. Concurrency

- The reactor thread never blocks and never does CPU-bound work.
- Policy/keyring reads go through RCU snapshots; SQLite writes go through
  the single-writer queue. No new locks on the hot read path.
- Any new shared state must be exercised by the TSan suite.

## 8. Testing

- Every behavior change ships with a test. Unit tests include only
  `tests/harness/plung_test.h` (the framework seam) and register through
  CTest.
- Parsers ship with a libFuzzer harness in `tests/fuzz/`. The harness lands
  with the parser, not later ([decisions.md #14](../docs/v1/decisions.md#14-memory-safety-hardening-standard-principle-pointless)).

## 9. Enforcement

| Control | Where |
| --- | --- |
| Warnings-as-errors (GCC/Clang/MSVC) | every CI build |
| `clang-format --dry-run -Werror` | CI format job |
| `clang-tidy` (`bugprone-*`, `cert-*`, `clang-analyzer-*`, `concurrency-*`, `misc-*`, `performance-*`) | CI tidy job; **gate 6** |
| ASan + UBSan every commit; TSan for concurrency; nightly valgrind | CI; **gate 6** |
| Fuzz targets green | **gate 6** |

See [release-clearance.md](../docs/v1/release-clearance.md) for the gates
and [CONTRIBUTING.md](../CONTRIBUTING.md) for the PR checklist.
