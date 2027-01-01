# Contributing to plung

Thanks for helping build plung. This document sets out what every change must
follow: the coding standard, the sign-off rule, and the PR checklist.

## Principles

Every contribution must uphold the three project principles: **CLASSIFIED**,
**SECURE**, and **POINTLESS**. In practice that means no protected value and no
key in clear in the database, a log or an error message
([security.md §1.1](docs/v1/security.md)), fail-closed behavior, safe-C
everywhere in `src/`, and code that is clean under warnings-as-errors,
sanitizers, and `clang-tidy`.

## Development quickstart

```sh
cmake --preset debug          # or: release / sanitize-asan-ubsan (Linux)
cmake --build build/debug
ctest --test-dir build/debug --build-config Debug --output-on-failure
```

Format your changes before committing:

```sh
clang-format -i $(find src include tests -name '*.c' -o -name '*.h')
```

## Coding standard

The full standard is [docs/coding-standard.md](docs/coding-standard.md). These
parts are non-negotiable in review:

- **C11**, `plung_` prefix, `snake_case` naming; one concept per file under
  the module layout in [docs/v1/architecture.md](docs/v1/architecture.md).
- **Safe-C subset** (mandatory for all of `src/`, per
  [decisions.md §14](docs/v1/decisions.md#14-memory-safety-hardening-standard-principle-pointless)):
  - **Bounded functions only.** `snprintf`, explicit-length `memcpy`,
    `strlcpy`-style copies. **Forbidden:** `strcpy`, `sprintf`, `strcat`,
    `gets`, `alloca`, VLAs (variable-length arrays).
  - **Checked size arithmetic.** Use the overflow-checked allocation wrappers
    (`plung_malloc` / `plung_calloc` / `plung_size_mul` / `plung_size_add`
    from `include/plung/plung_alloc.h`) before every allocation; no implicit
    size wraps.
  - **No unchecked format strings.** `-Wformat-security` is on; format
    strings are always literals.
  - **Parser recursion depth caps** on every recursive path (frame parser,
    SQL fallback parser, policy loader).
- **No OpenSSL outside `src/crypto/backends/`.** Crypto goes through the
  facade vtable only ([decisions.md #6](docs/v1/decisions.md#6-crypto-backend)).
- **Error handling:** return codes, no `errno` leakage across the wire; error
  messages never contain input bytes.
- **Tests:** every behavior change ships with a test under `tests/unit/` or
  `tests/integration/`. A new parser ships with its fuzz harness in
  `tests/fuzz/` from the start.

## Static analysis gates

CI runs `clang-tidy` with the check sets in [.clang-tidy](.clang-tidy):
`bugprone-*`, `cert-*`, `clang-analyzer-*`, `concurrency-*`, `misc-*`,
`performance-*`, with warnings treated as errors, and `clang-format --dry-run -Werror`.

`cert-*` and `bugprone-*` are enforced as part of release gate 6 (memory
safety); see [release-clearance.md](docs/v1/release-clearance.md). A finding in
these sets is a release blocker, so fix it before review and don't suppress it.
The suppression list in `.clang-tidy` is kept empty by default; adding an
exclusion requires a comment justifying it and a maintainer's approval.

CI also runs AddressSanitizer + UndefinedBehaviorSanitizer and ThreadSanitizer
on every push, and valgrind nightly and for every release tag.
**Zero sanitizer findings are required to merge.**

One `clang-analyzer` check, `insecureAPI.DeprecatedOrUnsafeBufferHandling`, is
disabled in [.clang-tidy](.clang-tidy), with a comment explaining why. It
rejects `memcpy`/`memset`/`memmove`/`snprintf`, which are the bounded functions
the safe-C subset mandates. It wants the C11 Annex K `*_s` variants, which are
optional in the standard and not available on our targets. The checks that flag
the *unbounded* functions (`strcpy`, `strcat`, `sprintf`, `gets`;
`insecureAPI.strcpy` etc.) remain enabled, as do all of `bugprone-*`, `cert-*`,
`concurrency-*`, `misc-*`, and `performance-*`.

## DCO sign-off

All commits must carry a `Signed-off-by:` line certifying the
[Developer Certificate of Origin](https://developercertificate.org/).
Use `git commit -s`, or add the trailer yourself (leaving aside
`git config commit.gpgsign`-style hooks):

```sh
git commit -s -m "your message"
```

which appends:

```
Signed-off-by: Your Name <your.email@example.com>
```

By signing off you certify:

```
Developer Certificate of Origin
Version 1.1

Copyright (C) 2004, 2006 The Linux Foundation and its contributors.

Everyone is permitted to copy and distribute verbatim copies of this
license document, but changing it is not allowed.


Developer's Certificate of Origin 1.1

By making a contribution to this project, I certify that:

(a) The contribution was created in whole or in part by me and I
    have the right to submit it under the open source license
    indicated in the file; or

(b) The contribution is based upon previous work that, to the best
    of my knowledge, is covered under an appropriate open source
    license and I have the right under that license to submit that
    work with modifications, whether created in whole or in part
    by me, under the same open source license (unless I am
    permitted to submit under a different license), as indicated
    in the file; or

(c) The contribution was provided directly to me by some other
    person who certified (a), (b) or (c) and I have not modified
    it.

(d) I understand and agree that this project and the contribution
    are public and that a record of the contribution (including
    all personal information I submit with it, including my
    sign-off) is maintained indefinitely and may be redistributed
    consistent with this project or the open source license(s)
    involved.
```

The CI `dco` job rejects any pull request whose commits lack this trailer.

## Pull request checklist

- [ ] Every commit has a `Signed-off-by:` trailer, added with `git commit -s`
      (CI enforces it).
- [ ] `clang-format` clean over `src/`, `include/`, `tests/` (CI enforces).
- [ ] `clang-tidy` clean for `bugprone-*`, `cert-*`, `clang-analyzer-*`,
      `concurrency-*`, `misc-*`, `performance-*` (CI enforces; gate 6).
- [ ] Warnings-as-errors clean on GCC, Clang, and MSVC (CI builds all three).
- [ ] New/changed behavior covered by tests; `ctest` green.
- [ ] Safe-C subset respected: no `strcpy`/`sprintf`/`strcat`/`gets`/
      `alloca`/VLAs; all allocations go through the checked wrappers;
      format strings are literals.
- [ ] Parser changes include a recursion-depth cap and a fuzz target.
- [ ] Public headers documented; the docs job accepts no Doxygen warning (CI
      enforces).
- [ ] ASan+UBSan and TSan jobs green (CI enforces).
- [ ] `docs/v1/` changes are discussed first, because normative documents are
      versioned and owned per their README.

## Licensing

Contributions are accepted under the core license **Apache-2.0** (SDKs under
`sdk/` are **MIT**). The DCO sign-off above is required in addition to any
license grant; do not add code with incompatible licenses (including
GPL-only code) or vendored dependencies without maintainer review.
