# Unit-test framework choice (Phase 0 spike, decided)

`roadmap/phase-0-foundation.md` locks **CTest** as the runner and asks for a
single-header C unit framework behind a thin wrapper. The choice was to be
spiked first, between two options:

- **Option A:** Unity (ThrowTheSwitch), vendored here.
- **Option B:** a minimal assert-based harness.

## Decision: Option B (minimal harness)

Phase 0 ships `tests/harness/plung_test.h`, a dependency-free, single-header
assert harness (`PT_CHECK`, `PT_CHECK_EQ_INT`, `PT_CHECK_STR_EQ`, `PT_RUN`,
`pt_report`). Rationale:

- Zero vendored code and zero license surface for Phase 0's smoke tests.
- It works offline and is identical on Windows/Linux CI.
- Test bodies include only the wrapper header and never see the framework.
  Adopting Unity (or CMocka, or Catch2-style C ports) later therefore changes
  one header and no test bodies, which is the lock-in mitigation the roadmap
  asks for.

If fixtures, parameterized suites, or mocking are ever needed, vendor Unity
under `tests/unit/third_party/unity/` (MIT) and reimplement
`plung_test.h` on top of it; no test body changes.
