# tests

Run everything through CTest from the build tree:

```sh
ctest --test-dir build/debug --output-on-failure
# or: ctest --preset debug
```

## Layout

| Path | Contents |
| --- | --- |
| `harness/plung_test.h` | Thin test-framework wrapper. Test bodies include **only** this, so the framework behind it can be swapped (roadmap Phase 0 decision; see `unit/third_party/README.md`) |
| `unit/` | C unit tests, one executable per file, registered as `unit.<name>` |
| `integration/` | End-to-end tests (echo-server test arrives in Phase 1); `layout_check.cmake` guards the directory tree, `static_openssl_check.cmake` the static OpenSSL linkage |
| `conformance/` | Golden wire vectors shared with every SDK (Phase 4) |
| `fuzz/` | libFuzzer harnesses for the frame parser (Phase 1), SQL parser and policy loader (Phase 3+). Each harness lands with its parser, not later |
| `perf/` | Benchmarks (post-v1) |
| `python/` | pytest tests; `python.smoke` proves pytest runs through ctest. The Phase 4 SDK grows here |

## Conventions

- C tests: include `<plung/...>` for the public API and `"plung_test.h"`
  for assertions; `main()` runs `PT_RUN(fn)` per case and returns
  `pt_report()` (CTest interprets the exit code).
- Register new tests in the directory's `CMakeLists.txt` with `add_test()`.
- Python: plain pytest discovery, no side effects outside `sdk/python` or
  `tests/python`.
- Memory-safety: the sanitizer presets (`cmake --preset sanitize-asan-ubsan`,
  `sanitize-tsan`) and the nightly valgrind job must stay green. Zero
  findings are required to merge (release-clearance gate 6).
