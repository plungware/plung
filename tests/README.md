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
| `unit/crypto/` | Facade, header, serialization, known-answer and tamper tests. `kat_vectors.inc` is extracted from the published files by `extract_vectors.py`. `make_golden_vectors.py` computes the vectors for plung's own formats, with an AES-GCM and AES-SIV of its own; `python.golden_vectors` checks that the committed files match it |
| `unit/keyring/` | Key file, keyring and snapshot tests. The tests that need real crypto are built only with OpenSSL |
| `harness/test_support.h` | Shared helpers: secret files with chosen permissions, a loopback client, threads, handle counting, a scan of the stack for leftover secrets |
| `integration/` | Tests over real loopback sockets, registered as `integration.<name>`: the I/O shim, the reactor (single thread, injected clock) and the echo server (reactor on its own thread). `layout_check.cmake` guards the directory tree, `static_openssl_check.cmake` the static OpenSSL linkage, `openssl_boundary_check.cmake` that OpenSSL is included in `src/crypto/backends/` only |
| `conformance/` | Golden wire vectors shared with every SDK (Phase 4) |
| `fuzz/` | libFuzzer harnesses with dictionary and committed corpus: the frame parser and connection state machine now, SQL parser and policy loader in Phase 3+. Each harness lands with its parser, not later. Builds without libFuzzer replay the corpus as `fuzz.<name>.replay` |
| `perf/` | Benchmarks (post-v1) |
| `python/` | pytest tests; `python.smoke` proves pytest runs through ctest, `python.daemon` starts the real `plung` and `plungctl` and talks to them with an independent client. The Phase 4 SDK grows here |

## Conventions

- C tests: include `<plung/...>` for the public API and `"plung_test.h"`
  for assertions; `main()` runs `PT_RUN(fn)` per case and returns
  `pt_report()` (CTest interprets the exit code).
- Register new tests in the directory's `CMakeLists.txt` with `add_test()`.
- Never commit a token or key file, not even a test one: tests generate them at
  run time. Only known-answer vectors contain fixed keys.
- Tests never sleep to wait for something; they poll with a generous limit, and
  time-dependent code takes an injected clock.
- Python: plain pytest discovery, no side effects outside `sdk/python` or
  `tests/python`.
- Memory-safety: the sanitizer presets (`cmake --preset sanitize-asan-ubsan`,
  `sanitize-tsan`) and the nightly valgrind job must stay green. Zero
  findings are required to merge (release-clearance gate 6).
