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
| `unit/keyring/` | Key file and keyring tests. The tests that need real crypto are built only with OpenSSL |
| `unit/db/` | Settings of the database connections, new database files, and the audit log: its format, limits and damage of every kind |
| `unit/policy/` | Signed policy, its snapshots, and setting up, backing up and upgrading a database |
| `unit/transform/` | SQL parser, check and execution of statements, and policy changes on a real database |
| `harness/test_support.h` | Shared helpers: secret files with chosen permissions, a loopback client, threads, handle counting, a scan of the stack for leftover secrets |
| `harness/toy_crypto.h`, `harness/test_db.h`, `harness/test_server.h` | A crypto backend for builds without OpenSSL, which protects nothing; databases and message payloads; the complete daemon inside a test, with a record of the security events it reports |
| `harness/policy_tool.c` | `plung_test_policy`: sets the rule of a column from outside a test. It works like `plungctl policy set`, without its questions |
| `harness/codec_tool.c` | `plung_test_codec`: decodes and encodes the conformance vectors with the daemon's own codec |
| `integration/` | Tests over real loopback sockets, registered as `integration.<name>`: the I/O shim, the reactor (single thread, injected clock) the echo server (reactor on its own thread), the complete daemon with its workers, writer and database, the way of an event into the audit log, and the re-encryption of stored values. `layout_check.cmake` guards the directory tree, `static_openssl_check.cmake` the static OpenSSL linkage, `openssl_boundary_check.cmake` that OpenSSL is included in `src/crypto/backends/` only |
| `conformance/` | [Wire vectors](conformance/README.md) as data files, for every SDK: the bytes of the protocol, and `daemon.json` with what a daemon of known keys has to answer and to store. `compare_results.py` compares the results of two systems, which is how CI checks Windows against Linux |
| `fuzz/` | libFuzzer harnesses with dictionary and committed corpus: the frame parser with the connection state machine, the SQL parser with the check of statements, the policy loader, and the audit log. Each harness lands with its parser, not later. Builds without libFuzzer replay the corpus as `fuzz.<name>.replay`. [README.md](fuzz/README.md) says how to run them and what a failing input is for |
| `perf/` | Isolation and load of the reactor and the worker pool (`perf.test_isolation`, `perf.test_load`, `perf.test_rotation`), and two programs that only measure (`plung_baseline`, `sdk_baseline.py`); the numbers and how to read them are in [README.md](perf/README.md) |
| `python/` | pytest tests; `python.smoke` proves pytest runs through ctest, `python.daemon` starts the real `plung` and `plungctl` and talks to them with an independent client. `python.ctl` runs every command of `plungctl`, also next to a daemon and on damaged databases, and `python.canary` searches everything that comes out of the programs for what went in. `python.hardening` reads the built executables and the flags of every source file, and checks the C code for forbidden functions. `plung_daemon.py` is the way to start a daemon with a database, a policy and secrets, for any Python test. |
| `python/sdk/` | Tests of the Python SDK. `python.conformance` runs the wire vectors against the SDK and the C codec, `python.golden` is the [golden suite](conformance/README.md) against a real daemon of known keys — every frame in both directions and every stored ciphertext, recorded so that CI can compare Windows with Linux — `python.keys` searches the memory of a daemon and all that it writes for keys, `python.sdk` needs no daemon, and `python.sdk_daemon` uses a real one, also through SQLAlchemy, FastAPI and Django; `test_demo.py` looks into the database file |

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
