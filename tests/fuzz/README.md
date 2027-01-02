# Fuzzing

Five targets, one for each parser that reads data from outside:

| Target | Reads | Also checked |
| --- | --- | --- |
| `fuzz_frame_parser` | the bytes of a client, with and without a login | the result does not depend on how the stream is cut; limits hold; every answer is a correct frame with a fixed text |
| `fuzz_sql_parser` | SQL text and column maps | protected columns only ever hold ciphertext or NULL; no row contains stored ciphertext; every error is a fixed text |
| `fuzz_policy_loader` | the tables with the policy and the keys | only an unchanged or a correctly signed policy is accepted |
| `fuzz_audit_log` | the audit log | only an unchanged or a recomputed chain is intact |
| `fuzz_tls` | the bytes of a client on a TLS address, before, during and after a handshake | nobody without a certificate gets past the handshake; limits hold |

`fuzz_tls` needs the real OpenSSL: use the preset `fuzz-openssl`, with `VCPKG_ROOT` set as in
the [installation guide](../../docs/installation.md#build-on-linux), and `build/fuzz-openssl`
in place of `build/fuzz`. Windows runs the other four.

The comment at the top of each file describes its input. Targets never print
what they read.

## Run one

Linux, with Clang, AddressSanitizer and UndefinedBehaviorSanitizer:

```sh
cmake --preset fuzz && cmake --build --preset fuzz
mkdir -p build/fuzz/work
build/fuzz/tests/fuzz/fuzz_sql_parser -max_total_time=60 -timeout=10 \
  -malloc_limit_mb=2 -max_len=4096 -dict=tests/fuzz/sql_parser.dict \
  build/fuzz/work tests/fuzz/corpus/sql_parser
```

Windows, with MSVC and AddressSanitizer, in Git Bash. Visual Studio needs the
component "C++ AddressSanitizer":

```sh
cmake --preset fuzz-windows && cmake --build --preset fuzz-windows
mkdir -p build/fuzz-windows/work
build/fuzz-windows/tests/fuzz/RelWithDebInfo/fuzz_sql_parser.exe \
  -max_total_time=60 -timeout=10 -malloc_limit_mb=2 -max_len=4096 \
  -dict=tests/fuzz/sql_parser.dict build/fuzz-windows/work tests/fuzz/corpus/sql_parser
```

New inputs go into the first directory; the corpus stays as it is.

All other builds replay the corpus and 5000 pseudo-random inputs with CTest, as
`fuzz.<name>.replay`.

## When CI runs them

| When | How long for each target |
| --- | --- |
| every push and pull request | 60 seconds on Linux, 60 seconds on Windows |
| every night | 30 minutes on Linux |

A crash, a report of a sanitizer, a leak, an input that takes longer than 10
seconds or a single allocation above 2 MiB fails the run. The input that did it is
an artifact of the run, named `fuzz-<target>`.

The nightly run keeps what it learns: its inputs are merged into a small set and
cached for the next night.

## Corpus and dictionaries

- `corpus/<target>/` holds the seeds. `make_corpus.py` writes them from the
  descriptions in the specification; run it after a change of a format.
- `<target>.dict` holds words of the format for the fuzzer: frame headers, limits
  and versions from the wire specification, SQL words, names and fields in the
  policy and the audit log.
- The test `python.fuzz_corpus` fails if a seed is out of date, if two files of a
  target are equal, or if a file is longer than the limit in CI.

## When a run fails

1. Get the input: `crash-…`, `leak-…`, `timeout-…` or `oom-…` from the artifact or
   from the directory you started the target in.
2. See it again: `fuzz_<target> <file>`. Every build can do this, also one with a
   debugger.
3. Make it smaller: `fuzz_<target> -minimize_crash=1 -runs=100000 <file>`.
4. Fix the cause in the parser, not in the target. Write a unit test with the
   smallest form of the problem.
5. Copy the small input to `corpus/<target>/` under a name that says what was wrong,
   such as `update-from-nested-view`, not under its hash. From now on every
   build replays it. It must not contain anything from a real database; if you are
   not sure, build the input by hand.
6. If the problem can be used by an attacker, follow
   [SECURITY.md](../../SECURITY.md) before you push anything.

To take inputs that only reach new code, and did not crash, merge them so that no
two cover the same thing:

```sh
fuzz_<target> -merge=1 tests/fuzz/corpus/<target> build/fuzz/work
```

Give the new files names, and keep only those that stand for a case that the
seeds do not have.
