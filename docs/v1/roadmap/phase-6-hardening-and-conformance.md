# Phase 6 — Hardening & Conformance

## Objective

Run the full conformance/golden suite against `sdk/python`, fuzz the frame
parser and the error-message leak surface, prove slow-query isolation and
connection-pool behavior, complete a security review against the
`docs/v1/security.md` invariants, and demonstrate identical results on
Windows and Linux. This closes clearance gates 3, 4, 5, 6 and re-confirms
1–2.

## Status

Done. Every check passed on GitHub in
[the complete run for 354fa68](https://github.com/plungware/plung/actions/runs/53218744664),
also valgrind, the long fuzzing runs and the comparison of Windows with Linux. How things that were left open have been
settled is under [Resolved ambiguities](#resolved-ambiguities).

## Entry criteria

- **Phase 4 exit green** (Python SDK, type fidelity, e2e demo, first
  conformance slice).
- **Phase 5 exit green** (audit chain, `plungctl`, gate 1/2 evidence tests).
- `docs/v1/security.md` exists with its invariants enumerated (review
  checklist input).

## Tasks by module

### `tests/conformance/` — golden suite vs `sdk/python` (gate 5 + gate 3)

- [x] Frame cap: 1 MiB accepted, 1 MiB + 1 rejected with the designated
  error, asserted byte-level through the SDK.
- [x] Chunking: ROWS split at 64 rows / 64 KiB boundaries; `DONE.row_count`
  exact for 63/64/65-row and large-BLOB sets.
- [x] Stmt-cache LRU eviction gives `INTERNAL`: exceed 256 cached statements
  per connection, evict, and assert the spec-defined `INTERNAL` behavior on
  the evicted-handle path.
- [x] Version negotiation mismatch gives `VERSION_MISMATCH`: SDK offering a
  disjoint range receives `VERSION_MISMATCH` (+ `FATAL_CONN`) and maps it to
  the correct PEP 249 exception.
- [x] UTC datetime: naive/aware handling per spec; encoded as int64 µs
  UTC; round-trip asserts tz-aware UTC equality across both OSes.
- [x] Decimal encoding: unscaled int64 + uint8 scale (0–18) exact;
  no float intermediary; golden vectors match server bytes.
- [x] DET 4 vectors (gate 3):
  1. **encrypt-determinism**: same plaintext + key gives identical ciphertext;
  2. **cross-SDK-vector**: fixed vector produced by the core matches the
     SDK-produced bytes;
  3. **distinct-plaintext-differs**: different inputs give different
     ciphertexts;
  4. **NULL-not-encrypted**: NULL emits no ciphertext/header.
- [x] Re-run the Phase 4 slice (error mapping, `NOT_SEARCHABLE`, NULL
  round-trip) as part of the frozen golden suite.

### `tests/fuzz/` — fuzzing (gates 4 + 6)

- [x] All three fuzz targets are in place and green
  (*and a fourth one for the audit log, which Phase 5 added*):
  1. Frame parser: libFuzzer (Linux ASan/UBSan) + a Windows equivalent
     run; dictionary seeded from the wire spec; harness already live since
     Phase 1.
  2. SQL fallback parser (`src/transform`).
  3. Policy loader (`src/policy`).
- [x] Corpus curation: committed corpora per target, dictionary files
  from the wire spec / policy format, seeds deduplicated, and a documented
  process for promoting crash inputs into regression seeds.
- [x] Error-message leak check: fuzzed inputs flow through queries, auth,
  policy and audit paths; assertion that no log line, no error `msg`, and no
  audit metadata contains the canary input bytes (extends the Phase 5 canary
  test across the full surface).
- [x] Fuzz schedule: continuous short runs per commit in CI + nightly long
  runs (budget recorded in the phase report).
  *60 seconds for each target and change on Linux and Windows, 30 minutes a night
  on Linux, see [tests/fuzz/README.md](../../../tests/fuzz/README.md).*

### `tests/` — sanitizer & concurrency suite (gate 6)

- [x] ASan + UBSan: full test suite runs under
  `PLUNG_SANITIZE=address,undefined` on every commit (Linux); zero findings
  required to merge.
- [x] ThreadSanitizer concurrency suite: reactor/worker/policy/keyring
  paths run under TSan; clean required.
- [x] Nightly valgrind job green on the full suite.
- [x] `clang-tidy` `bugprone-*` + `cert-*` clean on `src/`.

### `tests/perf/` — isolation & load

- [x] Slow-query isolation: a query returning a large result occupies
  exactly one worker, and a second client's small query completes within an
  asserted latency bound while the first is streaming (proves the reactor and
  remaining 3–7 workers are unaffected).
- [x] Load test of connection pool behavior: N = cores (4–8) workers under
  concurrent clients; assert queue depth bounds, backpressure (ring buffers),
  no dropped frames, bounded memory, and graceful `RATE_LIMITED`/queue-full
  behavior at saturation; record throughput/latency baselines.

### `docs/` + security review

- [x] Security review pass against every invariant listed in
  `docs/v1/security.md` (loopback+token, constant-time auth, no crypto in
  SDKs, fail-closed mapping, no value logging, DET experimental gating,
  key-file hardening, error-message hygiene, single-writer/RCU claims,
  memory-hardened core I8). Each invariant gets a verdict + linking test;
  findings filed as issues and fixed or explicitly accepted in
  `docs/v1/decisions.md`.
  *The result is the [security review](../../security-review.md); the accepted risks are
  [decision 16](../decisions.md#16-accepted-risks-of-v1).*
- [x] Memory-safety checklist added to the security review pass
  (invariant I8): safe-C subset conformance spot-check, hardening flags
  present on both compilers, ASan/UBSan/TSan jobs green, all three fuzz
  targets green incl. no-input-in-messages, clang-tidy bugprone+cert clean,
  valgrind nightly clean, zeroization/`mlock`/1 MiB cap verified.

### CI — Windows + Linux parity

- [x] Parity run: the entire golden suite executes on both OSes and
  produces **identical** results (same vectors, same error codes, same
  ciphertext bytes); any divergence is a release blocker.

## Deliverables / artifacts

- Frozen conformance/golden suite under `tests/conformance/` covering frame,
  chunk, stmt-cache, version, UTC/decimal, DET-4 and SDK error mapping.
- Fuzz targets for all three parsers (frame, SQL fallback, policy loader) +
  committed corpora under `tests/fuzz/` with CI jobs (ASan/UBSan on Linux,
  equivalent on Windows).
- Sanitizer evidence for gate 6: ASan+UBSan and TSan job history, nightly
  valgrind run, clang-tidy bugprone+cert clean, zero-findings sign-off.
- Perf tests: slow-query isolation + connection-pool load test with recorded
  baselines under `tests/perf/`.
- Security review report (invariant, verdict, test link) and any resulting
  fixes/decision entries.
- Windows/Linux parity report.

## Exit criteria / acceptance tests

1. **Gate 5 green**: on both OSes, golden suite vs `sdk/python` passes for frame
   cap, chunking, stmt-cache eviction (`INTERNAL`), version mismatch
   (`VERSION_MISMATCH`), UTC datetime, decimal encoding.
2. **Gate 3 green**: the 4 DET vectors pass, with the DET policy flag
   required (flag-off rejection also asserted).
3. **Gate 4 green**: frame-parser fuzz runs the fixed budget with zero
   crashes/leaks; no-input-in-messages fuzz passes across all 12 codes and
   all 11 events (extends gates already seeded in Phase 5).
4. **Gates 1–2 re-confirmed**: Phase 5 rotate/audit evidence tests re-run
   green inside this phase's full suite.
5. **Gate 6 green**: ASan+UBSan clean on all tests, TSan clean on the
   concurrency suite, all three fuzz targets green (frame, SQL fallback
   parser, policy loader) incl. the no-input-in-messages check, clang-tidy
   bugprone+cert clean, valgrind nightly clean, and **zero sanitizer findings
   signed off**.
6. Slow-query isolation: second client's p99 latency stays under the asserted
   bound while a large result streams. The test is deterministic (barrier-based,
   not sleep-based).
7. Load test: pool behavior within bounds at N = 4–8 workers; no dropped
   frames; memory bounded; baselines recorded for regression comparison.
8. Security review: every `docs/v1/security.md` invariant (incl. I8) has a
   verdict and a linked test; zero open critical/high findings.
9. **Parity**: identical golden results on Windows and Linux (report
   published in the PR).

## Risks & mitigations

| Risk | Mitigation |
|------|------------|
| Flaky timing-based isolation/load tests | Deterministic barriers and event hooks instead of sleeps; retry budget of 0, with any flake treated as a test bug to fix |
| Late fuzz findings destabilize the schedule | Start nightly fuzz jobs from Phase 1 onward (they only *gate* here); keep corpus growing continuously |
| Perf baselines noisy on shared CI runners | Pin runner class, record distributions (p50/p99) not single numbers, compare with tolerance |
| Security review finds systemic issues late | Run a shadow review during Phase 3–4 (informal), formal pass here; invariants already mapped to tests as they were built |
| Windows/Linux divergence (WSAPoll, datetime, file perms) | Parity suite treats any divergence as blocker; per-OS deltas documented only if explicitly allowed by the wire spec |

## Estimated relative effort

**L**: 3–4 weeks. The golden suite is broad, fuzzing needs wall-clock budget,
and the security review plus divergence fixes typically surface a final round
of work.

## Resolved ambiguities

Where this file and the other documents differed or left room, Phase 6 was built
as follows. Nothing in the [wire specification](../wire-spec.md) had to change.

### Golden suite

- **What is frozen.** `tests/conformance/daemon.json` has the keys, requests,
  answers and stored ciphertexts. A generator writes it from the specification and
  shares no code with plung. The suite fails if the file and the generator differ.
- **All codes.** Three codes were added after this file was written, so the suite
  covers 12 instead of 10, and it fails if one has not been seen.
- **"Identical results"** means every byte of every frame in both directions and
  every stored deterministic ciphertext. Random ciphertexts differ by design;
  their length and header are compared. CI compares the results of Windows with
  those of Linux, also with the sanitizers.

### Load and isolation

- **Turns.** The reactor sends up to four frames of a result before it looks after
  the other connections. Otherwise small answers wait for a large result.
- **A client that sends without reading** stays connected. Requests that the daemon
  has not got to wait in the socket, so they take no memory in the daemon.
- **A full queue** has no code of its own. After 30 seconds the client gets
  `DB_ERROR` with the flag for errors that may be retried. `RATE_LIMITED` is only
  for logins.
- **Time limits in these tests** only end a test that hangs. The one exception is
  the bound for the slowest answers next to a stream: 5 seconds, far above the
  measured values, because valgrind is included.
- **Baselines** are in [tests/perf/README.md](../../../tests/perf/README.md). CI does
  not compare them, because its machines differ.

### Memory

- **The keys that stay** (KEK, policy-auth key and token) are in memory pages of
  their own, which are locked and left out of core dumps. If the system refuses the lock, the daemon goes on.
- **SQLite** may use 1 GiB in total. A statement that needs more fails with
  `DB_ERROR`, and the others go on.

### Checks

- **valgrind** runs with `--fair-sched=yes`. It executes one thread at a time, and
  without the option a thread that computes all the time can keep the others
  waiting until it ends.
