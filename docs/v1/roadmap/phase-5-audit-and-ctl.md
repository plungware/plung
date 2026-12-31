# Phase 5 — Audit & ctl

## Objective

Implement the hash-chained audit subsystem (reactor-serial appends, bounded
MPSC queue, size caps, chain head in `plunged_meta`, 11 event types, no-value
logging rule) and the `plungctl` CLI (`rotate --check/--retire`,
`audit --verify`, `inspect`, `doctor --restore`, `RATE_LIMITED` behavior),
producing the evidence for clearance gates 1, 2 and the logging half of
gate 4.

## Entry criteria

- **Phase 3 exit green** (meta tables incl. `plunged_audit` exist, reactor +
  worker pool, policy registry, error codes available).
- Phase 4 may run in parallel. This phase touches `src/core`, `src/db/sqlite`
  and `src/ctl`, disjoint from `sdk/python` (see [README.md](README.md)).

## Tasks by module

### `src/core/` — audit emission (reactor-serial)

- [ ] Audit events are appended **reactor-serially** (single ordering point on
  the reactor thread) so the chain sequence is deterministic.
- [ ] MPSC queue (depth 10 000) feeds the audit writer. On overflow the
  queue drops the oldest entry and emits an `AUDIT_OVERFLOW` event; it
  never blocks the reactor and never silently loses the signal.
- [ ] Define the 11 event types (as locked in `docs/v1/wire-spec.md` /
  `docs/v1/security.md`) with their metadata fields: **metadata only, never
  values or key material** (no-value logging rule enforced at the type level:
  event structs carry ids/counts/codes, not column bytes).
- [ ] Startup/rotational hooks emit the appropriate events (auth failures,
  policy tamper, key rotation, overflow, …).

### `src/db/sqlite/` — chain storage & caps

- [ ] `plunged_audit` table: `seq`, `prev_hash`, `hash`, `event_type`,
  `ts`, `metadata` (value-free); each row's `hash =
  H(prev_hash || canonical_row)` forming the hash chain.
- [ ] Chain head persisted in `plunged_meta` (updated in the same
  transaction as the append) so restarts continue the chain.
- [ ] Caps: max 100 000 rows / 64 MB. Enforcement behavior is per spec
  (retire oldest with an `AUDIT_OVERFLOW` marker or refuse further appends;
  implement exactly what `docs/v1/wire-spec.md` states). Either way the cap
  is test-asserted and observable.

### `src/ctl/` — `plungctl`

- [ ] `plungctl rotate --check`: inventory of stale `key_id`s, showing which
  `plunged_audit`-adjacent data rows are still encrypted under non-active DEKs
  (reads headers only, never decrypts values); exit code reflects
  "stale keys present".
- [ ] `plungctl rotate --retire`: retire old DEKs from the keyring after
  `--check` reports zero stale rows (v1 rotation = decrypt-old/add-new only;
  no re-encrypt tool until v1.1).
- [ ] `plungctl audit --verify`: stream-recompute the whole chain, report
  the **first** broken `seq` and exit non-zero on mismatch.
- [ ] `plungctl inspect`: print the **verified** policy (signature checked
  via `HKDF(master_key, "plung.policy-auth")` before display); refuses to
  print unverified policy.
- [ ] `plungctl doctor --restore`: restore/repair meta state (chain head,
  keyring row) from a consistent snapshot; operator-safe output only.
- [ ] `RATE_LIMITED` behavior: when `plungctl` authenticates to a running
  daemon and hits the Phase 1 rate limiter, surface it as a distinct exit code
  + operator message (no retry storm, honors backoff).

### `tests/` — gates 1, 2, 4 evidence

- [ ] **Gate 1, stale-key test**: encrypt under DEK A and rotate to DEK B;
  `rotate --check` inventories the A-rows; after re-encrypting, `--check`
  reports clean; `--retire` then removes A.
- [ ] **Gate 2, chain verify + ordering test**: append events under
  concurrent load and check that `audit --verify` passes and `seq` is strictly
  ordered; flip one byte in any row and verify fails at that exact `seq`.
- [ ] **Gate 4 (logging half), fuzz test**: fuzzed/random input payloads are
  fed through queries and error paths; assert **no log line and no error
  message ever contains input bytes** (search logs + all 10 error messages +
  all 11 event metadata for canary byte patterns).
- [ ] Overflow test: drive >10 000 queued events; oldest dropped,
  `AUDIT_OVERFLOW` observed, reactor never blocks.
- [ ] Cap test: grow `plunged_audit` past 100 000 rows / 64 MB; cap behavior
  asserted exactly as specified.
- [ ] `plungctl` e2e: all five subcommands exercised against a live temp
  database in CI (both OSes).

## Deliverables / artifacts

- Audit subsystem: reactor-serial appends, MPSC 10k drop-oldest +
  `AUDIT_OVERFLOW`, caps (100k rows / 64 MB), hash chain, head in `plunged_meta`,
  11 value-free event types.
- `plungctl` with `rotate --check`, `rotate --retire`, `audit --verify`,
  `inspect`, `doctor --restore`, `RATE_LIMITED` handling.
- Gate 1/2/4 evidence tests under `tests/integration/` + `tests/fuzz/`
  (canary-input leak test).

## Exit criteria / acceptance tests

1. **Gate 1 green**: stale-key test passes. `rotate --check` lists stale
   `key_id`s after rotation and reports clean post-re-encrypt; `--retire`
   succeeds only when clean.
2. **Gate 2 green**: `audit --verify` passes on a clean chain (ordering
   asserted under concurrency) and pinpoints single-byte tamper at the
   correct `seq`; chain head survives process restart.
3. **Gate 4 (logging) green**: canary fuzz across queries/errors/events shows
   zero occurrences of input bytes in logs, error `msg` fields, and audit
   metadata, across all 10 codes and all 11 events.
4. Overflow: >10k queued events give drop-oldest + exactly one `AUDIT_OVERFLOW`
   signal, reactor latency unaffected (asserted by a probe).
5. Caps enforced at 100 000 rows / 64 MB with the specified behavior.
6. `plungctl` subcommands all pass e2e on Windows + Linux; `RATE_LIMITED`
   yields its distinct exit code without retry storming.
7. `inspect` refuses to print an unsigned/tampered policy row.

## Risks & mitigations

| Risk | Mitigation |
|------|------------|
| Audit hashing on the hot reactor path adds latency | Cheap incremental hash + MPSC offload; only the serial append/commit is on-reactor; measured in Phase 6 load test |
| Drop-oldest loses security-relevant events under attack | Cap sized (10k) above normal peak; `AUDIT_OVERFLOW` is itself a chain event and an alerting hook; documented residual risk in `docs/v1/security.md` |
| Chain verify cost grows unbounded | Streaming verify (constant memory); timing measured and reported by `audit --verify` |
| `plungctl` blocking on a live database lock | Read-only open with `busy_timeout`; verify/inspect use snapshots |
| Value leakage via audit metadata (accidental field addition) | Value-free event structs + canary fuzz test as a permanent CI gate |
| `--retire` used prematurely (data still on old key) | `--retire` refuses when `--check` inventory is non-empty (hard precondition, tested) |

## Estimated relative effort

**M**: 2–3 weeks. The audit chain and caps are contained. `plungctl` is five
subcommands plus e2e tests. The gate evidence tests must be done before the
phase can exit.
