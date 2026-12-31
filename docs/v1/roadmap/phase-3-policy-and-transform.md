# Phase 3 — Policy & Transform

## Objective

Embed SQLite (WAL, per-worker connections, single-writer queue) and create the
meta tables, with HMAC-signed policy rows verified hard-fail at startup. Build
the RCU-snapshot Policy Registry and the Transform Engine (outbound
encrypt/bind, inbound decrypt/type), plus the prepared-statement cache, the
fail-closed parser fallback, one-transaction policy updates, and streaming
ROWS chunks.

## Entry criteria

- **Phase 1 exit green** (framing, reactor, error codes, accept loop on CI).
- **Phase 2 exit green** (crypto facade, backends, and keyring available,
  because the transform engine's encrypt/decrypt paths consume the facade).
- Phase 3's *storage/policy groundwork* (meta tables, registry skeleton) may
  start as soon as Phase 1 exits, in parallel with Phase 2 (see the
  parallelization notes in [README.md](README.md)), but **exit requires both
  prior phases**.

## Tasks by module

### `src/db/sqlite/` — embed & meta tables

- [ ] Embed SQLite (amalgamation via vcpkg/vendored) behind `src/db/sqlite/`;
  open in WAL mode with sane pragmas (`busy_timeout`, `synchronous=NORMAL`,
  foreign keys on).
- [ ] Per-worker connections: each of the bounded workers
  (N = cores, clamped 4–8) owns its own SQLite connection; connections are
  never shared across threads and **never touch sockets**.
- [ ] Single-writer queue: all write statements funnel through one writer
  queue so WAL has exactly one writer at a time; readers proceed in parallel.
- [ ] Meta tables DDL: `plunged_meta` (schema version, audit chain head),
  `plunged_policy`, `plunged_keyring`, `plunged_audit`; idempotent migration on
  startup driven by a version row in `plunged_meta`.
- [ ] Refuse to start on a database whose schema version is newer than this
  build supports: operator-safe error, database left unchanged.
- [ ] Back up before every schema upgrade: a consistent copy taken through
  SQLite (WAL included), with the same file permissions as the database and
  checked for integrity before the upgrade starts. If the backup fails, there is
  no upgrade and no start. The upgrade itself is one transaction. Backups are
  never deleted automatically.
- [ ] Document going back to an older version: stop the daemon, restore the
  backup, start the older build. Writes made after the upgrade are lost, and so
  are key, policy and audit changes. There are no reverse migrations.

### `src/policy/` — signed policy & registry

- [ ] Policy rows HMAC-signed with key `HKDF(master_key, "plung.policy-auth")`;
  every read path verifies the signature before use.
- [ ] Startup tamper verification: re-verify every `plunged_policy` row at
  boot; any bad signature/byte is a **hard fail** (refuse to start,
  operator-safe error, no policy values in the message).
- [ ] Policy Registry with RCU-style atomic snapshot swaps: build a new
  immutable snapshot off the write path, publish with one atomic pointer
  swap; readers (workers) never block and never observe a torn snapshot;
  retire old snapshots via epoch/refcount.
- [ ] Policy semantics, with one mode per column: **random** (default AEAD),
  **DET** (experimental flag from Phase 2), or **plaintext** (no encryption);
  columns absent from policy are handled per the fail-closed rule.

### `src/transform/` — transform engine

- [ ] Outbound pipeline: `param → colmap → encrypt → bind`. Column maps
  are SDK-declared and ordered: INSERT = bound columns; UPDATE = SET
  columns then nulls for WHERE; SELECT = ordered result columns.
- [ ] Inbound pipeline: `rows → decrypt → typed values` using the Phase 2
  canonical type deserializer (UTC datetime, decimal unscaled+scale,
  IEEE-754 float, NULL passthrough). NULL is never encrypted.
- [ ] Prepared-statement cache: `stmt_id` is `uint32`, LRU of 256 per
  connection, eviction issues `CLOSE`; cache keyed by (sql, colmap digest,
  policy snapshot version) so a policy swap invalidates safely.
- [ ] Parser fallback (`src/policy/`): minimal SQL parser for
  single-table INSERT/UPDATE and plain SELECT projections **only**. Anything
  else without an SDK colmap is **FAIL-CLOSED** with
  `POLICY_MAP_UNAVAILABLE` (never a silent pass-through).
- [ ] One-transaction policy-update + data-write: a policy change and its
  associated data write commit in one SQLite transaction (all-or-nothing).

### `src/core/` — reactor ↔ worker integration

- [ ] Reactor dispatches QUERY/PARAM frames to the bounded worker pool
  (N = cores 4–8). Workers return results that the reactor writes; workers
  **never touch sockets**.
- [ ] Row chunks flow to per-connection ring buffers with backpressure;
  a slow/large result occupies **one worker only**, never the reactor.
- [ ] Workers consume policy/keyring RCU snapshots without locks on the
  read path; single-writer queue serializes writes across workers.

### `tests/` — policy, transform, streaming

- [ ] Meta tables exist with expected schema; migration idempotent across
  restarts.
- [ ] Newer schema version: startup is refused and the file is unchanged.
- [ ] Upgrade safety: a failed backup or a failure in the middle of the upgrade
  leaves the old database usable; a restored backup opens with the older schema
  and its data still decrypts.
- [ ] Tampered policy row (flip one byte): startup hard-fails with
  operator-safe error.
- [ ] RCU swap concurrency test: readers during a policy swap see either old
  or new snapshot, never a mix (stress + assertion).
- [ ] Parser fallback matrix: supported single-table statements work with
  colmap; unsupported statement without colmap yields `POLICY_MAP_UNAVAILABLE`;
  no fail-open path exists (code-review checklist + test).
- [ ] One-transaction test: inject failure between policy update and data
  write, and check that neither is applied.
- [ ] Chunking: for results of 63/64/65 rows and a >64 KiB row set, chunk sizes
  are 64 rows or 64 KiB, whichever first; terminal `DONE` carries exact
  `row_count`.
- [ ] Stmt-cache LRU: 257th statement evicts oldest with `CLOSE`; eviction
  under policy swap re-prepares correctly.
- [ ] UPDATE with WHERE: SET columns encrypted, WHERE nulls matched per spec;
  SELECT ordered result columns decrypt in declared order.

## Deliverables / artifacts

- `src/db/sqlite/` embed with WAL, per-worker connections, single-writer
  queue, meta-table DDL (`plunged_meta`, `plunged_policy`, `plunged_keyring`,
  `plunged_audit`).
- `src/policy/` HMAC-signed policy rows, startup tamper hard-fail, RCU Policy
  Registry, minimal SQL parser fallback (fail-closed).
- `src/transform/` outbound/inbound pipelines, prepared-statement cache
  (uint32 `stmt_id`, LRU 256/conn, `CLOSE`), one-transaction policy update.
- Streaming protocol: ROWS chunks (64 rows / 64 KiB) + `DONE row_count`
  implemented and covered by tests.
- Policy/transform/streaming test suite under `tests/unit/` +
  `tests/integration/`.

## Exit criteria / acceptance tests

1. All Phase 3 tests green on Windows + Linux CI.
2. With a tampered `plunged_policy` row the process refuses to start. The error
   message is operator-safe (contains no policy values), asserted by content
   check.
3. Unsupported SQL without colmap yields `POLICY_MAP_UNAVAILABLE` and the
   connection sees an error frame; a grep-based fail-open audit finds no
   path that executes unmapped statements.
4. Chunking test: for every boundary (64 rows, 64 KiB, 65 rows) frame sizes
   and `DONE.row_count` match the spec exactly.
5. Stmt-cache test: the 257th distinct statement evicts the LRU entry and
   subsequent use still succeeds; `CLOSE` observed on eviction.
6. Concurrency test: N workers issue reads while a policy swap runs. All
   results are valid, with no crash and no torn snapshot (run under TSan/ASan
   where available).
7. One-transaction test: injected mid-transaction failure leaves policy and
   data unchanged.
8. Slow-query probe (preliminary): one worker executing a large query leaves
  the other workers responsive. Full isolation proof is in Phase 6.
9. Going back: a database from a newer version is refused and left unchanged; a
   failed backup or an interrupted upgrade leaves the old database usable; a
   restored backup works with the older schema.

## Risks & mitigations

| Risk | Mitigation |
|------|------------|
| WAL single-writer bottleneck under load | Single-writer queue with bounded depth + `busy_timeout`; measure in Phase 6 load test |
| RCU snapshot lifecycle bugs (use-after-free of retired snapshots) | Immutable snapshots + epoch/refcount retirement; TSan stress test in this phase |
| Parser fallback silently mis-maps a statement (fail-open) | Conservative grammar (reject anything not explicitly supported), `POLICY_MAP_UNAVAILABLE` default, fail-open audit test |
| Policy-swap vs in-flight statement cache entries | Cache keyed by policy snapshot version; swap bumps version and invalidates |
| Large results blow memory / stall reactor | Hard chunk caps (64 rows / 64 KiB) + per-connection ring buffers with backpressure |
| Meta-table migration drift across versions | Version row in `plunged_meta` + idempotent migration test |

## Estimated relative effort

**L**: 4–6 weeks. This phase integrates storage, policy, transform, and
concurrency. The RCU correctness and fail-closed guarantees need the most
review.
