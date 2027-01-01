# Phase 5 — Audit & ctl

## Objective

Implement the hash-chained audit subsystem (reactor-serial appends, bounded
MPSC queue, size caps, chain head in `plunged_meta`, 11 event types, no-value
logging rule) and the `plungctl` CLI (`rotate --check/--retire`,
`audit --verify`, `inspect`, `doctor --restore`, `RATE_LIMITED` behavior),
producing the evidence for clearance gates 1, 2 and the logging half of
gate 4.

## Status

Implemented. All exit criteria are met on Linux and Windows. How things that were
left open have been settled is under [Resolved ambiguities](#resolved-ambiguities).

## Entry criteria

- **Phase 3 exit green** (meta tables incl. `plunged_audit` exist, reactor +
  worker pool, policy registry, error codes available).
- Phase 4 may run in parallel. This phase touches `src/core`, `src/db/sqlite`
  and `src/ctl`, disjoint from `sdk/python` (see [README.md](README.md)).

## Tasks by module

### `src/core/` — audit emission (reactor-serial)

- [x] Audit events are appended **reactor-serially** (single ordering point on
  the reactor thread) so the chain sequence is deterministic.
  *Built with the queue as the ordering point and the writer thread as the only
  appender, see [Resolved ambiguities](#resolved-ambiguities).*
- [x] MPSC queue (depth 10 000) feeds the audit writer. On overflow the
  queue drops the oldest entry and emits an `AUDIT_OVERFLOW` event; it
  never blocks the reactor and never silently loses the signal.
- [x] Define the 11 event types (as locked in `docs/v1/wire-spec.md` /
  `docs/v1/security.md`) with their metadata fields: **metadata only, never
  values or key material** (no-value logging rule enforced at the type level:
  event structs carry ids/counts/codes, not column bytes).
- [x] Startup/rotational hooks emit the appropriate events (auth failures,
  policy tamper, key rotation, overflow, …).

### `src/db/sqlite/` — chain storage & caps

- [x] `plunged_audit` table: `seq`, `prev_hash`, `hash`, `event_type`,
  `ts`, `metadata` (value-free); each row's `hash =
  H(prev_hash || canonical_row)` forming the hash chain.
- [x] Chain head persisted in `plunged_meta` (updated in the same
  transaction as the append) so restarts continue the chain.
- [x] Caps: max 100 000 rows / 64 MB. Enforcement behavior is per spec
  (retire oldest with an `AUDIT_OVERFLOW` marker or refuse further appends;
  implement exactly what `docs/v1/wire-spec.md` states). Either way the cap
  is test-asserted and observable.

### `src/ctl/` — `plungctl`

- [x] `plungctl rotate --check`: inventory of stale `key_id`s, showing which
  `plunged_audit`-adjacent data rows are still encrypted under non-active DEKs
  (reads headers only, never decrypts values); exit code reflects
  "stale keys present".
- [x] `plungctl rotate --retire`: retire old DEKs from the keyring after
  `--check` reports zero stale rows (v1 rotation = decrypt-old/add-new only;
  no re-encrypt tool until v1.1).
- [x] `plungctl audit --verify`: stream-recompute the whole chain, report
  the **first** broken `seq` and exit non-zero on mismatch.
- [x] `plungctl inspect`: print the **verified** policy (signature checked
  via `HKDF(master_key, "plung.policy-auth")` before display); refuses to
  print unverified policy.
- [x] `plungctl doctor --restore`: restore/repair meta state (chain head,
  keyring row) from a consistent snapshot; operator-safe output only.
- [x] `RATE_LIMITED` behavior: when `plungctl` authenticates to a running
  daemon and hits the Phase 1 rate limiter, surface it as a distinct exit code
  + operator message (no retry storm, honors backoff).

### `tests/` — gates 1, 2, 4 evidence

- [x] **Gate 1, stale-key test**: encrypt under DEK A and rotate to DEK B;
  `rotate --check` inventories the A-rows; after re-encrypting, `--check`
  reports clean; `--retire` then removes A.
- [x] **Gate 2, chain verify + ordering test**: append events under
  concurrent load and check that `audit --verify` passes and `seq` is strictly
  ordered; flip one byte in any row and verify fails at that exact `seq`.
- [x] **Gate 4 (logging half), fuzz test**: fuzzed/random input payloads are
  fed through queries and error paths; assert **no log line and no error
  message ever contains input bytes** (search logs + all 12 error messages +
  all 11 event metadata for canary byte patterns).
- [x] Overflow test: drive >10 000 queued events; oldest dropped,
  `AUDIT_OVERFLOW` observed, reactor never blocks.
- [x] Cap test: grow `plunged_audit` past 100 000 rows / 64 MB; cap behavior
  asserted exactly as specified.
- [x] `plungctl` e2e: all five subcommands exercised against a live temp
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
   metadata, across all 12 codes and all 11 events.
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

## Resolved ambiguities

Where this file and the locked documents differed or left room, Phase 5 was built
as follows. The documents have been corrected since, so they no longer contain
some of the passages quoted here. Items marked **residual risk** are for the Phase 6 security review.
Nothing in the [wire specification](../wire-spec.md) had to change.

### Audit log

- **Who appends.** [Architecture §3.1](../architecture.md) has the reactor append
  and also forbids it to block, and a commit can block. The reactor and all other
  threads therefore put events into one queue, which fixes their order, and the
  writer thread appends them in that order, in transactions of their own. It does
  so between statements, never during a transaction of a client.
- **When the log cannot be written** (full disk, locked database), statements go
  on. Events stay in the queue, the operator gets a warning, and the writer tries
  again every second. Beyond 10,000 the oldest are dropped, and one
  `AUDIT_OVERFLOW` with their number is written in their place. What is still in
  the queue when the process dies is lost. **Residual risk:** an event is
  written shortly after what it reports, so a crash can lose the last ones.
- **Caps.** At 100,000 entries or 64 MiB the oldest 1 % is deleted, and an
  `AUDIT_OVERFLOW` entry records how many, the last number and its hash. The
  oldest remaining entry has to continue from there, or `--verify` fails. With the
  events of this version the number of entries is always reached first; the
  limit in bytes is tested with a smaller value.
- **What the chain proves.** It is a plain SHA-256, as
  [decision 11](../decisions.md) says. **Residual risk:** whoever can write to the
  database can compute a new chain, cut off the end together with the recorded
  head, or write an `AUDIT_OVERFLOW` that explains a missing beginning.
  `--verify` and `--list` print hashes, so that an operator can keep one
  elsewhere; the [installation guide](../../installation.md#audit-log) says so.
- **Events of later versions** do not stop `--verify`, and unknown fields are
  skipped. The chain covers the stored bytes, not their meaning.
- **`POLICY_TAMPERED` at the start** is printed and not logged: writing to a
  database that failed verification would change the evidence, and its audit
  table may be part of what was changed. While the daemon runs, it is logged.
- **No head.** Without the recorded hash of the last entry the daemon does not
  start, since it could not continue the chain. If the hash belongs to another
  entry, it starts with a warning and continues from the hash, so the break stays
  visible.
- **`value_tag`** ([security §7.1](../security.md)) is not implemented. There is no
  debug policy, and a hash of a short value can be guessed.
- **"Raw SQL on unprotected tables is audited"** ([architecture](../architecture.md),
  [integration](../integration.md)) has no event in the list of 11, so it is not.
- **`src/db/sqlite/`** holds only the build of SQLite. The chain is in
  `src/db/audit_log.c`, the queue in `src/core/auditor.c`.

### plungctl

- **No connection to the daemon.** plungctl opens the database itself. Commands
  that change the policy, the keys or plung's own data take an exclusive lock on
  the file: they fail while anybody else has it open, and a daemon does not start
  meanwhile. **Residual risk:** file locks do not work on some network file
  systems.
- **The only login** is that of `doctor --port`, with the handshake of the
  protocol. It is done once; `RATE_LIMITED` gives exit code 6.
- **`policy set TABLE.COLUMN MODE`** is the command for operators that no document
  names. Removing protection needs `--allow-plaintext`.
- **`rotate --add TABLE.COLUMN`** is new as well: the roadmap has DEK B but no way
  to make it. `audit --list` shows the entries.
- **`rotate --check`** also runs next to a daemon, and appends its event in a short
  transaction of its own.
- **`rotate --retire`** counts and removes in one transaction. It removes every key
  that is not in use, with one exception: the key with the highest number stays as
  decrypt-only, because new numbers follow the highest one and a number must
  never come back with another key. Values without a known key, or that are not
  encrypted, stop it.
- **`doctor --restore`** takes policy and keyring only from a verified copy with
  the same policy version, and only if all values have a key in it. It sets the
  head of the audit log only if the log contains the last entry of the copy. It
  never changes entries.
- **The keys leave the daemon process** ([security, I3](../security.md)) in the
  sense that plungctl loads the master key itself. It wipes it as the daemon does.

### Check against the principle CLASSIFIED

- Events have no field for a value, and metadata is written from that structure.
- plungctl prints literals, numbers and names of columns. It does not repeat
  arguments, paths, values or messages of SQLite.
- `tests/python/test_canary.py` puts a canary into values, SQL, tokens, paths and
  arguments and searches the log, all 12 error codes, the metadata of the events
  and the output of every command for it. `ENCRYPT_FAIL` cannot be caused from
  outside and is covered by `tests/integration/test_auditor.c`.
- Secrets are files. No option takes one on the command line.
