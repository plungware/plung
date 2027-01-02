# plung v1.1.0 — Key rotation with re-encryption

> **Status: implemented, not released.** Decision 17 is accepted. The v1.0 documents
> in [docs/v1](../v1/README.md) stay in force for everything else.

## Scope

| In v1.1.0 | Not in v1.1.0 |
| --- | --- |
| `plungctl rotate --reencrypt`: rewrite stored values that still use an old DEK | Rotating the master key (re-wraps DEKs and re-signs policy; rewrites no data) |
| Online operation for randomized columns | Automatic or timed rotation (rejected in [decisions.md §9](../v1/decisions.md#9-rotation-strategy-v1)) |
| A separate blocking mode for deterministic columns | Changing a column's mode, for example plaintext to encrypted |

- [reencrypt.md](reencrypt.md): what the job does, and what happens when something fails.
- [control.md](control.md): the messages between `plungctl` and the daemon.
- [Change the keys](../installation.md#change-the-keys): the guide for operators.

## Decision 17 — Re-encryption runs in the daemon, on operator request

Completes [decisions.md §9](../v1/decisions.md#9-rotation-strategy-v1), which
deferred the full re-encrypt to v1.1.

**Decision.** The daemon rewrites old values in small transactions through its
single-writer queue. `plungctl` only starts, watches and stops the job. The
ciphertext headers are the only record of progress.

**Rationale.**

- Keys never leave the daemon (invariant I3), so `plungctl` cannot do the work.
- One small transaction per batch keeps application writes flowing, and a crash
  loses at most the open batch.
- Every ciphertext names its key. A separate progress table could disagree with
  the data after a crash, and it would need a schema change.

**Rejected alternatives.**

- *One transaction for the whole database.* It blocks all writes for the whole
  run and lets the WAL grow without limit.
- *Re-encrypt on read.* Already rejected in decision 9.
- *An offline tool that opens the database file.* It would need the master key
  outside the daemon.

## Compatibility

- **Database:** no schema change. v1.0 can open a database during and after a
  re-encryption, because it finds each DEK by the `key_id` in the header.
- **Going back to v1.0:** stop the job, stop the daemon, start v1.0. No backup is
  needed for the format. If the daemon stops during a job, that stops the job, too.
  Checked with the published v1.0.0: it took over a database after a kill in the middle of
  a job, read every value, and its `rotate --check`, `rotate --retire`, `doctor` and
  `audit --verify` worked.
- **Audit:** adds one event, `ROTATE_REENCRYPT`, to the
  [11 events of v1.0](../v1/security.md#72-event-catalog-11-events). An older
  `plungctl audit --verify` must accept an unknown event name as long as the hash
  chain is intact. **v1.0 has to be built that way**, or going back would report
  a broken chain.
- **Protocol:** version 1.1 adds two messages that only `plungctl` uses
  ([control.md](control.md)). Clients that speak 1.0 work as before.
- **SDKs:** no change.

## Tasks

- [x] Settle the control channel between `plungctl` and the daemon. v1.0 has none:
  `rotate --add` and `rotate --retire` work on the file while the daemon is stopped, and
  that stays so. The channel is the wire protocol, see [control.md](control.md).
- [x] Batch scan, re-encryption on workers, compare-and-swap in the writer.
- [x] Start, status and stop commands; rate limit; dry run.
- [x] Blocking mode for deterministic columns.
- [x] `ROTATE_REENCRYPT` audit event.
- [x] Operator guide, including what re-encryption does not erase.

## Release gates

All six gates of [release-clearance.md](../v1/release-clearance.md) again, plus:

1. **Completeness.** After a run under concurrent inserts and updates,
   `rotate --check` reports no value under an old key, and every value decrypts
   to what it was or to what the application wrote since.
2. **Interruption.** The daemon is killed at each step of a batch. Every value
   still decrypts, and a new run completes.
3. **No lost update.** An application write that lands between reading and
   writing a batch always wins.
4. **Damaged values.** A value that fails authentication stays byte for byte as it
   was, is counted, and makes the run end with an error.
5. **Isolation.** Application write latency stays within a bound set from the v1.0
   load-test baseline while a job runs.
6. **Deterministic columns.** Equality search and `UNIQUE` constraints give correct
   results before, during and after the run.

What proves them, in `integration.test_reencrypt` unless it says otherwise:

| Gate | Tests |
| --- | --- |
| 1 | `test_under_load`: three clients write while the key changes four times |
| 2 | `test_crash`: the files as they are at three points of two batches; `test_daemon_stops`; `python.ctl`: `test_reencryption_survives_kills` |
| 3 | `test_client_wins`, and `test_under_load` |
| 4 | `test_damaged_values`, `test_many_damaged_values` |
| 5 | `perf.test_rotation`, with [numbers](../../tests/perf/README.md#clients-next-to-a-re-encryption) |
| 6 | `test_deterministic`: two clients search all the time while the key changes five times |

## Open questions

Both are settled.

1. Should master-key rotation be part of this release? **No.** It needs no work on the
   data and has nothing in common with this job. A suspected leak of the master key
   still needs both, so it stays open for a later release.
2. Should the job survive a daemon restart? **No.** The operator starts it again and it
   skips what is done.
