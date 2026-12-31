# plung v1.1.0 — Key rotation with re-encryption

> **Status: proposed.** Nothing described here is implemented. The v1.0
> documents in [docs/v1](../v1/README.md) stay in force until decision 16 below
> is accepted. Work starts after v1.0.0 has been released.

## Scope

| In v1.1.0 | Not in v1.1.0 |
| --- | --- |
| `plungctl rotate --reencrypt`: rewrite stored values that still use an old DEK | Rotating the master key (re-wraps DEKs and re-signs policy; rewrites no data) |
| Online operation for randomized columns | Automatic or timed rotation (rejected in [decisions.md §9](../v1/decisions.md#9-rotation-strategy-v1)) |
| A separate blocking mode for deterministic columns | Changing a column's mode, for example plaintext to encrypted |

The design is in [reencrypt.md](reencrypt.md).

## Decision 16 — Re-encryption runs in the daemon, on operator request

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
  needed for the format.
- **Audit:** adds one event, `ROTATE_REENCRYPT`, to the
  [11 events of v1.0](../v1/security.md#72-event-catalog-11-events). An older
  `plungctl audit --verify` must accept an unknown event name as long as the hash
  chain is intact. **v1.0 has to be built that way**, or going back would report
  a broken chain.
- **SDKs:** no change.

## Tasks

- [ ] Settle the control channel between `plungctl` and the daemon. It must be the
  one `rotate --retire` uses in v1.0, not a second one.
- [ ] Batch scan, re-encryption on workers, compare-and-swap in the writer.
- [ ] Start, status and stop commands; rate limit; dry run.
- [ ] Blocking mode for deterministic columns.
- [ ] `ROTATE_REENCRYPT` audit event.
- [ ] Operator guide, including what re-encryption does not erase.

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

## Open questions

1. Should master-key rotation be part of this release? It is a smaller job, but a
   suspected leak of the master key needs both.
2. Should the job survive a daemon restart? This proposal says no: the operator
   starts it again and it skips what is done.
