# Re-encryption design (v1.1.0)

> **Status: proposed.** See [README.md](README.md) for scope, decision and gates.

## 1. Why rotate stored data

In v1.0, rotation adds a new DEK for new writes, and old values keep the old
one. Rewriting them is needed to:

- retire a DEK that may have leaked, or that a policy limits in age;
- stay far below the limit of 2^32 random-nonce encryptions under one AES-GCM
  key (NIST SP 800-38D §8.3).

## 2. Operator view

```sh
plungctl rotate --check                      # what is stored under which key
plungctl rotate --reencrypt --dry-run        # rows and bytes that would change
plungctl rotate --reencrypt                  # start, for all randomized columns
plungctl rotate --reencrypt --column t.ssn   # start, for one column
plungctl rotate --status                     # progress of the running job
plungctl rotate --stop                       # stop after the current batch
plungctl rotate --check                      # must report no old key
plungctl rotate --retire                     # as in v1.0, refused before that
```

- One job at a time. A second start is refused.
- `--max-rows-per-second` limits the load. The default is no fixed limit, but
  application writes always go first (§4).
- The target is the DEK that is primary for the column when the job starts. If
  that changes during the run, the job stops with an error; it never mixes targets.

## 3. Algorithm for randomized columns

For each column whose policy uses AES-256-GCM or ChaCha20-Poly1305:

1. **Scan.** A worker reads a batch in primary-key order from a WAL snapshot and
   keeps the values whose header names a key other than the target. `NULL` is
   skipped (invariant I6).
2. **Re-encrypt.** The worker opens each value with its old DEK and seals it with
   the target DEK and a new random nonce, with the same `table.column` as
   associated data. The plaintext buffer is wiped after each value.
3. **Write.** The single writer updates the batch in one transaction, and each row
   only if the column still holds the exact old bytes:

   ```sql
   UPDATE t SET ssn = :new WHERE rowid = :id AND ssn = :old
   ```

   A row that no longer matches was changed by the application and is skipped.
4. **Repeat** until the end of the table.
5. **Verify.** Scan again from the start until a full pass finds no old key. This
   catches a write that was sealed before the key switch and committed late, and
   rows that moved because `VACUUM` renumbered a table without an
   `INTEGER PRIMARY KEY`.

New writes use the target key throughout, so the number of old values only goes
down and the loop ends. Tables declared `WITHOUT ROWID` use their primary key
instead of `rowid`.

### Side effects to prevent

- **Triggers.** Re-encryption changes no logical value, so triggers must not fire.
  The writer uses a second connection for this job with triggers switched off
  (`SQLITE_DBCONFIG_ENABLE_TRIGGER`). Only one of the two connections is ever in
  a transaction, so there is still a single writer.
- **Row count and "last modified" data** in application columns stay untouched.

## 4. Load

| Setting | Proposed default | Reason |
| --- | --- | --- |
| Batch | 256 rows or 1 MiB, whichever first | short write transactions |
| Workers | 1 | the other workers keep serving clients |
| Priority | a batch is queued only when no application write is waiting | applications go first |
| WAL | checkpoint between batches when it passes a limit | bounded disk use |

If application writes never pause, one batch is let through after a fixed number
of them, so that the job still finishes. The defaults are starting points and
need measuring.

## 5. Deterministic columns

A deterministic column cannot change keys row by row. While two keys are in use:

- `WHERE ssn = ?` is encrypted under one key and misses rows under the other;
- a `UNIQUE` constraint does not see that two ciphertexts hold the same value.

So these columns are left out unless `--include-deterministic` is given. Then,
one column at a time:

1. The new DEK is created, but the column's policy still names the old one.
2. A single transaction rewrites all values and switches the policy row to the new
   key ([decisions.md §7](../v1/decisions.md#7-policy-atomicity)). Writes wait;
   reads continue on their snapshot.
3. After the commit, the new policy snapshot is published.

Between steps 2 and 3 a query could use the old key on new data and wrongly find
nothing. Every statement on a deterministic column must therefore compare the
policy version stored in the database, inside its own read transaction, with the
version it was encrypted for, and start over if they differ.

`--dry-run` reports the row count of each such column so that the operator can
plan the pause.

## 6. Failures

| Event | Result |
| --- | --- |
| Daemon stops or crashes | The open batch rolls back. All values stay readable. Start the job again. |
| A value fails authentication | It is left unchanged and counted, and `DECRYPT_FAIL` is audited. The job goes on and ends with an error. |
| Old DEK missing | The same, for each value that needs it. |
| Disk full or `SQLITE_BUSY` beyond the timeout | The batch rolls back and the job stops with an error. |
| Policy changes for a column in progress | The job stops with an error. |

`plungctl` can list the row ids of failed values on the operator's terminal. They
never go into the audit log or the daemon log, because a row id may itself be
application data, such as a customer number.

## 7. Audit

`ROTATE_REENCRYPT` is written when a job starts, finishes, stops or fails. It
carries `table.column`, the target `key_id` and the number of rows. There is no
event per row, because that would push real events out of the capped log.

## 8. What re-encryption does not erase

Old ciphertext can survive in places the job does not rewrite:

- free pages of the database file and the WAL, until they are overwritten;
- database backups, file-system snapshots and replicas.

This matters if the old DEK leaked. The operator guide must say so and give the
steps: re-encrypt, checkpoint and truncate the WAL, `VACUUM`, then replace old
backups. A backup contains its own keyring, so it can be restored for as long as
the master key it was made with exists.

## 9. Tests

- Property test: random writes, deletes and updates during a job, compared with a
  plain copy of the expected values.
- Kill the daemon at fixed points: after the scan, after sealing, before and
  after the commit.
- Triggers, `WITHOUT ROWID` tables, tables without an `INTEGER PRIMARY KEY`, and
  a `VACUUM` between batches.
- Equality search and `UNIQUE` on a deterministic column with parallel readers.
- TSan on the job together with a policy change; no plaintext left in worker
  buffers.
