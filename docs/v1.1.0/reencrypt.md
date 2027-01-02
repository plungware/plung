# Re-encryption design (v1.1.0)

> **Status: implemented, not released.** See [README.md](README.md) for scope, decision
> and gates, and [control.md](control.md) for the messages.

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

`--check`, `--dry-run` and `--retire` read the database themselves and need
`--database`. The others ask the running daemon and need `--port` and `--token-file`.
All but `--status` need the master key.

- One job at a time. A second start is refused.
- `--max-rows-per-second` limits the load. The default is no fixed limit, but
  application writes go first (§4).
- `--status` also tells how the last job ended, until the daemon stops. Its exit code is 4
  if values were left because they cannot be decrypted, and 1 after any other failure.
- The target is the DEK that is primary for the column when the job starts. If
  that changes during the run, the job stops with an error; it never mixes targets.
  A change of another column does not matter.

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
   The transaction first compares the version of the policy with the one the batch
   was made with. If it differs, the batch is thrown away and read again.
4. **Repeat** until the end of the table.
5. **Verify.** Scan again from the start until a full pass finds no old key. This
   catches a write that was sealed before the key switch and committed late, and
   rows that moved because `VACUUM` renumbered a table without an
   `INTEGER PRIMARY KEY`.

New writes use the target key throughout, so the number of old values only goes
down and the loop ends. Tables declared `WITHOUT ROWID` use their primary key
instead of `rowid`. If columns of a table are called `rowid`, `_rowid_` and `oid`, all
three, and there is no `INTEGER PRIMARY KEY`, nothing names a row of it, and the job
fails.

### Side effects to prevent

- **Triggers.** Re-encryption changes no logical value, so triggers must not fire.
  The writer uses a second connection for this job with triggers switched off
  (`SQLITE_DBCONFIG_ENABLE_TRIGGER`). Only one of the two connections is ever in
  a transaction, so there is still a single writer.
- **Row count and "last modified" data** in application columns stay untouched.

## 4. Load

| Setting | Value | Reason |
| --- | --- | --- |
| Batch | 256 values or 1 MiB, whichever first | short write transactions |
| Scan | ends after 4,096 rows or 50 ms, also with few values or none | the worker is free again |
| Workers | 1 | the other workers keep serving clients |
| Priority | a batch waits while application writes wait, but for 8 of them at most | applications go first, and the job still finishes |
| Priority of the scan | waits while clients wait for a worker, but for 50 ms at most | the same |
| WAL | the job pauses while more than 16,384 pages wait for a checkpoint, because a reader holds it up | bounded disk use |
| `--max-rows-per-second` | four batches per second | even load |

[Measured](../../tests/perf/README.md#clients-next-to-a-re-encryption), most writes take no
longer next to the job. The slowest 1 % take longer: with one client from 3 instead of 1.3 ms
on, with 16 clients from 20 instead of 14 ms on.

## 5. Deterministic columns

A deterministic column cannot change keys row by row. While two keys are in use:

- `WHERE ssn = ?` is encrypted under one key and misses rows under the other;
- a `UNIQUE` constraint does not see that two ciphertexts hold the same value.

So these columns are left out unless `--include-deterministic` is given. Then,
one column at a time:

1. A single transaction makes a new DEK, rewrites all values and switches the policy
   row to the new key ([decisions.md §7](../v1/decisions.md#7-policy-atomicity)). Writes
   wait; reads continue on their snapshot.
2. After the commit, the new policy snapshot is published.

This is the same change as `rotate --add`, without stopping the daemon. So **every run
gives these columns a new key**, also if all values already have the current one.

Between steps 1 and 2 a query could use the old key on new data and wrongly find
nothing. Every statement therefore compares the policy version stored in the database,
inside its own read transaction, with the version it was encrypted for, and starts over
if they differ. v1.0 does that already.

Here a value that cannot be decrypted undoes the change of the whole column: equality
search needs all values under one key. The job goes on with the next column and ends with
an error.

`--dry-run` reports the row count of each such column so that the operator can
plan the pause.

## 6. Failures

| Event | Result |
| --- | --- |
| Daemon stops or crashes | The open batch rolls back. All values stay readable. Start the job again. |
| A value fails authentication | It is left unchanged and counted, and `DECRYPT_FAIL` is audited, for 100 values of a job at most. The job goes on and ends with an error. |
| A value is not encrypted at all | The same. |
| Old DEK missing | The same, for each value that needs it. |
| Disk full or `SQLITE_BUSY` beyond the timeout | The batch rolls back and the job stops with an error. |
| Policy changes for a column in progress | The job stops with an error. |
| The keyring has no room for the new key of a deterministic column | The column stays as it is. The job goes on and ends with an error. |

`plungctl rotate --status` lists the row ids of up to 100 failed values on the operator's
terminal. They
never go into the audit log or the daemon log, because a row id may itself be
application data, such as a customer number.

## 7. Audit

`ROTATE_REENCRYPT` is written for each column when the work on it starts, finishes, stops
or fails. It carries `table.column`, the target `key_id`, the number of values and the
phase: field 10 of the entry, with 1 to 4 for these four. There is no event per row,
because that would push real events out of the capped log.

## 8. What re-encryption does not erase

In the database file, SQLite overwrites what the job replaces (`secure_delete`), and when
the job has ended, the daemon empties the WAL as soon as no reader needs it. Old
ciphertext can still survive

- in free pages that another program left behind, until `VACUUM`;
- in database backups, file-system snapshots and replicas;
- on the disk below the file system, for example on an SSD.

This matters if the old DEK leaked. The [operator guide](../installation.md#change-the-keys)
has the steps. A backup contains its own keyring, so it can be restored for as long as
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
