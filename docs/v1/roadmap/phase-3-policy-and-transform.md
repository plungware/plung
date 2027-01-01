# Phase 3 — Policy & Transform

## Objective

Embed SQLite (WAL, per-worker connections, single-writer queue) and create the
meta tables, with HMAC-signed policy rows verified hard-fail at startup. Build
the RCU-snapshot Policy Registry and the Transform Engine (outbound
encrypt/bind, inbound decrypt/type), plus the prepared-statement cache, the
fail-closed parser fallback, one-transaction policy updates, and streaming
ROWS chunks.

## Status

Implemented, and all exit criteria are met. How things that were left open have
been settled is under [Resolved ambiguities](#resolved-ambiguities), and what the
next phases build on under [Interfaces for Phases 4 and 5](#interfaces-for-phases-4-and-5).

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

- [x] Embed SQLite (amalgamation via vcpkg/vendored) behind `src/db/sqlite/`;
  open in WAL mode with sane pragmas (`busy_timeout`, `synchronous=NORMAL`,
  foreign keys on).
- [x] Per-worker connections: each of the bounded workers
  (N = cores, clamped 4–8) owns its own SQLite connection; connections are
  never shared across threads and **never touch sockets**.
- [x] Single-writer queue: all write statements funnel through one writer
  queue so WAL has exactly one writer at a time; readers proceed in parallel.
- [x] Meta tables DDL: `plunged_meta` (schema version, audit chain head),
  `plunged_policy`, `plunged_keyring`, `plunged_audit`; idempotent migration on
  startup driven by a version row in `plunged_meta`.
- [x] Refuse to start on a database whose schema version is newer than this
  build supports: operator-safe error, database left unchanged.
- [x] Back up before every schema upgrade: a consistent copy taken through
  SQLite (WAL included), with the same file permissions as the database and
  checked for integrity before the upgrade starts. If the backup fails, there is
  no upgrade and no start. The upgrade itself is one transaction. Backups are
  never deleted automatically.
- [x] Document going back to an older version: stop the daemon, restore the
  backup, start the older build. Writes made after the upgrade are lost, and so
  are key, policy and audit changes. There are no reverse migrations.

### `src/policy/` — signed policy & registry

- [x] Policy rows HMAC-signed with key `HKDF(master_key, "plung.policy-auth")`;
  every read path verifies the signature before use.
- [x] Startup tamper verification: re-verify every `plunged_policy` row at
  boot; any bad signature/byte is a **hard fail** (refuse to start,
  operator-safe error, no policy values in the message).
- [x] Policy Registry with RCU-style atomic snapshot swaps: build a new
  immutable snapshot off the write path, publish with one atomic pointer
  swap; readers (workers) never block and never observe a torn snapshot;
  retire old snapshots via epoch/refcount.
- [x] Policy semantics, with one mode per column: **random** (default AEAD),
  **DET** (experimental flag from Phase 2), or **plaintext** (no encryption);
  columns absent from policy are handled per the fail-closed rule.

### `src/transform/` — transform engine

- [x] Outbound pipeline: `param → colmap → encrypt → bind`. Column maps
  are SDK-declared and ordered: INSERT = bound columns; UPDATE = SET
  columns then nulls for WHERE; SELECT = ordered result columns.
- [x] Inbound pipeline: `rows → decrypt → typed values` using the Phase 2
  canonical type deserializer (UTC datetime, decimal unscaled+scale,
  IEEE-754 float, NULL passthrough). NULL is never encrypted.
- [x] Prepared-statement cache: `stmt_id` is `uint32`, LRU of 256 per
  connection, eviction issues `CLOSE`; cache keyed by (sql, colmap digest,
  policy snapshot version) so a policy swap invalidates safely.
- [x] Parser fallback (`src/policy/`): minimal SQL parser for
  single-table INSERT/UPDATE and plain SELECT projections **only**. Anything
  else without an SDK colmap is **FAIL-CLOSED** with
  `POLICY_MAP_UNAVAILABLE` (never a silent pass-through).
- [x] One-transaction policy-update + data-write: a policy change and its
  associated data write commit in one SQLite transaction (all-or-nothing).

### `src/core/` — reactor ↔ worker integration

- [x] Reactor dispatches QUERY/PARAM frames to the bounded worker pool
  (N = cores 4–8). Workers return results that the reactor writes; workers
  **never touch sockets**.
- [x] Row chunks flow to per-connection ring buffers with backpressure;
  a slow/large result occupies **one worker only**, never the reactor.
- [x] Workers consume policy/keyring RCU snapshots without locks on the
  read path; single-writer queue serializes writes across workers.

### `tests/` — policy, transform, streaming

- [x] Meta tables exist with expected schema; migration idempotent across
  restarts.
- [x] Newer schema version: startup is refused and the file is unchanged.
- [x] Upgrade safety: a failed backup or a failure in the middle of the upgrade
  leaves the old database usable; a restored backup opens with the older schema
  and its data still decrypts.
- [x] Tampered policy row (flip one byte): startup hard-fails with
  operator-safe error.
- [x] RCU swap concurrency test: readers during a policy swap see either old
  or new snapshot, never a mix (stress + assertion).
- [x] Parser fallback matrix: supported single-table statements work with
  colmap; unsupported statement without colmap yields `POLICY_MAP_UNAVAILABLE`;
  no fail-open path exists (code-review checklist + test).
- [x] One-transaction test: inject failure between policy update and data
  write, and check that neither is applied.
- [x] Chunking: for results of 63/64/65 rows and a >64 KiB row set, chunk sizes
  are 64 rows or 64 KiB, whichever first; terminal `DONE` carries exact
  `row_count`.
- [x] Stmt-cache LRU: 257th statement evicts oldest with `CLOSE`; eviction
  under policy swap re-prepares correctly.
- [x] UPDATE with WHERE: SET columns encrypted, WHERE nulls matched per spec;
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

## Resolved ambiguities

Where this file and the locked documents differ or leave room, Phase 3 was built
as follows. Items marked **residual risk** are for the Phase 6 security review.
Nothing in the [wire specification](../wire-spec.md) had to change.

### Policy

- **Complete policy.** A signature per row does not show that a row is missing.
  A seal in `plunged_meta` therefore covers the schema version, the policy
  version, the keyring and the list of all row signatures. A missing,
  additional or older row is `POLICY_TAMPERED`. **Residual risk:** putting back
  an older copy of the *complete* database cannot be detected, because nothing
  outside the database records which copy is the current one.
- **Unknown entries.** A policy row, keyring row or `plunged_meta` entry of a
  kind, mode or algorithm that this build does not know stops the start.
- **Objects in plung's tables.** An additional trigger or index on them, or any
  other difference from the expected schema, stops the start as well.
- **Policy changed while the daemon runs.** Each transaction first compares the
  policy version in the database with the one in memory. If someone else
  changed it, every statement fails with `POLICY_TAMPERED`, which closes the
  connection. The daemon keeps running, so that `plungctl` can still ask it.
- **Columns without a rule** are stored as they are, like those with the mode
  `plaintext`. In a table that has at least one rule, statements are still
  checked as strictly as [decision 3](../decisions.md) asks for.
- **Columns that cannot be encrypted.** Refused are rowids, columns with a
  default value, generated columns, columns in foreign keys, column types of a
  `STRICT` table that do not take a blob, and for random mode also columns with
  a `UNIQUE` constraint or in the primary key.
- **Order of operations.** Table and column must exist before their rule. No
  document names an operator command that sets a policy; Phase 5 needs one.
- **Keyring size.** At most 64 DEKs, also retired ones. A policy with one DEK per
  column is limited by that before it reaches its own limit of 1024 columns.

### Database

- **Setting up a database** is a separate step, `plung --init`. The daemon never
  does it in passing: with a wrong path it would otherwise start with an empty
  database and an empty policy, and accept plaintext.
- **Master key.** The daemon loads it at the start, derives the KEK and the
  policy-auth key from it and wipes it. **Residual risk:** the derived keys stay in
  heap memory that is not locked.
- **Going back** is described in [upgrade.md](../../upgrade.md).
- **Old plaintext.** When a column becomes protected, SQLite overwrites the old
  content (`secure_delete`), and the WAL is emptied after the change and after
  each start. SQLite keeps its temporary data in memory, never in files.
  **Residual risk:** copies outside the database, such as backups, snapshots
  and blocks that the file system or an SSD has not erased, are out of reach.
- **File permissions on Windows.** A new database gets the permissions its
  directory hands down, and so do the `-wal` and `-shm` files SQLite creates.
  The directory has to be restricted ([security §5.1](../security.md)).
- **`src/db/sqlite/`** holds only the build of SQLite; the code around it is in
  `src/db/`.

### Statements

- **Place of the parser.** This file says `src/policy/`, while
  [architecture §2](../architecture.md) and [security §8.4](../security.md) say
  `src/transform/`. It is in `src/transform/`.
- **Two readings have to agree.** SQLite reports through its authorizer which
  tables and columns a statement really touches, including those behind views,
  triggers and foreign keys. plung's own parser, or for a query it cannot read
  the column map, says which value belongs to which column. Any difference is
  `POLICY_MAP_UNAVAILABLE`. As a last check, each row that is written is looked at
  again, and only ciphertext or `NULL` gets into an encrypted column.
- **A map alone is not enough for a write.** `INSERT ... SELECT`, upserts and other
  writes that the parser cannot read are refused on a table with encrypted
  columns, even with a map, because nothing could confirm the map.
- **WHERE parameters.** The column map has no place for them
  ([wire-spec §7.2](../wire-spec.md)), and none is needed: the parser finds which
  parameter is compared with which column. On a deterministic column the
  parameter is encrypted; on a randomly encrypted one the answer is
  `NOT_SEARCHABLE`. If the parser cannot read the statement, it is refused. A map
  entry for such a parameter may be `NULL` or name the right column.
- **Equality compares type and value.** `5` and `'5'` are different values in a
  deterministic column. Decimals are different too if their scale differs.
- **Changing the schema.** On a table with rules, only `ADD COLUMN` and
  `CREATE INDEX` in simple forms are allowed. `DROP`, `RENAME` and new triggers are
  `POLICY_MAP_UNAVAILABLE`: the name is the associated data, so a renamed column
  could not be decrypted any more. Set the column to `plaintext` first.
- **Never allowed for clients:** plung's own tables, `ATTACH`, temporary tables,
  virtual tables, `VACUUM`, `ANALYZE`, `load_extension()`, and all PRAGMAs except
  a list of harmless ones that only read.
- **Types of unprotected columns.** SQLite has fewer types than the protocol. A
  bool comes back as an integer, and datetime, date and decimal as text. A column
  with `NUMERIC` affinity may turn a decimal into a floating-point number.
  Encrypted columns keep the exact type. A value that was in the database before
  its column was protected has the type SQLite had for it.
- **Generated columns** that use an encrypted column compute on ciphertext and
  return that. A client can read it but learns nothing from it.
- **`CLOSE` on eviction.** `CLOSE` only goes from the client to the daemon
  ([wire-spec §3](../wire-spec.md)), so "eviction issues `CLOSE`" cannot be done.
  An evicted handle is answered with `INTERNAL`, as
  [wire-spec §8](../wire-spec.md) says, and the text tells the client to prepare
  again. The statements of a client are kept as text together with their map and
  compiled per thread, so a new policy version makes them compile again.
- **"QUERY/PARAM frames"** do not exist; `PREPARE` and `EXEC` are meant.
- **One row above 64 KiB** travels alone in a frame of up to 1 MiB
  ([wire-spec §6](../wire-spec.md)). A row above that fails with `INTERNAL`, and
  its columns can be read one by one.
- **Result columns.** `PREPARED` lists them. If the schema changes afterwards so that
  `SELECT *` means something else, `EXEC` fails instead of returning values the
  client would assign to the wrong columns.
- **`DONE.row_count`** is the number of rows returned, or for a statement that
  returns none the number of rows changed. It is 0 after a schema change.
- **Row ids of new rows** have no field in the protocol. `INSERT ... RETURNING id`
  gives them.
- **Constraint errors** have a code of their own, `CONSTRAINT_FAILED`, and so has a
  transaction that was rolled back, `TXN_ROLLED_BACK`.

### Transactions and limits

- **Client transactions.** The protocol has no messages for them, so clients send
  `BEGIN`, `COMMIT`, `ROLLBACK` and savepoints as statements. `BEGIN` of any kind
  takes the only writer until the transaction ends. Other clients can read
  meanwhile; their writes wait. A client that disconnects loses its transaction.
- **Limits.** A transaction is rolled back after 5 s without a statement and after
  30 s in total. Then every statement of this client fails until it sends
  `ROLLBACK`, so it cannot mistake the second half for the whole. A statement may
  compute for 30 s and wait 30 s for its turn; after that the answer is
  `DB_ERROR`, which is retryable. A client that takes its rows too slowly is cut
  off after 30 s, but only if others wait for the thread. The numbers are not
  configurable yet.
- **`COMMIT` that fails**, for example because of a deferred foreign key, leaves the
  transaction open, as SQLite does.
- **Bounded queues.** Each connection has at most one request in the queues, so
  the number of connections is the bound. Further requests stay in the socket.
- **Clients that have closed one direction** get the answers to what they sent, but
  a statement that runs longer than 2 s is abandoned: to the daemon, such a client
  looks like one that has gone.
- **Statements are planned without looking at parameter values.** SQLite would
  otherwise compile some of them again after the check. A query with `LIKE ?`
  may therefore not use an index.

### Check against the principle CLASSIFIED

The rules of [security §1.1](../security.md) are met. What supports each of them:

- Error texts and log lines are literals of the program with at most a number in
  them. The fuzz targets check that no input gets into a message.
- Statement texts, parameters, frames and rows are wiped before their memory is
  freed. **Residual risk:** SQLite's own copies of values in unprotected columns
  are not wiped, and neither are its copies of the SQL text.
- Backups before an upgrade are copies of the database and hold what it held:
  ciphertext in protected columns, wrapped keys, and plaintext only where the
  policy of that time had it.
- `plung_test_policy` and the test server are not part of the shipped programs.

## Interfaces for Phases 4 and 5

**Phase 4 (SDK).** [tests/python/plung_daemon.py](../../../tests/python/plung_daemon.py)
creates the secrets and the database, sets the policy and starts the daemon;
[development.md](../../development.md#a-daemon-for-tests) describes it. The
independent client in `test_daemon.py` shows a complete session.

**Phase 5 (audit log, `plungctl`).** All events of
[security §7.2](../security.md) that the daemon causes go to one callback type,
`plung_event_fn` in `include/plung/plung_event.h`, with the metadata that §7.1
lists. Nothing receives them yet.

| Event | Reported by |
| --- | --- |
| `AUTH_OK`, `AUTH_FAIL`, `RATE_LIMITED` | `src/transport/plung_conn.c`, on the reactor thread |
| `POLICY_LOADED` | engine: at the start and after every change |
| `POLICY_TAMPERED` | engine: while running. At the start, `open_store()` in `daemon_main.c` gets `PLUNG_ERR_TAMPERED` before there is an engine |
| `MAP_REJECTED`, `ENCRYPT_FAIL`, `DECRYPT_FAIL` | engine, on the thread of the statement |
| `ROTATE_CHECK`, `ROTATE_RETIRE`, `AUDIT_OVERFLOW` | for Phase 5 itself |

`RATE_LIMITED` is reported once when the block begins, not for every refused
attempt; otherwise anyone could push older entries out of the log without
knowing the token.

A policy is changed with `plung_engine_change_policy()` in a running daemon, or
with `plung_policy_change_apply()` on a database that no daemon uses. New DEKs
come with the change (`key_id` 0).
