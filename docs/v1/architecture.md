# plung v1 — System Architecture

This document describes how plung is structured and how data moves through it. It assumes no prior knowledge of the project. The reasoning behind each design choice is in [decisions.md](decisions.md), and the exact wire format is in [wire-spec.md](wire-spec.md).

## 1. Overview

plung is a single-binary daemon that sits between an application and its database. Applications talk to the daemon over a loopback TCP socket using a small SDK that replaces the normal database driver. The SDK performs **no cryptography**; it frames messages and moves bytes. All encryption, decryption, policy evaluation, and auditing happen inside the daemon.

```
 ┌──────────────────────────────────────────────────────────────────────┐
 │  Application process                                                  │
 │  ┌────────────────────────────────────────────────────────────────┐  │
 │  │  App framework (Django / sqlx / Prisma-style / PDO / ...)      │  │
 │  └───────────────────────────────┬────────────────────────────────┘  │
 │                                  │  normal driver calls               │
 │  ┌───────────────────────────────▼────────────────────────────────┐  │
 │  │  plung SDK  (socket + framing only — NO crypto)                 │  │
 │  │  connect / cursor / execute / fetch  +  column-map declaration │  │
 │  └───────────────────────────────┬────────────────────────────────┘  │
 └──────────────────────────────────┼───────────────────────────────────┘
                                    │  loopback TCP  127.0.0.1 / ::1
                                    │  token auth + versioned frames
 ┌──────────────────────────────────▼───────────────────────────────────┐
 │  plung daemon  (single binary)                                        │
 │                                                                       │
 │   poll reactor ──► bounded worker pool ──► policy engine              │
 │        │                    │                    │                     │
 │        │                    ▼                    ▼                     │
 │        │             crypto facade ────► OpenSSL EVP backends         │
 │        │             (vtable)            AES-256-GCM / ChaCha20       │
 │        │                                      │                       │
 │        │                                      ▼                       │
 │        │                               keyring (wrapped DEKs, RCU)     │
 │        │                                      │                       │
 │        ▼                                      ▼                       │
 │   MPSC audit queue ──► hash-chained audit log   SQLite (embedded, WAL)│
 │   (10k, drop-oldest)                            single-writer queue   │
 └──────────────────────────────────┬───────────────────────────────────┘
                                    │  in-process (same binary)
 ┌──────────────────────────────────▼───────────────────────────────────┐
 │  SQLite database                                                      │
 │  plunged_meta · plunged_policy · plunged_keyring · plunged_audit      │
 │  + application tables (ciphertext at rest)                            │
 └───────────────────────────────────────────────────────────────────────┘
```

Stack, top to bottom:

1. **App framework.** Unchanged application code calling what it believes is a normal DB driver.
2. **SDK.** A drop-in driver replacement that does framing and socket I/O only, with zero crypto.
3. **Loopback TCP.** `127.0.0.1` / `::1` only, 256-bit token-file authentication, versioned frames.
4. **Daemon.** Owns policy, crypto, keyring, audit, and the single-writer DB queue.
5. **SQLite.** Embedded in the daemon. Application ciphertext and plung's own metadata tables live in one database file.

## 2. Module Layout

```
plung/
├── src/
│   ├── core/         reactor, worker pool, single-writer queue, audit queue, error model
│   ├── transform/    minimal C SQL parser, column-map resolution, statement analysis
│   ├── policy/       RCU snapshots, signed policy rows, setup and upgrade of the database
│   ├── crypto/       facade vtable + backends
│   │   └── backends/
│   │       ├── openssl_backend.c  AES-256-GCM (default), ChaCha20-Poly1305
│   │       └── det_siv_backend.c  AES-256-SIV (experimental, opt-in)
│   ├── keyring/      key sources, wrapped DEKs, unwrapping for each operation
│   ├── db/           SQLite embed, WAL, own tables, audit log, backup
│   ├── ctl/          plungctl command implementations (policy/rotate/audit/inspect/doctor)
│   └── transport/    loopback listener, token auth, frame codec, connection state
├── sdk/
│   └── python/       first SDK: PEP 249 driver, framing client
├── tests/
│   ├── conformance/  golden vectors shared by every SDK
│   ├── fuzz/         fuzz targets: frames, SQL, policy, audit log
│   ├── integration/  end-to-end daemon tests
│   ├── perf/         isolation and load of the daemon
│   ├── python/       tests of the programs and of the Python SDK
│   └── unit/         tests of single modules
└── docs/v1/          this documentation
```

| Module | Responsibility | Notes |
| --- | --- | --- |
| `src/core` | Reactor, bounded workers, single-writer queue, audit queue, error model | Owns process lifecycle. One writer, many readers |
| `src/transform` | Minimal C SQL parser; resolves statement → column map; encrypts parameters and decrypts results | Compares its reading with the one of SQLite; fail-closed on any ambiguity |
| `src/policy` | Signed rows, RCU snapshots, setup and upgrade of the database | Hard fail on a changed row |
| `src/crypto` | Facade vtable over OpenSSL EVP backends | Backends swappable (future PKCS#11) |
| `src/keyring` | Key sources, wrapping and unwrapping of DEKs | A DEK is unwrapped for one operation and wiped after it, never cached. The keyring is read through RCU snapshots |
| `src/db` | Embedded SQLite, WAL, plung's own tables, audit log, backup | |
| `src/ctl` | `plungctl` subcommands | A process of its own that opens the database itself. Commands that change the policy or keys, or restore them, need the daemon to be stopped |
| `src/transport` | Listener, token auth, frame codec | Loopback only in v1 |
| `sdk/python` | PEP 249 driver + framing client | Built first; other SDKs mirror it |

The `sdk/python` directory is the reference implementation. Every subsequent SDK (Go, Node, Dart, PHP) is specified against the Python SDK's behavior and the shared conformance suite (see [integration.md](integration.md)).

**Design standards.** The daemon core is held to the project's **pointless (memory security)** principle. It is written to a mandatory safe-C subset (bounded functions only, checked size arithmetic, no unchecked format strings), compiled with hardening flags, and gated in CI by AddressSanitizer/UndefinedBehaviorSanitizer/ThreadSanitizer runs plus fuzz targets. A sanitizer-clean, fuzz-green core is a release gate ([release-clearance.md](release-clearance.md) gate 6). See [decisions.md](decisions.md) §14 and [security.md](security.md) §8.

## 3. Concurrency Design

plung's concurrency model follows one rule: crypto and policy are cheap and lock-free, and SQLite writes are serialized.

```
                 ┌─────────────────────────────────────────────┐
   connections──►│  poll reactor (single thread, event loop)   │
                 │  - accept, read frames, dispatch            │
                 │  - puts security events in the audit queue  │
                 └───────────────┬─────────────────────────────┘
                                 │  bounded dispatch
                 ┌───────────────▼─────────────────────────────┐
                 │  bounded worker pool (N threads)             │
                 │  - policy lookup   (RCU snapshot, no lock)   │
                 │  - encrypt / decrypt (crypto facade)        │
                 │  - keyring unwrap  (RCU snapshot)            │
                 └───────────────┬─────────────────────────────┘
                                 │  write intent (INSERT/UPDATE/DELETE)
                 ┌───────────────▼─────────────────────────────┐
                 │  single-writer queue ──► one SQLite writer    │
                 │  - WAL mode, one writer, many readers         │
                 │  - policy update + affected data share ONE tx │
                 │  - appends the audit events in queue order    │
                 └─────────────────────────────────────────────┘
```

### 3.1 Poll reactor + bounded workers

- A single-threaded poll reactor owns the listener and all connection sockets. It accepts connections, parses frames, and dispatches work. It never blocks on crypto or database I/O.
- Work is handed to a bounded worker pool. The queue needs no limit of its own: each connection has at most one request in it, and there are at most 64 connections. Further requests of a connection wait in its socket, and further clients wait until a connection is free. This back-pressures clients instead of growing memory without limit. A request that waits longer than 30 seconds for a worker or the writer is answered with `DB_ERROR`, which may be retried.
- Every thread puts its audit events into one MPSC queue, which fixes their order. The writer thread appends them to the log in that order, between statements and in transactions of their own (see [security.md](security.md) §7). The reactor does not append, because a commit can block.

### 3.2 WAL per worker

SQLite runs in WAL mode. Readers never block the writer and the writer never blocks readers. Worker threads read through WAL snapshots; only the single writer thread commits.

### 3.3 Single-writer queue

All mutating statements go through one single-writer queue to one writer thread. This eliminates SQLite write contention. It is also where plung enforces its most important transactional rule:

> **A policy update and the data writes it affects share ONE SQLite transaction.**

If a policy change and the ciphertext re-keying it requires cannot both commit, neither commits. The database never ends up with a policy that does not match the data it governs.

### 3.4 RCU snapshots

Policy and keyring state are read through RCU (Read-Copy-Update) snapshots:

- Readers grab the current immutable snapshot pointer with no locking.
- Writers build a complete new snapshot off to the side, then swap the pointer atomically.
- Old snapshots are reclaimed only after in-flight readers have finished.

The hot read path (policy lookup per statement, DEK lookup per column) is therefore lock-free. Keys are rotated while the daemon is stopped: `plungctl rotate --add` and `plungctl rotate --retire` change the keyring in one database transaction, and the daemon loads the result at its next start.

### 3.5 Slow-query isolation

A query that is slow (large scan, expensive predicate) must not stall other connections:

- Slow work runs on the bounded workers, never on the reactor.
- Because SQLite readers use WAL snapshots, a long read does not block the writer or other readers.
- One request per connection plus per-connection flow control means that one client streaming a huge result cannot consume unbounded memory. ROWS are chunked (see [wire-spec.md](wire-spec.md) §6).
- A worker blocked on a slow statement occupies only one worker slot, and the pool is sized so that the remaining workers continue to serve other connections. When all workers are busy, requests wait as described in §3.1.

## 4. Data-Flow Walkthroughs

### 4.1 Write path — `INSERT`

```
 App code            SDK                 Daemon reactor        Worker              SQLite
    │                  │                       │                  │                   │
    │ cursor.execute(  │                       │                  │                   │
    │  "INSERT INTO t  │                       │                  │                   │
    │   (ssn, name)    │                       │                  │                   │
    │   VALUES(?,?)",  │                       │                  │                   │
    │  [v1, v2])       │                       │                  │                   │
    │─────────────────►│                       │                  │                   │
    │                  │ 1. frame PREPARE      │                  │                   │
    │                  │    stmt text +        │                  │                   │
    │                  │    ordered colmap:    │                  │                   │
    │                  │    ["t.ssn","t.name"] │                  │                   │
    │                  │──────────────────────►│                  │                   │
    │                  │                       │ 2. dispatch ────►│                   │
    │                  │                       │                  │ 3. policy lookup  │
    │                  │                       │                  │    (RCU snapshot) │
    │                  │                       │                  │    t.ssn → ENCRYPT│
    │                  │                       │                  │    t.name → plain │
    │                  │                       │                  │                   │
    │                  │  ◄── PREPARED ────────│◄─────────────────│                   │
    │                  │ 4. frame EXEC         │                  │                   │
    │                  │    params as          │                  │                   │
    │                  │    tagged values      │                  │                   │
    │                  │──────────────────────►│─────────────────►│                   │
    │                  │                       │                  │ 5. for each bound │
    │                  │                       │                  │    column:        │
    │                  │                       │                  │    AEAD encrypt   │
    │                  │                       │                  │    (AAD=table.col)│
    │                  │  ◄── DONE (row_count) ─│──────────────────│──────────────────►│
    │                  │                       │                  │  single-writer   │
    │◄── execute() ok ─│                       │                  │  queue, WAL commit│
```

Step by step:

1. **SDK PREPARE.** The SDK sends the statement text plus an ordered column map declaring which bound parameter maps to which `table.column` (or `null` for unmapped). This is the primary mapping mechanism; the daemon's minimal C SQL parser is only a fallback (see [decisions.md](decisions.md) §3).
2. **Dispatch.** The reactor hands the request to a worker.
3. **Policy lookup.** The worker reads the current policy snapshot (RCU, lock-free). Each mapped column resolves to an action: encrypt with a specific key/algo, or pass through. The answer is `PREPARED` with a handle.
4. **SDK EXEC.** The SDK sends the handle and the parameters as tagged typed values. The daemon puts the request into the single-writer queue.
5. **Encrypt.** For every column whose policy says encrypt, the writer performs an AEAD operation using the column's DEK, with **AAD = `table.column`** so the ciphertext is cryptographically bound to its column. Columns with no policy are written as plaintext.
6. **Commit and DONE.** The writer commits in WAL mode, or at the `COMMIT` of the client if it has opened a transaction. The daemon replies with `DONE` carrying `row_count`.

### 4.2 Read path — `SELECT`

```
 App code            SDK                 Daemon reactor        Worker              SQLite
    │                  │                       │                  │                   │
    │ cursor.execute(  │                       │                  │                   │
    │  "SELECT ssn,    │                       │                  │                   │
    │   name FROM t"   │                       │                  │                   │
    │─────────────────►│                       │                  │                   │
    │                  │ 1. PREPARE (colmap =   │                  │                   │
    │                  │    ordered result cols │                  │                   │
    │                  │    ["t.ssn","t.name"]) │                  │                   │
    │                  │──────────────────────►│                  │                   │
    │                  │                       │ 2. dispatch ────►│                   │
    │                  │                       │                  │ 3. policy lookup  │
    │                  │                       │                  │    t.ssn → DECRYPT│
    │                  │                       │                  │                   │
    │                  │                       │                  │ 4. read rows ─────►│
    │                  │                       │                  │    ◄── WAL snapshot│
    │                  │                       │                  │                   │
    │                  │                       │                  │ 5. for each cell: │
    │                  │                       │                  │    detect magic   │
    │                  │                       │                  │    AEAD decrypt   │
    │                  │                       │                  │    verify AAD     │
    │                  │                       │                  │    (table.column) │
    │                  │                       │                  │                   │
    │                  │                       │                  │ 6. emit ROWS      │
    │                  │                       │                  │    chunked frames │
    │                  │  ◄── ROWS … DONE ─────│◄─────────────────│                   │
    │◄── fetchone() ───│                       │                  │                   │
    │    plaintext     │                       │                  │                   │
```

Step by step:

1. **SDK PREPARE.** The SDK declares the ordered list of result columns it expects, so the daemon knows which result position corresponds to which `table.column`.
2. **Dispatch.** The reactor hands the query to a worker.
3. **Policy lookup.** The worker resolves each result column's policy from the RCU snapshot and answers with `PREPARED`.
4. **Read.** The SDK sends `EXEC`, and the worker reads through a WAL snapshot, which does not block the writer or other readers.
5. **Decrypt.** For each cell whose column policy says decrypt, the worker checks the ciphertext magic, performs AEAD decryption, and **verifies the AAD matches `table.column`**. A mismatch or authentication failure is a per-statement error (see [wire-spec.md](wire-spec.md) §9), never a silent pass-through.
6. **ROWS then DONE.** Results stream back as chunked `ROWS` frames (bounded by 64 KiB or 64 rows, whichever comes first; a single larger row has a frame for itself), terminated by `DONE` carrying `row_count`.

### 4.3 Notes on both paths

- **No crypto in the SDK.** On either path the SDK only serializes frames and deserializes tagged values, so one daemon can serve many languages with identical security behavior (see [integration.md](integration.md)).
- **Fail-closed.** If the mapping is ambiguous (for example, a statement maps onto a policy table without an explicit declaration), the daemon returns an error rather than guessing. Raw SQL against unprotected tables passes through.
- **Audit.** Every path puts the events of [security.md](security.md) §7.2 into the audit queue, and the writer thread appends them (§3.1).
