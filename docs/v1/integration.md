# plung v1 — SDK Integration Model

This document explains how applications integrate with plung through an SDK, and what every SDK must implement. It assumes familiarity with [architecture.md](architecture.md) and the [wire-spec.md](wire-spec.md). The rationale for the SDK design is in [decisions.md](decisions.md) §2.

## 1. What an SDK Is (and Is Not)

An SDK is a database driver replacement that does **NO crypto**. It performs socket and framing work only:

| The SDK does | The SDK does NOT do |
| --- | --- |
| Open a loopback TCP connection | Encrypt or decrypt anything |
| Perform the token-auth handshake | Read or hold any key |
| Frame messages per [wire-spec.md](wire-spec.md) | Evaluate policy |
| Declare the ordered column map at `PREPARE` | Parse SQL for mapping (the daemon does) |
| Send tagged parameter values | Interpret ciphertext |
| Assemble `ROWS` into application rows | Decide what is searchable |

Because keys never enter the application process, an application memory-disclosure bug cannot leak DEKs. Because every SDK does nothing beyond framing, one conformance suite can prove that all of them behave identically (see §6).

The **pointless (memory security)** principle applies to the C core, not to SDKs. SDKs are thin (framing and socket I/O only, no crypto) and follow each language's own safe practices for buffers and memory management instead of the core's safe-C subset.

## 2. Per-Framework Driver Interfaces

Each SDK presents the idiomatic driver interface of its target language so application code changes as little as possible.

### 2.1 Python — PEP 249 (first / reference)

The Python SDK is the reference implementation. It implements PEP 249 (DB-API 2.0). The [guide](../python.md) shows how to use it:

```python
import plung  # PEP 249 module

conn = plung.connect(...)          # connect(...) → Connection
cur  = conn.cursor()               # Connection.cursor() → Cursor
cur.execute(sql, params)           # Cursor.execute(operation, parameters)
rows = cur.fetchall()              # fetchone / fetchall / fetchmany
```

Requirements:

- `connect` / `cursor` / `execute` follow PEP 249 semantics.
- `paramstyle` is declared per PEP 249; the SDK binds parameters in order and passes them as tagged values (see [wire-spec.md](wire-spec.md) §5).
- The column map is supplied alongside `execute` (§4) so the daemon knows each parameter's `table.column`.

### 2.2 Go — `database/sql`

The Go SDK implements the `database/sql` interfaces: `sql.Open` → `*sql.DB`, `*sql.Stmt`, `*sql.Rows`, with a `driver.Connector` / `driver.Driver` backend. Parameter binding maps to the ordered column map.

### 2.3 Node

The Node SDK provides a driver surface matching the common Node DB driver shape (connect / query / prepared statements / typed results). It returns JS values consistent with the tagged type system (`bigint` for int64, `Date` for datetime, etc.).

### 2.4 Dart

The Dart SDK provides a driver surface matching Dart's typical DB client (connect / execute / typed row results) and maps tagged types to Dart types.

### 2.5 PHP — PDO (last)

The PHP SDK implements a PDO driver (`PDO` subclass / driver wrapper) so that PHP applications can point an existing PDO DSN at plung.

## 3. Build Order and Rationale

**Order: Python → Go → Node → Dart → PHP.**

| # | SDK | Why here |
| --- | --- | --- |
| 1 | Python | Reference implementation (§2.1) and fastest to stand up. PEP 249 is a precise, well-known contract. Unblocks the conformance suite immediately. |
| 2 | Go | `database/sql` is a strict, standard interface; static types force the wire mapping to be explicit and catch spec ambiguities early. |
| 3 | Node | Large ecosystem; JS type coercion edge cases (number precision) surface protocol issues the first two might miss. |
| 4 | Dart | Smaller surface; benefits from lessons already incorporated into the spec from the first three. |
| 5 | PHP (PDO, last) | PDO's abstraction is broadest and most permissive; by the time it is built, the stricter interfaces have already proven the spec. |

The order deliberately runs from strict interfaces to permissive ones, so every ambiguity resolved while building a strict SDK is already settled for the looser ones that follow.

## 4. Column-Map Declaration Rules

The SDK declares an **ordered** column map at `PREPARE`. Rules by statement type:

| Statement type | Column-map rule |
| --- | --- |
| `INSERT` | The bound columns, **in order**. |
| `UPDATE` | The `SET` columns first, then `NULL` entries for `WHERE` parameters. |
| `SELECT` | The **ordered** result-column list. |

Details:

- Each entry is `table.column` (a dotted, lowercase name) or `null` for unmapped.
- A statement on a single table may come without a map, because the daemon can read it for certain. A query on several tables that returns protected columns is refused without one.
- Order is significant: entry *i* corresponds to parameter/result position *i*.
- The map is the primary mapping mechanism; the daemon's minimal C SQL parser is only a fallback (see [decisions.md](decisions.md) §3).
- The same rules are encoded on the wire in [wire-spec.md](wire-spec.md) §7.

## 5. Fail-Closed Behavior for Raw SQL

- If a statement maps onto a **policy table ambiguously** (no clear map and the parser cannot resolve it), the daemon **fails closed**: it returns an explicit error and audits `MAP_REJECTED`. It never guesses and never writes plaintext where encryption was required.
- Raw SQL against unprotected tables passes through and is audited. There is nothing to encrypt, and blocking it would break legitimate ad-hoc queries.
- SDKs do not need to detect this themselves. They forward the statement and the column map and surface whatever error the daemon returns.

## 6. Conformance / Golden Test Suite (required)

Every SDK **must** pass the shared conformance / golden test suite before it ships.

- Golden vectors are shared across languages (see [release-clearance.md](release-clearance.md) gate 5 for the v1-required cases).
- Vectors cover: frame layout, ROWS chunking, prepared-statement handles, version negotiation, and UTC/decimal encoding.
- An SDK that fails any vector is not conformant and must not be released.

## 7. JSON / RPC Note

API formats (JSON, RPC, etc.) are parsed **above** plung. The daemon never sees JSON or RPC envelopes. It sees only typed values (the tagged type system in [wire-spec.md](wire-spec.md) §5).

- An application may accept JSON over HTTP, decode it into typed values, and hand those values to the SDK.
- Encryption happens on the typed values at the plung boundary, not on the JSON text.
- plung's security core is therefore independent of any API serialization format.

## 8. Related Documents

- [wire-spec.md](wire-spec.md): exact framing, types, and column-map wire format.
- [architecture.md](architecture.md): where the SDK sits and how data flows.
- [decisions.md](decisions.md): why the SDK does no crypto and why Python is first.
- [release-clearance.md](release-clearance.md): clearance gates every SDK must pass.
