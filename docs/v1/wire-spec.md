# plung v1 — Wire Protocol Specification

This document specifies protocol version 1 of the plung SDK↔daemon interface. It is normative: an SDK is conformant only if it produces and consumes exactly the bytes described here. [integration.md](integration.md) describes how SDKs are tested against this spec, and [security.md](security.md) describes what the payloads mean cryptographically.

## 1. Transport

- **Loopback TCP only**: `127.0.0.1` (IPv4) or `::1` (IPv6). The daemon binds loopback exclusively; any other bind address is a configuration error.
- **Byte order**: all multi-byte integers are **big-endian** (network order) unless stated otherwise.
- **Authentication**: a 256-bit token read from a token file with permissions `0600` (Linux) or a Windows DACL restricted to service + Administrators + SYSTEM. Comparison is **constant-time** and **rate-limited**.
- **TLS / named pipes**: not in v1; deferred to v1.x (see [decisions.md](decisions.md) §4).

### 1.1 Token auth handshake

```
Client                                Daemon
  │  TCP connect (127.0.0.1 / ::1)      │
  │────────────────────────────────────►│
  │  HELLO (client_min, client_max) ───►│
  │                                     │ version negotiation (§11)
  │  ◄────────────── HELLO (or ERR) ────│
  │  AUTH (token) ─────────────────────►│
  │                                     │ verify: constant-time compare,
  │                                     │ rate-limit on failure
  │  ◄────────────── AUTH_OK / ERR ─────│
  │  PREPARE / EXEC / ... ─────────────►│
```

- The daemon rejects a failed token with `AUTH_FAILED` and applies the rate limit; repeated failures trip `RATE_LIMITED`.
- The token is **never** written to logs or audit events.

## 2. Frame Layout

Every message is one length-prefixed frame:

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
├───────────────────────────────────────────────────────────────┤
│                     frame_len (uint32)                        │  length of
├─────────────┬─────────────────────────────────────────────────┤  everything
│ version(u8) │   type(u8) │            payload ...            │  after itself
├─────────────┴─────────────────────────────────────────────────┤
```

| Field | Size | Description |
| --- | --- | --- |
| `frame_len` | 4 bytes | Length of the remaining frame bytes (`version + type + payload`). Excludes itself. |
| `version` | 1 byte | Major part of the protocol version of this frame: `0x01` for all of 1.x (see §11). |
| `type` | 1 byte | Message type (§4). |
| `payload` | `frame_len - 2` | Type-specific body. |

- **Max frame size: 1 MiB.** A frame declaring a larger `frame_len` is rejected with `FRAME_TOO_LARGE` and the connection is closed (`FATAL_CONN`).
- A truncated or oversized frame is never partially processed.

## 3. Message Sequence

A connection follows this lifecycle:

```
HELLO ──► AUTH ──► PREPARE ──► EXEC ──► ROWS* ──► DONE ──► (more statements…) ──► CLOSE
```

| Order | Message | Direction | Purpose |
| --- | --- | --- | --- |
| 1 | `HELLO` | C→S | Announce client protocol version range; daemon replies with its own range (§11). |
| 2 | `AUTH` | C→S | Present the 256-bit token. Succeeds to `AUTH_OK`, else `ERR`. |
| 3 | `PREPARE` | C→S | Send statement text + ordered column map; daemon answers with `PREPARED`: `stmt_id`, parameter count and result columns (§8). |
| 4 | `EXEC` | C→S | Send bound parameters as tagged values (§5, §7). |
| 5 | `ROWS` | S→C | Zero or more result chunks (§6). |
| 6 | `DONE` | S→C | Statement complete; carries `row_count`. |
| — | `CLOSE` | C→S | Close a prepared statement handle, or close the connection. |

- `ROWS` appears only for result-producing statements; a pure write goes `EXEC → DONE`.
- Multiple statements may run sequentially on one connection; `PREPARE`/`EXEC`/`ROWS`/`DONE` repeat per statement.
- Any protocol violation at any point yields an `ERR` frame (§9); whether the connection survives depends on the error flags.

## 4. Message Types

| Type byte | Name | Direction |
| --- | --- | --- |
| `0x01` | `HELLO` | C→S, and S→C as the answer |
| `0x02` | `AUTH` | C→S |
| `0x03` | `AUTH_OK` | S→C |
| `0x04` | `PREPARE` | C→S |
| `0x05` | `PREPARED` | S→C |
| `0x06` | `EXEC` | C→S |
| `0x07` | `ROWS` | S→C |
| `0x08` | `DONE` | S→C |
| `0x09` | `CLOSE` | C→S |
| `0x0A` | `ERR` | S→C |

Version 1.1 of the protocol adds two messages for `plungctl`, see
[control.md](../v1.1.0/control.md). An SDK does not need them.

## 5. Tagged Type System

Every value on the wire is `tag(u8) + body`. Tags:

| Tag | Type | Body encoding |
| --- | --- | --- |
| `0x00` | `NULL` | (empty) |
| `0x01` | `int64` | 8 bytes, two's-complement, big-endian |
| `0x02` | `float64` | 8 bytes, **IEEE-754 binary64 bit pattern**, big-endian |
| `0x03` | `string` | `len(uint32)` + **UTF-8** bytes, length-prefixed |
| `0x04` | `bytes` | `len(uint32)` + raw bytes, length-prefixed |
| `0x05` | `bool` | 1 byte: `0x00` false, `0x01` true |
| `0x06` | `datetime` | 8 bytes **int64 microseconds since Unix epoch, UTC only** |
| `0x07` | `decimal` | `int64` unscaled value (8 bytes BE) + `uint8` scale (**0–18**) |
| `0x08` | `date` | 4 bytes: `int32` days since Unix epoch (UTC) |

Encoding rules:

- **`datetime` is UTC-only and microsecond resolution.** Local times and sub-microsecond precision are not representable; SDKs must normalize before encoding.
- **`decimal` value = unscaled × 10^-scale.** Scale is bounded to 0–18. This preserves exact base-10 values (e.g. money) with no floating-point rounding.
- **`float64` is the raw IEEE-754 bit pattern.** It is not a textual rendering, so there is no locale or precision loss.
- **`string` is UTF-8, length-prefixed.** Invalid UTF-8 is a protocol error.
- `NULL` is a distinct tag; there is no separate NULL encoding inside other types.

## 6. Result Chunking (`ROWS`)

- A `ROWS` frame carries a header `row_count(uint16)` followed by that many rows, each a sequence of tagged values (one per result column, in the declared order).
- The number of values in a row is the `column_count` of `PREPARED` (§8.1).
- **Chunking limit: 64 KiB or 64 rows, whichever is reached first.** The 64 KiB include the frame header. The daemon splits results so no `ROWS` frame with more than one row exceeds either bound.
- **Large rows:** a row that exceeds 64 KiB on its own travels alone, in a frame with `row_count` 1 and up to the maximum frame size (§2). A row that does not fit in such a frame fails the statement with `INTERNAL`; its columns can still be read one by one.
- Result streams end with `DONE`.

## 7. `EXEC` Payload — Parameters and Column Map

`EXEC` carries the bound parameter values in **declaration order** as tagged values (§5). The mapping from position to `table.column` was established at `PREPARE` (§8).

### 7.1 Parameter column-map format

The `PREPARE` payload contains:

```
 stmt_text        : length-prefixed UTF-8 string
 param_count      : uint16
 repeated param_count times:
   entry          : tagged string "table.column"   OR   NULL  (unmapped)
```

- The map is **ordered**: entry *i* describes bound parameter *i*.
- An entry is either a `string` tag holding `table.column` (dotted, lowercase, no quoting) or a `NULL` tag meaning "unmapped / not a policy column."
- The map is the **primary** mapping mechanism; the daemon's minimal C SQL parser is only a fallback (see [decisions.md](decisions.md) §3).

### 7.2 Column-map rules by statement type

| Statement | Column-map meaning |
| --- | --- |
| `INSERT` | The bound columns, **in order**. |
| `UPDATE` | The `SET` columns first, then `NULL` entries for `WHERE` parameters. |
| `SELECT` | The **ordered result-column list**. |

(Also specified in [integration.md](integration.md) §4.)

## 8. Prepared-Statement Handles

- The daemon caches prepared statements **daemon-side** and returns a handle: `stmt_id` as `uint32`.
- Cache is **per connection, LRU, capacity 256**. Evicting a `stmt_id` invalidates it; re-`PREPARE` assigns a fresh handle.
- `CLOSE` releases a handle explicitly; closing a connection releases all of its handles. `CLOSE` has no answer. With `stmt_id` `0xFFFFFFFF`, which is never a handle, it closes the connection.
- `EXEC` references the statement by `stmt_id`; an unknown/evicted `stmt_id` yields `INTERNAL` (per-statement).

### 8.1 `PREPARED` payload

```
 stmt_id          : uint32
 param_count      : uint16
 column_count     : uint16
 repeated column_count times:
   name           : tagged string
```

- `column_count` is the number of values in every row of the result. It is 0 for a statement that returns no rows, such as an `INSERT` without `RETURNING`.
- A name is the one given with `AS`, or else the name of the column in the database. For any other expression the database chooses the name, and clients must not rely on it. Names may repeat.
- **The columns of a handle never change.** If the schema changed so that the statement would return other columns than `PREPARED` listed, `EXEC` fails with `INTERNAL` (per-statement) before the statement runs. An SDK that keeps handles must drop one whose `EXEC` ended with `INTERNAL` and prepare the statement again the next time.
- Names may contain text of the statement and are subject to the same care in logs as the statement itself.

## 9. Error Frame

`ERR` payload layout:

```
┌──────────────┬───────────┬──────────────────┬──────────────────┬──────────────┐
│ code (u16)   │ flags (u8)│ msg_len (u16)    │ msg (utf8)       │ stmt_id (u32)│
└──────────────┴───────────┴──────────────────┴──────────────────┴──────────────┘
```

| Field | Size | Description |
| --- | --- | --- |
| `code` | 2 bytes | Error code (table below). |
| `flags` | 1 byte | `bit0 = FATAL_CONN`, `bit1 = RETRYABLE`. Other bits reserved (`0`). |
| `msg_len` | 2 bytes | Length of `msg` in bytes. The daemon sends at most 255. |
| `msg` | `msg_len` | UTF-8 human-readable message (see the rule below). |
| `stmt_id` | 4 bytes | Related statement handle, or `0xFFFFFFFF` if none. |

**Message rule (normative):** `msg` **never contains plaintext values or SQL text**, and is **never surfaced to end users**. It is operator-facing diagnostic text only. SDKs must not echo it into application-visible error messages.

### 9.1 Error codes

| Code | Name | Class | Flag |
| --- | --- | --- | --- |
| `0x0001` | `AUTH_FAILED` | fatal connection | `FATAL_CONN` |
| `0x0002` | `VERSION_MISMATCH` | fatal connection | `FATAL_CONN` |
| `0x0003` | `FRAME_TOO_LARGE` | fatal connection | `FATAL_CONN` |
| `0x0004` | `POLICY_TAMPERED` | fatal connection | `FATAL_CONN` |
| `0x0005` | `RATE_LIMITED` | retryable | `RETRYABLE` |
| `0x0006` | `DB_ERROR` | retryable | `RETRYABLE` |
| `0x0007` | `POLICY_MAP_UNAVAILABLE` | per-statement | — |
| `0x0008` | `DECRYPT_FAILED` | per-statement | — |
| `0x0009` | `NOT_SEARCHABLE` | per-statement | — |
| `0x000A` | `INTERNAL` | per-statement | — |
| `0x000B` | `CONSTRAINT_FAILED` | per-statement | — |
| `0x000C` | `TXN_ROLLED_BACK` | per-statement | — |

Class semantics:

- **Fatal connection** (`FATAL_CONN` set): the connection is closed after the frame; the client must reconnect (and re-authenticate).
- **Retryable** (`RETRYABLE` set): the same request may be retried after backoff; the connection stays open.
- **Per-statement**: only the current statement fails; the connection remains usable.

Two codes describe what happened to the data:

- `CONSTRAINT_FAILED`: a constraint of the database refused the change, such as `UNIQUE`, `NOT NULL`, `CHECK` or a foreign key. The statement changed nothing and an open transaction stays open, unless the statement itself asked for something else with `OR FAIL` or `OR ROLLBACK`. It is also the answer to a `COMMIT` that a deferred constraint refuses.
- `TXN_ROLLED_BACK`: the daemon or the database has rolled back the transaction of this connection, for example at its time limit. Every `EXEC` fails with this code until the client sends `ROLLBACK`, which succeeds, or `COMMIT`, which fails with this code once more. After either of them the connection has no open transaction.

## 10. Limits Summary

| Limit | Value |
| --- | --- |
| Max frame size | 1 MiB |
| `ROWS` chunk | 64 KiB or 64 rows, whichever first; a single larger row up to the max frame size |
| `DONE` payload | carries `row_count` (`uint64`) |
| Prepared-statement cache | LRU, 256 per connection, `stmt_id uint32` |
| Token | 256-bit, constant-time compare, rate-limited |
| Decimal scale | 0–18 |

## 11. Version Negotiation

- Version is encoded as `uint16`: `major << 8 | minor` (e.g. `0x0100` = 1.0).
- On `HELLO`, the daemon advertises its supported `min`–`max` range.
- The SDK picks the **highest common version** in `[min, max]` and uses it for the session.
- If no version overlaps, the daemon replies `VERSION_MISMATCH` (`FATAL_CONN`).
- Every frame carries the major version, so a peer that speaks another protocol is noticed at once.

```
SDK HELLO:  client_min .. client_max
Daemon:     daemon_min .. daemon_max
chosen      = min( client_max , daemon_max )
no overlap if chosen < max( client_min , daemon_min )
if no overlap  →  ERR VERSION_MISMATCH (FATAL_CONN)
```

## 12. Message Payload Reference

| Message | Payload |
| --- | --- |
| `HELLO` | `client_min(u16)`, `client_max(u16)`; in the answer `daemon_min(u16)`, `daemon_max(u16)` |
| `AUTH` | `token` (32 raw bytes) |
| `AUTH_OK` | `server_version(u16)`, the version chosen for the session (§11); `conn_id(u32)` |
| `PREPARE` | stmt text + column map (§7.1) |
| `PREPARED` | `stmt_id(u32)`, `param_count(u16)`, `column_count(u16)` + column names as tagged strings (§8.1) |
| `EXEC` | `stmt_id(u32)` + tagged parameters in order (§5) |
| `ROWS` | `row_count(u16)` + rows of tagged values (§6) |
| `DONE` | `row_count(u64)` |
| `CLOSE` | `stmt_id(u32)` |
| `ERR` | layout in §9 |

## 13. Conformance Notes

- An SDK must reject frames whose `version` it does not implement.
- An SDK must enforce the 1 MiB max frame on receive **and** refuse to send larger.
- An SDK must chunk nothing itself. The daemon owns `ROWS` chunking; the SDK only assembles.
- Golden conformance vectors for frame layout, chunking, statement handles, version negotiation, and UTC/decimal encoding are exercised against every shipped SDK (see [release-clearance.md](release-clearance.md) gate 5).
