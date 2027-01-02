# Supported statements and limits

This page specifies which SQL statements the daemon accepts from its clients, and the
limits that apply to them. Clients send statements through the
[wire protocol](v1/wire-spec.md), for example with the [Python SDK](python.md).

Statements that involve no protected column behave as they do in SQLite. The following
rules apply to a table with protected columns.

## Statements on protected tables

| Statement | Support |
| --- | --- |
| `INSERT`, `UPDATE`, `DELETE` and `SELECT` on that table alone | Accepted without a column map. Every value for a protected column must be a parameter or `NULL`. |
| `INSERT OR REPLACE` | Accepted. |
| `INSERT ... SELECT` and `ON CONFLICT` | Refused. |
| Other queries, such as joins | Require a column map that names the protected columns among the results. |
| Dropping, renaming or rebuilding a protected table or column | Refused. |

The [Python SDK guide](python.md#column-maps) describes column maps from the perspective
of an application.

## Conditions on protected columns

| Encryption mode | Accepted conditions |
| --- | --- |
| `deterministic` | `=`, `<>`, `IN (?, ?)` and `IS` with a parameter |
| `random` | `IS NULL` |

The daemon answers any other use with `NOT_SEARCHABLE` or `POLICY_MAP_UNAVAILABLE`.

## Restricted operations

Clients cannot access the internal tables of plung, attach other databases, load
extensions or change settings of the database.

## Resource limits

The limits prevent one client from blocking the others.

| Resource | Limit |
| --- | --- |
| Computing time of a statement | 30 s |
| Transaction without a statement | 5 s, then it is rolled back |
| Transaction in total | 30 s, then it is rolled back |
| Waiting for the writer or a worker | 30 s, then `DB_ERROR`, which may be retried |
| One row, encoded | 1 MiB |
| Rows returned by one `INSERT`, `UPDATE` or `DELETE` | 1 MiB |
| Connections | 64; further connections wait until one is free |
| Connection without a request | 30 s, then it is closed |
| Memory of SQLite, for all clients together | 1 GiB, then `DB_ERROR` |
| Prepared statements per connection | 256; the least recently used one is discarded first |

## Concurrency

The daemon has one writer. `BEGIN` of any kind occupies it until the end of the
transaction. Other clients can read during that time, but cannot write.
