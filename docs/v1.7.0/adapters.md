# Adapter design (v1.7.0)

> **Status: proposed.** See [README.md](README.md) for scope, decision and gates.

## 1. Where things run

```
application ── SDK ──► plung daemon ── local pipe ──► adapter ── TLS ──► PostgreSQL
                       keys, policy,                  no keys            ciphertext,
                       crypto, audit                                     policy, keyring
```

Each application host runs its own daemon and adapter. All of them use the same database
(§6).

- The daemon starts the adapter itself, under the rules for helper programs in
  [v1.5.0](../v1.5.0/key-sources.md#3-helper-contract), but without the time limit. It is
  restarted if it ends.
- The channel is private to the two processes. There is no port to connect to.
- The adapter reads the database credentials from a file, so the daemon does not need
  them.

## 2. What is new in the threat model

With SQLite, data never leaves the host. Now there is a server, a network and other
people with rights on that server.

| Who | Can see | Can do |
| --- | --- | --- |
| Someone on the network | Nothing, with verified TLS | Interrupt |
| Database administrator | Ciphertext, unprotected columns, SQL text, sizes, times, and equal values in deterministic columns | Delete or restore rows, including policy; copy a ciphertext to another row of the **same** column |
| Other applications on the server | What their rights allow | The same, within their rights |

**Copying between rows** is not prevented by associated data that names only the column.
This also applies to SQLite, but there the attacker needs the file. Here it is an ordinary
`UPDATE`. The guide has to say so. Binding the primary key as well would prevent it, but
would change the ciphertext format and is not part of this proposal.

**Several hosts hold the master key** when several daemons run. Whoever takes over one of
them can read everything, as before, but there are more of them to protect. A KMS or HSM
([v1.5.0](../v1.5.0/README.md)) avoids copies of the key file. Access can then be withdrawn
from a single host, which takes effect when its daemon next starts.

## 3. Names

A table name alone is not unique on a server: `sales.users` and `hr.users` may both exist.
With `users.email` as associated data for both, ciphertext could be moved between them.

- The canonical name is always `schema.table.column` (for MySQL, `database.table.column`).
- The daemon looks it up in the catalog when a statement is prepared. A name that is not
  found, or is a view, is refused for protected columns.
- The search path is set to a fixed value on every connection. A statement that changes
  it is refused.
- Upper and lower case follow the rules of the server. MySQL's depend on the operating
  system and one setting. The daemon reads the setting at start and refuses to run if it
  has changed.
- Policy is stored by name. Renaming a table with protected columns makes its data
  unreadable until the name is restored. The guide says so.

## 4. SQL and types

| Topic | Rule |
| --- | --- |
| Column type | Protected columns are `bytea` in PostgreSQL and `VARBINARY` or `BLOB` in MySQL. The daemon checks this when a policy is activated. |
| Placeholders | `$1` or `?`, as the server expects. The column map stays ordered by position. |
| Prepared statements | Values always travel as parameters, never as text inside SQL. |
| Bulk loading | `COPY` and `LOAD DATA` on tables with protected columns are refused, because they carry no column map. |
| Triggers, functions | They run on the server and see ciphertext. Allowed, with a note in the guide. |
| Other types | JSON, arrays, UUIDs, large decimals and so on have no wire type. A result with one gives an error that asks for a cast in the query. Nothing is converted silently. |
| Parser | One set of rules per dialect: dollar quoting, backslashes, nested comments, MySQL's `/*!` comments. What it does not fully understand is refused on protected tables. |

## 5. Connections and transactions

| Topic | Rule |
| --- | --- |
| Sessions | A client connection uses one server connection for as long as a transaction is open; otherwise from a pool of limited size. |
| Writes | The single-writer queue exists because of SQLite. The server orders its own writes, so writes run in parallel. Policy changes still run alone. |
| Policy version | Checked at the start of every transaction, and fixed until its end (§6). |
| Lost connection | Open transactions fail. Nothing is repeated automatically. |
| **Lost during commit** | Nobody knows whether the data was written. `DB_ERROR` is marked as retryable, and a retry could write twice. This case gets its own error, `COMMIT_UNKNOWN`, which is not retryable. |

## 6. Several daemons on one database

### 6.1 No transaction under an old policy

Policy and keyring share one version number. Every change to either raises it, in the same
transaction.

1. The daemon runs every statement in a transaction, also a single one. The first thing in
   it is a **shared** lock on the policy version. Transactions do not block each other.
2. The daemon then reads the version. If it differs from the one in memory, the daemon loads
   policy and keyring, checks the signature and §7, and checks the column maps of prepared
   statements again. Nothing has been written yet, so the client notices only a delay.
3. A change of policy or keys takes the same lock **exclusively**. It waits for open
   transactions, and new ones wait for it.

After a change commits, no daemon can write under the previous policy or key, and none had
to be told.

- **The lock comes first, before any query.** With the isolation level `REPEATABLE READ`, the
  first query fixes what the transaction sees. If the lock came later, the daemon could hold
  it and still read the old version.
- **Long transactions** delay a change, and a waiting change delays everyone. It therefore
  gives up after a short time limit, and `plungctl` reports which connections it waited for.
- **Statements that commit by themselves**, such as schema changes in MySQL, release the
  lock. The daemon treats them as the end of the transaction.
- The version check that [v1.1.0](../v1.1.0/reencrypt.md#5-deterministic-columns) needs for
  deterministic columns is covered by this.

### 6.2 What is shared and what is not

| Topic | Rule |
| --- | --- |
| Master key | The same for all daemons. A daemon with another one cannot verify the policy and does not start. |
| Policy, keyring, clients and rights | In the database. A client removed through one daemon is refused by the others from their next transaction on. A daemon also reads the version at every login and before every seal, open and reseal, because these use no transaction. |
| Re-encryption and other jobs | One per database. The daemon that runs it holds a lock on the server. If it loses the lock, the job stops and can be started again. |
| Audit log | One per daemon, on its host, with a name for the daemon that the operator sets. `plungctl audit --verify` checks one log. The whole picture needs all of them. |
| Login rate limit, open limit of [v1.6.0](../v1.6.0/seal-open.md#3-policy) | Per daemon. With three daemons, three times the open limit is possible in total. |
| Highest policy version seen (§7) | Per daemon. |

### 6.3 Updating

Daemons of two versions run side by side during an update. A new version therefore never
changes the stored format when it starts. When all daemons are updated, the operator runs a
`plungctl` command that changes it. The format number is read together with the policy
version, so a daemon that was forgotten stops serving instead of misreading data.

## 7. An old policy restored on the server

Signatures show that a policy row was made by plung. They do not show that it is the
current one, or that rows are missing. An administrator could put back last year's policy,
in which a column was not yet protected, and new values would be stored in plaintext.

- The complete policy gets a version number and one signature over all rows.
- The daemon keeps the highest version it has seen in its local state, next to the audit
  log.
- An older or incomplete policy stops the start with `POLICY_TAMPERED`.
- After a real restore from backup, the operator confirms the older version with a
  `plungctl` command, which is audited. Each daemon has its own state, so this is done on
  every host.

The local state must be backed up separately. If it is lost, this check begins again from
the version it finds.

## 8. Differences between the two adapters

| Topic | PostgreSQL | MySQL |
| --- | --- | --- |
| Client library | `libpq`, permissive license | To be decided (README, open question 2) |
| TLS | `sslmode=verify-full`; weaker modes are refused | Certificate and host name checked; no fallback to plaintext |
| Schema changes in a transaction | Possible | They commit at once, so policy changes must never include one |
| Policy lock, shared | `LOCK TABLE … IN ROW SHARE MODE` on the version table | `SELECT … FOR SHARE` on the version row |
| Policy lock, exclusive | `LOCK TABLE … IN EXCLUSIVE MODE` | `SELECT … FOR UPDATE` |
| Lock for jobs | Advisory lock | `GET_LOCK` |
| Storage engine | — | InnoDB only; others have no transactions |

## 9. Tests

| Test | Checks |
| --- | --- |
| Recording adapter and recording server | Gates 1 and 2 |
| Proxy between adapter and server that cuts the connection at each message | Gate 3, `COMMIT_UNKNOWN` |
| Two schemas with the same table; renamed table; view; changed search path | Gates 4 and 7 |
| Direct `INSERT` and `UPDATE` with the server's own client | Gate 5 |
| Restored, removed and mixed policy rows | Gate 6 |
| Three daemons writing while policy and keys change, at every isolation level | Gate 8 |
| Daemon stopped or cut off while it holds each kind of lock | Gate 9 |
| Long transaction during a policy change | The change gives up, others continue |
| Two versions side by side, then the format change with one daemon forgotten | §6.3 |
| The whole v1.0 suite on SQLite after the storage interface is introduced | No change for existing users |
