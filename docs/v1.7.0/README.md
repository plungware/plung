# plung v1.7.0 — PostgreSQL and MySQL adapters

> **Status: proposed.** Nothing described here is implemented. The v1.0
> documents in [docs/v1](../v1/README.md) stay in force until decision 22 below
> is accepted. Until then plung stores data in its embedded SQLite only.

## Scope

| In v1.7.0 | Not in v1.7.0 |
| --- | --- |
| PostgreSQL as the storage behind the daemon | Several daemons on one database (open question 1) |
| MySQL, after PostgreSQL has been released | Encrypting existing tables while they are in use |
| The same SDKs, policy and commands as with SQLite | Applications that keep their own PostgreSQL or MySQL driver (open question 2) |

The design is in [adapters.md](adapters.md).

## Decision 22 — The adapter moves data, the daemon keeps the keys

Carries out the last sentence of
[decisions.md §5](../v1/decisions.md#5-storage-engine), which planned external adapters.

**Decision.**

1. Applications still talk to the daemon through a plung SDK. Behind the daemon, an
   adapter process speaks to the database server.
2. The adapter gets SQL, ciphertext and unprotected values. It gets no key, no policy and
   no plaintext of a protected column.
3. Policy and keyring are stored in the target database, in the same transaction as the
   data they affect. The audit log stays in a local file.
4. The daemon refuses to start on a database server that it cannot reach over a verified
   TLS connection or a local socket.
5. PostgreSQL first. MySQL starts when PostgreSQL has passed its gates.

**Rationale.**

- All decisions about encryption stay in one process (invariant I3). Decision 5 speaks of
  an adapter that reuses the transform, policy and crypto modules. Here they are reused by
  staying in the daemon, not by being copied into a second program with keys.
- Database client libraries are large, and parse data from a remote server. In a process
  without keys, a flaw in them exposes far less.
- Keeping policy and data in one transaction is
  [decision 7](../v1/decisions.md#7-policy-atomicity). It rules out a separate policy
  store.
- The audit log must not depend on a server whose administrators it should be able to
  report on.

**Rejected alternatives.**

- *Link the client libraries into the daemon.* See above.
- *A proxy that speaks the PostgreSQL or MySQL protocol to applications.* They would need no
  SDK, but there would be no column map either, only the parser. Against
  [decision 3](../v1/decisions.md#3-column-mapping), guessing would become the normal case.
- *A database extension.* Keys and plaintext would then be on the database server, which is
  the machine to be protected from.

## Compatibility

- **SQLite:** stays the default and does not change.
- **SDKs:** work unchanged. SQL is passed on as written, so the application must use the
  dialect of its database.
- **Protocol:** version 1.2 adds one error code for a commit whose outcome is unknown
  (adapters.md §5).
- **Moving from SQLite:** an export and import through the daemon. The associated data
  changes, because names now include the schema, so ciphertext cannot be copied.
- **Going back to v1.6:** not with data in PostgreSQL or MySQL. Export it through the
  daemon first.

## Tasks

- [ ] Storage interface in the daemon, with SQLite moved behind it and no change in
  behavior.
- [ ] Adapter process and its channel, started and watched by the daemon.
- [ ] Names with schema, resolved from the catalog.
- [ ] Parser rules and fuzz target per dialect.
- [ ] Protection against an old policy being restored (adapters.md §6).
- [ ] PostgreSQL adapter, tests on every supported server version, release.
- [ ] MySQL adapter, the same.
- [ ] Guides: roles and rights, TLS, moving data, backups.

## Release gates

For each adapter, all six gates of
[release-clearance.md](../v1/release-clearance.md) and the conformance suite of every
shipped SDK, plus:

1. **Nothing in the adapter.** A test captures everything the adapter process receives.
   It contains no key and no plaintext of a protected column.
2. **Server view.** The same test for the network and the server's query log.
3. **Policy atomicity.** The connection is cut at every step of a policy change. Policy and
   data always match afterwards.
4. **Same name, two schemas.** A value copied between them does not decrypt.
5. **Direct writes.** Plaintext written past plung into a protected column gives an error on
   reading, never the plaintext.
6. **Old policy.** Restoring or deleting policy rows on the server is detected at start.
7. **Dialect tricks.** Comments, quoting and search paths cannot make the parser see
   another table than the server does.

## Open questions

1. **Several daemons on one database** is what many PostgreSQL users will expect, for
   availability. It needs a way to announce policy and key changes to all of them, and one
   audit log per daemon. This proposal allows one daemon and enforces it. If that rules
   out the likely users, the question must be solved first.
2. **Is there demand for an application that cannot change its driver?** The proxy would
   have to refuse every statement the parser cannot resolve fully.
3. **License of the MySQL client library.** MySQL's own is GPL with an exception, and
   MariaDB's is LGPL. The adapter being a separate program helps, but it needs a check
   before work on MySQL starts, because this project accepts no GPL-only code.
4. Should MariaDB be supported as well as MySQL? They differ more with each version.
