# plung v1.7.0 — PostgreSQL and MySQL adapters

> **Status: proposed.** Nothing described here is implemented. The v1.0
> documents in [docs/v1](../v1/README.md) stay in force until decision 23 below
> is accepted. Until then plung stores data in its embedded SQLite only.

## Scope

| In v1.7.0 | Not in v1.7.0 |
| --- | --- |
| PostgreSQL as the storage behind the daemon | Access to a daemon from another machine |
| Several daemons on one database, one on each application host | A shared audit log for all daemons |
| MySQL, after PostgreSQL has been released | Encrypting existing tables while they are in use |
| The same SDKs, policy and commands as with SQLite | Applications that keep their own PostgreSQL or MySQL driver (open question 1) |

The design is in [adapters.md](adapters.md).

## Decision 23 — The adapter moves data, the daemon keeps the keys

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
6. Several daemons can serve one database at the same time. They do not talk to each other.
   The database is the only place where they coordinate, and no transaction runs under a
   policy that is not the current one.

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
- A daemon accepts connections only from its own host, also after
  [v1.2.0](../v1.2.0/README.md). With one daemon per database, only one host could use the
  database. A second daemon that waits as a standby would not change that.

**Rejected alternatives.**

- *Link the client libraries into the daemon.* See above.
- *A proxy that speaks the PostgreSQL or MySQL protocol to applications.* They would need no
  SDK, but there would be no column map either, only the parser. Against
  [decision 3](../v1/decisions.md#3-column-mapping), guessing would become the normal case.
- *A database extension.* Keys and plaintext would then be on the database server, which is
  the machine to be protected from.
- *One daemon per database, enforced by a lock.* See above. An earlier version of this
  proposal had it.
- *One daemon that other hosts connect to.* It would change the threat model, and every
  application would depend on one machine.
- *Daemons that inform each other of changes.* This needs a second network protocol, and a
  message that arrives late means a write under the old policy.

## Compatibility

- **SQLite:** stays the default and does not change. A SQLite database still has exactly one
  daemon.
- **SDKs:** work unchanged. SQL is passed on as written, so the application must use the
  dialect of its database.
- **Protocol:** version 1.2 adds one error code for a commit whose outcome is unknown
  (adapters.md §5).
- **Moving from SQLite:** an export and import through the daemon. The associated data
  changes, because names now include the schema, so ciphertext cannot be copied.
- **Updating several daemons:** one after the other (adapters.md §6).
- **Going back to v1.6:** not with data in PostgreSQL or MySQL. Export it through the
  daemon first.

## Tasks

- [ ] Storage interface in the daemon, with SQLite moved behind it and no change in
  behavior.
- [ ] Adapter process and its channel, started and watched by the daemon.
- [ ] Names with schema, resolved from the catalog.
- [ ] Parser rules and fuzz target per dialect.
- [ ] Policy lock, version check and reload at the start of a transaction (adapters.md §6).
- [ ] Lock for jobs that may run only once per database.
- [ ] Protection against an old policy being restored (adapters.md §7).
- [ ] PostgreSQL adapter, tests on every supported server version, release.
- [ ] MySQL adapter, the same.
- [ ] Guides: roles and rights, TLS, moving data, backups, running and updating several
  daemons.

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
8. **Several daemons.** Policy and keys are changed through one daemon while others write at
   full speed. No value is stored under a policy or key that was no longer current when its
   transaction began. A client gets an error only if the new policy no longer allows its
   statement.
9. **A daemon that stops** at any point blocks the others for no longer than the server
   needs to notice the lost connection.
10. **Load.** The cost of the check at the start of each transaction is measured and
    published.

## Open questions

1. **Is there demand for an application that cannot change its driver?** The proxy would
   have to refuse every statement the parser cannot resolve fully.
2. **License of the MySQL client library.** MySQL's own is GPL with an exception, and
   MariaDB's is LGPL. The adapter being a separate program helps, but it needs a check
   before work on MySQL starts, because this project accepts no GPL-only code.
3. Should MariaDB be supported as well as MySQL? They differ more with each version.
