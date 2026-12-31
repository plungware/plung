# plung v1.6.0 — Seal and open at the API layer

> **Status: proposed.** Nothing described here is implemented. The v1.0
> documents in [docs/v1](../v1/README.md) stay in force until decisions 21 and 24
> below are accepted. Until then plung encrypts database columns only.

## Scope

| In v1.6.0 | Not in v1.6.0 |
| --- | --- |
| `seal` and `open` calls: a value goes in, ciphertext comes out, and back | Storing the ciphertext; the application does that |
| Named contexts with their own keys and policy | Large files: one request must fit in a frame of 1 MiB |
| `reseal`, to move a ciphertext to a new key | Deterministic sealing and search |
| Clients with a token and rights of their own, such as seal but not open | Rights per table or column for SQL |
| Protocol version 1.1 and support in every shipped SDK | An HTTP or RPC interface to the daemon |

This is for values that leave the database: a message queue, a cache, an export, another
service's storage. The design is in [seal-open.md](seal-open.md).

## Decision 21 — Named contexts, never table columns

Adds a second way to use plung next to the database driver of
[decisions.md §1](../v1/decisions.md#1-middleware-placement).

**Decision.**

1. Every seal and open names a context, such as `orders.card`. A context must be declared
   in the signed policy. An undeclared one is refused.
2. Each context has DEKs of its own. A key is never shared between a context and a table
   column.
3. Ciphertext from a table cannot be opened through this interface, and sealed values
   cannot be read as table data.
4. The feature is off until the policy declares a first context.

**Rationale.**

- Without point 3, anyone with a copy of the database file and an ordinary client
  connection could have every stored value decrypted, one by one, without a query that
  would show up as unusual.
- A name is needed for associated data (invariant I2), for choosing a key and for the
  audit log.
- Encryption stays in the daemon. An SDK still does no crypto and holds no key
  ([decision 2](../v1/decisions.md#2-sdk-does-no-crypto)).

**Rejected alternatives.**

- *Return ciphertext from normal queries.* It would mix two meanings into every read.
- *Hand a DEK to the application.* It breaks invariant I3 and is what plung exists to
  avoid.
- *Let the caller choose the algorithm or key.* The policy decides, as for columns.

## Decision 24 — Every client has its own token and rights

Extends [decisions.md §4](../v1/decisions.md#4-transport), which has one token with full
rights. The number follows the decisions already proposed for v1.7.0 and v1.8.0.

**Decision.**

1. The policy can name clients. Each has its own 256-bit token and a list of rights.
2. The rights are `sql`, and `seal`, `open` and `reseal` for one named context each. What
   is not granted is refused.
3. The token file of v1.0 keeps working. It has the right `sql` and nothing else until the
   operator grants more.
4. Rights are part of the signed policy and are checked on every request, not only at
   login.

**Rationale.**

- A web server that takes card numbers does not need to read them back. If it is taken
  over, sealed values stay closed. This is the strongest use of seal and open.
- `sql` has to be a right as well. A client that may only seal, but can still run queries,
  could read every protected column.
- Tokens work on every transport and operating system.

**Rejected alternatives.**

- *Use the user identity of [v1.2.0](../v1.2.0/README.md) instead.* It exists only on local
  sockets, and two services often run as the same user. It stays an additional check on
  who may connect.
- *One second token that can only seal.* It could not separate two contexts or two
  services, and could not be withdrawn from one of them.
- *Rights in the daemon's configuration.* They would not be signed or change together with
  the contexts they name.

## Compatibility

- **Protocol:** version 1.1 adds six message types and the error code `PERMISSION_DENIED`.
  Login and existing messages do not change. A 1.0
  client and a 1.1 daemon, or the reverse, agree on 1.0 and work as before. `seal` then
  fails in the SDK with a clear error before anything is sent.
- **Existing clients:** keep their token and their SQL access. They cannot seal or open
  until that is granted.
- **Database:** the policy and keyring tables gain a kind of entry for contexts, and the
  policy one for clients. An older daemon must refuse entries it does not know, not skip
  them.
- **Going back to v1.5:** possible only after the contexts and clients are removed from the
  policy. Named clients can then no longer log in.
  **Values sealed until then can no longer be opened,** so they must be opened and stored
  another way first.
- **Audit:** adds three events, `API_OPEN`, `CLIENT_LOGIN` and `PERMISSION_DENIED`
  (seal-open.md §5 and §6). Existing events do not change. Older verification must accept
  new ones, which [v1.1.0](../v1.1.0/README.md#compatibility) already requires.

## Tasks

- [ ] Wire specification 1.1: messages, limits, error cases, vectors.
- [ ] Contexts in policy, keyring and `plungctl`.
- [ ] Clients and rights in policy and `plungctl`; check on every request.
- [ ] Seal, open and reseal on the worker pool.
- [ ] Audit events, and the rate limit for opens.
- [ ] `plungctl rotate --retire` for context keys, with explicit confirmation.
- [ ] Support in every shipped SDK, each with its own release.
- [ ] Guide with a queue example, including rotation and a client that can only seal.

## Release gates

All six gates of [release-clearance.md](../v1/release-clearance.md) again, plus:

1. **Separation.** No table ciphertext opens through the API, for any context, name or
   extra data. No sealed value decrypts when it is written into a protected column.
2. **Binding.** A sealed value does not open under another context or with other extra
   data.
3. **Uniform errors.** Wrong key, wrong context, wrong extra data and damaged bytes give
   the same error.
4. **Old and new.** All four combinations of 1.0 and 1.1 client and daemon work as
   described above.
5. **Batches.** A batch either succeeds completely or returns no value.
6. **Fuzzing** covers the new messages.
7. **Load.** A client that seals at full speed does not push query latency beyond the
   bound of the v1.0 load test.
8. **Rights.** For every right, a client without it is refused, over every message that
   could reach the same data. A client that may only seal gets no plaintext from the
   daemon, by SQL or otherwise.
9. **Withdrawal.** A right that is removed stops working on connections that are already
   open.

## Open questions

1. Is one frame enough, or do users need files? Files need a streaming format of their
   own and would be a separate decision.
