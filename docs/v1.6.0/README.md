# plung v1.6.0 — Seal and open at the API layer

> **Status: proposed.** Nothing described here is implemented. The v1.0
> documents in [docs/v1](../v1/README.md) stay in force until decision 21 below
> is accepted. Until then plung encrypts database columns only.

## Scope

| In v1.6.0 | Not in v1.6.0 |
| --- | --- |
| `seal` and `open` calls: a value goes in, ciphertext comes out, and back | Storing the ciphertext; the application does that |
| Named contexts with their own keys and policy | Large files: one request must fit in a frame of 1 MiB |
| `reseal`, to move a ciphertext to a new key | Deterministic sealing and search |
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

## Compatibility

- **Protocol:** version 1.1 adds six message types. Existing ones do not change. A 1.0
  client and a 1.1 daemon, or the reverse, agree on 1.0 and work as before. `seal` then
  fails in the SDK with a clear error before anything is sent.
- **Database:** the policy and keyring tables gain a kind of entry for contexts. An older
  daemon must refuse entries it does not know, not skip them.
- **Going back to v1.5:** possible only after the contexts are removed from the policy.
  **Values sealed until then can no longer be opened,** so they must be opened and stored
  another way first.
- **Audit:** adds one event, `API_OPEN` (seal-open.md §5). Older verification must accept
  it, which [v1.1.0](../v1.1.0/README.md#compatibility) already requires.

## Tasks

- [ ] Wire specification 1.1: messages, limits, error cases, vectors.
- [ ] Contexts in policy, keyring and `plungctl`.
- [ ] Seal, open and reseal on the worker pool.
- [ ] Audit event and rate limit for opens.
- [ ] `plungctl rotate --retire` for context keys, with explicit confirmation.
- [ ] Support in every shipped SDK, each with its own release.
- [ ] Guide with a queue example, including rotation.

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

## Open questions

1. **Should a client be allowed to seal but not open?** A web server that takes card
   numbers does not need to read them back. This is the strongest use of the feature, but
   v1.0 has one token with full rights. It needs a second token with limited rights, or
   the per-user identity of [v1.2.0](../v1.2.0/README.md). It should be answered before
   this is built.
2. Is one frame enough, or do users need files? Files need a streaming format of their
   own and would be a separate decision.
