# plung

## Description

plung is open-source security middleware that sits between your application
and your database. It provides transparent bidirectional field-level
encryption: every sensitive value is encrypted before it reaches storage and
decrypted automatically on read. A single daemon process owns all crypto and
policy. The per-language SDKs are small drop-in database drivers that do no
crypto.

It follows three principles:

1. **CLASSIFIED.** Marked by policy, sealed in storage, silent in logs.
   Protected data opens only for authenticated clients, and the keys stay
   locked inside the daemon. The exact rules are in
   [security.md §1.1](docs/v1/security.md).
2. **SECURE.** plung fails closed everywhere. A missing key, a tampered
   policy, failed AEAD verification, or an ambiguous column map causes a
   refusal; the daemon never degrades to plaintext.
3. **POINTLESS.** The C core is memory-hardened. A mandatory safe-C subset,
   compile-time hardening flags, sanitizers, and fuzzing are release gates.

The core is Apache-2.0 licensed and the SDKs are MIT, so everything that
protects your data can be read, audited, and forked.

**plung is in development and not ready for real data.** To try it, follow the
[installation guide](docs/installation.md). What works so far is in
[docs/development.md](docs/development.md#status).

## Changelog

### Unreleased (v1.0.0)

There is no release yet. Added so far:

- Daemon that listens on loopback only, with token authentication, rate
  limiting and version negotiation.
- Statements on an SQLite database: columns that the signed policy marks as
  protected are encrypted and decrypted on the way, and a statement that uses
  one in an unclear way is refused. Transactions, streamed results and time
  limits.
- Policy that is verified at every start; a change of the policy and the
  re-encryption of the data happen in one transaction.
- `plungctl` for operators: choose the protected columns, change keys, show the
  verified policy, and check and repair a database.
- Audit log of security events in the database. It is hash-chained, so changed
  or missing entries are found, and it contains no values.
- Setup of a database with `plung --init`, and a checked backup before every
  [upgrade](docs/upgrade.md).
- AES-256-GCM, ChaCha20-Poly1305 and experimental deterministic encryption with
  AES-256-SIV, which allows searching for equal values.
- Keyring with key rotation and export.
- [Python SDK](docs/python.md): a PEP 249 driver without dependencies, a dialect
  for SQLAlchemy, which also serves FastAPI, and a backend for Django.
- Builds for Linux and Windows, with sanitizer and fuzzing runs in CI.
- Release pipeline for the API documentation and the container image.
- Design proposals for v1.1 to v1.8.

## GitHub page

- Repository: <https://github.com/plungware/plung>
- Documentation site: <https://plungware.github.io/plung/>. It goes online with
  the v1.0.0 release; until then, read the
  [documentation in the repository](docs/v1/README.md).
