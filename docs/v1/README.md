# plung v1 Documentation

## What is plung?

plung is an open-source security middleware that sits between your application and your database. It provides transparent bidirectional field-level encryption: every sensitive value is encrypted before it reaches storage and decrypted automatically when read back, so application code never sees plaintext keys, ciphertext, or crypto operations.

plung consists of a single daemon process with an embedded SQLite store, a small per-language SDK that acts as a drop-in database driver, and a control CLI (`plungctl`). To adopt it, you swap an application's existing database driver for a plung SDK. The SDK forwards queries over a local TCP socket to the daemon, which applies your signed column-level policy, encrypts values on the way in, decrypts them on the way out, and records everything in a tamper-evident audit chain. Application code does not change beyond the connection setup.

The project follows three principles: **CLASSIFIED**, **SECURE**, and **POINTLESS**. *CLASSIFIED* means that the signed policy marks columns as protected, that protected values (except `NULL`) are stored only as ciphertext, that logs and error messages contain no protected values, and that no key leaves the daemon unwrapped. *POINTLESS* means that the main core is memory-hardened: no buffer overflows, no use-after-free, no memory-info leaks, no undefined behavior.

**License:** Apache-2.0 for the core, MIT for the SDKs. NOTICE credits OpenSSL (Apache-2.0) and SQLite (public domain).

## v1 Documentation Index

| Document | Contents |
| --- | --- |
| [architecture.md](architecture.md) | System architecture: stack diagram, module layout, concurrency design, write/read data-flow walkthroughs |
| [decisions.md](decisions.md) | The full decision record: 16 ADR-style locked decisions with rationale and rejected alternatives |
| [wire-spec.md](wire-spec.md) | Protocol specification v1: transport, frames, message sequence, tagged types, errors, version negotiation |
| [security.md](security.md) | Security model: invariants, crypto backends, ciphertext format, key hierarchy, policy storage, audit log |
| [integration.md](integration.md) | SDK integration model: driver interfaces per framework, build order, column-map rules, conformance suite |
| [release-clearance.md](release-clearance.md) | v1 ship gates: the six-item clearance checklist and scope tables (IN v1 / v1.1 / LATER) |
| [roadmap/README.md](roadmap/README.md) | Future work and release sequencing |

## Suggested Reading Order

For a new reader:

1. **architecture.md**: how the pieces fit together.
2. **decisions.md**: why it is built this way (all decisions are locked).
3. **wire-spec.md**: the exact bytes on the wire.
4. **security.md**: the threat model and cryptographic details.
5. **integration.md**: how to embed the SDK in an application.
6. **release-clearance.md**: what must pass before a v1 release.

## Terminology

| Term | Meaning |
| --- | --- |
| **daemon** | The plung server process; owns crypto, policy, and the embedded SQLite database |
| **SDK** | A language-specific database driver replacement; does framing and socket I/O only, no crypto |
| **plungctl** | The control CLI used for rotation, audit verification, inspection, and diagnostics |
| **DEK** | Data Encryption Key; wraps one column's data, stored wrapped in the keyring |
| **KEK** | Key Encryption Key; derived from the master key, wraps DEKs |
| **PREPARE** | Wire message where the SDK declares an ordered column map for a statement |
| **RCU** | Read-Copy-Update; lock-free snapshot swapping used for policy and keyring reads |
| **classified (data disclosure)** | First governing principle: the signed policy marks columns as protected, and protected values and keys are disclosed only where the design allows disclosure. The name does not refer to the source code; plung is open source (see [security.md](security.md) §1.1) |
| **pointless (memory security)** | Third governing principle: the C core is memory-hardened, with a safe-C subset, compile-time hardening, sanitizers, and fuzzing as release gates (see [decisions.md](decisions.md) §14 and [security.md](security.md) §8) |
