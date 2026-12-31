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

**plung is in development and cannot protect any data yet.** See
[docs/development.md](docs/development.md) for what works so far and how to
build and run it.

## Changelog

### Unreleased (v1.0.0)

There is no release yet. Added so far:

- Daemon that listens on loopback only, with token authentication, rate
  limiting and version negotiation. It answers every statement with an error,
  because there is no statement engine yet.
- Crypto library: AES-256-GCM, ChaCha20-Poly1305 and experimental
  deterministic encryption with AES-256-SIV. The daemon does not encrypt
  anything with it yet.
- Keyring library with key rotation and export.
- Builds for Linux and Windows, with sanitizer and fuzzing runs in CI.
- Release pipeline for the API documentation and the container image.
- Design proposals for v1.1 to v1.8.

## GitHub page

- Repository: <https://github.com/plungware/plung>
- Documentation site: <https://plungware.github.io/plung/>. It goes online with
  the v1.0.0 release; until then, read the
  [documentation in the repository](docs/v1/README.md).
