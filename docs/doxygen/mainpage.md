# plung documentation {#mainpage}

plung is open-source security middleware that sits between an application and
its database and encrypts selected columns before they reach storage. One
daemon owns all keys, crypto and policy; the language SDKs only frame messages.

What is implemented so far is described in the [Status](../development.md#status)
section of the development guide. A header or document listed here is not by itself a
statement that the feature behind it is finished.

## Where to start

- [README](../../README.md): what plung is and what has changed.
- [Development guide](../development.md): what works so far, how to build and run it.
- [Architecture](../v1/architecture.md): how the pieces fit together.
- [Decisions](../v1/decisions.md): why it is built this way.
- [Wire specification](../v1/wire-spec.md): the exact bytes on the wire.
- [Security model](../v1/security.md): threat model and cryptographic details.
- [Container image](../container.md): how the image is built and its limits.
- [All v1 documents](../v1/README.md) and the [roadmap](../v1/roadmap/README.md).

## Proposals for later releases

These describe planned work. None of it is implemented.

- [v1.1.0](../v1.1.0/README.md): key rotation with re-encryption.
- [v1.2.0](../v1.2.0/README.md): Unix domain sockets, named pipes and TLS.
- [v1.3.0](../v1.3.0/README.md): deterministic encryption out of experimental.
- [v1.4.0](../v1.4.0/README.md): Go, Node, Dart and PHP SDKs.
- [v1.5.0](../v1.5.0/README.md): master key from PKCS#11 devices and KMS.
- [v1.6.0](../v1.6.0/README.md): seal and open values outside the database.
- [v1.7.0](../v1.7.0/README.md): PostgreSQL and MySQL adapters.
- [v1.8.0](../v1.8.0/README.md): build with a FIPS-validated crypto module.

## C API

The public headers are listed under [Files](files.html). They are the internal
module boundaries of the daemon. Applications do not link against them; they
use an SDK that speaks the wire protocol.
