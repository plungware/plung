# plung documentation {#mainpage}

plung is open-source security middleware that sits between an application and
its SQLite database and encrypts selected columns before they reach storage. One
daemon owns all keys, crypto and policy; the language SDKs only frame messages.

These pages belong to the version that stands next to the name at the top. The
[README](../../README.md) has the changelog. Before you trust plung with real data, read
[which risks are known](../v1/decisions.md#16-accepted-risks-of-v1).

## Install and run

For people who want to run plung.

- [Installation guide](../installation.md): download or build plung, set it up and
  start it on Linux or Windows.
- [Running plung as a service](../services.md): with systemd, or as a Windows
  service.
- [Container image](../container.md): get and run the image, its limits, and examples
  with an application.
- [Upgrading and going back](../upgrade.md): what happens to the database, and
  how to restore a backup.
- [Withdrawn releases](../rollback.md): pin a version, and what happens if a release is
  bad.
- [Versions and compatibility](../versioning.md): what stays the same between versions.

## Use an SDK

For people who connect an application to plung.

- [Python SDK](../python.md): a driver for Python with support for SQLAlchemy,
  Django and FastAPI.
- [What clients can do](../development.md#what-clients-can-do): the statements
  that the daemon accepts, and its limits.

## Internals and contributing

For people who change plung, review it or write an SDK for it.

- [Development guide](../development.md): status, build options, tests and
  repository layout, and how a release is made.
- [Architecture](../v1/architecture.md): how the pieces fit together.
- [Decisions](../v1/decisions.md): why it is built this way.
- [Security model](../v1/security.md): threat model and cryptographic details.
- [Security review](../security-review.md): what keeps each promise of the
  security model, what tests it, and which risks stay.
- [Reproducible builds](../reproducible-builds.md): how to build the same bytes again.
- [Wire specification](../v1/wire-spec.md): the exact bytes on the wire.
- [SDK integration model](../v1/integration.md): how an SDK has to be built.
- [Re-encryption after a key change](../v1.1.0/README.md): its design, and the
  [control messages](../v1.1.0/control.md) of protocol version 1.1.
- [All v1 documents](../v1/README.md) and the [roadmap](../v1/roadmap/README.md).
- [Contributing](../../CONTRIBUTING.md): rules for every change.

### C API

The public headers are listed under [Files](files.html). They are the internal
module boundaries of the daemon. Applications do not link against them; they
use an SDK that speaks the wire protocol.

### Proposals for later releases

These describe planned work that v1.1.0 does not have. The [backlog](../backlog.md) has
one line about each.

- [v1.2.0](../v1.2.0/README.md): Unix domain sockets, named pipes and TLS.
- [v1.3.0](../v1.3.0/README.md): deterministic encryption out of experimental.
- [v1.4.0](../v1.4.0/README.md): Go, Node, Dart and PHP SDKs.
- [v1.5.0](../v1.5.0/README.md): master key from PKCS#11 devices and KMS.
- [v1.6.0](../v1.6.0/README.md): seal and open values outside the database.
- [v1.7.0](../v1.7.0/README.md): PostgreSQL and MySQL adapters.
- [v1.8.0](../v1.8.0/README.md): build with a FIPS-validated crypto module.
