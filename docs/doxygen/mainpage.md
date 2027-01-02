# plung documentation {#mainpage}

plung is security middleware that operates between an application and its SQLite
database. It encrypts the values of selected columns before they are stored and
decrypts them when an authenticated client reads them. A daemon on the same machine
owns the database connection, the keys, the cryptographic operations and the
encryption policy. The application uses a software development kit (SDK) in place of
its database driver; the SDK exchanges messages with the daemon and performs no
cryptography.

## Components

| Component | Function | Documentation |
| --- | --- | --- |
| `plung` | Daemon. Listens on the loopback interface, authenticates clients, enforces the signed policy, and encrypts and decrypts protected columns. | [Installation and operation](../installation.md) |
| `plungctl` | Command-line tool for operators. Selects protected columns, rotates keys, verifies the audit log, and diagnoses and repairs a database. | [Commands and the daemon](../installation.md#commands-and-the-daemon) |
| Python SDK | PEP 249 database driver with a SQLAlchemy dialect and a Django backend. | [Python SDK](../python.md) |
| Container image | The daemon and `plungctl` for `linux/amd64`. | [Container image](../container.md) |

SQLite is the supported database. It is linked into the daemon and into `plungctl`.

## Documentation by audience

| Audience | Section | Scope |
| --- | --- | --- |
| Backend developers and operators | @ref backend_guide "Backend Developer Guide" | Installation, application integration, deployment, upgrade and version policy |
| Developers of plung and of SDKs | @ref developer_guide "Developer Guide" | Build, test, contribution rules, architecture and design decisions |
| SDK authors and security reviewers | @ref reference "Protocol and Security Reference" | Wire protocol, security model, security review and vulnerability reporting |
| Developers of plung | [C API](files.html) | Headers of the internal modules of the daemon |

## Security notice

Read the following before plung is used with production data:

- [Accepted risks of v1](../v1/decisions.md#16-accepted-risks-of-v1) lists the known
  risks that remain.
- [Disclosure rules](../v1/security.md#11-disclosure-rules-principle-classified) states
  what remains visible in a protected database.
- plung has not been reviewed by an independent party. The
  [security review](../security-review.md) was performed by the project.
- Deterministic encryption is experimental.

## Conventions

- Commands in blocks marked `sh` are for a POSIX shell, and commands in blocks marked
  `powershell` are for Windows PowerShell.
- Words in capitals within a command or a file name, such as `TABLE.COLUMN` or `VERSION`,
  are placeholders.
- A *protected column* is a column that the policy assigns to the mode `random` or
  `deterministic`. The @ref terminology "terminology" defines the remaining terms.
- The documents titled "plung v1" are the normative specifications of plung.
- References to source files and to documents that are not part of this site lead to the
  [repository](https://github.com/plungware/plung).

## Versions

This documentation applies to the version shown next to the project name.
[Versions and compatibility](../versioning.md) specifies which interfaces remain
compatible. The [releases](https://github.com/plungware/plung/releases) page provides the
programs and the release notes, and the [changelog](../../README.md#changelog) lists the
changes in each version.

## License

The daemon and `plungctl` are licensed under the [Apache License 2.0](../../LICENSE), and
the SDKs under the [MIT License](../../sdk/python/LICENSE). The [NOTICE](../../NOTICE)
file credits the third-party components.

## Support and security reports

Report defects through the
[issue tracker](https://github.com/plungware/plung/issues). Do not report vulnerabilities
there: the [security policy](../../SECURITY.md) specifies the private channel.
