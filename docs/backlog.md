# Backlog after v1.0

What is planned after v1.0.0, and where it is described. v1.0.0 has none of it, and the
order can change. v1.1.0 is implemented and not released yet.

| Proposal | In one line |
| --- | --- |
| [v1.1.0](v1.1.0/README.md) | Key rotation that encrypts existing values again, in small steps while the daemon runs |
| [v1.2.0](v1.2.0/README.md) | Other ways to connect on the same machine: Unix domain sockets, named pipes, and optional TLS |
| [v1.3.0](v1.3.0/README.md) | The conditions under which deterministic encryption stops being experimental, or is given up |
| [v1.4.0](v1.4.0/README.md) | More SDKs, one after the other: Go, Node, Dart, PHP |
| [v1.5.0](v1.5.0/README.md) | A master key that is stored encrypted under a key in a PKCS#11 device or a cloud KMS |
| [v1.6.0](v1.6.0/README.md) | Calls that seal and open single values for use outside the database |
| [v1.7.0](v1.7.0/README.md) | PostgreSQL, and then MySQL, as the storage behind the daemon |
| [v1.8.0](v1.8.0/README.md) | A separate build that does all cryptography in a FIPS-validated module |

Smaller things without a proposal of their own:

- a new master key for an existing database
- an option of `plungctl` to choose ChaCha20-Poly1305 for a column
- room for more than 64 keys in a database
- a clearer message of `plungctl` if a `CHECK` constraint refuses an encrypted value
- `--version` in the help of `plungctl`

What v1.0 leaves open on purpose is in
[decision 16](v1/decisions.md#16-accepted-risks-of-v1) and in the [security review](security-review.md).
