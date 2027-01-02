# Versions and compatibility

From v1.0.0 on, plung follows [Semantic Versioning](https://semver.org). This page
specifies which interfaces the compatibility policy covers. A version has the form
`MAJOR.MINOR.PATCH`:

| Part | Incremented when | Required action |
| --- | --- | --- |
| `PATCH` | a defect is repaired | none |
| `MINOR` | a function is added and existing functions continue to work | none |
| `MAJOR` | an interface that is listed below becomes incompatible | read the release notes before the upgrade |

All parts of a release have the same version: the daemon, `plungctl`, the image and the
Python SDK.

## Covered interfaces

| Interface | Stays the same within a major version |
| --- | --- |
| [Wire protocol](v1/wire-spec.md) | An SDK can talk to a daemon with the same major version, older or newer. New abilities get a new minor version of the protocol, which both sides negotiate. |
| Command lines of `plung` and `plungctl` | Options, commands and exit codes. New ones may be added. |
| [Database](upgrade.md) | A newer version opens the database of every older one, and upgrades it if necessary after a backup. |
| Python SDK | Everything that [its guide](python.md) describes: the names that `plung` exports, the dialect and the backend. |

## Exclusions

- **The database in an older version of plung.** A minor version may change the
  database, and the older version then refuses to open it. The way back is the
  [backup](upgrade.md#restore-an-earlier-version). Patch versions do not change
  the database.
- **Deterministic encryption**, as long as it is experimental. A minor version may
  change it, with a way to take the data along.
- The text of messages, and the layout of what `plungctl` prints for people. Use the
  exit codes.
- The headers in `include/plung` and everything else inside the daemon. They are no
  interface for applications.
- Tables whose names begin with `plunged_`, and the bytes of the ciphertext.
- A refusal that protects data. If plung accepts something that it should have refused,
  a patch release may refuse it.

## Supported versions

The newest minor version gets repairs. [SECURITY.md](../SECURITY.md) has the rule for
security problems.
