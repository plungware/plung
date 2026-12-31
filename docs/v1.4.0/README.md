# plung v1.4.0 — Go, Node, Dart and PHP SDKs

> **Status: proposed.** Nothing described here is implemented. The v1.0
> documents in [docs/v1](../v1/README.md) stay in force until decision 19 below
> is accepted. v1.0 ships the Python SDK only.

## Scope

| In v1.4.0 | Not in v1.4.0 |
| --- | --- |
| Four SDKs, built and released one after the other: Go, Node, Dart, PHP | Browsers, Flutter web and mobile apps: the daemon is reachable only on its own host |
| Rules for how each language's values map to the wire types | New wire messages or types |
| One conformance runner contract for all SDKs, including Python | A PHP extension written in C (open question 1) |

The design is in [sdks.md](sdks.md).

## Decision 19 — One SDK at a time, each with its own version

Completes [integration.md §3](../v1/integration.md#3-build-order-and-rationale),
which fixed the order **Python → Go → Node → Dart → PHP**.

**Decision.**

1. Work on the next SDK starts only when the one before it has passed
   [gate 5](../v1/release-clearance.md#gate-5--protocol-conformance-against-every-shipped-sdk)
   and has been released.
2. Each SDK has its own version number, starting at 1.0.0. It names the protocol
   versions it speaks, not a daemon version.
3. An SDK never changes a value silently, except for the one rounding rule for
   times in [sdks.md §2](sdks.md#2-values). What it cannot represent, it refuses.
4. No SDK does field encryption or holds a data key
   ([decisions.md §2](../v1/decisions.md#2-sdk-does-no-crypto)).

**Rationale.**

- Each SDK tests the specification from a new side. A gap found by Go is then fixed
  before Node is written, not in four places at once.
- A fix in the Node SDK should not force a release of the daemon or of the others.
- A value is encrypted together with its type. If two languages choose different types
  for the same number, equality search on a deterministic column finds nothing, and no
  error says why.

**Changes to other decisions.**

- [integration.md §2.3](../v1/integration.md#23-node) returns a JavaScript `Date` for
  datetimes. `Date` holds only milliseconds, so it would lose data and break invariant
  I7. The Node SDK returns a type with microseconds instead.
- [integration.md §2.5](../v1/integration.md#25-php--pdo-last) promises PHP an existing
  PDO DSN. A new PDO driver can only be written in C. The PHP SDK offers a class with the
  methods of PDO, and a Doctrine DBAL driver.

**Rejected alternatives.**

- *All four in parallel.* Every correction of the specification would then have to be
  made in several unfinished SDKs.
- *One C library with bindings.* It would bring native builds to every platform and a
  memory-unsafe parser into every application. The protocol is small enough to write in
  each language.
- *Generated SDKs.* The framing is the small part. Most of the work is fitting each
  language's database interface.

## Compatibility

- **Daemon, wire protocol and database:** unchanged. The SDKs work with daemon v1.0.
- **Mixed languages:** applications in different languages can share one database. The
  cross-language tests in the gates below exist for this case.
- **Going back:** an application pins the older SDK version. Published versions are
  never replaced.

## Tasks

For all SDKs, first:

- [ ] Write down the conformance runner contract (sdks.md §5) and move the Python SDK
  to it.
- [ ] Add vectors for the value rules: whole-number floats, decimals with different
  scales, times before 1970, invalid UTF-8.

Then for each SDK, in order:

- [ ] Connection, framing, authentication, prepared statements, errors.
- [ ] Database interface of the language and the column map.
- [ ] Conformance suite and cross-language tests in CI, on Linux and Windows.
- [ ] One example with a common framework or query library.
- [ ] Registry account, protected release environment, publishing without stored
  passwords where the registry allows it.
- [ ] Quickstart and value table.

## Release gates

Each SDK ships when these pass for **it**; a later SDK never holds up an earlier one.

1. Gate 5 in full, on every supported runtime version.
2. **Cross-language.** For every wire type, a value written by any shipped SDK is read
   unchanged by this one, and the other way round.
3. **Search across languages.** A value written to a deterministic column by one SDK is
   found by an equality query from every other.
4. **No silent loss.** Every value outside the ranges in sdks.md §2 is refused before
   anything is sent.
5. **Untrusted input.** The frame decoder is fuzzed or property-tested. Bad frames give
   an error, never a hang or unlimited memory use.
6. No dependency on a crypto library, checked in CI, except the TLS client of the
   standard library if [v1.2.0](../v1.2.0/README.md) is in use.

## Open questions

1. **Is a PDO extension in C worth it?** It would give PHP a real `plung:` DSN, but needs
   a build for each PHP version and platform, and must meet the memory-safety rules of
   the core. This proposal says: only if users ask for it.
2. **Where does the PHP package live?** Packagist expects `composer.json` at the top of a
   repository. That means a second, read-only repository filled from `sdk/php`.
3. Which package names are free on each registry? Reserve them before the first release
   is announced.
