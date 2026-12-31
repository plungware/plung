# SDK design (v1.4.0)

> **Status: proposed.** See [README.md](README.md) for scope, decision and gates.

The Python SDK is the reference. This document covers only what differs per language.

## 1. Overview

| | Go | Node | Dart | PHP |
| --- | --- | --- | --- | --- |
| Interface | `database/sql` driver | Promise-based client: connect, query, prepare | Client with `Future` results | Class with the methods of PDO; Doctrine DBAL driver |
| Runs on | Servers, CLI | Node; not browsers | Server and desktop; not web or mobile | CLI and FPM, 64-bit only |
| Location | `sdk/go` | `sdk/node` | `sdk/dart` | `sdk/php` |
| Registry | Go module proxy | npm | pub.dev | Packagist |
| Release tag | `sdk/go/v1.2.3` | `sdk/node/v1.2.3` | `sdk/dart/v1.2.3` | `sdk/php/v1.2.3` |

- Go requires the tag form shown for a module in a subfolder. The other SDKs follow it.
  These tags do not match the `v*` pattern that releases the daemon.
- Only stable versions are published, as for the daemon.
- All SDKs are MIT licensed and carry the license file in their own folder.

## 2. Values

| Wire type | Go | Node | Dart | PHP |
| --- | --- | --- | --- | --- |
| `int64` | `int64` | `bigint` | `int` | `int` |
| `float64` | `float64` | `number` | `double` | `float` |
| `string` | `string` | `string` | `String` | `string` bound as `PARAM_STR` |
| `bytes` | `[]byte` | `Uint8Array` | `Uint8List` | `string` bound as `PARAM_LOB` |
| `bool` | `bool` | `boolean` | `bool` | `bool` |
| `datetime` | `time.Time` in UTC | `Temporal.Instant` | `DateTime` in UTC | `DateTimeImmutable` in UTC |
| `decimal` | `plung.Decimal` | `Decimal` of the SDK | `Decimal` of the SDK | `Decimal` of the SDK |
| `date` | `plung.Date` | `Temporal.PlainDate` | `Date` of the SDK | `Date` of the SDK |

Rules for every SDK:

1. **The type is part of the value.** The daemon encrypts type and value together, so
   the integer 5 and the float 5.0 are different on a deterministic column. So are the
   decimals 1.5 and 1.50. The SDK never picks a type by looking at the value.
2. **Times are rounded down to the microsecond,** towards the past, also before 1970.
   All SDKs must do this the same way, or a search for the same instant fails.
3. **A time without a zone is refused** where the language can tell the difference.
4. **Strings must be valid UTF-8.** Invalid text is refused, not repaired.
5. **Decimals never pass through a float.** They are built from text or from an integer
   and a scale.

Points that need care:

- **Go.** Unsigned values above the `int64` range are refused. Times read back do not
  carry the original time zone, because it is not stored.
- **Node.** A `number` is always sent as `float64`, even when it is whole. Integer
  columns need `5n`. This surprises people, so the quickstart says it first. A
  `mode: "strict"` option that refuses whole `number` values is worth testing with users.
- **Node and Temporal.** Temporal is on by default from Node 26. On older versions the SDK
  returns its own small type with the same microsecond value. A `Date` is accepted as a
  parameter, never returned.
- **Dart.** `int` has 64 bits only when compiled for the VM or to native code. The package
  declares its platforms, so that web projects cannot select it.
- **PHP.** The language has one string type for text and bytes, so the binding constant
  decides. Without one, a string is treated as text and must be valid UTF-8.

## 3. Column maps

Each language passes the ordered map of
[integration.md §4](../v1/integration.md#4-column-map-declaration-rules) in its own
way:

```go
rows, err := db.QueryContext(ctx, "SELECT id, email FROM users WHERE id = ?",
    plung.Columns("", "users.email"), 7)
```

```js
await conn.query("INSERT INTO users (id, email) VALUES (?, ?)", [7n, email],
                 { columns: [null, "users.email"] });
```

```dart
await conn.execute("INSERT INTO users (id, email) VALUES (?, ?)", [7, email],
                   columns: [null, "users.email"]);
```

```php
$st = $db->prepare("INSERT INTO users (id, email) VALUES (?, ?)",
                   [Plung::ATTR_COLUMNS => [null, "users.email"]]);
```

**Go.** `database/sql` has no place for extra data. The driver recognizes the
`plung.Columns` argument in its `NamedValueChecker` and takes it out with
`driver.ErrRemoveArgument`. Because `db.Prepare` runs before any argument is known, the
driver sends `PREPARE` to the daemon on the first execution.

Without a map, the daemon's own parser decides, and refuses what it cannot resolve
(invariant I5). An SDK passes that refusal on. It never retries without a map.

## 4. Connections

| Topic | Rule |
| --- | --- |
| Concurrency | One statement at a time per connection, as the protocol requires. Go and PHP callers get this from their interface. Node and Dart queue calls on a connection and offer a pool. |
| Pool reset | A connection goes back to the pool only when its last statement is complete and no transaction is open. Otherwise it is closed. |
| Cancelling | The protocol has no cancel message. A cancelled call closes its connection. The write may still have happened, and the error says so. |
| Retries | Nothing is retried automatically after `EXEC` has been sent. |
| Transports | TCP with the token everywhere. Unix sockets, pipes and TLS from [v1.2.0](../v1.2.0/transport.md) only where the runtime allows every check that document demands of a client. The quickstart lists what each SDK supports. |
| Token | Read from a file. No SDK accepts it from an environment variable. |

**PHP.** Under FPM every web request opens a new connection and logs in again. The cost
must be measured before release. Persistent sockets would avoid it, but they can hand a
half-finished statement or open transaction to the next request, so they are off.

## 5. Conformance runner

Every SDK ships a small test program, not part of the published package. It reads test
cases as JSON from the shared `tests/conformance` folder, runs them against a real daemon
and writes the results as JSON. One driver script compares the results of all languages.

| Case group | Checks |
| --- | --- |
| Protocol | Gate 5: frames, chunking, statement handles, versions |
| Values | Edges of every type, and the refusals of §2 |
| Cross-language | Write with A, read and search with B, for every pair |
| Errors | Every error code becomes the right kind of error, without text from the daemon in it |
| Hostile daemon | A fake daemon sends short, huge and wrong frames |

## 6. Publishing

| Registry | Method |
| --- | --- |
| Go | The tag is the release. The public proxy keeps every version, so a bad one is withdrawn with a `retract` line in a newer version. |
| npm | Trusted publishing from GitHub Actions; no stored token. |
| pub.dev | Automated publishing from GitHub Actions; no stored token. |
| Packagist | Reads tags from the PHP repository; nothing is uploaded. |

Each SDK has its own workflow and protected release environment, so that releasing an SDK
can never publish the daemon image or the documentation site. A person approves every
release.
