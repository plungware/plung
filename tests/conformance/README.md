# Conformance vectors

Bytes of the [wire protocol](../../docs/v1/wire-spec.md) and what they mean, as
JSON in ASCII. Every SDK has to pass them. `make_vectors.py` writes the files with
an encoder of its own, and CTest (`python.conformance`) checks that they are up to
date and that the C codec of the daemon reads them in the same way.

Bytes are a string in hex, or a list of parts to join if they are long. A part is
a string in hex or `{"repeat": HEX, "times": N}`. Integers that do not fit into 53
bits are decimal strings.

## values.json

Encoded values with their type tag (section 5 of the specification).

- `valid`: an SDK decodes `encoded` to this value, and encodes the value to
  exactly these bytes.
- `invalid`: an SDK refuses `encoded`.

| `type` | Other fields |
| --- | --- |
| `null` | |
| `int64` | `value`, a decimal string |
| `float64` | `bits`, the binary64 in hex, so that `-0.0` and `NaN` are exact |
| `string` | `value` |
| `bytes` | `value` |
| `bool` | `value` |
| `datetime` | `micros` since 1970 in UTC, a decimal string; `text` in ISO 8601, or `null` outside the years 1 to 9999 |
| `decimal` | `unscaled`, a decimal string, and `scale`; `10.50` is not `10.5` |
| `date` | `days` since 1970; `text` as above |

A language without a counterpart for a value, for example for the year 300000,
has to refuse it with an error and never return another one.

## frames.json

Complete frames with their header (sections 4 and 6).

- `client`: what an SDK sends. It has to produce exactly `frame`.
- `daemon`: what an SDK receives.
- `invalid`: starts of frames that the receiver refuses and after which it closes
  the connection, without waiting for more data.

## sessions.json

Complete connections for a test server that plays the daemon. All use protocol
version 1.0 and the token `00 01 02 ... 1f`. The groups are `negotiation`, `results`,
`errors` and `violations`.

`steps` are in order. With `"from": "client"` the test server reads and compares
these bytes, with `"from": "daemon"` it sends them. `request` is the statement that
the application executes, or `null` if it only connects. `outcome` is what the
application sees:

| `kind` | Meaning |
| --- | --- |
| `connected` | logged in, with `conn_id` |
| `result` | `columns`, `rows` and `row_count` |
| `error` | an error of the daemon with `code` and `retryable`; `closed` says whether the connection is closed afterwards. Rows that came before the error are not a result |
| `no_common_version` | the SDK gives up before it sends its token |
| `protocol_error` | the daemon broke the protocol: an error, and the SDK closes the connection |

## Change the vectors

Edit `make_vectors.py`, run it and commit the files with it. The specification
decides, not the output of plung or of an SDK.
