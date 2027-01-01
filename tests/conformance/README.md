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

## daemon.json

What a daemon with **known keys** has to answer and to store, for the golden
suite (`python.golden` against a real daemon, `tests/python/sdk/test_golden.py`).
`make_daemon_vectors.py` writes it from the same specification as the other
files, and `--check` fails when the committed file is not what the script
writes.

- `known_database.py` creates the database the cases run against: the keyring
  and the signed policy are written by an implementation of its own that shares
  no code with plung, so a daemon that accepts the database also reads these
  formats as documented. The keys are hashes of fixed texts and protect nothing.
- Each case is a list of `steps`. `sql`, `column_map` and `parameters` are what
  the SDK sends; `outcome` is what the application sees, in the same shape as in
  `sessions.json`, plus `columns` of the description and `chunks`: the number of
  rows in each `ROWS` frame, so the splitting at 64 rows and 64 KiB is asserted
  byte for byte. `stored` is what the database has to hold afterwards, in the
  deterministic columns where the bytes are reproducible.
- `test_golden.py` executes every case through the SDK with a recorder between
  it and the daemon, compares every frame in both directions against an encoder
  of its own, and checks the stored ciphertexts against `known_database.py`.
  Limits an SDK does not exceed on its own — a frame of 1 MiB and one byte, the
  statement cache of 256, a disjoint version range, the flag that turns the
  deterministic mode off — are written as cases in the test file.

### Comparing two systems

Every run writes the frames and the stored ciphertexts of all cases to the file
that `PLUNG_GOLDEN_RESULTS` names. CI uploads it from the Windows and the Linux
jobs and runs:

```sh
python tests/conformance/compare_results.py golden-openssl-windows/... \
  golden-openssl-linux/...
```

Any difference — a frame, an error code, a stored byte — fails the parity job.
The same comparison runs for the sanitizer presets, so a divergence between
builds is a blocker as well.

## Change the vectors

Edit `make_vectors.py`, run it and commit the files with it. The specification
decides, not the output of plung or of an SDK.
