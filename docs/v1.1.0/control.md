# Control messages (protocol 1.1)

`plungctl` starts, watches and stops a [re-encryption](reencrypt.md) over the
[wire protocol](../v1/wire-spec.md) of the daemon. Version 1.1 of the protocol adds two
messages for that and changes nothing else. SDKs need neither of them and go on with
version 1.0.

| Type byte | Name | Direction |
| --- | --- | --- |
| `0x0B` | `CONTROL` | C→S |
| `0x0C` | `CONTROL_ANSWER` | S→C |

- A daemon of v1.1 offers the versions 1.0 to 1.1 in its `HELLO`. The client chooses as
  in [section 11](../v1/wire-spec.md#11-version-negotiation).
- In a session with version 1.0, `CONTROL` is a protocol violation, as it was before.
- `plungctl` offers 1.0 to 1.1. If the daemon chooses 1.0, `plungctl` says that the daemon
  is too old and sends no request.
- The daemon answers each `CONTROL` with one `CONTROL_ANSWER`, or closes the connection
  with an `ERR` frame if the payload is malformed.

Integers are big-endian. A name is a tagged string as in
[section 5](../v1/wire-spec.md#5-tagged-type-system).

## Who may do what

Every application has the token, but only an operator has the master key. So the token is
enough to ask for the status, and a request that changes something also needs a **proof**:

```text
proof = HMAC-SHA256(policy-auth key, "plung.control.rq.v1" 00 | challenge | request without the proof)
```

- The policy-auth key is derived from the master key and signs the policy as well. Its
  signatures begin with other labels of the same length, so none of them can serve as a
  proof, or the other way round.
- The **challenge** is 16 random bytes. Each answer contains a new one, which is good for
  the next request on this connection. A recorded request is therefore useless, on the
  same connection and on any other.
- The master key itself never leaves `plungctl`.

To start something, `plungctl` asks for the status first, and takes the challenge from the
answer.

## CONTROL

| Request | Payload |
| --- | --- |
| Status | `1(u8)` |
| Start | `2(u8)`, `flags(u8)`, `rate(u32)`, column, `proof(32)` |
| Stop | `3(u8)`, `proof(32)` |

- `flags`: 1 includes deterministic columns. Other bits are malformed.
- `rate`: the most values per second, or 0 for no limit.
- column: `table.column` as a tagged string, or `NULL` for all.

## CONTROL_ANSWER

| Field | Content |
| --- | --- |
| `result(u8)` | what became of the request, see below |
| `challenge(16)` | for the next request |
| `state(u8)`, `reason(u8)` | of the job that is running, or of the last one |
| `elapsed_ms(u64)` | its running time |
| `columns(u16)` | how many columns follow |
| for each column | name, `state(u8)`, `reason(u8)`, `key_id(u64)`, `values(u64)`, `bytes(u64)`, `failed(u64)` |
| `listed(u16)` | how many values follow |
| for each value | index of its column (`u16`), `rowid(i64)` |

`values` and `bytes` count what was rewritten, and `failed` the values that could not be
decrypted. Of those, the answer lists the first 100 rows at most. Rows of a table
`WITHOUT ROWID` are counted only.

| `result` | Meaning |
| --- | --- |
| 0 | done |
| 1 | the proof is wrong |
| 2 | a job is running already |
| 3 | there is nothing to stop |
| 4 | no encrypted column to work on |
| 5 | the column is deterministic, and the flag is missing |
| 6 | not possible now |

| `state` | Of the job | Of a column |
| --- | --- | --- |
| 0 | none since the start of the daemon | not begun |
| 1 | running | running |
| 2 | every value has the key | the same |
| 3 | stopped | stopped |
| 4 | failed, see `reason` | the same |

| `reason` | Meaning |
| --- | --- |
| 0 | none |
| 1 | some values cannot be decrypted; they are unchanged |
| 2 | the rule of the column was changed meanwhile |
| 3 | the database could not be read or written |
| 4 | the keyring has no room for another key |
| 5 | internal: no memory, or the cryptography failed |

Row numbers go to the operator's terminal only, never into a log
([reencrypt.md §6](reencrypt.md#6-failures)). Any client with the token can ask for
them, and can read the table anyway.
