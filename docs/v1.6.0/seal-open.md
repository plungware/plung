# Seal and open design (v1.6.0)

> **Status: proposed.** See [README.md](README.md) for scope, decision and gates.

## 1. Application view

```python
blob = conn.seal("orders.card", card_number, bind=order_id)
queue.send({"order": order_id, "card": blob})

# in another service on a host that uses the same daemon
card_number = conn.open("orders.card", blob, bind=order_id)
```

- `blob` is bytes. SDKs offer a base64 form for JSON.
- `bind` is optional extra data that must be the same for both calls. Without it, someone
  who can write to the queue can swap the cards of two orders unnoticed.
- `open` returns the original type and value (invariant I7).
- `None` seals to `None` (invariant I6). A reader can see that a value is absent.
- `seal_many` and `open_many` send a list in one request.

plung cannot detect an old message being sent again. If that matters, the application
puts a unique id into `bind` and checks for repeats itself.

## 2. Ciphertext and associated data

The blob has the layout of [security.md §3](../v1/security.md#3-ciphertext-wire-format).
Type tag and value are encrypted together, as for columns.

The associated data differs, so that columns and contexts can never be confused:

```
"plung.api" 0x00 context 0x00 bind
```

A column's associated data is `table.column`, which contains no zero byte, and neither
does a context name. No column name and no other pair of context and `bind` can therefore
produce the same bytes. Even if a key were shared by mistake, a blob from one side would
not open on the other.

Only randomized algorithms are allowed for contexts.

## 3. Policy

| Field | Meaning |
| --- | --- |
| Name | Lowercase `group.name`, same rules as column names. It may equal a column name; the two stay separate. |
| Algorithm | AES-256-GCM or ChaCha20-Poly1305. |
| Extra data | Required or optional. If required, a call without `bind` is refused. |
| Audit opens | On or off; on by default. |
| Open limit | Values per minute; optional. |

## 4. Messages (protocol 1.1)

| Type | Name | Direction | Payload |
| --- | --- | --- | --- |
| `0x0B` | `SEAL` | C→S | context, `count(u16)`, then for each: `bind`, tagged value |
| `0x0C` | `SEALED` | S→C | `count(u16)`, then `bytes` or `NULL` for each |
| `0x0D` | `OPEN` | C→S | context, `count(u16)`, then for each: `bind`, blob |
| `0x0E` | `OPENED` | S→C | `count(u16)`, then a tagged value for each |
| `0x0F` | `RESEAL` | C→S | as `OPEN` |
| `0x10` | `RESEALED` | S→C | as `SEALED` |

- Request **and** answer must fit in 1 MiB. Ciphertext is larger than plaintext, so the
  daemon checks the size of the answer before it starts.
- An undeclared context gives `POLICY_MAP_UNAVAILABLE`. A value that does not open gives
  `DECRYPT_FAILED`. The error does not say which value or why. The audit log records only
  the context.
- The messages are allowed at any time after login, but not while a statement is still
  returning rows.

## 5. Abuse of `open`

Whoever has the token can open every value of every context they have blobs for. That is
the purpose of the feature, and also its main risk. What limits it:

| Control | Effect |
| --- | --- |
| Separate contexts and keys | The database file is not exposed through this interface |
| `API_OPEN` audit event per request: context, count, connection; no values | Mass decryption is visible |
| Open limit per context | Mass decryption takes time |
| `DECRYPT_FAIL` audit event | Guessing `bind` or context is visible |
| Rights per client (README, open question 1) | Most clients could not open at all |

The audit log is limited in size and drops the oldest entries
([security.md §7](../v1/security.md#7-audit-log)). Many small open requests would push out
older events, so requests of one connection and context within a second are combined into
one event with a total.

## 6. Key rotation

For columns, `rotate --check` counts every value per key. For sealed values that is
**impossible**: they are in queues, caches and systems plung does not know.

1. A new DEK is added. New values use it; old ones still open.
2. The application calls `reseal` on what it still stores. It gets new ciphertext and
   never sees the plaintext.
3. Short-lived data, such as queue messages, simply expires.
4. The operator retires the old key. `plungctl` states that it cannot check whether sealed
   values still use it, shows when the key was last used to open one, and asks for the
   context name as confirmation.

"Last used" is a hint, not proof: a yearly archive is used once a year. Retired keys are
therefore blocked first and deleted only by a second command.

## 7. Tests

| Test | Checks |
| --- | --- |
| Every table blob against every context, also with identical names | Gate 1 |
| Changed context, `bind`, single bits | Gates 2 and 3 |
| Vectors for associated data, with empty `bind` and `bind` containing zero bytes | Interoperability of SDKs |
| Batch with one bad value | Gate 5 |
| Answer that would exceed 1 MiB | Refused, connection stays usable |
| Reseal, then retire the old key | §6 |
