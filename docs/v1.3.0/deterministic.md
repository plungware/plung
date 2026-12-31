# Deterministic encryption: analysis and design (v1.3.0)

> **Status: proposed.** See [README.md](README.md) for scope, decision and
> conditions.

## 1. What the mode is for

`WHERE ssn = ?` can use an index only if equal values have equal ciphertexts. The
price is that anyone who can read the database file sees which rows are equal.

## 2. What it leaks, whatever the construction

| Leak | Example |
| --- | --- |
| Equality | Two patients with the same diagnosis code are visibly equal. |
| Frequency | The most common ciphertext in a `country` column is the most common country. |
| Length | The ciphertext is as long as the value. |
| Change over time | A copy of the database from yesterday shows which values changed. |

An attacker who can also write values through the application can go further: insert a
guess, read the file and compare. Guessing **without** the application does not work,
because it needs the key.

**Suitable:** values that are nearly unique and hard to guess, such as identifiers or
e-mail addresses.

**Not suitable:** yes/no values, status codes, dates of birth, postcodes or any other
column with few or unevenly spread values.

## 3. Weak points of DET-GCM-256

```
N  = HMAC-SHA256(k_mac, plaintext)[:12]
ct = AES-256-GCM(k_enc, N, plaintext, AAD = table.column)
```

### 3.1 The column is not part of the nonce

If two columns share a DEK, the same value in both is encrypted with the same key and
nonce but different associated data. Then:

- the ciphertexts match, which shows equality **across** columns;
- GCM's authentication is weakened for that key, because its security depends on never
  repeating a nonce with different input. An attacker could work towards forging values.

v1.0 only warns about this in its documents. Condition P1 makes the daemon enforce it.

### 3.2 The nonce is short

Two **different** values can get the same 96-bit nonce by chance. That is worse than
3.1: it also reveals the XOR of the two values. The chance grows with the square of
the number of distinct values under one key:

| Distinct values under one key | Chance of at least one such pair |
| --- | --- |
| 2^24 (17 million) | about 2^-49 |
| 2^32 (4.3 billion) | about 2^-33 |
| 2^40 (1.1 trillion) | about 2^-17 |

Proposed limit: 2^32 distinct values per key, with a warning at half of it. The daemon
cannot count distinct values cheaply, so it counts encryptions, which can only
overestimate.

### 3.3 It has no outside review

It resembles published designs that derive the nonce from the message, but it is not
one of them. No vectors exist other than plung's own.

## 4. Option A: DET-GCM-256 with safeguards

- The bytes on disk do not change (`algo` 0x03).
- **P1.** Loading or changing a policy fails if a DEK used by a deterministic column is
  used by any other column, deterministic or not. Within one key the associated data is
  then constant, and 3.1 cannot occur.
- **P2.** An encryption counter per DEK, stored next to the keyring. At half the limit
  the daemon logs a warning on every start and `plungctl rotate --check` shows it. At the
  limit it refuses new values for the column.
- The counter needs a schema change, so the upgrade makes a backup first, as planned for
  [Phase 3](../v1/roadmap/phase-3-policy-and-transform.md).

## 5. Option B: AES-256-SIV

```
k_siv = HKDF-SHA256(DEK, info = "plung.det.siv", 64 bytes)
V, ct = AES-256-SIV(k_siv, plaintext, AAD = table.column)
```

| Header field | Content |
| --- | --- |
| `algo` | a new value, proposed 0x04 |
| `nonce` | 12 zero bytes; any other content is refused |
| `ct` | same length as the plaintext encoding |
| `tag` | the 16-byte value `V` |

- `V` depends on the column name and the whole value. Two columns that share a DEK get
  unrelated ciphertexts, so 3.1 is gone. P1 stays as an extra safeguard.
- A chance collision concerns 128 bits instead of 96. At 2^32 distinct values it is about
  2^-65. P2 becomes a formality.
- The blob layout and its length are the same as for the other algorithms.
- **Before accepting this:** check speed on short values, run the RFC 5297 vectors, and
  confirm that failed decryption never releases plaintext through the facade.

### Moving existing columns

The v1.1.0 job for deterministic columns already rewrites a column and switches its
policy in one transaction. It gains the choice of a target algorithm. DET-GCM-256 stays
available for reading until a later major version.

## 6. Tests

- The four gate 3 vectors, for each supported deterministic algorithm.
- Option B: published RFC 5297 vectors, plus vectors with plung's key derivation made by
  an independent implementation.
- Policies that share a DEK in every combination are refused, at start and on update.
- The counter: warning, limit, restart, and that it never goes down.
- Equality search and `UNIQUE` on a column while it moves to a new key or algorithm.
- The same value in two columns, two rows and two processes.
