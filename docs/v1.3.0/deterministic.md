# Deterministic encryption: analysis (v1.3.0)

> **Status: proposed.** See [README.md](README.md) for scope, decision and
> conditions. The construction itself is specified in
> [security.md §4.3](../v1/security.md#43-aes-256-siv-deterministic-mode-experimental).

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

## 3. What AES-256-SIV does and does not add

- Equality is visible only within one column. The column name is part of the synthetic
  IV, so columns that share a DEK cannot be compared.
- Two different values get the same 128-bit synthetic IV only by chance. For 2^32
  distinct values under one key that chance is about 2^-65.
- A changed ciphertext, or one copied to another column, fails authentication. One
  copied to another **row** of the same column does not, in this mode or any other: the
  associated data is `table.column` and does not name the row.
- None of the leaks in section 2 become smaller.

## 4. Finding unsuitable columns

`plungctl` can judge a deterministic column from its ciphertexts alone, without
decrypting anything:

- number of rows and of distinct ciphertexts;
- share of rows held by the most common ciphertext.

It reports a column as unsuitable when the distinct values are few or one value
dominates. It prints counts only, never ciphertexts. The thresholds need real data and
are part of the deployment reports (P3).

## 5. Tests

- Published AES-SIV vectors for the 512-bit key size, and vectors that include plung's
  key derivation, made by an independent implementation.
- The four gate 3 vectors.
- The same value in two columns, two rows and two processes.
- Equality search and `UNIQUE` on a column while it moves to a new key.
- The report of section 4 on columns with known distributions.
