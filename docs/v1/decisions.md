# plung v1 — Decision Record

This is the decision record for plung. Every decision below is **LOCKED** for v1. The decisions are not open for debate during the release cycle, and changing one requires a new ADR that supersedes the numbered decision here. Each entry gives the decision, its rationale, and the alternatives that were rejected.

Cross-references: [architecture.md](architecture.md) for structure, [wire-spec.md](wire-spec.md) for the protocol, [security.md](security.md) for cryptography, [integration.md](integration.md) for SDKs, [release-clearance.md](release-clearance.md) for ship gates.

| # | Decision | One-line summary |
| --- | --- | --- |
| 1 | [Middleware placement](#1-middleware-placement) | C security middleware between app SDK and DB, transparent bidirectional FLE |
| 2 | [SDK does no crypto](#2-sdk-does-no-crypto) | SDK is a driver replacement doing socket + framing only |
| 3 | [Column mapping](#3-column-mapping) | SDK-declared ordered column maps primary; minimal C parser fallback; fail-closed |
| 4 | [Transport](#4-transport) | Loopback TCP only, token file, constant-time compare, versioned frames |
| 5 | [Storage engine](#5-storage-engine) | SQLite embedded in the daemon; future MySQL/Postgres = external adapters |
| 6 | [Crypto backend](#6-crypto-backend) | OpenSSL EVP only, pinned 3.x, behind a swappable facade vtable |
| 7 | [Policy atomicity](#7-policy-atomicity) | Policy updates and affected data writes share ONE SQLite transaction |
| 8 | [Concurrency model](#8-concurrency-model) | Poll reactor + bounded workers, WAL, single-writer queue, RCU, slow-query isolation |
| 9 | [Rotation strategy v1](#9-rotation-strategy-v1) | decrypt-old/add-new with `rotate --add` / `--check` / `--retire`; full re-encrypt deferred to v1.1 |
| 10 | [Master key source](#10-master-key-source) | Pluggable key source, file default, strict parse, fail-closed, secrets in files never ENV |
| 11 | [Audit design](#11-audit-design) | Enabled by default, hash-chained, in the order of one queue, capped, value-free |
| 12 | [Deterministic encryption](#12-deterministic-encryption) | *Construction superseded by 15.* DET mode is an explicit opt-in and experimental |
| 13 | [Typed wire values](#13-typed-wire-values) | Tagged type system with fixed, unambiguous encodings (UTC µs, unscaled decimal) |
| 14 | [Memory-safety hardening standard](#14-memory-safety-hardening-standard-principle-pointless) | Safe-C subset + toolchain hardening + sanitizer/fuzz gates for the whole core |
| 15 | [AES-256-SIV for deterministic encryption](#15-aes-256-siv-for-deterministic-encryption) | RFC 5297 replaces DET-GCM-256; supersedes the construction in 12 |
| 16 | [Accepted risks of v1](#16-accepted-risks-of-v1) | Ten risks found or confirmed by the security review that v1 ships with |

---

## 1. Middleware placement

**Decision.** plung is open-source C security middleware positioned between the application SDK and the database. It provides transparent bidirectional field-level encryption: values are encrypted at rest and decrypted on read. Its principles are **CLASSIFIED**, **SECURE**, and **POINTLESS**.

**Rationale.**
- With the boundary at the driver interface, application code changes only its connection setup. Queries, result handling, and ORM behavior stay intact.
- "Transparent bidirectional" means that the application never handles ciphertext. Writes are encrypted in flight and reads are decrypted in flight.
- C gives a small, auditable binary with few dependencies that embeds easily and runs on every platform the project targets.
- The three principles are constraints on the design. Classified: the signed policy marks columns as protected, protected values (except `NULL`) are stored only as ciphertext, logs and error messages contain no protected values, and no key leaves the daemon unwrapped (see [security.md](security.md) §1.1). Secure: the crypto must be fail-closed. Pointless: the core must be memory-safe (decision 14). Open source code and the concurrency design (decision 8) are also hard requirements, although they are not named principles.

**Rejected alternatives.**
- *Library linked into the app.* Crypto keys would live in every application process, and compromising any app instance would expose them.
- *Proxy sidecar in another language.* The attack surface is larger, there are GC pauses, and constant-time behavior is harder to reason about.
- *Encryption at the filesystem/block layer.* It cannot do per-column field-level encryption or per-column keys.
- *Application-level encryption helpers.* These push crypto into every codebase, with no central policy or audit.

---

## 2. SDK does no crypto

**Decision.** The SDK is a database driver replacement that performs **NO crypto**. It does socket and framing work only.

**Rationale.**
- With a single crypto implementation in the daemon, there is one place to audit, patch, and enforce policy.
- Language SDKs stay trivial and nearly identical: they connect, frame, send, and receive. The conformance suite depends on this similarity (see [integration.md](integration.md)).
- Keys never enter the application process, so an application memory-disclosure bug cannot leak DEKs.
- It prevents SDK-side drift, where "helpful" pre-processing in one language would change semantics.

**Rejected alternatives.**
- *SDK-side encryption.* Keys would sit in app memory, each language could have its own crypto bugs, and behavior would be inconsistent across SDKs.
- *SDK-side policy decisions.* Policy would be copied to every client and could be tampered with locally.
- *Shared crypto helper library per language.* It reintroduces key handling into the app process.

---

## 3. Column mapping

**Decision.** The primary mechanism for mapping query parameters to `table.column` is an ordered per-parameter column map that the SDK declares at PREPARE. A minimal C SQL parser is the fallback. Mapping is **FAIL-CLOSED**: an ambiguous map on a policy table produces an explicit error. Raw SQL on unprotected tables passes through.

**Rationale.**
- The SDK already knows the statement's shape at execute time. Declaring the ordered map removes all parser guesswork on the hot path.
- A declared map is deterministic and testable, so the conformance suite can assert exact maps.
- A wrong guess on a policy table would write plaintext where ciphertext was required, and nothing would report the failure. Failing closed turns that case into an explicit error.
- Raw SQL on unprotected tables is allowed because there is nothing to protect. It is not audited: recording every such statement would push security events out of the size-limited log (decision 11).

**Rejected alternatives.**
- *Full SQL parser in the daemon.* Parser bugs would become security bugs in a large, security-sensitive body of C code.
- *Regex/table-name heuristics.* These are ambiguous on joins, aliases, and subqueries, which are the cases fail-closed mapping is meant to catch.
- *Fail-open with a warning.* A warning does not prevent plaintext leakage.
- *Refuse all unmapped statements.* Legitimate ad-hoc SQL on unprotected tables would break.

---

## 4. Transport

**Decision.** Transport is loopback TCP on `127.0.0.1` / `::1` only. Connections authenticate with a 256-bit token file (`0600` / Windows DACL); the token comparison is constant-time and rate-limited. Messages are versioned frames. **TLS and named pipes are deferred to v1.x.**

[Decision 18](../v1.2.0/README.md#decision-18--local-sockets-first-tls-as-an-option) adds Unix domain sockets, named pipes and TLS 1.3 in v1.2. Loopback TCP stays the default.

**Rationale.**
- Loopback traffic never leaves the host, so the network threat is limited to local processes, and the token file already gates those.
- A 256-bit random token gives ~128-bit security against guessing. Constant-time comparison removes timing side channels, and the rate limit bounds online guessing regardless.
- Versioned frames let the protocol evolve without breaking older SDKs (see [wire-spec.md](wire-spec.md) §11).
- Deferring TLS avoids the operational burden of certificates and PKI for a transport that never leaves the machine. TLS remains on the roadmap for v1.x in case deployments need encrypted local IPC.

**Rejected alternatives.**
- *No auth on loopback.* Any local process could read ciphertext and issue queries.
- *TLS in v1.* It brings certificate lifecycle, trust stores, and clock issues for zero benefit on loopback, and adds code to audit before ship.
- *Unix domain sockets / named pipes only.* Neither is portable across the Windows and Linux targets as the sole transport. Deferred as an option.
- *Shared-secret in an environment variable.* ENV is visible to child processes and many debugging tools. Secrets belong in files (see decision 10).

---

## 5. Storage engine

**Decision.** SQLite is embedded in the daemon, which ships as a single binary. Future MySQL/Postgres support will use external adapters that reuse the parser; those engines will not be embedded.

**Rationale.**
- Embedding SQLite makes plung a single deployable binary with zero external dependencies, which makes it easier to adopt and to audit.
- One database file holds both application ciphertext and plung's own metadata (`plunged_meta`, `plunged_policy`, `plunged_keyring`, `plunged_audit`), so policy and data can share one transaction (decision 7).
- WAL mode plus a single-writer queue gives clean concurrency semantics (decision 8).
- For server databases, the correct shape is an adapter beside the daemon that speaks the native protocol and reuses the same transform, policy, and crypto modules. The security core is not duplicated.

**Rejected alternatives.**
- *Embedded MySQL/Postgres.* Neither has an embeddable form of this kind, and the dependency would be enormous.
- *Plung owns its own storage engine.* Durability, WAL, and corruption recovery would be reinvented for no benefit.
- *Metadata in a separate file/DB.* This breaks the guarantee that policy and data share a single transaction.
- *Proxy that rewrites SQL for a server DB in v1.* Out of scope: adapters are explicitly post-v1.

---

## 6. Crypto backend

**Decision.** The crypto backend is **OpenSSL EVP only** (built by vcpkg on Windows and Linux, pinned 3.x, static). Crypto sits behind a facade vtable so that backends stay swappable (future PKCS#11).

**Rationale.**
- EVP is a well-audited interface that provides AEAD and is constant-time-capable. Using it directly avoids hand-written crypto.
- Pinning a static 3.x removes ABI drift and system-library surprises across distros.
- The vtable keeps call sites backend-agnostic, so a future PKCS#11 or FIPS module is a new vtable entry and needs no refactor. Such modules are published under the same license as the core; there is no commercial edition.
- Static linking also makes the NOTICE obligations well defined: credit OpenSSL (Apache-2.0) and SQLite (public domain).

**Rejected alternatives.**
- *libsodium.* It has no AES-GCM interop story with existing HSMs/KMSs and meets fewer deployment assumptions.
- *mbedTLS / custom crypto.* The audit community for AEAD misuse cases is smaller.
- *System OpenSSL dynamic link.* Versions skew across hosts, and pinned behavior is harder to guarantee.
- *No facade, direct EVP calls everywhere.* This locks the design to OpenSSL and complicates a future FIPS backend.

---

## 7. Policy atomicity

**Decision.** Policy updates and the affected data writes share **ONE SQLite transaction**.

**Rationale.**
- If a policy change and the ciphertext changes it requires were committed separately, an interruption would leave data encrypted under a policy the system no longer holds, or plaintext under a policy that says encrypted.
- With one transaction, either the new policy and the new ciphertext both exist or neither does.
- This is only possible because storage is embedded SQLite, which is a further reason for decision 5.

**Rejected alternatives.**
- *Two-phase commit across policy and data.* It has vastly more failure modes and no benefit over one local transaction.
- *Policy version stamping with lazy repair.* It leaves a window of inconsistency, and repair jobs can fail.
- *Snapshot/copy-on-write of whole tables.* Expensive, and not needed at field level.

---

## 8. Concurrency model

**Decision.** The daemon uses a poll reactor with bounded workers, WAL per reader, a single-writer queue, RCU snapshots for policy/keyring reads, and slow-query isolation.

**Rationale.**
- A single-threaded reactor eliminates lock contention on the socket layer.
- Bounded workers cap memory and CPU. When they are full, the daemon applies back-pressure and does not grow its queues without limit.
- WAL lets many readers proceed while one writer commits, which fits a read-heavy FLE workload.
- One writer queue removes SQLite write contention. It is also where the policy+data single-transaction rule is enforced (decision 7), and where audit events are appended (decision 11).
- RCU gives lock-free policy/keyring reads on the hot path and makes a policy change an atomic snapshot swap.
- Slow-query isolation prevents one expensive statement from stalling the whole daemon.

**Rejected alternatives.**
- *Thread-per-connection.* Threads are unbounded and cause lock storms on shared state.
- *Async runtime with a thread pool but no writer queue.* SQLite still serializes writes, and the queue makes that intent explicit.
- *Mutex around the DB.* Head-of-line blocking, with no reader/writer separation.
- *Per-connection policy copies.* These lose RCU atomicity and risk stale policy.

---

## 9. Rotation strategy v1

**Decision.** v1 rotation is decrypt-old / add-new with three commands: `plungctl rotate --add`, which makes a new key for the new values of a column, `plungctl rotate --check`, which produces a `table.column, key_id, rowcount` inventory, and `plungctl rotate --retire`, which removes the keys that are no longer in use, or nothing at all while any value still has an old one. The key with the highest number is never removed but stays decrypt-only, because new numbers follow it and a number must not come back with another key. `--add` and `--retire` need the daemon to be stopped. **Full re-encrypt is deferred to v1.1.** The keyring keeps **≥8 active DEKs**.

[Decision 17](../v1.1.0/README.md#decision-17--re-encryption-runs-in-the-daemon-on-operator-request) adds the full re-encrypt in v1.1.

**Rationale.**
- `--check` gives operators an exact inventory of what is encrypted under which key before anything changes. Rotation is not safe without knowing which data it affects.
- `--retire` counts and removes in one transaction, so no value can lose its key in between and the keyring is never half rotated.
- Deferring full re-encrypt keeps v1 shippable while still providing a complete, verifiable rotation-check path.
- Keeping ≥8 active DEKs leaves headroom for rotation: one key can be retired and another added without dropping below a working set.

**Rejected alternatives.**
- *Full re-encrypt in v1.* A long-running rewrite of every row is high risk for a first release. Deferred to v1.1.
- *In-place key rewrite without --check inventory.* Unsafe, because there is no way to verify coverage.
- *Lazy per-row re-encryption on read.* Read paths would write new ciphertext, with surprising I/O and failure modes.
- *Auto-rotation on a timer.* It hides a destructive operation from the operator and has no inventory gate.

---

## 10. Master key source

**Decision.** The master key comes from a pluggable `plung_key_source` struct. The default source is a file containing base64 (RFC 4648) of **exactly 32 bytes**, parsed strictly. The locations are `/etc/plung/` on Linux (`0600`, dir `0755`) and `%ProgramData%\plung\` on Windows (DACL: service + Administrators + SYSTEM), selected with the option `--master-key-file`; there is no default. **A missing key fails closed.** Containers use secret files, never ENV. Later sources: `pkcs11`, `kms`, `prompt`.

**Rationale.**
- With a pluggable source struct, PKCS#11/HSM and KMS can be added later without touching callers.
- Requiring base64 of exactly 32 bytes and parsing it strictly prevents silently weak or truncated keys.
- Failing closed on a missing key means that the daemon refuses to start and never runs unprotected. This is the only safe default.
- Files with restrictive permissions (0600 / DACL) are a portable, auditable way to hold a secret. ENV leaks to children and is visible in process tooling.
- Standard OS locations keep deployment predictable on both target platforms.

**Rejected alternatives.**
- *ENV var key.* It leaks through child processes, `/proc`, and crash dumps.
- *Weak KDF from a passphrase at startup.* The key would be exposed to offline brute force, and an interactive prompt blocks service start.
- *Key in the SQLite database.* The database is the thing being protected, so this is circular.
- *Generate a key on first run silently.* The operator would not know where the key lives, and losing the host would be a disaster.
- *Fixed compile-time key.* It is trivially extractable from the binary.

---

## 11. Audit design

**Decision.** The audit log is **enabled by default** and hash-chained (`SHA256(prev ‖ event)`). All threads put events into one MPSC queue (10k, drop-oldest), and the writer thread appends them in that order. The log is capped at **100k rows / 64 MiB** and has a fixed set of 11 event types. It **never logs values or keys**, only event metadata. `plungctl audit --verify` verifies the chain.

**Rationale.**
- Because the log is enabled by default, the evidence trail exists from the first run, before any incident.
- Hash chaining makes deletions and edits detectable: `audit --verify` recomputes the chain. The hash needs no key, so against someone who can rewrite the whole chain it takes a hash that was noted in another place.
- One queue and one writer give a total order. The queue keeps the reactor and the crypto workers from waiting for a commit.
- Drop-oldest plus hard caps prevents audit volume from becoming a denial-of-service vector.
- Because values and keys are never logged, the audit log is safe to ship and read. The metadata (event, ts, conn_id, stmt_id, table.column, key_id, algo, ct_byte_len, count) answers operational questions without leaking content.

**Rejected alternatives.**
- *Append from workers directly.* Workers would need locks, and order becomes nondeterministic under load.
- *Log full values for forensics.* The audit log would become a plaintext side channel, which defeats the point of FLE.
- *Log a short hash of each value.* It can be guessed for columns with few possible values.
- *Unbounded audit table.* Disk exhaustion becomes an attack path.
- *Optional/off-by-default audit.* There would be no evidence after the fact, and incident response would be blind.
- *Plain sequence numbers without a hash chain.* Truncation and reordering go undetected.

---

## 12. Deterministic encryption

> **Construction superseded by [decision 15](#15-aes-256-siv-for-deterministic-encryption)**, before any release. Still in force: deterministic mode is an explicit opt-in and experimental. The text below is kept as the record of the original decision.

**Decision.** Deterministic encryption mode is an **explicit opt-in**, marked **experimental**, and implemented as DET-GCM-256: `N = HMAC-SHA256(k_mac, plaintext)[:12]` derives the nonce, then AES-GCM runs under a separate `k_enc`. This is **explicitly NOT RFC 5297 AES-SIV**.

**Rationale.**
- Deterministic ciphertext is required only for equality searches on a column. Making it opt-in means the default (random-nonce AEAD) is always the safe choice.
- Deriving the nonce from the plaintext makes encryption of the same plaintext under the same key reproducible, which enables index/equality lookups.
- Separating `k_mac` and `k_enc` avoids key reuse between the PRF and the cipher.
- Stating explicitly that this is *not* AES-SIV keeps implementers from assuming SIV's properties (misuse-resistant, S2V binding), which this construction does not provide.
- Experimental status keeps it out of the default path until conformance vectors pass (see [release-clearance.md](release-clearance.md) gate 3).

**Rejected alternatives.**
- *RFC 5297 AES-SIV.* It is not available through the EVP-only backend in the pinned form we want, and it has a different wire format. Explicitly rejected to avoid ambiguity.
- *Random nonce with equality leaked via a blind index.* The index is a second structure to keep consistent with the ciphertext, which adds moving parts.
- *Deterministic mode as default.* Equality relationships would leak by default to anyone with DB access.
- *Reusing one nonce under a fixed key with plain GCM.* Nonce reuse is catastrophic; the nonce must be derived per plaintext.

---

## 13. Typed wire values

**Decision.** The wire protocol uses a tagged type system with fixed encodings: `NULL`, `int64`, `float64` (IEEE-754 bits), `string` (UTF-8, length-prefixed), `bytes`, `bool`, `datetime` (int64 µs, **UTC only**), `decimal` (int64 unscaled + uint8 scale, scale 0–18), `date`.

**Rationale.**
- With explicit tags, the SDK and the daemon never need to infer a type.
- `int64 µs UTC-only` datetimes eliminate timezone and sub-second ambiguity across languages.
- Unscaled-integer decimals preserve exact base-10 values (money) with no float rounding. Capping scale at 18 matches common SQL decimal ranges and bounds the encoding.
- IEEE-754 bit patterns are an exact, portable representation of floats.
- UTF-8 length-prefixed strings are unambiguous and match every target language's text model.

**Rejected alternatives.**
- *JSON values.* JSON loses number precision for int64/decimal, has no clean bytes type, and produces larger frames.
- *Protobuf/FlatBuffers dependency.* Extra codegen and a dependency in the daemon are not justified for a small type set.
- *Textual formatting of numbers.* Slow, with locale and precision hazards.
- *Local-time datetimes.* These cause cross-timezone corruption and are forbidden by making UTC-only mandatory.
- *Unbounded decimal scale.* It leads to variable-length encodings and overflow edge cases for no practical gain.

---

## 14. Memory-safety hardening standard (principle: pointless)

**Decision.** The whole core is held to a mandatory safe-C subset, toolchain hardening, and sanitizer/fuzz gates. Memory safety is enforced continuously in CI rather than verified once by review.

**Safe-C subset (mandatory for all of `src/`).**
- **Bounded functions only**: `snprintf`, explicit-length `memcpy`, `strlcpy`-style copies. `strcpy`, `sprintf`, `strcat`, `gets`, `alloca`, and VLAs are **forbidden**.
- **Checked size arithmetic**: overflow-checked `malloc` wrappers before every allocation; no implicit size wraps.
- **Parser recursion depth caps** on every recursive path. In v1 only the SQL fallback parser has nesting, and it uses a stack of fixed size instead of recursion.
- **No unchecked format strings**: `-Wformat-security` is on, and format strings are literals.

**Compile-time hardening.**
- GCC/Clang: `-Wall -Wextra -Werror`, `-fstack-protector-strong`, `-D_FORTIFY_SOURCE`, `-fstack-clash-protection`, `-Wvla`, `-fPIE -pie`, `-Wl,-z,relro,-z,now`, **C11**.
- Windows/MSVC equivalents: `/GS`, `/sdl`, `/guard:cf`.
- `clang-tidy` with `bugprone-*` and `cert-*` checks, plus the clang static analyzer.

**CI sanitizers.**
- AddressSanitizer + UndefinedBehaviorSanitizer on every commit (Linux).
- ThreadSanitizer for the reactor/worker concurrency tests.
- Nightly valgrind run.
- **Zero sanitizer findings required to merge.**

**Fuzzing.**
- libFuzzer (or AFL++) harnesses for the frame parser, the SQL fallback parser, the policy loader, and the audit log.
- Fuzz harnesses land with each parser (Phase 1 onward) and are not deferred. CI does continuous short fuzz runs, plus nightly long runs.
- The no-input-in-messages rule (no error/log message may contain input bytes) is asserted as part of fuzzing (see [release-clearance.md](release-clearance.md) gate 6).

**Memory hygiene elevated to invariant** (see [security.md](security.md) §8).
- `explicit_bzero` / `SecureZeroMemory` zeroization of key material; `mlock` of the master key, the KEK, the policy-auth key and the token; no core dumps.
- The **1 MiB frame cap** is a hard allocation bound, keys never live in unbounded heap buffers, and per-connection ring buffers are bounded.

**Rationale.**
- The product's entire value is security. A memory-corruption bug in a daemon that holds all keys is catastrophic.
- Memory safety has to be continuous (tooling) rather than one-time (review). Sanitizers and fuzzing catch regressions on every commit.
- These gates enforce the **pointless (memory security)** principle for the C core. The concurrency design (decision 8) remains a separate architectural requirement covered by the TSan suite.

**Rejected alternatives.**
- *Rewriting in Rust.* This would abandon the C requirement and the OpenSSL/SQLite C ecosystem fit.
- *Relying on OS mitigations alone.* ASLR/DEP do not catch logic-level memory bugs.
- *Post-hoc audit only.* Too late; memory safety must be continuous.

---

## 15. AES-256-SIV for deterministic encryption

**Supersedes** the construction in [decision 12](#12-deterministic-encryption). Accepted on 2027-01-01, before any release, so no stored data is affected.

**Decision.** Deterministic mode uses **AES-256-SIV (RFC 5297)** through OpenSSL EVP. DET-GCM-256 is removed and is not kept for reading. The mode stays an **explicit opt-in** and **experimental**. The exact format is in [security.md](security.md) §4.3.

**Rationale.**
- Decision 12 rejected AES-SIV as not available through the EVP-only backend. The pinned OpenSSL 3.5 provides it, so that reason no longer holds.
- It is a published standard designed for this purpose. DET-GCM-256 was plung's own construction with no outside review.
- The synthetic IV depends on `table.column` as well as on the value. With DET-GCM-256, two columns sharing a DEK reused a GCM nonce, which showed equality across the columns and weakened authentication.
- The synthetic IV has 128 bits. The 96-bit nonce of DET-GCM-256 made an accidental repeat, which would reveal data, far more likely.
- Changing before v1.0.0 costs no migration.

**Rejected alternatives.**
- *Keep DET-GCM-256 with one DEK per column enforced.* This fixes nonce reuse across columns, but not the short nonce or the missing review.
- *Ship both.* Two deterministic formats would have to be tested and supported forever, for no user benefit.
- *AES-256-GCM-SIV with a fixed nonce.* It is designed for random nonces that may occasionally repeat. AES-SIV is defined for use without a nonce.

---

## 16. Accepted risks of v1

Accepted on 2027-01-02.

**Decision.** v1 ships with the risks below. The [security review](../security-review.md#risks-examined) says for each what protects today and what does not.

- **16.1 Logins can be blocked.** Loopback clients cannot be told apart, so the limit for failed logins applies to all of them. A local program can keep others from logging in, or occupy all 64 connections. Clients that are logged in go on, but one that is idle for 30 seconds has to log in again.
- **16.2 Clients cannot verify the daemon.** A local program that takes the port while the daemon is down receives the token. TLS is deferred (decision 4).
- **16.3 An older database is accepted.** The signature proves that policy and keys belong together, not that they are the newest.
- **16.4 A ciphertext is bound to its column, not to its row.** Whoever can write to the database file can move values between rows of a column, put back older ones or set `NULL`.
- **16.5 The audit chain has no key.** Whoever can write to the database file can compute it anew or cut it off, and a crash can lose the last events. A hash noted elsewhere reveals a new chain or a cut.
- **16.6 Old plaintext remains in copies.** plung overwrites it in the database and empties the WAL. Backups, snapshots and replaced SSD blocks are out of its reach.
- **16.7 Values per key are not counted.** With random 96-bit nonces a key should encrypt at most 2^32 values. Operators have to add a key before that.
- **16.8 Permissions of directories are not checked**, only those of the key files. Whoever can write to the directory can stop the daemon, but not read the keys.
- **16.9 Short-lived secrets are in ordinary memory.** DEKs and plaintext in use are wiped but not locked, and the copies that SQLite makes are not wiped.
- **16.10 One client can use up the memory of SQLite.** The limit of 1 GiB is for the whole process, so statements of others can fail with `DB_ERROR` meanwhile.

**Rationale.**
- All but 16.7 need a program on the same machine, or access to the files, the memory or copies of them. 16.7 concerns only columns with billions of values.
- Closing the main ones needs TLS (16.2), a new storage format (16.4), or a trusted place outside the database (16.3, 16.5).
- From v1.2 on, a Unix domain socket or a named pipe closes 16.2 and most of 16.1, see [decision 18](../v1.2.0/README.md#decision-18--local-sockets-first-tls-as-an-option).
- An operator can limit most of them. The [installation guide](../installation.md) has the steps.

**Rejected alternatives.**
- *Delay v1 until they are closed.* The protection of data at rest, which is the purpose of v1, does not depend on them.
- *Leave them out of the documents.* An operator has to know what is not protected.

---

*End of decision record. Superseding any decision requires a new ADR that references the number it replaces.*
