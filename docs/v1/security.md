# plung v1 — Security Model

This document specifies the security model of plung: its invariants, how encryption works, how keys are derived and stored, how policy is protected, and how the audit log behaves. The reasons for these choices are in [decisions.md](decisions.md), and the byte-level protocol is in [wire-spec.md](wire-spec.md).

## 1. Threat Model Summary

plung protects **data at rest** against an attacker who obtains the database file or a storage snapshot. It also limits the blast radius of an application compromise by keeping keys out of application processes. It runs on a single host; the SDK↔daemon channel is loopback TCP guarded by a 256-bit token. TLS is deferred to v1.x (see [decisions.md](decisions.md) §4).

The model implements the project's three principles: **CLASSIFIED**, **SECURE**, **POINTLESS**. The first is defined in §1.1. The last means that the C core is memory-hardened (no buffer overflows, no use-after-free, no memory-info leaks, no undefined behavior), enforced by the controls in §8.

### 1.1 Disclosure Rules (principle: classified)

**Classified** means that the signed policy marks columns as protected, and that protected values and keys are disclosed only where this document allows disclosure. A change that breaks one of these rules violates the principle:

| Rule | Basis |
| --- | --- |
| The signed policy marks columns as protected and sets the kind of protection. An SDK never makes this decision. | I4, §6, [decisions.md](decisions.md) §2 |
| Except for `NULL`, protected values are stored only as ciphertext, including values stored before the column became protected. | I1, I6, [decisions.md](decisions.md) §7 |
| No key leaves the daemon or `plungctl` unwrapped. The database holds only wrapped DEKs. | I3, §5 |
| No log line, audit event or error message contains a protected value or a key. | §7.1, §9, [wire-spec.md](wire-spec.md) §9 |
| Protected values leave the daemon in clear only in answers to an authenticated client. | [decisions.md](decisions.md) §4 |

The other two principles cover different questions. SECURE is about what the daemon does when a check fails, and POINTLESS is about how the core is written.

**What stays visible:**

- Columns that the policy does not protect are stored in plaintext, and `NULL` is visible as `NULL`.
- Anyone who can read the database file sees table and column names, the policy, the number of rows and the length of each value. In deterministic mode they also see which values are equal (§4.3).
- Backups and snapshots made before a column became protected still hold its old plaintext.
- An authenticated application receives plaintext, over loopback without TLS. plung does not control what the application does with it.
- Anyone who has both the database and the master key file can decrypt everything.

Classified describes the data, not the source code. plung is open source.

## 2. Invariants

These are the security invariants of v1. Violating any of them is a defect.

| # | Invariant | Meaning |
| --- | --- | --- |
| I1 | **AEAD-authenticated ciphertext** | Every encrypted value is produced and verified by an AEAD construction. Tampering is detected on decryption, never silently accepted. |
| I2 | **AAD = `table.column`** | The column name is bound as associated data, so a ciphertext copied from one column/table to another fails authentication. The row is not bound ([decisions.md](decisions.md) §16). |
| I3 | **Keys stay in plung's own processes** | Only the daemon and `plungctl` load the master key and unwrap DEKs, and neither passes one on. The SDK performs no crypto (see [decisions.md](decisions.md) §2). |
| I4 | **Deterministic mode is explicit opt-in** | DET encryption is never the default; it must be requested by policy and is experimental (§4.3). |
| I5 | **Fail-closed mapping** | An ambiguous column map on a policy table produces an explicit error, never a guessed plaintext write (see [decisions.md](decisions.md) §3). |
| I6 | **NULL is never encrypted** | `NULL` stays `NULL`; there is no ciphertext for absence. |
| I7 | **Type fidelity** | Decryption restores the original logical type and value exactly; no lossy conversions (see [wire-spec.md](wire-spec.md) §5). |
| I8 | **Memory-hardened core** | Safe-C subset, ASan/UBSan/TSan, fuzzing, and compile-time hardening are release gates; the daemon must be sanitizer-clean and fuzz-green at v1.0 (§8). |

## 3. Ciphertext Wire Format

Encrypted values on disk and on the wire use this layout:

```
┌─────────┬─────────┬──────────┬───────┬─────────┬────────────┬─────┐
│ magic   │ version │ key_id   │ algo  │ nonce   │ ct         │ tag │
└─────────┴─────────┴──────────┴───────┴─────────┴────────────┴─────┘
```

| Field | Description |
| --- | --- |
| `magic` | Fixed prefix identifying a plung ciphertext blob. |
| `version` | Ciphertext format version. |
| `key_id` | Identifies which DEK wrapped this value (see keyring). |
| `algo` | Algorithm identifier (AES-256-GCM, ChaCha20-Poly1305, AES-256-SIV). |
| `nonce` | Per-value random nonce. All zero in deterministic mode (§4.3). |
| `ct` | Ciphertext body. |
| `tag` | AEAD authentication tag. In deterministic mode, the synthetic IV (§4.3). |

- The `key_id` lets the daemon pick the right DEK without trial decryption.
- `algo` is explicit so a value encrypted under one algorithm is never decrypted under another.
- The AAD over the AEAD operation is `table.column` (I2), independent of this blob layout.

## 4. Crypto Backends

All crypto goes through **OpenSSL EVP only**, pinned 3.x static, behind a swappable facade vtable (see [decisions.md](decisions.md) §6).

| Backend | Status | Notes |
| --- | --- | --- |
| AES-256-GCM | **Default** | Random nonce per value; standard AEAD. |
| ChaCha20-Poly1305 | Implemented | The daemon reads and writes it if the policy names it. `plungctl` v1 has no option to choose it. |
| AES-256-SIV | **Experimental, opt-in** | Deterministic encryption for equality search; see §4.3. |

### 4.1 AES-256-GCM (default)

Random 96-bit nonce per encryption, 256-bit key, 128-bit tag, AAD = `table.column`.

### 4.2 ChaCha20-Poly1305

Same structural properties as AES-GCM; 96-bit nonce, 256-bit key, 128-bit tag, AAD = `table.column`.

### 4.3 AES-256-SIV, deterministic mode (experimental)

Under the same key and column, deterministic mode always encrypts the same plaintext to the same ciphertext. This enables equality search on an encrypted column.

**Construction** (RFC 5297, see [decisions.md](decisions.md) §15):

```
k_siv = HKDF-SHA256(DEK, salt = empty, info = "plung.det.siv", 64 bytes)
V, ct = AES-256-SIV(k_siv, AAD = table.column, plaintext)
```

- The first 32 bytes of `k_siv` are the S2V key and the last 32 the CTR key, as RFC 5297 defines.
- `table.column` is the only associated-data component. There is no nonce component.
- In the blob (§3), `tag` holds the 16-byte synthetic IV `V`. The `nonce` field is 12 zero bytes, and a blob with anything else there is refused.
- `V` depends on the column name, so the same value in two columns gives unrelated ciphertexts even under one DEK.
- SIV decrypts before it can verify. Plaintext that fails verification is wiped and never leaves the crypto facade (I1).

**What it leaks by design:** anyone who can read the database sees which rows of a column hold equal values, how often each occurs, and how long each is. An attacker who can also write through the application can test guesses. Do not use it for columns with few possible values, such as yes/no flags or status codes.

Deterministic mode is **explicit opt-in** (I4) and **experimental**. It is enabled only by policy flag and must pass the four conformance vectors in [release-clearance.md](release-clearance.md) gate 3. The conditions for leaving experimental status are proposed in [v1.3.0](../v1.3.0/README.md).

## 5. Key Hierarchy

```
        master key  (file: base64 RFC 4648 of exactly 32 bytes)
             │
             ├── HKDF ──► "plung.kek"          ──► wraps DEKs (keyring)
             │
             └── HKDF ──► "plung.policy-auth"  ──► signs policy rows
```

| Derived key | HKDF info string | Purpose |
| --- | --- | --- |
| KEK | `"plung.kek"` | Wraps data encryption keys (DEKs) stored in `plunged_keyring`. |
| Policy-auth key | `"plung.policy-auth"` | Signs policy rows so tampering is detectable. |

- DEKs are per-column (or per key scope) and are stored **wrapped** in the keyring; only the KEK can unwrap them.
- The policy-auth key authenticates policy rows; a modified row fails signature verification and triggers a hard fail (§6).
- HKDF makes the two derived keys cryptographically independent even though they share one master secret.

### 5.1 Master key lifecycle

| Property | v1 requirement |
| --- | --- |
| Permissions | Linux: `0600` file, `0755` directory (`/etc/plung/`). Windows: `%ProgramData%\plung\` DACL = service + Administrators + SYSTEM. The service is the virtual account `NT SERVICE\plung`; the files belong to the Administrators. |
| Open flags | `O_NOFOLLOW`: never follow a symlink when reading the key file. |
| Load | Loaded once at daemon start; not re-read per request. `plungctl` loads it for each command that needs it, under the same rules. |
| Memory | `mlock` the master key while it is loaded, and the KEK, the policy-auth key and the token as long as the daemon runs, to prevent swap-out. If the system refuses, the daemon warns and goes on. Core dumps are off. |
| Teardown | The master key is zeroed as soon as the other keys are derived from it, and those on shutdown. |
| Missing key | **Fail closed**: the daemon refuses to start (see [decisions.md](decisions.md) §10). |

Secrets live in files with restrictive permissions, **never in environment variables**.

## 6. Policy Storage and Tamper Handling

Policy and related metadata live in four tables inside the embedded SQLite database:

| Table | Contents |
| --- | --- |
| `plunged_meta` | Schema/version and daemon metadata. |
| `plunged_policy` | Signed column-level policy rows (action, key scope, algo). |
| `plunged_keyring` | Wrapped DEKs (`key_id`, algo, wrapped key material, status). |
| `plunged_audit` | The hash-chained audit log (§7). |

- Policy rows are **signed** with the `plung.policy-auth` key (§5).
- **Tamper handling = hard fail.** If any policy row fails signature verification, the daemon treats it as a fatal condition (`POLICY_TAMPERED`, `FATAL_CONN`) and refuses to operate on the affected policy. It does not fall back to a permissive interpretation.
- Policy updates and the data writes they affect share **one SQLite transaction** (see [decisions.md](decisions.md) §7), so policy and ciphertext can never diverge.

## 7. Audit Log

The audit log is one of plung's primary security controls.

| Property | v1 behavior |
| --- | --- |
| Default | **Enabled by default.** |
| Integrity | Hash-chained: each event commits `SHA256(prev ‖ event)`. Damage, and entries that were changed, deleted or reordered, are found unless the chain was computed anew (see below). |
| Ordering | One MPSC queue for all threads (capacity 10,000, drop-oldest) fixes the order, and the writer thread appends in that order. |
| Caps | 100,000 rows / 64 MiB. On overflow: `AUDIT_OVERFLOW` event, drop-oldest continues. |
| Verification | `plungctl audit --verify` recomputes the chain and prints the last hash. |
| Content | **Never logs values or keys.** |

**What the chain does not show:** the hash needs no key, so anyone who can write to the database file can also compute a new chain that verifies, or cut off its end. To detect that, note the last hash in another place from time to time: as long as its entry has not been dropped, the chain has to contain it. Events are written shortly after what they report, so a crash of the daemon can lose the last ones.

### 7.1 What is logged

Each event records only metadata:

`event`, `ts`, `conn_id`, `stmt_id`, `table.column`, `key_id`, `algo`, `ct_byte_len`, `count`.

- `AUDIT_OVERFLOW` also records the number and the hash of the last entry that was dropped from the log. The oldest remaining entry has to continue from there.
- No hash of a value is recorded, because the value could be guessed from it for columns with few possible values.
- **Plaintext values and key material are never written to the audit log.**

### 7.2 Event catalog (11 events)

| Event | Emitted when |
| --- | --- |
| `AUTH_OK` | Successful token authentication. |
| `AUTH_FAIL` | Failed token authentication. |
| `POLICY_LOADED` | Policy loaded/activated. |
| `POLICY_TAMPERED` | Policy signature verification failed while the daemon was running. At the start the daemon prints the error and does not write to the database. |
| `MAP_REJECTED` | Column map rejected (fail-closed, I5). |
| `ENCRYPT_FAIL` | Encryption operation failed. |
| `DECRYPT_FAIL` | Decryption/authentication failed. |
| `ROTATE_CHECK` | `plungctl rotate --check` inventory run. |
| `ROTATE_RETIRE` | `plungctl rotate --retire` retired a key; one event per key. |
| `AUDIT_OVERFLOW` | Audit cap reached or queue full; oldest entries or events dropped. |
| `RATE_LIMITED` | Authentication rate limit tripped. |

From v1.1 on there is also `ROTATE_REENCRYPT`, see [reencrypt.md](../v1.1.0/reencrypt.md#7-audit).

## 8. Memory Safety (principle: pointless)

The **pointless (memory security)** principle requires the daemon's C core to be memory-hardened, as defined in §1. The controls below enforce it (see [decisions.md](decisions.md) §14), and violation of invariant I8 is a release blocker.

### 8.1 Safe-C subset

- **Bounded functions only**: `snprintf`, explicit-length `memcpy`, `strlcpy`-style copies. `strcpy`, `sprintf`, `strcat`, `gets`, `alloca`, and VLAs are forbidden.
- **Checked size arithmetic** before every allocation (overflow-checked `malloc` wrappers); a depth cap for every parser with nesting. In v1 that is only the SQL parser, which uses a stack of fixed size instead of recursion.
- **No unchecked format strings** (`-Wformat-security`); format strings are literals.

### 8.2 Compile-time hardening

| Toolchain | Flags |
| --- | --- |
| GCC / Clang | `-Wall -Wextra -Werror`, `-fstack-protector-strong`, `-D_FORTIFY_SOURCE`, `-fstack-clash-protection`, `-Wvla`, `-fPIE -pie`, `-Wl,-z,relro,-z,now`, C11 |
| Windows / MSVC | `/GS`, `/sdl`, `/guard:cf` (the MSVC equivalents of the above) |

CI also runs `clang-tidy` with `bugprone-*` and `cert-*` checks and the clang static analyzer. All of these run on every commit.

### 8.3 CI sanitizer matrix

| Sanitizer | Scope | Frequency |
| --- | --- | --- |
| AddressSanitizer + UndefinedBehaviorSanitizer | All tests (Linux) | Every commit |
| ThreadSanitizer | Reactor/worker concurrency suite | Every commit |
| valgrind | Full test run | Nightly, and for every release tag |

**Zero sanitizer findings are required to merge.**

### 8.4 Fuzz targets

| Fuzz target | Entry point |
| --- | --- |
| Frame parser | `src/transport` / `src/core` frame codec |
| SQL fallback parser | `src/transform` |
| Policy loader | `src/policy` |
| Audit log | `src/db` |

- Harnesses land with each parser (Phase 1 onward), with continuous short fuzz runs in CI and nightly long runs.
- Fuzzing also asserts the message-hygiene rule: **no error or log message may ever contain input bytes**. The same rule is asserted in gate 4 ([release-clearance.md](release-clearance.md)) and is normative in [wire-spec.md](wire-spec.md) §9.

### 8.5 Memory hygiene as invariant

The following memory-hygiene controls are part of I8:

- zeroization of key material (`explicit_bzero` / `SecureZeroMemory`, §5.1), and of the part of the stack that the crypto library has used;
- `mlock` of the master key, the KEK, the policy-auth key and the token, and no core dumps (§5.1);
- the **1 MiB frame cap** as a hard allocation bound;
- keys never held in unbounded heap buffers;
- bounded per-connection ring buffers.

## 9. Operational Security Notes

- **Fail-closed everywhere.** On a missing master key, an ambiguous mapping, a tampered policy, or failed AEAD verification, the daemon refuses rather than degrading to plaintext.
- **Keys never in logs.** Neither the daemon log nor the audit log contains key material or plaintext values.
- **Loopback only.** The daemon binds `127.0.0.1` / `::1`; combined with the 256-bit token, plung cannot be reached from other machines.
- **Concurrency safety.** Policy and keyring are read through RCU snapshots, so a change is atomic for readers (see [architecture.md](architecture.md) §3.4).

## 10. Related Documents

- [decisions.md](decisions.md): rationale for each control.
- [wire-spec.md](wire-spec.md): frame and error details, including the rule that error `msg` never contains plaintext values or SQL.
- [release-clearance.md](release-clearance.md): the gates that verify these controls before a v1 release.
