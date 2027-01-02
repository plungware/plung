# plung v1 — Release Clearance

This document defines the **ship gates** that must pass before v1 is released, and the scope tables that bound what v1 contains and what is deferred. Nothing ships with an open clearance item.

Cross-references: [security.md](security.md) for the controls being verified, [wire-spec.md](wire-spec.md) for protocol conformance, [integration.md](integration.md) for SDK requirements.

## 1. Clearance Checklist

All six gates must be green. Each gate lists what to run and what proves it.

### Gate 1 — Rotation check and stale-key test

- Run `plungctl rotate --check` and confirm it produces a correct `table.column, key_id, rowcount` inventory.
- Run the stale-key test: after rotation activity, verify no live ciphertext references a retired key, and that the inventory reflects the true state.
- **Proves:** rotation inventory is accurate and stale keys are detectable before `--retire`.

### Gate 2 — Audit chain integrity

- Confirm that the writer thread appends all events in the order of one queue (single total order, no interleaved writers).
- Run `plungctl audit --verify` and confirm the hash chain verifies end to end.
- Run the ordering test: events appear in the correct total order under concurrent load.
- **Proves:** the audit log is correctly ordered, and damaged, changed or missing entries are found within the limits described in [security.md](security.md) §7.

### Gate 3 — Deterministic mode conformance

- Confirm deterministic mode (AES-256-SIV) is behind a policy flag (explicit opt-in, experimental), per invariant I4 in [security.md](security.md) §2.
- Run the 4 conformance vectors:

  | # | Vector | Asserts |
  | --- | --- | --- |
  | 1 | `encrypt-determinism` | Same plaintext + key ⇒ identical ciphertext. |
  | 2 | `cross-SDK vector` | The same vector produces identical ciphertext across SDKs. |
  | 3 | `distinct-plaintext-differs` | Different plaintexts ⇒ different ciphertexts. |
  | 4 | `NULL-not-encrypted` | `NULL` is never encrypted (invariant I6). |

- **Proves:** deterministic mode is opt-in and behaves per §4.3 of [security.md](security.md).

### Gate 4 — Error-code flags and message fuzzing

- Confirm all 12 error codes are present and flags-driven (`FATAL_CONN` / `RETRYABLE` / per-statement) per [wire-spec.md](wire-spec.md) §9.1.
- Run the fuzz test asserting that **no error `msg` contains input bytes**, meaning that no plaintext values and no SQL text leak into error messages.
- **Proves:** the normative message rule in [wire-spec.md](wire-spec.md) §9 holds under fuzzing.

### Gate 5 — Protocol conformance against every shipped SDK

Run these conformance cases against **every** SDK being shipped:

| Case | Asserts |
| --- | --- |
| Frame size | 1 MiB max enforced on send and receive. |
| Chunking | `ROWS` split at 64 KiB or 64 rows, whichever first; a larger row alone in its frame, up to 1 MiB. |
| Result columns | Number and names from `PREPARED`, also for an empty result; `EXEC` refused after the columns changed. |
| Statement cache | LRU 256/conn, `stmt_id uint32`, eviction invalidates. |
| Version negotiation | Daemon min–max range; SDK picks highest common `major<<8\|minor`. |
| Encoding | UTC-microsecond `datetime` and unscaled-integer `decimal` round-trip exactly. |

- **Proves:** every shipped SDK is conformant with [wire-spec.md](wire-spec.md).

### Gate 6 — Memory safety

- Run the full test suite under ASan + UBSan and confirm **zero findings** (Linux; see [security.md](security.md) §8).
- Run the concurrency suite under TSan (reactor/worker paths) and confirm it is clean.
- Run the fuzz targets (frame parser, SQL fallback parser, policy loader, audit log) and confirm they are green, including the no-input-in-messages check (no error/log message may contain input bytes).
- Run `clang-tidy` with the `bugprone-*` and `cert-*` check sets and confirm it is clean.
- Confirm the nightly valgrind run is clean.
- **Proves:** invariant I8 (memory-hardened core) holds, with the daemon sanitizer-clean and fuzz-green at v1.0.

## 2. Scope: IN v1

| Item | Notes |
| --- | --- |
| Daemon | Single binary; poll reactor + bounded workers. |
| SQLite embed | Embedded in the daemon; WAL; single-writer queue. |
| Three crypto modes | AES-256-GCM (default), ChaCha20-Poly1305 (in the daemon; `plungctl` v1 has no option to choose it), AES-256-SIV (experimental, opt-in). |
| Signed policy tables | `plunged_meta`, `plunged_policy`, `plunged_keyring`, `plunged_audit`; tamper ⇒ hard fail. |
| Key file | Master key from file (base64 RFC 4648, exactly 32 bytes); fail-closed if missing. |
| Audit chain | Enabled by default, hash-chained, in the order of one queue, capped (see [security.md](security.md) §7). |
| Python SDK | Reference implementation (PEP 249). |
| plungctl | Subcommands: `policy set`, `rotate --add` / `--check` / `--retire`, `audit --verify` / `--list`, `inspect`, `doctor`, `doctor --restore`. |
| Wire spec | Protocol v1 as specified in [wire-spec.md](wire-spec.md). |

## 3. Scope: v1.1

| Item | Notes |
| --- | --- |
| Rotation re-encrypt tool | Full re-encrypt of existing data (v1 is decrypt-old/add-new with `--add`/`--check`/`--retire` only; see [decisions.md](decisions.md) §9). |
| TLS / Unix socket | Transport hardening beyond loopback TCP + token. |
| DET promotion | Consider promoting deterministic mode out of experimental after field evidence (proposed for [v1.3.0](../v1.3.0/README.md)). |

## 4. Scope: LATER

| Item | Notes |
| --- | --- |
| Go / Node / Dart / PHP SDKs | Post-v1; build order Python→Go→Node→Dart→PHP (see [integration.md](integration.md) §3; proposed for [v1.4.0](../v1.4.0/README.md)). |
| MySQL / Postgres adapters | External adapters reusing the parser (see [decisions.md](decisions.md) §5; proposed for [v1.7.0](../v1.7.0/README.md)). |
| PKCS#11 / KMS key sources | Additional `plung_key_source` backends (see [decisions.md](decisions.md) §10; proposed for [v1.5.0](../v1.5.0/README.md)). |
| FIPS | FIPS-validated crypto path (a free, separate build; proposed for [v1.8.0](../v1.8.0/README.md)). |
| API-layer seal/open | Sealing at the API layer rather than the driver boundary (proposed for [v1.6.0](../v1.6.0/README.md)). |

## 5. Sign-off

v1 is cleared for release only when:

1. All **six gates** in §1 pass on the release candidate.
2. Every SDK marked **IN v1** passes **Gate 5**.
3. Nothing is waived. If a gate cannot pass, the gate is changed first, in a change of this document that is reviewed on its own.

Every release of 1.x is cleared this way, and a minor version also by the gates of its own document, such as [v1.1.0](../v1.1.0/README.md#release-gates). The record of an older release is in this file at its tag.

The record below is the sign-off. The release pipeline reads it from the tagged commit and publishes nothing without it (`check-clearance` in `.github/scripts/release-gate.sh`).

```text
clearance record
release: v1.2.0
candidate: 748e85b1e235044392f21552923d2b4988a0d5a4
gate 1: green | fajarbesari | 2027-01-03 | https://github.com/plungware/plung/actions/runs/53328761535/job/165154121232 https://github.com/plungware/plung/actions/runs/53328761535/job/165154121388
gate 2: green | fajarbesari | 2027-01-03 | https://github.com/plungware/plung/actions/runs/53328761535/job/165154121232 https://github.com/plungware/plung/actions/runs/53328761535/job/165154121388 https://github.com/plungware/plung/actions/runs/53328761535/job/165154121300
gate 3: green | fajarbesari | 2027-01-03 | https://github.com/plungware/plung/actions/runs/53328761535/job/165154121232 https://github.com/plungware/plung/actions/runs/53328761535/job/165154121388 https://github.com/plungware/plung/actions/runs/53328761535/job/165163119053
gate 4: green | fajarbesari | 2027-01-03 | https://github.com/plungware/plung/actions/runs/53328761535/job/165154121232 https://github.com/plungware/plung/actions/runs/53328761535/job/165154121388 https://github.com/plungware/plung/actions/runs/53328761535/job/165154121270 https://github.com/plungware/plung/actions/runs/53328761535/job/165154121246 https://github.com/plungware/plung/actions/runs/53328761535/job/165154121387 https://github.com/plungware/plung/actions/runs/53328761535/job/165154121368 https://github.com/plungware/plung/actions/runs/53328761535/job/165154121429
gate 5: green | fajarbesari | 2027-01-03 | https://github.com/plungware/plung/actions/runs/53328761535/job/165154121496 https://github.com/plungware/plung/actions/runs/53328761535/job/165154121154 https://github.com/plungware/plung/actions/runs/53328761535/job/165154121232 https://github.com/plungware/plung/actions/runs/53328761535/job/165154121388 https://github.com/plungware/plung/actions/runs/53328761535/job/165163119053
gate 6: green | fajarbesari | 2027-01-03 | https://github.com/plungware/plung/actions/runs/53328761535/job/165154121296 https://github.com/plungware/plung/actions/runs/53328761535/job/165154121334 https://github.com/plungware/plung/actions/runs/53328761535/job/165154121157 https://github.com/plungware/plung/actions/runs/53328761535/job/165154121300 https://github.com/plungware/plung/actions/runs/53328761535/job/165154121270 https://github.com/plungware/plung/actions/runs/53328761535/job/165154121246 https://github.com/plungware/plung/actions/runs/53328761535/job/165154121387 https://github.com/plungware/plung/actions/runs/53328761535/job/165154121368 https://github.com/plungware/plung/actions/runs/53328761535/job/165154121429 https://github.com/plungware/plung/actions/runs/53328761535/job/165154121267 https://github.com/plungware/plung/actions/runs/53328761535/job/165154121419 https://github.com/plungware/plung/actions/runs/53328761535/job/165154121309 https://github.com/plungware/plung/actions/runs/53328761535/job/165154121423
signed: fajarbesari | 2027-01-03
end of record
```

How to fill it in:

- `release:` is the tag, for example `v1.1.0`. `candidate:` is the full commit that the gates were checked on. It has the version, the documentation and the notes of the release already.
- `gate N:` becomes `gate N: green | LOGIN | YYYY-MM-DD | URL`: who has checked the gate, when, and the evidence. Evidence is one or more links into this repository, separated by spaces, such as `https://github.com/plungware/plung/actions/runs/…`. A gate without evidence stays `open`.
- `signed:` becomes `signed: LOGIN | YYYY-MM-DD`, when all six are green. Only the owner of the project signs.
- The record has these eleven lines and no others. Put remarks outside of it.
- After the candidate, nothing but this file may change before the tag. Any other change needs a new candidate, and the gates are checked again.

See [README.md](README.md) for the full documentation index and [roadmap/README.md](roadmap/README.md) for release sequencing.
