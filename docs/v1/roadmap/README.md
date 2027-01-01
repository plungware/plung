# plung v1 Roadmap

This is the delivery plan for plung v1, open-source C security middleware
(Apache-2.0 core, MIT SDKs) that sits between an application SDK and SQLite and
provides transparent field-level encryption. Principles:
**CLASSIFIED · SECURE · POINTLESS**.

Sibling documents (one directory up):

- [../README.md](../README.md)
- [../architecture.md](../architecture.md)
- [../decisions.md](../decisions.md)
- [../wire-spec.md](../wire-spec.md)
- [../security.md](../security.md)
- [../integration.md](../integration.md)
- [../release-clearance.md](../release-clearance.md)

v1 covers the C core, `plungctl`, and the **Python SDK only**. Later SDKs are
built in the order Python → Go → Node → Dart → PHP. Transport is loopback TCP
with a 256-bit token file. SDKs do **no crypto**, only socket and framing work.

## Phase table

| # | Phase | Goal | Dependencies | Rough effort |
|---|-------|------|--------------|--------------|
| 0 | [Foundation](phase-0-foundation.md) | Repo layout, CMake + vcpkg (static OpenSSL 3.x), CI skeleton (Windows/Linux), coding standards, DCO/NOTICE/LICENSE, clang-format/clang-tidy, hardening flags + ASan/UBSan CI (memory-safety), test harness | — | **M** |
| 1 | [Wire & Skeleton](phase-1-wire-and-skeleton.md) | Wire spec doc, framing layer, poll-based reactor + `plung_io.h` shim, token-file auth, HELLO version negotiation, error frames (12 codes), accept loop, loopback echo test, libFuzzer frame-parser harness from the start of the phase (memory-safety) | 0 | **L** |
| 2 | [Crypto & Keys](phase-2-crypto-and-keys.md) | Crypto facade vtable, OpenSSL backend (AES-256-GCM / ChaCha20-Poly1305), AES-256-SIV, ciphertext headers + canonical type serialization, master key file source, keyring (HKDF envelope) | 0 (∥ with 1) | **L** |
| 3 | [Policy & Transform](phase-3-policy-and-transform.md) | SQLite embed (WAL, per-worker conns, single-writer queue), meta tables, HMAC-signed policy + RCU registry, transform engine, stmt cache, parser fallback (fail-closed), one-transaction updates, streaming ROWS | 1, 2 | **L** |
| 4 | [Python SDK E2E](phase-4-python-sdk-e2e.md) | PEP 249 SDK (`sdk/python`), type round-trip fidelity (9 tags), SQLAlchemy/FastAPI/Django proofs, first conformance tests, end-to-end encrypt→store→read→decrypt demo | 3 (∥ with 5) | **L** |
| 5 | [Audit & ctl](phase-5-audit-and-ctl.md) | Hash-chained audit (queue of 10k events, appended by the writer thread, caps), 11 events, no-value rule, `plungctl` (`rotate --check/--retire`, `audit --verify`, `inspect`, `doctor --restore`), `RATE_LIMITED` behavior | 3 (∥ with 4) | **M** |
| 6 | [Hardening & Conformance](phase-6-hardening-and-conformance.md) | Golden suite vs `sdk/python`, fuzzing (four fuzz targets + message leak), TSan concurrency suite, slow-query isolation, load test, security review vs `docs/v1/security.md` incl. memory-safety checklist, zero-sanitizer-findings sign-off, Windows+Linux parity | 4, 5 | **L** |
| 7 | [Release](phase-7-release.md) | `docs/v1` complete + linked, 6-gate clearance sign-off, tag `v1.0.0`, packaging (static binary, token/key setup, systemd/Windows/container), NOTICE, announcement, v1.1 backlog | 6 | **M** |

Rough effort scale for a single engineer: **S** ≤ 1 week · **M** 1–3 weeks ·
**L** 3+ weeks. Each phase file gives its relative S/M/L estimate.

Memory-safety work for the **pointless (memory security)** principle lands in
Phases 0, 1 and 6: hardening flags + sanitizer CI in Phase 0, the frame-parser
fuzz harness in Phase 1, and the full fuzz/TSan/zero-findings sign-off in
Phase 6.

## Dependency diagram

The canonical spine is `Phase 0 → 1 → 2 → 3 → 4 → 5 → 6 → 7`:

```
                 Phase 0  Foundation
                        │
         ┌──────────────┴──────────────┐
         ▼  (parallel after 0)         ▼  (parallel after 0)
  Phase 1  Wire &              Phase 2  Crypto &
           Skeleton                     Keys
         └──────────────┬──────────────┘
                        ▼
             Phase 3  Policy & Transform
                        │
         ┌──────────────┴──────────────┐
         ▼                             ▼
  Phase 4  Python SDK E2E      Phase 5  Audit & ctl
         └──────────────┬──────────────┘
                        ▼
             Phase 6  Hardening & Conformance
                        │
                        ▼
             Phase 7  Release  ──►  tag v1.0.0
```

Which phases can safely overlap:

- **Phase 1 ∥ Phase 2: parallelizable.** Crypto needs only the
  `include/plung/` facade headers and the Phase 0 test harness, not the wire
  layer. Both start after Phase 0.
- **Phase 2 ∥ Phase 3: only partially parallelizable.** Phase 3's storage and
  policy groundwork (`src/db/sqlite` meta tables, `src/policy` RCU registry
  skeleton) can start as soon as Phase 1 exits while Phase 2 is still running.
  The Transform Engine's encrypt/decrypt paths, however, consume the crypto
  facade, so **Phase 3 cannot exit before both Phase 1 and Phase 2 exit**.
- **Phase 4 ∥ Phase 5: parallelizable.** Both depend only on Phase 3; SDK
  work and audit/ctl work touch disjoint modules (`sdk/python` vs
  `src/ctl`/`src/core` audit path).

## Mapping to the release-clearance checklist

The six gates in [../release-clearance.md](../release-clearance.md) must all
pass before v1 ships. Evidence is produced and verified as follows:

| Gate | Requirement | Evidence produced in | Verified in |
|------|-------------|----------------------|-------------|
| 1 | `rotate --check` + stale-key test | Phase 5: `src/ctl` (`rotate --check`, `rotate --retire`) | Phase 5 tests, re-run in Phase 6 |
| 2 | Audit chain verify + ordering test | Phase 5: `src/core` (queue, appends by the writer thread), `src/db/sqlite` (`plunged_audit` chain, head in `plunged_meta`) | Phase 5 tests, re-run in Phase 6 |
| 3 | DET policy flag + 4 vectors | Phase 2: `src/crypto/backends` (AES-256-SIV, experimental flag); `src/policy` flag wiring in Phase 3 | Phase 6 conformance (4 DET vectors) |
| 4 | 12 error codes + fuzz no-input-in-messages | Phase 1: `src/core` error frame/codes; Phase 5: no-value logging rule | Phase 6 fuzz (`tests/fuzz`) |
| 5 | frame / chunk / stmt-cache / version / UTC-decimal conformance vs every shipped SDK | Phase 1 (frame, version), Phase 3 (chunk, stmt cache), Phase 4 (UTC datetime, decimal in `sdk/python`) | Phase 6 golden suite vs `sdk/python` (the only shipped v1 SDK) |
| 6 | ASan+UBSan + TSan clean, 4 fuzz targets green (incl. no-input-in-messages), clang-tidy bugprone+cert clean, valgrind nightly clean | Phase 0 (hardening flags, `.clang-tidy`, ASan/UBSan + valgrind CI jobs), Phase 1 (frame-parser fuzz harness), Phase 6 (all four fuzz targets, TSan suite, zero-findings sign-off) | Phase 6: `tests/fuzz`, sanitizer and tidy CI jobs |

No phase is "release"; Phase 7 is the only phase that signs off the checklist,
and only when gates 1–6 are green in CI.

## Definition of done (per phase)

A phase is **Done** when all of the following hold:

1. **Entry criteria.** Every prior phase's exit criteria are green on CI.
2. **Tasks.** Every task in the phase's task list is merged to `main`.
3. **Deliverables.** Every listed artifact exists at its stated path and is
   linked from `docs/v1/` where applicable.
4. **Exit criteria.** Every acceptance test listed is automated and passes on
   **both** the Windows and Linux CI jobs (unless explicitly marked
   platform-specific).
5. **Risks.** Risks are reviewed, and any accepted residual risk is recorded in
   [../decisions.md](../decisions.md).
6. **Effort.** Actual effort is logged against the estimate; variance greater
   than 2× triggers a re-plan note appended to the phase table above.

## Files in this roadmap

| File | Contents |
|------|----------|
| [README.md](README.md) | This overview: phase table, dependency diagram, clearance mapping, DoD |
| [phase-0-foundation.md](phase-0-foundation.md) | Repo layout, CMake/vcpkg, CI, standards, licensing, test harness |
| [phase-1-wire-and-skeleton.md](phase-1-wire-and-skeleton.md) | Wire spec, framing, reactor, auth, HELLO, error frames, echo test |
| [phase-2-crypto-and-keys.md](phase-2-crypto-and-keys.md) | Crypto facade, AEAD backends, AES-256-SIV, master key, keyring |
| [phase-3-policy-and-transform.md](phase-3-policy-and-transform.md) | SQLite embed, meta tables, signed policy registry, transform engine, streaming |
| [phase-4-python-sdk-e2e.md](phase-4-python-sdk-e2e.md) | PEP 249 SDK, type fidelity, framework proofs, e2e demo, first conformance |
| [phase-5-audit-and-ctl.md](phase-5-audit-and-ctl.md) | Audit chain, 11 events, no-value rule, `plungctl` subcommands |
| [phase-6-hardening-and-conformance.md](phase-6-hardening-and-conformance.md) | Golden suite, fuzz targets, sanitizers/TSan, isolation/load, security review, OS parity |
| [phase-7-release.md](phase-7-release.md) | Docs completion, 6-gate sign-off, v1.0.0 tag, packaging, backlog |
