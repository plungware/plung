# plung v1.3.0 — Deterministic encryption out of experimental

> **Status: proposed.** Nothing described here is implemented. The v1.0
> documents in [docs/v1](../v1/README.md) stay in force until decision 18 below
> is accepted. Until then deterministic mode is experimental and off by default.

## Scope

| In v1.3.0 | Not in v1.3.0 |
| --- | --- |
| The conditions under which deterministic mode stops being experimental | Range, prefix or full-text search |
| Help for operators in choosing suitable columns | Deterministic mode as a default for any column |
| | Hiding equality or frequency; no deterministic mode can |

An earlier version of this proposal compared promoting DET-GCM-256 with moving to
AES-256-SIV. That is settled: v1.0 uses AES-256-SIV
([decisions.md §15](../v1/decisions.md#15-aes-256-siv-for-deterministic-encryption)).

The analysis is in [deterministic.md](deterministic.md). Changing the key of a
deterministic column depends on [v1.1.0](../v1.1.0/reencrypt.md#5-deterministic-columns).

## Decision 18 — Promotion on evidence, not on age

Would remove the word "experimental" from
[decisions.md §15](../v1/decisions.md#15-aes-256-siv-for-deterministic-encryption) and
[security.md §4.3](../v1/security.md#43-aes-256-siv-deterministic-mode-experimental).

**Decision.** Deterministic mode leaves experimental status when every condition below
is met. Meeting some of them, or waiting, is not enough.

| # | Condition | Evidence |
| --- | --- | --- |
| P1 | Published AES-SIV vectors and the four vectors of [gate 3](../v1/release-clearance.md#gate-3--deterministic-mode-conformance) pass on every shipped SDK and system | CI |
| P2 | A cryptographer outside the project has reviewed how plung uses AES-256-SIV: key derivation, associated data, blob format, search | Published report, no open serious finding |
| P3 | Real use without a correctness bug: at least two independent deployments for six months | Written reports, linked from the release |
| P4 | Key change of a deterministic column works | Gates of v1.1.0 |
| P5 | The operator guide states what the mode leaks, with examples, and `plungctl` reports columns that look unsuitable | Review and tests |

After promotion:

- The global experimental switch and its startup warning go away.
- The mode stays an **explicit choice per column** (invariant I4), and random-nonce
  encryption stays the default.
- `NOT_SEARCHABLE` stays the answer for equality search on randomized columns.

**Rejected alternatives.**

- *Remove the label once the vectors pass.* The vectors show that the code matches the
  standard. They say nothing about how plung uses it or how it is used in practice.
- *Keep it experimental forever.* People would use it anyway and learn to ignore the
  label.

## Compatibility

- **Database:** same bytes on disk. Going back to v1.2 needs its experimental switch
  turned on.
- **Wire protocol and SDKs:** no change.

## Tasks

- [ ] Commission the external review.
- [ ] Collect deployment reports.
- [ ] `plungctl` report on unsuitable columns (deterministic.md §4).
- [ ] Operator guide.
- [ ] Remove the switch and the label from code, documents and image description.

## Release gates

All six gates of [release-clearance.md](../v1/release-clearance.md) again, and the
conditions P1 to P5. If one of them is not met, v1.3.0 ships without the promotion.
