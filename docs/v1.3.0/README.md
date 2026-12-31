# plung v1.3.0 — Deterministic encryption out of experimental

> **Status: proposed.** Nothing described here is implemented. The v1.0
> documents in [docs/v1](../v1/README.md) stay in force until decision 17 below
> is accepted. Until then DET-GCM-256 is experimental and off by default.

## Scope

| In v1.3.0 | Not in v1.3.0 |
| --- | --- |
| Safeguards that DET-GCM-256 lacks today | Range, prefix or full-text search |
| The conditions under which it stops being experimental | Deterministic mode as a default for any column |
| A choice between promoting it and moving to AES-256-SIV | Hiding equality or frequency; no deterministic mode can |

The analysis and design are in [deterministic.md](deterministic.md). Changing the key
of a deterministic column depends on [v1.1.0](../v1.1.0/reencrypt.md#5-deterministic-columns).

## Decision 17 — Promotion on evidence, not on age

Would replace the word "experimental" in
[decisions.md §12](../v1/decisions.md#12-deterministic-encryption) and
[security.md §4.3](../v1/security.md#43-det-gcm-256-experimental).

**Decision.** Deterministic encryption leaves experimental status when every
condition below is met. Meeting some of them, or waiting, is not enough.

| # | Condition | Evidence |
| --- | --- | --- |
| P1 | The daemon refuses a policy in which two columns share a deterministic DEK | Test on policy load and policy update |
| P2 | The daemon warns before a key reaches its limit of values | Test with a lowered limit |
| P3 | The four vectors of [gate 3](../v1/release-clearance.md#gate-3--deterministic-mode-conformance) pass on every shipped SDK and system | CI |
| P4 | A cryptographer outside the project has reviewed the construction and its use | Published report, no open serious finding |
| P5 | Real use without a correctness bug: at least two independent deployments for six months | Written reports, linked from the release |
| P6 | Key change of a deterministic column works | Gates of v1.1.0 |
| P7 | The operator guide states what the mode leaks, with examples | Review |

After promotion:

- The global experimental switch and its startup warning go away.
- The mode stays an **explicit choice per column** (invariant I4), and random-nonce
  encryption stays the default.
- `NOT_SEARCHABLE` stays the answer for equality search on randomized columns.

**Rejected alternatives.**

- *Remove the label once the vectors pass.* The vectors show that the code matches
  the design. They say nothing about whether the design is safe.
- *Keep it experimental forever.* People would use it anyway and learn to ignore the
  label.

## Decide first: which construction to promote

The v1.0 decision rejected AES-SIV as not available through OpenSSL's EVP interface.
That is no longer so: the pinned OpenSSL 3.5.10 offers `AES-256-SIV`.

| | A: promote DET-GCM-256 | B: add AES-256-SIV and promote that |
| --- | --- | --- |
| Standard | plung's own construction | RFC 5297, with published test vectors |
| Column name protects the nonce | no, needs P1 | yes, it is part of the input |
| Two different values get the same nonce | 96-bit nonce; reveals data and weakens authentication | 128-bit value; far less likely |
| External review (P4) | of the construction and its use | of its use only |
| Existing data | unchanged | must be re-encrypted, or stay under DET-GCM-256 |
| Going back to v1.2 | possible | not once a value uses the new algorithm |

**Recommendation: B.** A security product should not ask users to trust its own
construction when a reviewed standard does the same job. DET-GCM-256 would then stay
readable and experimental, and would be retired later. Since nothing has been released
yet, the cheapest moment to choose B is **before v1.0.0**, when no stored data would
need to move.

## Compatibility

- **Option A:** same bytes on disk. v1.2 can read the data if its experimental switch
  is on.
- **Option B:** a new `algo` value in the ciphertext header. Older versions refuse
  such values, so going back needs the backup taken before the switch.
- **Policies that share a DEK between deterministic columns** stop loading (P1). The
  release notes must say how to separate them first, and `plungctl inspect` should
  report them in an earlier release.
- **Wire protocol and SDKs:** no change.

## Tasks

- [ ] Choose A or B and record it as the final text of decision 17.
- [ ] Enforce one DEK per deterministic column.
- [ ] Count values per key and warn.
- [ ] Option B only: algorithm, vectors, migration of existing columns.
- [ ] Commission the external review.
- [ ] Collect deployment reports.
- [ ] Operator guide.
- [ ] Remove the switch and the label from code, documents and image description.

## Release gates

All six gates of [release-clearance.md](../v1/release-clearance.md) again, and the
conditions P1 to P7. If one of them is not met, v1.3.0 ships without the promotion.
