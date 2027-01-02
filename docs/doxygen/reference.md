# Protocol and Security Reference {#reference}

This section specifies the protocol between an SDK and the daemon, and the security
properties of plung.

**Audience.** Authors of SDKs, security reviewers, and developers who require the exact
behavior of an interface.

**Prerequisites.** The [system architecture](../v1/architecture.md) introduces the
components to which these documents refer.

## Documents

| Document | Contents |
| --- | --- |
| \subpage md_docs_2v1_2wire-spec | Normative protocol specification: frames, messages, value encodings, error codes and version negotiation |
| \subpage md_docs_2v1_81_80_2control | Messages of protocol version 1.1 with which `plungctl` controls re-encryption; an SDK does not require them |
| \subpage md_docs_2v1_2security | Normative security model: invariants, ciphertext format, key hierarchy, policy protection and audit log |
| \subpage md_docs_2security-review | Verification of the security model against the code and the tests, and the examined risks |
| \subpage md_SECURITY | Private reporting of vulnerabilities, response goals, scope and supported versions |

## Related documents

- [Decision record](../v1/decisions.md): rationale for the protocol and the security design.
- [SDK integration model](../v1/integration.md): requirements for an SDK.
- [C API](files.html): headers of the internal modules of the daemon.

## Terminology {#terminology}

| Term | Meaning |
| --- | --- |
| **daemon** | The plung server process; owns crypto, policy, and the embedded SQLite database |
| **SDK** | A language-specific database driver replacement; does framing and socket I/O only, no crypto |
| **plungctl** | The control CLI used for rotation, audit verification, inspection, and diagnostics |
| **DEK** | Data Encryption Key; wraps one column's data, stored wrapped in the keyring |
| **KEK** | Key Encryption Key; derived from the master key, wraps DEKs |
| **PREPARE** | Wire message where the SDK declares an ordered column map for a statement |
| **RCU** | Read-Copy-Update; lock-free snapshot swapping used for policy and keyring reads |
| **classified (data disclosure)** | First governing principle: the signed policy marks columns as protected, and protected values and keys are disclosed only where the design allows disclosure. The name does not refer to the source code; plung is open source (see [security.md §1.1](../v1/security.md#11-disclosure-rules-principle-classified)) |
| **secure (fail-closed operation)** | Second governing principle: a missing key, a tampered policy, failed authentication of a ciphertext, or an ambiguous column map causes a refusal; the daemon never degrades to plaintext |
| **pointless (memory security)** | Third governing principle: the C core is memory-hardened, with a safe-C subset, compile-time hardening, sanitizers, and fuzzing as release gates (see [decisions.md §14](../v1/decisions.md#14-memory-safety-hardening-standard-principle-pointless) and [security.md §8](../v1/security.md#8-memory-safety-principle-pointless)) |
