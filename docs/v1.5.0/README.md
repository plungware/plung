# plung v1.5.0 — PKCS#11 and KMS key sources

> **Status: proposed.** Nothing described here is implemented. The v1.0
> documents in [docs/v1](../v1/README.md) stay in force until decision 21 below
> is accepted. Until then the master key comes from a file.

## Scope

| In v1.5.0 | Not in v1.5.0 |
| --- | --- |
| Master key stored encrypted ("wrapped") under a key in an HSM or a cloud KMS | Encrypting each value inside the HSM or KMS |
| Two helper programs: PKCS#11, and one KMS provider | A master key the daemon never sees (open question 1) |
| Moving from a key file to a wrapped key and back, without touching data | Asking an operator for the key at start |

The design is in [key-sources.md](key-sources.md).

## Decision 21 — Unwrap at start, in a separate program

Adds the sources that [decisions.md §10](../v1/decisions.md#10-master-key-source)
announced.

**Decision.**

1. The HSM or KMS holds a wrapping key. The master key is stored on disk only in wrapped
   form and is unwrapped once, when the daemon starts.
2. A small helper program does the unwrapping and hands the 32 bytes to the daemon through
   a pipe. The daemon itself loads no vendor library and contains no network client.
3. To the rest of the daemon this is one more `plung_key_source`. The interface does not
   change.
4. Anything other than a complete, correct key means that the daemon does not start. It
   never falls back to a key file.

**Rationale.**

- PKCS#11 works by loading a vendor's library into the process. In the daemon, that
  library would run next to every key, and the static binary of
  [decision 6](../v1/decisions.md#6-crypto-backend) would no longer be possible.
- A KMS client brings HTTPS, cloud credentials and a large dependency tree. None of it is
  needed after the first second.
- With a wrapped key, a stolen disk, backup or image is not enough to read the data. The
  attacker also needs access to the HSM or KMS, where use is logged and can be withdrawn.
- Encrypting each value remotely would add a network call to every field and stop all
  reads whenever the KMS is unreachable.

**Changes to other decisions.**

- Invariant [I3](../v1/security.md#2-invariants) says that the master key never leaves the
  daemon process. The helper sees it for a moment as well. I3 would read "never leave the
  daemon and the key helper it starts".

**Rejected alternatives.**

- *Load the PKCS#11 library in the daemon.* See above.
- *Let the operator run any shell command that prints a key.* It invites secrets in command
  lines and leaves permissions, time limits and output checks to everyone's own script.
- *Rely on an init system to place a decrypted key file.* This works today with v1.0 and
  stays possible, but the key then exists as a file.

## Compatibility

- **Default:** unchanged. The file source stays and needs no helper.
- **Database, wire protocol, SDKs:** unchanged. The master key keeps its value when it is
  wrapped, so nothing is re-encrypted.
- **Going back to v1.4:** unwrap the key to a file first, then change the configuration.
  Without access to the HSM or KMS there is **no way back**, except the recovery copy
  (key-sources.md §6).

## Tasks

- [ ] Helper contract and the source in the daemon, tested with a fake helper.
- [ ] Format of the wrapped key file.
- [ ] PKCS#11 helper, tested in CI against a software token.
- [ ] KMS helper for one provider, tested against a stub; a manual test against the real
  service before each release.
- [ ] `plungctl key wrap` and `plungctl key unwrap`.
- [ ] Container image variant that includes a helper.
- [ ] Guides: setup, recovery copy, what to do when the HSM or KMS is unavailable.

## Release gates

All six gates of [release-clearance.md](../v1/release-clearance.md) again, plus:

1. **Fail closed.** The daemon refuses to start if the helper is missing, writable by
   others, too slow, killed, returns too little or too much, or exits with an error.
2. **No leaks.** The master key and the PIN appear in no log, command line, environment or
   file, checked by a test that searches for known values.
3. **No descriptors or handles inherited** by the helper other than its own pipes.
4. **Round trip.** File to wrapped and back gives the same key, and a database written
   before is readable after each step.
5. **Wrong key.** A wrapped key of another installation is refused with a clear message.
6. **Outage.** With the HSM or KMS unreachable, a running daemon continues and a new start
   fails within the time limit.

## Open questions

1. **Should the master key be able to stay inside the HSM?** The HSM would then wrap and
   unwrap each DEK and sign the policy. This needs a different interface, because today's
   returns 32 bytes. It is stronger only against someone who can read the memory of the
   running daemon, and that person can read the DEKs anyway.
2. **Which KMS comes first?** The user base decides. HashiCorp Vault Transit is a
   candidate as well, because it needs no cloud.
3. **Rotating the master key** matters more here: a key that once lay in a file may exist
   in old backups. Wrapping it does not change that. It is open question 1 of
   [v1.1.0](../v1.1.0/README.md#open-questions) and should be settled before this release.
