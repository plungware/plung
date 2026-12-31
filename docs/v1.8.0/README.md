# plung v1.8.0 — FIPS-validated crypto path

> **Status: proposed.** Nothing described here is implemented. The v1.0
> documents in [docs/v1](../v1/README.md) stay in force until decision 23 below
> is accepted. **No released version of plung uses a FIPS-validated module.**

## Scope

| In v1.8.0 | Not in v1.8.0 |
| --- | --- |
| A separate build that uses a FIPS 140-3 validated OpenSSL module for all crypto | A FIPS validation of plung itself |
| A mode that refuses everything the module does not offer as approved | ChaCha20-Poly1305 and deterministic columns in that mode |
| A way to move existing databases into it | Legal or compliance advice |

The design is in [fips.md](fips.md).

## Decision 23 — A separate build, one algorithm, no fallback

Uses the place that [decisions.md §6](../v1/decisions.md#6-crypto-backend) kept free for a
FIPS module.

**Decision.**

1. A second build, `plung-fips`, loads the validated OpenSSL FIPS provider and does all
   crypto through it, including random numbers, key derivation and hashing.
2. In this build, AES-256-GCM is the only algorithm for values.
3. The daemon does not start if the module is missing, fails its self-test or is not the
   expected version. It never uses other crypto instead.
4. FIPS mode is a property of the build and is recorded in the database. There is no switch
   that turns it off in a running system.
5. The project says "uses a FIPS 140-3 validated module, certificate #…" and names the
   tested platforms. It never says that plung is validated, certified or compliant.
6. `plung-fips` is free and open source, under the same license as the core and in the same
   repository. There is no commercial edition.
7. Work starts only when a user with a concrete requirement helps to define it.

**Rationale.**

- A validation covers one exact module on listed platforms. It cannot be passed on to a
  program that uses the module.
- The module is a separate shared library with its own integrity check. It cannot be part
  of a static binary, so this has to be a separate build. The normal build keeps the
  properties of decision 6.
- The current module offers neither ChaCha20-Poly1305 nor AES-SIV (fips.md §2).
- The first principle is **OPEN SOURCE**: everything that protects the data can be read,
  audited and forked. A closed build for the users with the strictest rules would break it.
- This is the most expensive of the proposals to keep up: a second build, slower security
  updates and outside advice. Without a user who needs it, nobody could say whether it meets
  a real requirement.

**Changes to other decisions.**

- [§6](../v1/decisions.md#6-crypto-backend), static linking: does not hold for
  `plung-fips`. The version stays pinned.
- [§15](../v1/decisions.md#15-aes-256-siv-for-deterministic-encryption), deterministic
  mode: not available in `plung-fips`.

**Rejected alternatives.**

- *A commercial edition.* Earlier v1 documents mentioned one. Support or a share of the
  laboratory's cost can be paid for, but the code is the same for everyone.
- *One build with a switch.* The normal build would lose static linking, and a
  configuration mistake would turn FIPS mode off unnoticed.
- *Use the validated module only for AES.* Key derivation and random numbers matter just as
  much.
- *Bring back DET-GCM-256 for deterministic columns.* It passes a nonce computed outside the
  module, which the module does not approve for encryption either.
- *Validate plung as a module.* It costs a great deal of money and time, and would have to
  be repeated for changes.

## Compatibility

- **Normal build:** unchanged.
- **Wire protocol and SDKs:** unchanged. A FIPS deployment also needs TLS from
  [v1.2.0](../v1.2.0/README.md) to go through the module, or that transport is off.
- **Existing databases:** need the migration in fips.md §5. It depends on
  [v1.1.0](../v1.1.0/README.md).
- **Going back to the normal build:** possible. It can read AES-256-GCM values, and it must
  support the second key derivation (fips.md §3) from v1.8.0 on. An older version cannot
  open such a database.

## Tasks

- [ ] Find a user with a concrete requirement and write it down: rules, platforms,
  algorithms.
- [ ] Get an opinion from an accredited laboratory or a FIPS consultant on fips.md §3 and
  §4 **before** anything is built.
- [ ] Load the provider with a library context of its own; check the approval indicator of
  every operation.
- [ ] Second key derivation, recorded in the database.
- [ ] Migration command with a dry run.
- [ ] Count of encryptions per DEK, shared by all daemons on a database.
- [ ] Build, package and container image for `plung-fips` on tested platforms.
- [ ] Guide with exact wording, certificate, versions and platforms.
- [ ] A person who watches the status of the certificate and security fixes.

## Release gates

All six gates of [release-clearance.md](../v1/release-clearance.md) again, for the
algorithms this build has, plus:

1. **Everything through the module.** A test run records every crypto operation. Each comes
   from the FIPS provider and reports itself as approved.
2. **Fail closed.** A missing, changed or wrong module, or a missing module configuration,
   prevents the start.
3. **Refusal.** ChaCha20-Poly1305 and AES-SIV values, and policies that ask for them, give a
   clear error.
4. **Migration.** An interrupted migration can be continued. Afterwards the database holds
   no value, wrapped key or signature from the old derivation.
5. **Platform.** Release tests run on systems named in the module's security policy.
6. **Wording.** Release notes, image description and documents contain no claim that plung
   itself is validated.
7. The certificate is active on the day of the release.
8. **Counter.** Several daemons together never exceed the limit of one key, also after
   crashes.

## Open questions

1. **Equality search.** A separate column with HMAC-SHA-256 of the value would use only
   approved parts. [Decision 12](../v1/decisions.md#12-deterministic-encryption) rejected
   such an index because it must be kept in step with the value. FIPS users may see that
   differently.
