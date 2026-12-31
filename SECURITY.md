# Security Policy

## Reporting a vulnerability

**Do not open a public issue for security vulnerabilities.**

Report them privately through GitHub's **Security Advisories** for this
repository (*Security* → *Report a vulnerability*), which opens a private
channel with the maintainers. If that is unavailable, contact the
maintainers directly by email (listed in the repository's GitHub profile)
with the subject line `[SECURITY]`.

Please include:

- the affected component and version/commit,
- a description of the issue and its impact,
- steps to reproduce or a proof of concept,
- any suggested fix, if you have one.

We will acknowledge receipt within a few working days, keep the report
confidential until a fix is available or coordinated disclosure is agreed,
and credit reporters who wish to be credited.

## Scope

The threat model for the released product is defined in
[docs/v1/security.md](docs/v1/security.md): data-at-rest protection, the
fail-closed invariants (I1–I8), and the memory-safety controls (§8). Bugs
that violate an invariant, allow plaintext/ciphertext/key disclosure, bypass
policy, or break the audit chain are in scope.

## Supported versions

v1.x receives security fixes on `main` (see
[docs/v1/roadmap/README.md](docs/v1/roadmap/README.md) for release
sequencing).

## Full policy

A complete security policy with response targets and disclosure guidelines
ships with the v1.0 release in Phase 7 (see
[docs/v1/roadmap/phase-7-release.md](docs/v1/roadmap/phase-7-release.md)).
