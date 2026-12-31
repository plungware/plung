# Phase 7 — Release

## Objective

Complete and cross-link `docs/v1`, sign off the six-gate release-clearance
checklist, and tag **v1.0.0**. Produce packaging (single static binary, token/key
setup docs, systemd unit + Windows service notes, container example with
secret-file mounts), finalize NOTICE, prepare the announcement, and seed the
v1.1 backlog.

## Entry criteria

- **Phase 6 exit green**: all six clearance gates pass in CI on Windows and
  Linux; security review has zero open critical/high findings.
- All implementation phases (0–5) done; no open release-blocking issues.

## Delivered early

Parts of this phase already exist. They do not complete any task below, so the
boxes stay open:

- A documentation site with a link checker, and a container image with a smoke
  test, are built for every push and pull request
  ([pipeline.yml](../../../.github/workflows/pipeline.yml)).
- The same pipeline publishes both, for stable release tags only
  ([container.md](../../container.md)). Still missing: the check for a signed
  clearance file, the Windows and Linux binaries, and the image test with
  mounted secrets and a working daemon.

## Tasks by module

### `docs/` — complete and link the v1 doc set

- [ ] Verify `docs/v1/` is complete: `README.md`, `architecture.md`,
  `decisions.md`, `wire-spec.md`, `security.md`, `integration.md`,
  `release-clearance.md`, plus this roadmap. Every internal link resolves
  (link-checker job in CI).
- [ ] Docs match what ships: wire spec matches the golden-suite
  behavior, architecture matches the reactor/worker design, integration doc
  matches `sdk/python` as built.
- [ ] Update what the documentation says about the time before the release, in
  the same change that sets the version to `1.0.0`: the
  [installation guide](../../installation.md) (status, download of the
  binaries, example output, SDK), the start page of the documentation site
  (status, SDK section), the `README.md` (status, changelog, link to the site)
  and the status in the [development guide](../../development.md). The release
  gate refuses a stable tag while known sentences of this kind are left
  (`release-gate.sh check-docs`), and CI refuses the change of the version. Both
  only find the wording listed in the script, so read the pages as well.
- [ ] Quickstart in the top-level `README.md`: build, generate token + master
  key, run server, run the Python demo.

### Release clearance (the 6 gates)

- [ ] Run the full checklist in `docs/v1/release-clearance.md` against a clean
  `main` build and attach evidence (test run links/artifacts):
  1. `rotate --check` + stale-key test
  2. audit chain verify + ordering test
  3. DET policy flag + 4 vectors
  4. 10 codes + fuzz no-input-in-messages
  5. frame/chunk/stmt-cache/version/UTC-decimal conformance vs every shipped
     SDK (v1 ships **Python only**: one SDK, full suite)
  6. memory safety: ASan+UBSan clean on all tests, TSan clean on the
     concurrency suite, fuzz targets green (frame, SQL parser, policy loader)
     incl. the no-input-in-messages check, clang-tidy bugprone+cert clean,
     valgrind nightly clean
- [ ] Record sign-off (who/when/evidence) in `docs/v1/release-clearance.md`;
  checklist is merge-blocking, with no tag before all six are green.

### Packaging (static binary, services, container)

- [ ] Single static binary: Release build of the server (static OpenSSL
  3.x + embedded SQLite) plus `plungctl`; reproducible build notes; artifact
  uploaded by the tag pipeline for Windows and Linux.
- [ ] Token & key setup docs: generate 256-bit token file, generate the
  32-byte master key (base64), set `0600` / Windows DACL, location defaults,
  rotation pointer to `plungctl rotate`.
- [ ] systemd unit example (hardening directives: `NoNewPrivileges`,
  `ProtectSystem`, `ReadOnlyPaths` for token/key) + Windows service notes
  (service wrapper / `sc.exe` instructions, DACL on the secret files).
- [ ] Container example with secret-file mounts: token and master key
  mounted read-only as secrets (**never** baked into the image, **never** passed
  as env vars); loopback-only port exposure documented; compose/k8s snippet.

### Release rollback (`.github/workflows/`)

- [ ] Manual rollback workflow: moves `latest`, the shared version tags and the
  documentation site back to an earlier stable release. It can only choose a
  version that passed the release gate and whose image has a valid provenance
  attestation; it re-tags that image and never builds or publishes a new one.
- [ ] Runs from `main` only, asks for confirmation through a protected
  environment, and shares the concurrency groups of the publishing jobs.
- [ ] A re-run of the withdrawn release must not move the tags or the site
  forward again; the next higher stable release does.
- [ ] The decision logic is a tested script, like the release gate. Dry run
  before `v1.0.0`.
- [ ] Rollback guide: pinning a version, withdrawing a release, and restoring a
  database backup when the bad release had upgraded the schema (Phase 3).

### `NOTICE` and licensing

- [ ] Finalize NOTICE contents: Apache-2.0 core attribution, OpenSSL
  (license notice for static linking), SQLite (public domain), any vendored
  test-harness third-party code, and the MIT notice for `sdk/`.
- [ ] Verify LICENSE/NOTICE placement in the release tarball/artifacts.

### Announcement readiness

- [ ] Release notes for v1.0.0 (features, limits, experimental DET caveat,
  security contact).
- [ ] `SECURITY.md` disclosure policy live; versioning policy stated
  (semver from v1.0.0).
- [ ] Demo + quickstart verified from a clean machine following only the docs
  (dry run on both OSes).

### v1.1 backlog seeding

- [ ] Seed the v1.1 backlog (issue tracker + `docs/` backlog note):
  - rotation re-encrypt tool (beyond decrypt-old/add-new + `--check/--retire`)
  - TLS transport (beyond loopback + token file)
  - DET promotion from experimental to supported (or documented sunset)
  - other SDKs in build order: Go → Node → Dart → PHP
  - pluggable master-key sources: pkcs11/KMS implementations of the
    Phase 2 interface
  - MySQL/Postgres adapters, API-layer seal/open, FIPS-validated crypto path
  - proposals for all of these are in `docs/v1.1.0` to `docs/v1.8.0`

## Deliverables / artifacts

- Complete, link-checked `docs/v1/` set integrated with this roadmap.
- Signed 6-gate clearance record in `docs/v1/release-clearance.md`.
- Tagged **`v1.0.0`** (signed) with CI-built static artifacts for Windows +
  Linux.
- Packaging: token/key setup docs, systemd unit example, Windows service
  notes, container example with read-only secret-file mounts.
- Final `NOTICE` (Apache-2.0 core, OpenSSL/SQLite credits, MIT SDK notice).
- Release notes, `SECURITY.md`, v1.1 backlog.

## Exit criteria / acceptance tests

1. **All 6 clearance gates signed off** with linked evidence; re-running the
   suite on the tagged commit is green on Windows and Linux.
2. `docs/v1/` link-checker passes; every roadmap phase file links back to its
   siblings; no broken relative links.
3. Tag **`v1.0.0`** exists (signed) and the tag pipeline produces the static
   server binary + `plungctl` for both OSes; `ldd`/`dumpbin` confirm static
   OpenSSL.
4. Packaging smoke test: container example boots with mounted secrets, the
   Python demo (Phase 4) passes against it end-to-end; systemd unit and
   Windows service instructions executed successfully on a clean host.
5. `NOTICE` reviewed against actual third-party components in the artifact
   (OpenSSL, SQLite, vendored harness), with zero missing attributions.
6. Announcement dry run: quickstart followed verbatim from a clean clone
   succeeds on both OSes.
7. v1.1 backlog exists with at least the five items listed above, each with a
   one-line scope note.
8. Rollback: the script tests pass, a dry run selects the right image and
   documentation, and an unknown, pre-release or unattested version is refused.

## Risks & mitigations

| Risk | Mitigation |
|------|------------|
| Static-link licensing obligations missed (OpenSSL/SQLite credits) | NOTICE checklist tied to the actual link map; legal review of NOTICE before tag |
| Container secret leakage (env vars, image layers) | Only read-only secret-file mounts in the example; CI grep asserts no secret material in image/context |
| Docs drift from shipped behavior at the last minute | Link-checker + doc-vs-golden-suite spot check in Phase 6; docs changes ride the same PR as code |
| Tagging before clearance (process slip) | Checklist is merge-blocking; tag job requires the signed clearance file on the tagged commit |
| Announcement with known limitations hidden (DET experimental, loopback-only) | Release notes must restate DET experimental status and loopback+token transport scope explicitly |

## Estimated relative effort

**M**: 1–2 weeks for packaging, docs finalization, and the sign-off dry runs.
Buffer a few days for fixes surfaced by the clean-machine announcement test.
