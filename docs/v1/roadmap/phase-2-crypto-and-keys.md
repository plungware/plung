# Phase 2 — Crypto & Keys

## Objective

Deliver the crypto facade and the three AEAD paths (AES-256-GCM default,
ChaCha20-Poly1305, experimental AES-256-SIV), the self-describing ciphertext
header with `table.column` AAD, canonical type serialization, the pluggable
master-key source (file implementation hardened), and the HKDF envelope
keyring with ≥8 active DEKs. Known-answer vectors cover all of it.

## Entry criteria

- Phase 0 exit criteria green (build, harness, static OpenSSL 3.x available
  via `include/plung/` + `src/crypto/backends/` stubs).
- Phase 1 is running in parallel but **not required**. Crypto depends only on
  headers and the test harness, not on the wire layer. (See the parallelization
  notes in [README.md](README.md).)

## Tasks by module

### `include/plung/` — crypto facade & serialization

- [x] `plung_crypto.h`: backend vtable (init context, seal/open with algo
  id, key handle, AAD in/out, constant-time tag compare) so backends are
  swappable without touching callers; registration function for backends.
- [x] `plung_serialize.h`: canonical type serialization with a type byte:
  `datetime = int64 µs UTC`, `decimal = int64 unscaled + uint8 scale
  0–18`, `float = IEEE-754 bits`, plus int64/text/blob/bool/null and the
  remaining tag of the 9-tag set as locked in `docs/v1/wire-spec.md`;
  fixed endianness, no padding, golden vectors.
- [x] Ciphertext header struct: `magic | version | key_id | algo | nonce |
  ct | tag`, self-describing so key rotation is schema-free; AAD =
  `table.column` (two fields, canonical join as specified in the wire spec).

### `src/crypto/backends/` — implementations

- [x] `openssl_backend`: **OpenSSL EVP only**, with AES-256-GCM (default) and
  ChaCha20-Poly1305; unique random 96-bit nonce per seal from the CSPRNG,
  stored in the header; 128-bit tag; zero-copy where safe.
- [ ] `det_siv_backend`: deterministic mode, AES-256-SIV per RFC 5297
  (experimental, [decision 15](../decisions.md)). 64-byte key derived from the
  DEK with HKDF-SHA256 (info `plung.det.siv`); `table.column` is the only
  associated-data component; the synthetic IV goes into the tag field and the
  nonce field is zero, which opening checks. Gated behind an experimental flag
  that is **off by default**. Enabling it requires explicit config and logs a
  warning at startup.
- [x] CI grep check: no `#include <openssl/...>` outside `src/crypto/backends/`
  (enforces the facade boundary).

### `src/keyring/` — master key & keyring

- [ ] Master key source interface (pluggable struct: `load`, `zero`,
  capability flags) with the file implementation for v1 (pkcs11/kms later):
  strict base64 decode of **exactly 32 bytes** (reject whitespace, wrong
  length, non-canonical padding), file perms `0600` on POSIX / tight DACL
  on Windows, open with `O_NOFOLLOW` (symlink refusal), `mlock`
  (best-effort with logged fallback on platforms that refuse), explicit
  zero of key material on teardown (volatile/`OPENSSL_cleanse`, not
  optimizer-removable).
- [x] Keyring: HKDF with label `"plung.kek"` wraps per-purpose DEKs
  (envelope encryption, so plaintext never touches the master key); **≥8 active
  DEKs** supported; each DEK carries `key_id` + `version`; new writes use the
  primary DEK, reads resolve any `key_id` from the header (schema-free
  rotation: decrypt-old/add-new only in v1).
- [x] DEK material generated via CSPRNG; keyring state serializable for Phase 3
  `plung_keyring` meta-table persistence.

### `tests/` — known-answer & negative tests

- [x] Known-answer vectors (KAT): AES-256-GCM, ChaCha20-Poly1305, AES-256-SIV,
  HKDF-SHA256, HMAC-SHA256 from public test vectors; wire them as golden
  vectors executable on both OSes.
- [x] DET vectors: same plaintext + same key gives identical ciphertext (across
  process runs); different plaintext gives different ciphertext; the same
  plaintext in two columns gives unrelated ciphertexts under one key; open
  fails on AAD mismatch; NULL plaintext is not encrypted (no header emitted).
- [x] Header round-trip: seal, parse header, open; tampered `key_id`,
  `algo`, `nonce`, `tag` each fail with authentication error; AAD (`table.
  column`) mismatch fails.
- [x] Serialization golden vectors for all 9 type tags (edge values: datetime
  min/max µs, decimal scale 0 and 18, float ±0/Inf/NaN bit patterns, empty
  blob, NULL).
- [x] Master-key file negatives: bad base64, 31/33 bytes, symlinked file,
  world-readable perms (POSIX), and a test asserting the buffer is zeroed
  after `zero()` (scan for key bytes).

## Deliverables / artifacts

- `include/plung/plung_crypto.h`, `plung_serialize.h` (facade vtable +
  canonical serialization + ciphertext header).
- `src/crypto/backends/openssl_backend` (AES-256-GCM, ChaCha20-Poly1305) and
  `det_siv_backend` (experimental, flagged).
- `src/keyring/` master-key source interface + hardened file implementation +
  HKDF keyring (≥8 active DEKs, `key_id`+`version`).
- KAT suite and negative tests under `tests/unit/crypto/`,
  `tests/unit/keyring/`.

## Exit criteria / acceptance tests

1. All KATs (AES-GCM, ChaCha20-Poly1305, AES-SIV, HKDF, HMAC) pass byte-exact on Windows
   and Linux CI.
2. Seal/open round-trip succeeds; any single-bit tamper of header or tag
   fails; AAD mismatch (`wrong_table.column`) fails. Asserted per field.
3. AES-256-SIV: determinism vector passes; distinct-plaintext-differs vector
   passes; NULL-not-encrypted vector passes; with the experimental flag **off**
   any attempt to use DET policy is rejected with a clear error.
4. Canonical serialization: all 9 type tags round-trip bit-exactly through
   golden vectors (datetime stays int64 µs UTC, decimal keeps unscaled+scale,
   float preserves IEEE-754 bits).
5. Master key file: strict 32-byte base64 enforced (negatives all rejected),
   symlink refused (`O_NOFOLLOW`), POSIX mode `0600` / Windows DACL verified,
   `mlock` attempted (result logged), explicit zero verified by memory scan.
6. Keyring: ≥8 active DEKs load simultaneously; writes target primary DEK;
   a record sealed under an older `key_id` still opens after adding new DEKs
   (rotation-by-header test).
7. CI boundary check passes: OpenSSL headers referenced only under
   `src/crypto/backends/`.

## Risks & mitigations

| Risk | Mitigation |
|------|------------|
| DET mode leaks equality (semantic-security caveat) and users may misuse it | Experimental flag off by default, startup warning, what it leaks is stated in [security §4.3](../security.md), gate 3 in clearance covers the vectors |
| GCM nonce reuse (catastrophic) | Unique CSPRNG 96-bit nonce per seal, stored in header; unit test seals 10k records asserting nonce uniqueness |
| `mlock` limits / pagefile exposure on Windows (`VirtualLock`) | Best-effort with logged fallback; rely on DACL + process hygiene; document residual risk in `docs/v1/security.md` review |
| Key material left in memory / optimizer removes `memset` | `OPENSSL_cleanse`/volatile wipes; post-`zero()` scan test |
| Timing leakage in tag compare or base64 parse | Use EVP constant-time tag compare; parser is not secret-dependent on success path (input is a file, but keep early-out out of auth paths) |
| Facade abstraction leaks OpenSSL types into callers | Opaque handles in `plung_crypto.h`; CI grep boundary check |

## Estimated relative effort

**L**: 3–4 weeks for three backends, a hardened key-file loader on two OSes,
keyring envelope logic, and a full KAT corpus. The deterministic mode and the
negative-test matrix will take most of the review time.

## Resolved ambiguities

Where this file and the locked documents differ or leave room, Phase 2 was
built as follows. Items marked **residual risk** are for the Phase 6 security
review.

- **Two tasks stay open for their logging.** The library reports whether the key
  could be locked in memory and whether deterministic mode is on, but nothing
  logs it yet. The daemon has to do that when it starts using the master key in
  Phase 3.
- **DET flag off refuses reading as well as writing.** Exit criterion 3 says "any
  attempt to use". Values sealed while the flag was on become readable again
  only when it is turned on.
- **Associated data is only `table.column`**
  ([security §3](../security.md)), so the tag does not cover the header. A
  changed nonce or algorithm still fails authentication; for AES-256-SIV, which
  does not use the nonce field, that is an explicit check for zero. A changed
  `key_id` is compared with the id of the key in use: the result is an
  authentication error, or "key not found" if the ring has no such key.
- **Names in the associated data.** Names that are not canonical
  ([wire-spec §7.1](../wire-spec.md)) are refused, not corrected: empty, more than
  255 bytes, not UTF-8, or containing a dot, quote, bracket, control character or
  ASCII capital.
- **Failed AES-256-SIV checks** cannot be told apart from a rare internal failure
  of OpenSSL, for example out of memory, because both make the same call fail.
  Both are reported as an authentication error.
- **NULL** is left alone by the keyring functions, which are the ones that take
  database values. The lower-level seal function takes bytes and cannot know.
- **Keyring export.** The format is versioned and an unknown version is refused.
  It is sealed as a whole with the KEK, because a wrapped DEK alone does not show
  which key is primary or retired, or whether one is missing. **Residual risk:**
  an older valid export is accepted, which restoring a backup relies on. Someone
  who can write to the database can use that to bring back a retired key.
- **Random nonces.** [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final)
  allows 2^32 seals with one key. **Residual risk:** plung does not count them, so
  the operator has to rotate in time.
- **Key file owner.** On POSIX the file must belong to the daemon's user or to
  root. On Windows it must belong to the daemon's account, SYSTEM or
  Administrators, and "service" in [decisions §10](../decisions.md) means the
  account the daemon runs as. The service therefore needs an account of its own.
- **Symlinked secrets.** A symlink is always refused, so secret mounts that use
  one, such as those of Kubernetes, need the real path or a copy.
- **Residual risk:** the directories that lead to the key file are not checked.
- **Meta-table name.** This file and Phase 3 write `plung_keyring`; the locked
  documents write `plunged_keyring`. The locked name applies.
