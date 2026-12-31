# Phase 2 — Crypto & Keys

## Objective

Deliver the crypto facade and the three AEAD paths (AES-256-GCM default,
ChaCha20-Poly1305, experimental DET-GCM-256), the self-describing ciphertext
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

- [ ] `plung_crypto.h`: backend vtable (init context, seal/open with algo
  id, key handle, AAD in/out, constant-time tag compare) so backends are
  swappable without touching callers; registration function for backends.
- [ ] `plung_serialize.h`: canonical type serialization with a type byte:
  `datetime = int64 µs UTC`, `decimal = int64 unscaled + uint8 scale
  0–18`, `float = IEEE-754 bits`, plus int64/text/blob/bool/null and the
  remaining tag of the 9-tag set as locked in `docs/v1/wire-spec.md`;
  fixed endianness, no padding, golden vectors.
- [ ] Ciphertext header struct: `magic | version | key_id | algo | nonce |
  ct | tag`, self-describing so key rotation is schema-free; AAD =
  `table.column` (two fields, canonical join as specified in the wire spec).

### `src/crypto/backends/` — implementations

- [ ] `openssl_backend`: **OpenSSL EVP only**, with AES-256-GCM (default) and
  ChaCha20-Poly1305; unique random 96-bit nonce per seal from the CSPRNG,
  stored in the header; 128-bit tag; zero-copy where safe.
- [ ] `det_gcm_backend`: DET-GCM-256 (experimental).
  `N = HMAC-SHA256(k_mac, plaintext)[:12]`, then AES-GCM under `k_enc` using
  that deterministic nonce; two subkeys derived per DEK; explicit doc banner
  that this is **NOT RFC 5297 (SIV)**; gated behind an experimental flag that
  is **off by default**. Enabling it requires explicit config and logs a
  warning at startup.
- [ ] CI grep check: no `#include <openssl/...>` outside `src/crypto/backends/`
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
- [ ] Keyring: HKDF with label `"plung.kek"` wraps per-purpose DEKs
  (envelope encryption, so plaintext never touches the master key); **≥8 active
  DEKs** supported; each DEK carries `key_id` + `version`; new writes use the
  primary DEK, reads resolve any `key_id` from the header (schema-free
  rotation: decrypt-old/add-new only in v1).
- [ ] DEK material generated via CSPRNG; keyring state serializable for Phase 3
  `plung_keyring` meta-table persistence.

### `tests/` — known-answer & negative tests

- [ ] Known-answer vectors (KAT): AES-256-GCM, ChaCha20-Poly1305,
  HKDF-SHA256, HMAC-SHA256 from public test vectors; wire them as golden
  vectors executable on both OSes.
- [ ] DET vectors: same plaintext + same key gives identical ciphertext (across
  process runs); different plaintext gives different ciphertext; open fails on
  AAD mismatch; NULL plaintext is not encrypted (no header emitted).
- [ ] Header round-trip: seal, parse header, open; tampered `key_id`,
  `algo`, `nonce`, `tag` each fail with authentication error; AAD (`table.
  column`) mismatch fails.
- [ ] Serialization golden vectors for all 9 type tags (edge values: datetime
  min/max µs, decimal scale 0 and 18, float ±0/Inf/NaN bit patterns, empty
  blob, NULL).
- [ ] Master-key file negatives: bad base64, 31/33 bytes, symlinked file,
  world-readable perms (POSIX), and a test asserting the buffer is zeroed
  after `zero()` (scan for key bytes).

## Deliverables / artifacts

- `include/plung/plung_crypto.h`, `plung_serialize.h` (facade vtable +
  canonical serialization + ciphertext header).
- `src/crypto/backends/openssl_backend` (AES-256-GCM, ChaCha20-Poly1305) and
  `det_gcm_backend` (experimental, flagged).
- `src/keyring/` master-key source interface + hardened file implementation +
  HKDF keyring (≥8 active DEKs, `key_id`+`version`).
- KAT suite and negative tests under `tests/unit/crypto/`,
  `tests/unit/keyring/`.

## Exit criteria / acceptance tests

1. All KATs (AES-GCM, ChaCha20-Poly1305, HKDF, HMAC) pass byte-exact on Windows
   and Linux CI.
2. Seal/open round-trip succeeds; any single-bit tamper of header or tag
   fails; AAD mismatch (`wrong_table.column`) fails. Asserted per field.
3. DET-GCM-256: determinism vector passes; distinct-plaintext-differs vector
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
| DET mode leaks equality (semantic-security caveat) and users may misuse it | Experimental flag off by default, startup warning, explicit "NOT RFC 5297" doc banner, gate 3 in clearance covers the vectors |
| GCM nonce reuse (catastrophic) | Unique CSPRNG 96-bit nonce per seal, stored in header; unit test seals 10k records asserting nonce uniqueness |
| `mlock` limits / pagefile exposure on Windows (`VirtualLock`) | Best-effort with logged fallback; rely on DACL + process hygiene; document residual risk in `docs/v1/security.md` review |
| Key material left in memory / optimizer removes `memset` | `OPENSSL_cleanse`/volatile wipes; post-`zero()` scan test |
| Timing leakage in tag compare or base64 parse | Use EVP constant-time tag compare; parser is not secret-dependent on success path (input is a file, but keep early-out out of auth paths) |
| Facade abstraction leaks OpenSSL types into callers | Opaque handles in `plung_crypto.h`; CI grep boundary check |

## Estimated relative effort

**L**: 3–4 weeks for three backends, a hardened key-file loader on two OSes,
keyring envelope logic, and a full KAT corpus. The DET construction and the
negative-test matrix will take most of the review time.
