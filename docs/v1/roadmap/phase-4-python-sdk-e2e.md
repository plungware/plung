# Phase 4 — Python SDK E2E

## Objective

Ship `sdk/python` as a PEP 249 DB-API module (socket + framing only, **no
crypto**) with full type round-trip fidelity across all 9 canonical tags, and
prove it against SQLAlchemy/FastAPI/Django. Deliver the end-to-end demo
(encrypt, store, read, decrypt) with random-mode `email`, DET-mode `ssn` and a
plaintext column, plus the first conformance tests.

## Entry criteria

- **Phase 3 exit green** (transform engine, policy, streaming ROWS/DONE,
  error codes all working on CI).
- Wire spec (`docs/v1/wire-spec.md`) frozen for framing, HELLO, error frames,
  PARAM/ROWS/DONE. The SDK is written against the document, not against the
  server source.

## Tasks by module

### `sdk/python/` — PEP 249 module

- [ ] DB-API 2.0 surface: `connect()` → `Connection` with `cursor()`;
  `Cursor.execute(sql, params, colmap=...)`, `executemany`, `fetchone`,
  `fetchmany`, `fetchall`; `commit`/`rollback`; module-level
  `paramstyle`, `apilevel`, `threadsafety`, and the PEP 249 exception
  hierarchy (`Error` → `InterfaceError`/`DatabaseError` → `DataError`,
  `OperationalError`, `IntegrityError`, `InternalError`, `ProgrammingError`,
  `NotSupportedError`).
- [ ] `paramstyle`: support `qmark` and `named`; named parameters are
  rewritten to `qmark` positionally on the client (tokenizer that respects
  string literals and `??` escapes), so the wire always carries qmark.
- [ ] `colmap` argument on `execute`: the SDK-declared **ordered** column map
  sent with the statement (INSERT = bound cols; UPDATE = SET cols then nulls
  for WHERE; SELECT = ordered result cols).
- [ ] **No crypto in the SDK**: only socket connect + framing + HELLO/auth;
  assert with a test that the SDK imports no crypto library.
- [ ] Map the 10 error codes + flags to PEP 249 exceptions: `RETRYABLE` codes
  get retryable `OperationalError` semantics, `FATAL_CONN` marks the connection
  closed, and `NOT_SEARCHABLE` becomes `ProgrammingError` (or as locked in the
  wire spec); operator-safe messages surface, never raw input.

### `sdk/python/` — type layer

- [ ] Round-trip fidelity for **all 9 canonical type tags** (per
  `docs/v1/wire-spec.md`): encode params to canonical bytes and decode result
  rows back. The tags are INT64, FLOAT (IEEE-754 bits), TEXT, BLOB, BOOLEAN,
  DATETIME as timezone-aware UTC µs, DECIMAL as unscaled int + scale
  0–18 (exact, no float), NULL, plus the ninth tag as specified.
- [ ] NULL round-trip: NULL in, NULL out, **never encrypted**, never
  confused with empty string/zero.

### `sdk/python/` — framework proofs

- [ ] SQLAlchemy dialect (`plung://`-style URL or explicit connect args)
  registered under `sqlalchemy.dialects`; `has_table`/introspection stubs
  return fail-closed answers (no silent pass-through of unmapped DDL).
- [ ] FastAPI demo app using the dialect (CRUD endpoints over a model with
  `email`/`ssn` columns), runnable as an example under `sdk/python/examples/`.
- [ ] Django `DatabaseWrapper` subclass registering the `plung` backend,
  with a minimal model + migration-free demo (or documented constraints).

### `tests/` — first conformance + e2e

- [ ] First conformance slice (`tests/conformance/`): frame cap enforcement,
  HELLO version negotiation success/mismatch, error-code-to-exception mapping,
  chunked fetch across multiple ROWS frames.
- [ ] End-to-end demo test: with policy `email` **random**, `ssn` **DET**, and
  one plaintext column, encrypt, store, read, and decrypt; assert ciphertext
  is non-identical for two `email` values, identical for two equal `ssn`
  values, and plaintext column untouched.
- [ ] `NOT_SEARCHABLE` on random-mode WHERE: `WHERE email = ?` against a
  random-mode column raises the mapped exception (no silent scan).
- [ ] NULL round-trip assertion inside the demo (NULL ssn stays NULL and
  is not encrypted).

### `docs/` — SDK documentation

- [ ] Python SDK quickstart: install, token/master-key setup, `connect()`,
  colmap examples, exception handling; linked from `docs/v1/integration.md`.

## Deliverables / artifacts

- `sdk/python/` PEP 249 package (qmark, named rewritten to qmark, `colmap`
  argument, exception mapping, no-crypto guarantee).
- Type round-trip layer covering all 9 tags + NULL.
- SQLAlchemy dialect, FastAPI demo, Django DatabaseWrapper.
- First conformance tests + e2e demo test under `tests/conformance/`.
- SDK quickstart doc.

## Exit criteria / acceptance tests

1. `pytest` suite green on Windows + Linux CI for `sdk/python` (demo test
   included, run against a real server instance over loopback TCP).
2. All 9 type tags round-trip bit-exactly in an automated matrix test;
   datetime asserts UTC-aware equality at µs precision; decimal asserts exact
   unscaled+scale (e.g. `10.50` does not become `10.5` semantically
   different scale).
3. E2e demo passes deterministically: random-mode `email` gives two different
   ciphertexts; DET `ssn` gives identical ciphertext for equal input; plaintext
   column stored as-is; read-back values equal original values.
4. `WHERE email = ?` (random mode) raises `NOT_SEARCHABLE` as the mapped
   PEP 249 exception; connection remains usable for non-search queries.
5. NULL round-trip: NULL in, NULL out, no ciphertext header emitted for it.
6. Framework proofs run in CI: SQLAlchemy dialect executes CRUD; FastAPI demo
   test passes; Django wrapper executes a query (marked per-OS if needed).
7. Conformance slice (frame cap, negotiation, error mapping, chunked fetch)
   green on both OSes.
8. Static check: `sdk/python` imports no `cryptography`/`hashlib`-based
   encryption module (socket + framing only).

## Risks & mitigations

| Risk | Mitigation |
|------|------------|
| Frameworks issue introspection SQL (`has_table`, Django checks, transaction control) that the parser rejects | Dialect-level stubs returning safe/empty results; explicit fail-closed list of supported introspection calls; documented limitations in `docs/v1/integration.md` |
| Named-to-qmark tokenizer mishandles literals/quotes/`?` in strings | Dedicated tokenizer tests incl. adversarial SQL strings |
| Pure-Python framing too slow for large results | Measure baseline in this phase; chunk size (64 rows / 64 KiB) already bounds latency; optimize only if Phase 6 load test fails targets |
| PEP 249 conformance gaps (`threadsafety`, optional attrs) | Checklist against the PEP text; documented `threadsafety = 1` |
| Demo masks a bug (test only proves happy path) | Add negative paths: `NOT_SEARCHABLE`, NULL, tampered ciphertext (server-side reject) into the same suite |

## Estimated relative effort

**L**: 3–5 weeks. The DB-API surface is quick. The time goes into the type
matrix, the named-param tokenizer, three framework proofs, and the
deterministic e2e demo.
