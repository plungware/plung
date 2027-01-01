# Phase 4 — Python SDK E2E

## Objective

Ship `sdk/python` as a PEP 249 DB-API module (socket + framing only, **no
crypto**) with full type round-trip fidelity across all 9 canonical tags, and
prove it against SQLAlchemy/FastAPI/Django. Deliver the end-to-end demo
(encrypt, store, read, decrypt) with random-mode `email`, DET-mode `ssn` and a
plaintext column, plus the first conformance tests.

The [guide](../../python.md) shows how to use the result. What had to be settled
is under [Resolved ambiguities](#resolved-ambiguities), and the measured speed under
[Baseline](#baseline).

## Entry criteria

- **Phase 3 exit green** (transform engine, policy, streaming ROWS/DONE,
  error codes all working on CI).
- Wire spec (`docs/v1/wire-spec.md`) frozen for framing, HELLO, error frames,
  PARAM/ROWS/DONE. The SDK is written against the document, not against the
  server source.

## Tasks by module

### `sdk/python/` — PEP 249 module

- [x] DB-API 2.0 surface: `connect()` → `Connection` with `cursor()`;
  `Cursor.execute(sql, params, colmap=...)`, `executemany`, `fetchone`,
  `fetchmany`, `fetchall`; `commit`/`rollback`; module-level
  `paramstyle`, `apilevel`, `threadsafety`, and the PEP 249 exception
  hierarchy (`Error` → `InterfaceError`/`DatabaseError` → `DataError`,
  `OperationalError`, `IntegrityError`, `InternalError`, `ProgrammingError`,
  `NotSupportedError`).
- [x] `paramstyle`: support `qmark` and `named`; named parameters are
  rewritten to `qmark` positionally on the client (tokenizer that respects
  string literals and `??` escapes), so the wire always carries qmark.
- [x] `colmap` argument on `execute`: the SDK-declared **ordered** column map
  sent with the statement (INSERT = bound cols; UPDATE = SET cols then nulls
  for WHERE; SELECT = ordered result cols).
- [x] **No crypto in the SDK**: only socket connect + framing + HELLO/auth;
  assert with a test that the SDK imports no crypto library.
- [x] Map the 12 error codes + flags to PEP 249 exceptions: `RETRYABLE` codes
  get retryable `OperationalError` semantics, `FATAL_CONN` marks the connection
  closed, and `NOT_SEARCHABLE` becomes `ProgrammingError` (or as locked in the
  wire spec); operator-safe messages surface, never raw input.

### `sdk/python/` — type layer

- [x] Round-trip fidelity for **all 9 canonical type tags** (per
  `docs/v1/wire-spec.md`): encode params to canonical bytes and decode result
  rows back. The tags are INT64, FLOAT (IEEE-754 bits), TEXT, BLOB, BOOLEAN,
  DATETIME as timezone-aware UTC µs, DECIMAL as unscaled int + scale
  0–18 (exact, no float), NULL, plus the ninth tag as specified.
- [x] NULL round-trip: NULL in, NULL out, **never encrypted**, never
  confused with empty string/zero.

### `sdk/python/` — framework proofs

- [x] SQLAlchemy dialect (`plung://`-style URL or explicit connect args)
  registered under `sqlalchemy.dialects`; `has_table`/introspection stubs
  return fail-closed answers (no silent pass-through of unmapped DDL).
- [x] FastAPI demo app using the dialect (CRUD endpoints over a model with
  `email`/`ssn` columns), runnable as an example under `sdk/python/examples/`.
- [x] Django `DatabaseWrapper` subclass registering the `plung` backend,
  with a minimal model + migration-free demo (or documented constraints).

### `tests/` — first conformance + e2e

- [x] First conformance slice (`tests/conformance/`): frame cap enforcement,
  HELLO version negotiation success/mismatch, error-code-to-exception mapping,
  chunked fetch across multiple ROWS frames.
- [x] End-to-end demo test: with policy `email` **random**, `ssn` **DET**, and
  one plaintext column, encrypt, store, read, and decrypt; assert ciphertext
  is non-identical for two `email` values, identical for two equal `ssn`
  values, and plaintext column untouched.
- [x] `NOT_SEARCHABLE` on random-mode WHERE: `WHERE email = ?` against a
  random-mode column raises the mapped exception (no silent scan).
- [x] NULL round-trip assertion inside the demo (NULL ssn stays NULL and
  is not encrypted).

### `docs/` — SDK documentation

- [x] Python SDK quickstart: install, token/master-key setup, `connect()`,
  colmap examples, exception handling ([python.md](../../python.md)).
- [x] Link it from `docs/v1/integration.md`.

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

## Resolved ambiguities

Where this file and the locked documents differ or leave room, Phase 4 was built
as follows. Items marked **residual risk** are for the Phase 6 security review.

### Protocol

- **Changes of the specification.** Work on the SDK showed four gaps, which were
  closed in version 1 before anything was released: `PREPARED` names the result
  columns, one row may have up to 1 MiB, and there are the codes
  `CONSTRAINT_FAILED` and `TXN_ROLLED_BACK`. So there are 12 codes, not 10.
- **Limits of an answer.** The SDK reads the length of a frame first and gives up at
  once if it is impossible. Every wait has a time limit. A frame that is
  malformed or out of order closes the connection.
- **Statement handles.** The daemon forgets a handle when it has 256 newer ones.
  The SDK keeps at most 128 and closes the others, so that never happens to it.
- **Changed schema.** `EXEC` is refused before it runs. The SDK prepares the
  statement again the next time it is used, but does not repeat it on its own.
- **Identity of the daemon.** The token shows who the client is, and nothing shows
  the client who listens on the port. **Residual risk:** while the daemon is
  stopped, another local program can open its port and receive the token.

### Driver

- **Column maps are optional** for statements on one table, because the daemon reads
  those itself. Queries on several tables need one.
- **Map entries of a write** may be left out for parameters of `WHERE`, as Phase 3
  settled.
- **Transactions.** PEP 249 wants one to begin by itself. Here the first write begins
  it, and reading does not, because `BEGIN` takes the only writer of the daemon.
  `begin()` takes it on purpose, for reading before writing.
- **`??` is not an escape.** SQLite has no operator with `?`, so nothing needs one.
  Named parameters are rewritten outside of strings, quoted names and comments. A
  statement that the tokenizer cannot read for certain is refused.
- **Nothing is repeated automatically.** `RETRYABLE` becomes the attribute
  `retryable`. If the connection breaks before the answer to a commit, the
  exception is `OutcomeUnknownError`.
- **Classes of exceptions.** `NOT_SEARCHABLE` and `POLICY_MAP_UNAVAILABLE` are
  `ProgrammingError`, `CONSTRAINT_FAILED` is `IntegrityError`. A mistake in the SQL is
  `InternalError`, because the daemon answers it with `INTERNAL` like other
  failures.
- **Ninth type.** It is the date.
- **Results are complete in memory** when `execute()` returns. Otherwise a second
  cursor would have to wait for the first. **Residual risk:** a query without
  `LIMIT` can use much memory of the application.
- **Token file.** The SDK checks owner and permissions as the daemon does, on
  Windows through the system libraries.
- **Python versions.** 3.11 is the oldest: it is still maintained, and has what
  the SDK needs without additional packages.

### Frameworks

- **No stubs for introspection.** SQLAlchemy and Django look at the schema with the
  PRAGMAs and the queries that the daemon allows, and get true answers. What it
  refuses is an exception, never an empty answer.
- **Column maps of joins** are made from the query by the dialect and the backend.
- **Types.** Both know the type of a column and return it also if the column is not
  protected, where SQLite has fewer types.
- **Django** defines functions in Python for dates and regular expressions, which
  cannot exist in the daemon. The backend refuses them, and changes of a table
  that SQLite could only do by copying it.
- **Secrets in logs.** Neither of them logs parameters. The URL of SQLAlchemy names
  the token file, and one with a token is refused.

## Baseline

Rows of four columns (a number and three short strings), 20,000 of them, with
AES-256-GCM and AES-256-SIV from OpenSSL, Python 3.15 on Windows, on a laptop that
was not idle. The numbers show proportions, not what plung can reach.

| What | Nothing protected | Two columns protected |
| --- | --- | --- |
| reading all rows | 370,000 rows/s | 90,000 rows/s |
| writing with `executemany()` in one transaction | 6,000 rows/s | 5,300 rows/s |
| reading one row by its key | 180 µs | 250 µs |

Decoding alone reaches 550,000 rows/s (32 MB/s) and encoding 790,000. So pure
Python is fast enough for reading protected columns, where the daemon needs more
time than the SDK. Writing is slow for another reason: each row is one request with
one answer. Phase 6 should look at that first if the load test misses its
targets: the daemon leaves further requests in the socket until it has answered, so
an SDK could send several `EXEC` at once.
