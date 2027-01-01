# Phase 1 — Wire & Skeleton

## Objective

Produce the normative wire spec and implement the transport skeleton: framing
layer, single-thread poll-based reactor with a `plung_io.h` platform shim,
constant-time token-file auth with rate limiting, HELLO version-range
negotiation, the 12-code error frame, and the connection accept loop. A dummy
echo server test over loopback TCP proves that the skeleton works.

## Entry criteria

- Phase 0 exit criteria green: repo builds and tests run on Windows + Linux
  CI, harness available, `src/core/` stub target exists.

## Tasks by module

### `docs/` — wire spec

- [x] Write `docs/v1/wire-spec.md` as the normative protocol document:
  framing layout (`length` prefix, version byte, type tags), HELLO
  negotiation, auth handshake, error frame, limits (max frame 1 MiB), and
  reserved frame types for Phase 3 (PARAM, ROWS, DONE, stmt management) so the
  SDK can be written against a frozen document.
- [x] Lock the 12 error codes and their default flag semantics; include at
  least `RATE_LIMITED`, `VERSION_MISMATCH`, `POLICY_MAP_UNAVAILABLE`,
  `NOT_SEARCHABLE`, `AUDIT_OVERFLOW`, `DB_ERROR` with the remaining ones
  defined in the same table.
- [x] Document error flags: bit0 `FATAL_CONN`, bit1 `RETRYABLE`, all
  other bits reserved-zero; state the "operator-safe message" rule (never
  input bytes, never end-user facing).

### `include/plung/` — shared headers

- [x] `plung_io.h`: platform shim declaring pollable-handle abstraction and
  `poll()` / `WSAPoll()` wrappers, socket read/write/close/error helpers
  (POSIX vs WinSock implementations isolated behind this header).
- [x] `plung_wire.h`: frame header struct, type-tag enum, version encoding
  (`uint16 = major << 8 | minor`), error-frame struct
  (`code | flags | msg_len | msg | stmt_id`), `PLUNG_MAX_FRAME = 1 MiB`.
- [x] `plung_err.h`: the 12 error codes as an enum + flags constants (single
  source of truth shared with `docs/v1/wire-spec.md`).

### `src/core/` — framing

- [x] Length-prefixed frame reader/writer: parse `len | version | type |
  payload` incrementally (partial reads, arbitrary TCP segmentation);
  enforce the 1 MiB cap **before** allocating payload memory.
- [x] Reject frames that exceed the cap, carry an unknown version byte, or
  arrive before HELLO with the designated error code (fatal per flags table).

### `src/core/` — reactor

- [x] Reactor thread: single thread driving accept / frames / policy /
  sockets via `poll()` (POSIX) and `WSAPoll()` (Windows) through the
  `plung_io.h` shim; level-driven read/write readiness with per-connection
  input buffer and output ring buffer (write backpressure: only flush when
  writable, never block the reactor).
- [x] Connection accept loop: bounded connection table, backlog, per-connection
  state machine (`WAIT_HELLO → WAIT_AUTH → READY → CLOSING`), idle timeout.
- [x] Ensure the reactor performs no CPU-bound work (worker pool dispatch comes
  in Phase 3; for now frames are answered inline).

### `src/core/` — auth

- [x] Token-file handshake: server holds a 256-bit token loaded from file;
  client presents token; comparison via constant-time compare
  (`CRYPTO_memcmp`-style, no early-out).
- [x] Rate limit: per-IP/per-connection failed-attempt counter with backoff that
  sends a `RATE_LIMITED` error frame; successful auth resets counter.
- [x] Refuse to start with a missing/short/oversized token file (fail-closed).

### `src/core/` — version negotiation

- [x] HELLO frame carries min–max version range as two `uint16`
  (`major<<8|minor`); server selects the highest mutually supported version. If
  there is no overlap, it sends `VERSION_MISMATCH` + `FATAL_CONN`, then closes.
- [x] Negotiated version recorded on the connection and echoed in OK frame.

### `src/core/` — error frames

- [x] Error frame encoder exactly per spec: `code | flags | msg_len | msg |
  stmt_id` (with `stmt_id = 0xFFFFFFFF` when not statement-scoped).
- [x] Central `plung_error_send(conn, code, stmt_id, msg_fmt, ...)` helper that
  sanitizes messages (never formats input bytes into `msg`).

### `tests/` — loopback & unit tests

- [x] Echo server integration test: spawn server on loopback TCP with a
  temp token file, connect, HELLO, auth, send N frames, receive identical
  payload back, close cleanly. Runs on Windows and Linux.
- [x] Framing unit tests: partial-read reassembly, exact-1 MiB accepted,
  1 MiB + 1 rejected, unknown type tag rejected, pre-HELLO frame rejected.
- [x] Auth tests: correct token accepted, single-bit-diff token rejected,
  `RATE_LIMITED` after N failures and recovery after backoff.
- [x] Version negotiation matrix: overlap succeeds (highest common); no
  overlap yields `VERSION_MISMATCH` with `FATAL_CONN`.
- [x] Error frame golden-byte test: serialize each of the 12 codes and assert
  exact wire bytes; flags bit0/bit1 asserted.
- [x] libFuzzer harness for the frame parser, written in this phase and not
  deferred to Phase 6: `tests/fuzz/fuzz_frame_parser` linked against `src/core`
  framing, dictionary seeded from the wire spec, corpus committed.
- [x] Fuzz CI job: a short libFuzzer run per commit (Linux, ASan+UBSan) so
  the harness gates every PR; long runs and the other two targets come in
  Phase 6.

## Deliverables / artifacts

- `docs/v1/wire-spec.md` (normative, versioned).
- `include/plung/plung_io.h`, `plung_wire.h`, `plung_err.h`.
- `src/core/` framing, reactor (+ accept loop), auth, HELLO negotiation,
  error-frame modules.
- `tests/integration/echo_server` loopback test + `tests/unit/` framing, auth,
  negotiation, error-frame tests, all green on Windows + Linux.
- `tests/fuzz/fuzz_frame_parser` libFuzzer harness with committed corpus and
  a per-commit short-run fuzz CI job (memory-safety, Phase 0 baseline).

## Exit criteria / acceptance tests

1. Echo test (connect, HELLO, auth, echo, close) passes on both OS CI jobs,
   including a 1 MiB payload.
2. Oversize frame (1 MiB + 1) is rejected with the designated error and the
   connection is terminated per flags, asserted by byte-level test.
3. Wrong token (any single-bit mutation) never authenticates. After the rate
   limit threshold the client receives `RATE_LIMITED` and further attempts are
   delayed, asserted with a counter-based test (no timing-sensitive asserts).
4. Version matrix test: `[1.0–1.2]` vs `[1.0–1.5]` negotiates `1.2`;
   `[2.0–2.1]` vs `[1.0–1.5]` yields `VERSION_MISMATCH | FATAL_CONN`.
5. Golden error-frame bytes match the spec table for all 12 codes. A fuzz-lite
   random byte stream over the parser does not crash or allocate beyond the
   1 MiB cap, and the committed libFuzzer frame-parser harness runs its short
   CI budget clean (long-budget fuzzing and the remaining two targets in
   Phase 6).
6. Reactor under test answers two concurrent loopback clients on one thread
   (preliminary proof of the single-thread model).

## Risks & mitigations

| Risk | Mitigation |
|------|------------|
| `WSAPoll()` semantic gaps (failed-socket reporting, granularity, `WSAECONNRESET` vs EOF) differ from POSIX `poll()` | Isolate in `plung_io.h`; conformance test runs the same client script on both OSes; document known deltas in the wire spec appendix |
| Partial/segmented reads break naive parsers | State-machine parser with byte-level unit tests for every split position in a small frame |
| Slowloris / idle connections exhaust the reactor | Idle timeout + bounded connection table + accept-loop backoff, asserted by a test holding N idle connections |
| Timing side channel in auth | Constant-time compare only; rate-limit test asserts behavior, never wall-clock equality |
| Spec drift between `docs/v1/wire-spec.md` and code | Golden-byte tests generated from the spec table; wire spec changes require updating both in one PR |
| Reactor accidentally does heavy work (blocks all clients) | Code-review rule + Phase 3 adds worker dispatch; keep reactor handlers O(bytes copied) only |

## Estimated relative effort

**L**: 3–5 weeks. Most of the risk is in framing and reactor portability across
`poll()`/`WSAPoll()`, and in a byte-exact spec that must stay frozen for the
SDK.

## Resolved ambiguities

Where this file and the locked documents differ or leave room, Phase 1 was
built as follows.

- **1 MiB cap.** `frame_len` counts the version and type bytes
  ([wire-spec §2](../wire-spec.md)), so a frame at the cap carries
  1 MiB − 2 bytes of payload. Exit criterion 1 is tested with that largest
  payload and exit criterion 2 with `frame_len` = 1 MiB + 1.
- **Error codes.** The codes of [wire-spec §9.1](../wire-spec.md) are used: ten in this
  phase, and two that later phases added.
  `AUDIT_OVERFLOW`, named in the task above, is not among them: it is an event
  of the audit log ([security §7](../security.md)) and has no wire code.
- **Violations without a code of their own** (malformed length, unknown type or
  a repeated handshake after authentication) are answered with `INTERNAL` plus
  `FATAL_CONN`.
- **Token file.** It has the strict format of the master key file
  ([decisions §10](../decisions.md)): base64 of exactly 32 bytes and nothing
  else.
- **Rate limit.** There is one failure counter per listener, not per address or
  connection: a local client can use any address in 127.0.0.0/8 and any number
  of connections, so narrower counters would not limit it.
  **Residual risk, for the Phase 6 security review:** any local process can keep
  new clients from logging in by failing repeatedly, because the correct token is
  refused too while the block lasts. Connections that are already authenticated
  are not affected.
- **Location.** Framing, auth and the connection state machine are in
  `src/transport`; `src/core` holds the reactor and the daemon.
- **`poll()` / `WSAPoll()` differences** are documented in `plung_io.h`, because
  the wire spec is locked and does not depend on the platform.
