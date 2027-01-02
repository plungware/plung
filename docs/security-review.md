# Security review

This document verifies the guarantees of the [security model](v1/security.md) against the
code. For each guarantee it names the code that implements it and the test that fails
when it is violated. It also lists the threats against which plung does not protect.

The review was done by the project itself before v1.0.0, and extended for what
[v1.1.0](#what-v110-adds) and [v1.2.0](#what-v120-adds) add. It does not replace one by
somebody independent.

The document uses the following classifications:

- **Holds**: kept by the code and checked by the named test.
- **Argued**: follows from reading the code, but no test would notice if it changed.
  [One section](#argued-not-tested) collects these places.
- **Accepted**: a risk that stays, recorded in
  [decision 16](v1/decisions.md#16-accepted-risks-of-v1).
  [Risks examined](#risks-examined) says what protects today and what does not.

Tests are named as CTest knows them, then the function: `unit.test_header`:
`test_aad`. Tests of `sdk/python` are in `tests/python/sdk`.

## Result of the review

The invariants I1 to I8 hold in the code. No open defect is known that breaks one of
them. The review found these defects, which are fixed:

| Found | Effect | Now |
| --- | --- | --- |
| Large sorts used memory without a limit | one client could use up the memory of the machine | SQLite has 1 GiB for the whole process |
| Only the master key was locked in memory | the keys derived from it and the token could reach the swap file or a core dump | three keys in locked pages of their own, no core dumps |
| Requests and answers stayed in the buffers of an open connection | decrypted values were in memory longer than needed | buffers are wiped as soon as they are empty or sent |
| One connection could keep the event loop busy | other clients waited behind a large result | each connection gets a limited turn |
| The event loop read more input while whole requests were still waiting | a client that sent many requests without waiting for the answers could be disconnected | waiting requests come first (`slot_read` in `src/core/reactor.c`); tests `integration.test_reactor`: `test_pipelined_requests`, `test_pipelined_requests_slow_reader` |
| On Linux, ChaCha20-Poly1305 of OpenSSL left a copy of its key on the stack | the DEK of a column with that algorithm could be found in the memory of the daemon after an operation | the stack below is wiped after every call with a key (`plung_stack_wipe`); test `unit.test_stack_wipe` |
| OpenSSL read the `openssl.cnf` of the machine | whoever could write that file could load a library into the daemon | it is ignored; test `python.daemon`: `test_ignores_the_configuration_of_openssl` |

Accepted risks that an operator should know, the most important first:

1. Another program on the same machine can hinder logins ([1](#risk-1-logins-can-be-blocked))
   and, while the daemon is down, take its port and receive the token
   ([9](#risk-9-clients-cannot-verify-the-daemon)).
2. Whoever can write to the database file can put back an older state, move values
   between rows of one column and rewrite the audit log
   ([2](#risk-2-an-older-database-is-accepted), [11](#risk-11-the-audit-log-has-no-key),
   [13](#risk-13-values-can-be-moved-between-rows)).
3. Plaintext from before a column was protected remains in backups and snapshots
   ([6](#risk-6-old-plaintext-in-copies)).

## The invariants

### I1: every ciphertext is authenticated

**Holds.** `plung_crypto_seal` and `plung_crypto_open` (`src/crypto/facade.c`) are the
only way to the algorithms. `plung_crypto_open` decrypts into a buffer of its own,
releases the plaintext only after the tag was verified, and wipes the buffer. A
stored value that is no BLOB or has a damaged header is an error, not a plaintext
(`append_opened` and `refuse_stored` in `src/transform/values.c`).

Tests: `unit.test_seal_open`: `test_tampering`, `test_algorithms_do_not_mix`;
`unit.test_kat` against published vectors; `unit.test_statement`: `test_damaged`;
`python.sdk_daemon`: `test_every_flipped_bit_is_noticed`, which changes each bit of a
stored value; `python.golden`.

### I2: a ciphertext belongs to its column

**Holds.** `plung_crypto_aad` (`src/crypto/facade.c`) binds `table.column`. Names
with a dot or a capital letter are refused there, so two columns cannot have the same
text.
Tests: `unit.test_header`: `test_aad`; `unit.test_det`:
`test_other_column_does_not_open`, `test_columns_are_unrelated`;
`unit.test_keyring`: `test_open_refuses`.

The row is not bound: see [risk 13](#risk-13-values-can-be-moved-between-rows).

### I3: keys stay in plung's own processes

**Holds.**

- The daemon reads the master key, derives two keys and wipes it (`with_master_key` in
  `src/core/daemon_main.c`). It keeps the KEK, the policy-auth key and the token.
- DEKs are unwrapped for one operation and wiped after it (`seal_encoded` and
  `plung_keyring_open` in `src/keyring/keyring.c`). Nothing caches them. What OpenSSL
  leaves on the stack is wiped as well (`plung_stack_wipe` in `src/crypto/mem.c`).
- `plung_keyring_export` writes wrapped DEKs only.
- The SDK has no cryptography: `python.sdk`: `test_package.py`.

Test: `python.keys` runs a daemon with known keys. `test_memory_of_the_daemon` searches
the memory of the process and finds exactly the three keys, each in one locked place,
before, during and after encrypting and decrypting: no master key, DEK or protected
value. `test_nothing_else_has_a_key` searches every frame, the database, its WAL, the
log and the output of `plungctl`.

### I4: deterministic mode only on request

**Holds.** The mode is off when the process starts (`det_enabled` in
`src/crypto/facade.c`). Sealing, opening and adding a DEK of that kind fail until
`run_enable_det` (`src/core/engine_run.c`) has seen a deterministic column in the
verified policy. The daemon then prints a warning. Tests: `unit.test_facade`:
`test_det_gate`; `unit.test_keyring`: `test_det_policy`; `python.golden`:
`test_without_the_flag_nothing_is_deterministic`.

### I5: no guessed plaintext write

**Holds.** There are two independent lines:

1. `src/transform/analyse.c` refuses a statement unless it can tell for certain how
   each protected column is used.
2. `src/transform/guard.c` does not rely on the first. SQLite asks it about each
   column while it compiles a statement, and `before_write` looks at each row before it
   is written. A protected column that would get anything but a new ciphertext, its old
   value or `NULL` makes the whole statement fail and roll back.

Tests: `unit.test_statement`: `test_unmapped`, `test_wrong_map`, `test_not_searchable`,
`test_forbidden`, `test_schema_changes` and, for the second line, `test_row_check`;
`integration.test_engine`: `test_refused_row_in_transaction`; the fuzz target
`fuzz_sql_parser`.

### I6: NULL is not encrypted

**Holds.** `seal_value` (`src/keyring/keyring.c`) has no output for `NULL`, and an
encrypted `NULL` is refused when it is opened. Tests: `unit.test_keyring`:
`test_null_is_not_encrypted`, `test_open_refuses_content`; `python.golden`.

### I7: type and value come back exactly

**Holds.** `src/crypto/serialize.c` has one encoding for each value and refuses all
others. Tests: `unit.test_serialize`; `unit.test_keyring`: `test_types`;
`unit.test_statement`: `test_types`; `python.sdk_daemon`: `test_statements.py`;
`python.golden`, whose results CI compares between Linux and Windows.

This is about protected columns. In others SQLite stores a truth value, a date or a
decimal number in its own types, as the [guide](python.md) explains.

### I8: memory-hardened core

**Holds** as far as it can be checked on one machine: see the
[checklist](#memory-safety-checklist).

## Other guarantees

| Promise | Verdict and code | Test |
| --- | --- | --- |
| One writer | Holds. Only the thread of `writer_main` (`src/core/engine.c`) uses connections that can write: one for clients, policy changes and the audit log, and one without triggers for re-encryption. Readers are opened read-only. `plungctl` changes data only under an exclusive lock on the file. | `unit.test_statement`: `test_reader_cannot_write`; `integration.test_engine`: `test_transaction`, `test_change_and_transaction`, `test_mixed`; `integration.test_auditor`: `test_order`; `python.ctl`: `test_daemon_keeps_changes_away`, `test_change_keeps_the_daemon_away` |
| Readers see one policy (RCU) | Holds. `src/policy/registry.c` uses hazard pointers: a reader announces a snapshot and checks that it is still the current one; the writer frees a snapshot only when nobody has announced it. Publishing goes with the commit, and each transaction compares the version in the database with the snapshot. | `unit.test_registry`: `test_swap_under_readers`, `test_held`, `test_wiped`; `integration.test_engine`: `test_policy_change_under_load`, `test_failed_change`; both also under ThreadSanitizer |
| A changed policy stops the daemon's work | Holds. Each row and the whole set with the keys are signed (`src/policy/policy_store.c`). Rows of an unknown kind are refused. | `unit.test_policy`: `test_every_byte`, `test_changed_rows`, `test_wrong_key`; `integration.test_engine`: `test_tampered_while_running`; the fuzz target `fuzz_policy_loader` |
| Loopback only | Holds. `loopback_address` (`src/transport/plung_io.c`) knows two addresses and no other. On Windows nobody else can bind the port at the same time. | `integration.test_io`: `test_listener_is_loopback_and_exclusive`; `python.daemon`: `test_only_loopback_is_reachable`, `test_port_in_use` |
| Nothing without the token | Holds. `on_auth` (`src/transport/plung_conn.c`) is the only way to the ready state. | `unit.test_conn`: `test_no_single_bit_mutation_authenticates`, `test_handshake_order` |
| The token is compared in constant time | Holds. `plung_auth_verify` (`src/transport/plung_auth.c`) visits all 32 bytes. Only the length, which is no secret, ends it early. | `unit.test_constant_time`, when it runs under valgrind: it marks the token as undefined, and valgrind reports any branch that depends on it |
| Other secret comparisons | Argued. Tags are compared by OpenSSL, signatures of the policy by `same_mac`, which is written like the token comparison. The key files are decoded without branches on valid characters. | results only |
| No value, SQL or key in logs, events and errors | Holds. Error texts are literals, and `plung_error_format` accepts numbers only. An event has no field for a value. | `python.canary`, for all 12 error codes and, with `integration.test_auditor`: `test_encrypt_fail`, all 12 events; `unit.test_error_frame`: `test_messages_cannot_carry_strings`; `fuzz_sql_parser`, which knows every text |
| Key files of others are refused | Holds. The checks look at the opened file, so it cannot be exchanged after them. Linux: no link, regular file, mode `0600`, own or root's. Windows: owner and every entry of the access list are checked, no link; besides the user, the system and administrators, only the account of a service named `plung` may be in the list. Content: exactly 44 characters. | `unit.test_key_file`; `unit.test_auth`: `test_load_refuses_bad_files`, `test_load_refuses_bad_content`; `python.daemon`: `test_refuses_missing_directory_and_readable_secret` |

## Memory-safety checklist

| Control | State | Checked by |
| --- | --- | --- |
| Safe-C subset | Holds. No forbidden function, no array of variable length, which GCC and Clang refuse as well (`-Wvla`). The C allocator is called in `src/core/alloc.c` only, whose functions check sizes for overflow. | `python.hardening`: `test_rules_for_c_code`, `test_no_arrays_of_variable_length`; `unit.test_alloc` |
| No exceptions for tools | Holds. Nothing in `src` or `include` switches a warning or a check off. | `python.hardening`: `test_rules_for_c_code` |
| Parser depth | Holds. The SQL parser has a stack of fixed size instead of recursion; the other parsers have no nesting. | `unit.test_sql`: `test_depth` |
| Flags for each source file | Holds, with GCC, Clang and MSVC. | `python.hardening`: `test_every_source_file_is_protected` |
| Linux executables | Holds: position-independent, full RELRO, no executable stack, no memory that is writable and executable, stack protector, in optimized builds also fortified functions. | `python.hardening`: `test_executables` reads the built files, and in the pipeline also those of the container image and the Linux archive |
| Windows executables | Holds: 64-bit ASLR, no executable data, Control Flow Guard, security cookie. | the same test |
| SQLite and OpenSSL | Built without plung's warning flags, and on Windows without Control Flow Guard inside. The executable around them has the properties above. Both run under the sanitizers and valgrind only as far as plung uses them. | Accepted |
| ASan and UBSan, TSan | One job each, without and with OpenSSL, for every change | Passed on GitHub |
| Fuzzing | Four targets, a minute each for every change, 30 minutes each night; also on Windows. Every build replays the corpus. | Passed on GitHub, also the runs of 30 minutes |
| clang-tidy with the static analyzer | Two jobs for every change, without and with OpenSSL | Passed on GitHub |
| valgrind | Each night and for release tags | Passed on GitHub |
| Zeroization | Holds for keys, plaintext and messages (`plung_memzero`). | `python.keys`; `unit.test_stack_wipe`; `unit.test_ring`: `test_dropped_bytes_are_erased`; `unit.test_frame`: `test_trim_erases_consumed_bytes`; `unit.test_keyring`: `test_no_keys_left_on_stack`, `test_no_plaintext_left_on_heap`; `unit.test_det`: `test_nothing_left_on_stack` |
| Locked memory | Holds. The master key while it is loaded, and the three keys that stay. Of the policy only the keyring, with the KEK and the wrapped DEKs, is in such pages (`src/policy/policy.c`); its rules are no secret and on the normal heap. Core dumps are off. If the system refuses the lock, the daemon warns and goes on. | `unit.test_mem`: `test_secret_memory`; `python.daemon`: `test_keys_stay_in_memory`; `python.keys` |
| 1 MiB for a frame | Holds. A larger length is refused before memory is allocated, and the buffers of a connection are bounded. | `unit.test_frame`: `test_largest_frame`, `test_reader_is_bounded`; `unit.test_ring`: `test_bounds`; `integration.test_engine`: `test_large_rows`; `python.golden`: `test_a_frame_above_1_mib` |

## Risks examined

Severity is for an installation as in the [guide](installation.md): one machine, files
that only the daemon's user can read. The rates were measured on one developer
machine and only show the order of magnitude.

### Risk 1: logins can be blocked

**Medium, accepted.** After five wrong logins the daemon refuses all logins for one
second, also right ones. Any program on the machine can repeat this, or open all 64
connections and hold each for 30 seconds without logging in.

- Protects today: only local programs can do it; clients that are logged in are not
  affected; `RATE_LIMITED` is in the audit log; everything recovers by itself
  (`integration.test_reactor`: `test_rate_limit_and_recovery`,
  `test_idle_connections_fill_the_table`, `test_handshake_deadline_is_fixed`).
- Left: loopback connections have no sender that could be blocked alone. A connection
  without a request for 30 seconds is closed and has to log in again, so a lasting
  attack reaches every client in the end.
- From v1.2 on: over a Unix domain socket or a named pipe, only users who were let in can
  connect, and failed logins count for each of them ([below](#what-v120-adds)).

### Risk 2: an older database is accepted

**Medium, accepted.** The signature covers the policy, its version and all keys
together, so old and new parts cannot be mixed (`unit.test_policy`: `test_older_rows`;
`python.ctl`: `test_restore_refuses_old_policy`). But an older file that is complete
was valid once, and nothing outside of it says that it is old. Whoever can replace
the file can so bring back a retired key or an old rule. Note the last hash of the
audit log in another place: `plungctl audit --verify` prints it.

### Risk 3: number of values under one key

**Low, accepted.** AES-256-GCM and ChaCha20-Poly1305 use random nonces of 96 bits. Up
to 2^32 values (4 billion) under one key, a repeated nonce has a probability below
2^-32. plung does not count. Each column has its own key, and at 7,500 rows per
second, the highest rate measured with encrypted values, one column needs more than
six days without a pause. The [guide](installation.md#key-rotation) says to add a key before that.

### Risk 4: permissions of directories

**Low, accepted.** The daemon checks the key files but not the directories above them.
Somebody who can write there can remove a file, or exchange it for another one that
passes all checks, so the daemon does not start or refuses its policy. They cannot
read it. On Windows the database, its `-wal` and its `-shm` file get the permissions of
the directory; they hold ciphertext, but also all columns that are not protected. The
guide uses a directory of its own. Argued, not tested.

### Risk 5: deterministic mode off blocks reading

**No defect.** The switch follows the signed policy, so it is on whenever a column
needs it. A change of the mode encrypts all values of the column again in the same
transaction (`unit.test_change`: `test_all_modes`), so none is left behind.

### Risk 6: old plaintext in copies

**Medium, accepted.** When a column becomes protected, SQLite overwrites the old values
(`secure_delete`, `unit.test_change`: `test_all_modes`) and the WAL is emptied
(`integration.test_engine`: `test_wal_is_emptied`). plung cannot reach backups, snapshots of the file system and
blocks that an SSD has replaced. Protect a column before it has values, or destroy
the old copies.

### Risk 7: secrets in ordinary memory

**Low, accepted.** In ordinary memory, and so possibly in the swap file, are: a DEK
during one operation, protected values while a statement uses them, and the copies that
SQLite makes of SQL texts and of values that are not protected. While a column becomes
protected, SQLite also holds its old values. Everything of plung is wiped after use;
SQLite's copies are not. Put secrets into parameters, never into the SQL text, and
encrypt the swap space.

### Risk 8: memory of large sorts

**Fixed; the rest is low and accepted.** SQLite sorts in memory so that nothing
reaches a temporary file. It now has 1 GiB for the whole process
(`integration.test_engine`: `test_memory_limit`). One client that uses it up makes
statements of others fail with `DB_ERROR` until its own has ended.

### Risk 9: clients cannot verify the daemon

**Medium, accepted.** A port alone does not show who listens on it. While the daemon is
down, any program on the machine can take its port, and a client sends it the token. So does
`plungctl doctor --port`. On Linux a port below 1024 helps, because only
programs with that privilege can listen there. If such a program was found, replace
the token. From v1.2 on, a socket, a pipe or TLS closes this gap
([below](#what-v120-adds)).

A result is complete in the memory of the application before the SDK returns it. The
[guide](python.md) advises to use `LIMIT`. Argued, not tested.

### Risk 10: cost of PREPARE

**No problem.** PREPARE always compiles the statement, so that nothing out of date is
used. That costs no more than one round trip. Measured on Linux with statements that
the daemon knew and with new ones: 1,814 and 1,845 per second with one client, 13,700
and 11,900 with 16.

### Risk 11: the audit log has no key

**Medium, accepted and documented.** Changes by somebody who does not compute the
hashes again are found (`unit.test_audit_log`: `test_every_byte`, `test_damage`;
`python.ctl`: `test_any_changed_bit_is_found`). Not found, unless the last hash was
noted elsewhere: a chain that was computed anew, an end that was cut off, an older
copy. A crash can lose events that are still in memory. File locks do not work
reliably on network file systems, so the database has to be on a local disk.

### Risk 12: speed of writing through the SDK

**No security risk.** One request for each row. With two encrypted values in a row,
about 4,400 to 4,900 rows per second in one transaction.
[tests/perf/README.md](../tests/perf/README.md) has the baseline.

### Risk 13: values can be moved between rows

**Medium, accepted.** The column is bound to a ciphertext, the row is not. Whoever can
write to the database file can copy a valid ciphertext to another row of the same
column, put back an older one or set `NULL`, and the daemon does not notice. Tried by
hand with a real daemon: the copied value was decrypted without an error, and in
another column it was refused with `DECRYPT_FAILED`. The guide says that no other
program should write to the database. Binding the row would need a new format and a
key that never changes in each table.

### Risk 14: one machine, one user

**Accepted.** A program that runs as the same user as the daemon, or as an
administrator, can read its files and its memory. All clients share one token and have
the same rights. This is the boundary of the security model.

## Argued, not tested

- Constant time of everything but the token comparison, and of the token comparison
  outside valgrind. The test covers the code that GCC or Clang generates, not MSVC.
- What is left in the registers of the processor after a key was used. Nothing wipes
  them. The programs resolve all symbols at the start, so the loader never saves
  registers to memory later (`python.hardening`: `test_executables`); the libraries of
  the sanitizers do, so `python.keys` makes them resolve theirs at the start, too.
- What the operating system does with locked memory: the tests see that pages are
  locked, not that they never reach a disk.
- Permissions of directories (risk 4), and another program on the daemon's port (risk 9).

## What v1.1.0 adds

`plungctl rotate --reencrypt` is the first command that changes data through the running
daemon. So there is a new way in, and a new job that rewrites stored values.

| Promise | Verdict and code | Test |
| --- | --- | --- |
| The token is not enough to start or stop the job | Holds. Such a request needs an HMAC with a key that comes from the master key, over a random challenge that is used once (`src/transport/plung_control.c`, `reencrypt_control` in `src/core/reencrypt.c`). The comparison is written like the one of the token. | `integration.test_reencrypt`: `test_proof`; `unit.test_control`: `test_proof`; `python.ctl`: `test_who_may_start_it` |
| A damaged request harms nothing | Holds. The sizes are checked before anything is used, and the connection is closed. | `unit.test_control`: `test_bad_requests`; `integration.test_reencrypt`: `test_malformed_control`; the fuzz target `fuzz_frame_parser` |
| The job never writes plaintext or overwrites newer data | Holds. A value is replaced only if it is still the one that was read, under the same policy, and only by a new ciphertext (`store_batch`). | `integration.test_reencrypt`: `test_client_wins`, `test_under_load`, `test_policy_changes` |
| A crash loses nothing | Holds. Each step is one transaction. | `integration.test_reencrypt`: `test_crash`; `python.ctl`: `test_reencryption_survives_kills` |
| A value that fails verification stays as it was | Holds. It is counted and reported. | `integration.test_reencrypt`: `test_damaged_values` |

**Accepted:** every client with the token can ask how the job is doing. The answer has
names of columns, numbers, and the row numbers of values that cannot be decrypted. Such a
client can read the tables anyway.

One more defect was found and fixed: a statement that arrived at the moment its transaction
passed a time limit never got an answer. Nothing was written wrongly, but the client waited
until it gave up (`integration.test_engine`: `test_late_statement`).

## What v1.2.0 adds

Three new ways to connect ([Connections](transports.md)). Nothing changes for a daemon that
listens on a port only.

| Promise | Verdict and code | Test |
| --- | --- | --- |
| Only users who were let in reach a local socket | Holds. The system checks the mode of the socket or the access list of the pipe, and the daemon checks the user again (`src/transport/local_posix.c`, `local_win.c`). | `integration.test_local_posix`: `test_other_users_connect`; `integration.test_local_win`: `test_access_list`, `test_strangers_cannot_connect`; `python.transports`: `test_another_user_cannot_connect` |
| Nobody can take the place of the daemon while it runs, or make it delete a file | Holds. The daemon does not start if the path, its directory or the name of the pipe is in the hands of somebody else. It removes only a socket of its own user that nobody answers. | `integration.test_local_posix`: `test_something_else_at_the_path`, `test_directory_that_others_can_change`; `integration.test_local_win`: `test_name_is_taken` |
| A false daemon does not get the token | Holds over a socket, a pipe and TLS. The client checks the user or the certificate first (`sdk/python/src/plung/_links.py`, `src/ctl/probe.c`). Over a port, risk 9 remains. | `python.transports`: `test_the_user_of_the_server`, `test_a_wrong_server_gets_not_one_byte`, `test_wrong_servers` |
| The daemon cannot act as a client, nor a server as the SDK | Holds. Both open and use the pipe at identification level. | `integration.test_local_win`: `test_client_without_a_name`; argued for the SDK |
| TLS 1.3 only, with a certificate of the configured authority on both sides | Holds. There is no option to weaken it, no early data and no session tickets (`src/crypto/backends/tls_openssl.c`). | `python.transports`: `test_client_certificates_that_are_refused`, `test_an_old_version_of_tls`, `test_plaintext_on_the_port_of_tls`; `integration.test_tls` |
| Input before the handshake harms nothing | Holds. It goes only through memory buffers with a fixed size. | the fuzz target `fuzz_tls`; `integration.test_tls`, which cuts a handshake at every byte |
| No data keys in new places | Holds. | `python.keys.local`, `python.keys.tls` |

**Accepted:**

- A user who was let in can use up all 64 connections, or, over TLS, hold all 16
  handshakes for 30 seconds.
- While the daemon is down, another program can take the name of a pipe. The SDK sends it
  nothing, but the daemon does not start until that program ends.
- The TLS key of the daemon is in ordinary memory, not in locked memory. It protects
  connections and no stored data.
- There is no list of revoked certificates.
- The check of a key file and its use by Python's `ssl` are two steps. Somebody who could
  exchange the file in between could also do so before.

## Results on GitHub

The jobs for sanitizers, fuzzing (30 minutes for each target), clang-tidy and valgrind, and
the comparison of the golden results between Linux and Windows, passed for v1.0.0 in
[the complete run for 354fa68](https://github.com/plungware/plung/actions/runs/53218744664).
The evidence for a release is in its [clearance record](v1/release-clearance.md#5-sign-off).
