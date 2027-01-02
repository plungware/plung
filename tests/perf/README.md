# Perf: isolation and load

What the reactor and the pool of workers do under pressure (roadmap
[phase 6](../../docs/v1/roadmap/phase-6-hardening-and-conformance.md)). CTest
runs all of it: `perf.test_isolation`, `perf.test_load`, `perf.test_rotation` and
`perf.baseline`. The tests assert, the baseline only measures.

No test waits for time to pass. Clients meet at a barrier, results are known to
run because their rows arrive, and the only limits are far above any normal
value: a check that depended on the speed of the machine would be a flaky test.

## What the tests assert

| Test | Proves |
| --- | --- |
| `test_isolation.c` | A result without an end takes exactly one worker. The other clients keep their latency (p99 under a generous bound, 200 requests read and written while a stream runs), every stream goes on, and with as many streams as workers the daemon still answers and drops the slowest stream instead of wedging. |
| `test_load.c` | 32 clients against 4–8 workers: every request gets its own answer (never the answer of another client), memory stays under a bound that grows only with the number of connections, a client that sends without reading cannot stall the others, a busy writer makes the others retry without losing their writes, a full connection table makes the next client wait, and a guessing attacker is rate-limited without touching the clients that are logged in. |
| `test_rotation.c` | While the daemon encrypts a column again, clients that write keep their latency (p99 under a generous bound), none of their writes fails, and the job comes to its end. It also prints the numbers below. |
| `baseline.c` | Nothing. It prints the table below. |

## The numbers of `plung_baseline`

```sh
plung_baseline [REQUESTS]     # default 20000; CTest runs it with 200
```

Measured on Windows 11, MSVC Release with static OpenSSL 3.5.10, 20 000
requests, `p50`/`p99` in microseconds. The machine decides the numbers; what
regresses is the shape of the table, so compare with tolerance, not equality.

| | clients | per second | p50 us | p99 us |
| --- | ---: | ---: | ---: | ---: |
| read one row, plain columns | 1 | 5 902 | 157 | 288 |
| read one row, plain columns | 16 | 24 395 | 463 | 4 142 |
| read one row, search and decrypt | 1 | 5 170 | 178 | 322 |
| read one row, search and decrypt | 16 | 21 914 | 478 | 7 830 |
| read 1000 rows, decrypt 1000 values | 1 | 366 | 2 686 | 3 795 |
| read 1000 rows, decrypt 1000 values | 16 | 732 | 17 376 | 57 952 |
| write one row, plain columns | 1 | 6 088 | 150 | 261 |
| write one row, plain columns | 16 | 19 025 | 762 | 4 909 |
| write one row, two encrypted values | 1 | 4 709 | 188 | 326 |
| write one row, two encrypted values | 16 | 6 630 | 1 762 | 15 694 |
| the same in one transaction | 1 | 5 179 | 185 | 329 |
| prepare a known statement | 1 | 2 901 | 318 | 690 |
| prepare a known statement | 16 | 7 350 | 739 | 20 679 |
| prepare a new statement | 1 | 3 272 | 296 | 529 |
| prepare a new statement | 16 | 6 036 | 862 | 21 089 |

The shape worth remembering: sixteen clients multiply the small reads by about
four (the workers), a large decrypting read is bound by the one worker that
computes it, and p99 grows where statements queue behind that worker.

## Clients next to a re-encryption

```sh
test_rotation [ROWS]     # default 5000
```

Each client writes one encrypted value after the other while the daemon gives all rows
a new key ([v1.1.0](../../docs/v1.1.0/reencrypt.md)). Same system and options, 100 000
rows, medians of three runs:

| | clients | per second | p50 us | p99 us |
| --- | ---: | ---: | ---: | ---: |
| without the job | 1 | 1 716 | 446 | 1 258 |
| next to the job | 1 | 1 819 | 281 | 3 023 |
| without the job | 16 | 10 258 | 1 177 | 13 672 |
| next to the job | 16 | 7 468 | 1 107 | 20 066 |

The job rewrites about 50 000 values per second, alone and next to the clients. Single
writes waited for up to 100 ms, without the job for up to 50 ms. The bound for release
gate 5 is that most writes do not notice the job, and that p99 stays below twice the
p99 without it or below 5 ms.

## The numbers of the Python SDK

```sh
PLUNG_DAEMON_BIN=... PLUNG_POLICY_BIN=... python tests/perf/sdk_baseline.py [ROWS]
```

Same machine and build, 20 000 rows, one connection unless said otherwise:

| | per second |
| --- | ---: |
| executemany, two encrypted values, one transaction | 4 395 |
| read all rows, two decrypted values | 107 036 |
| search for one value, one row | 4 434 |
| execute and commit, two encrypted values | 1 918 |
| connect and log in | 117 |

Reading is cheap because one round trip carries the whole result; committing
one statement at a time is what costs a round trip per row.

## Keeping a baseline

`counting_alloc.c` wraps the allocator so the load test can assert a memory
bound; `perf_util.c` has the clock, the percentiles and the barriers. When a
number here is re-measured, replace it in the same change that moves the
behaviour, and say the machine and the build in the table.
