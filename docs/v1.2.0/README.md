# plung v1.2.0 — Transport hardening

> **Status: implemented, not released yet.** Decision 18 is accepted. The v1.0
> documents in [docs/v1](../v1/README.md) stay in force for everything else.

## Scope

| In v1.2.0 | Not in v1.2.0 |
| --- | --- |
| Unix domain socket on Linux | Access from other machines (open question 1) |
| Named pipe on Windows | Abstract Unix sockets (no file permissions) |
| TLS 1.3 with client certificates on the TCP listener, optional | TLS 1.2 or older, public certificate authorities |
| Python SDK support for all three | Removing loopback TCP with a token |

- [transport.md](transport.md): the design, and what was decided on the way.
- [Connections](../transports.md): the guide for operators and applications.

## Decision 18 — Local sockets first, TLS as an option

Replaces the sentence "TLS and named pipes are deferred to v1.x" in
[decisions.md §4](../v1/decisions.md#4-transport). The rest of that decision
stays, including loopback only for TCP and the mandatory token.

**Decision.**

1. The daemon can listen on a Unix domain socket (Linux) or a named pipe
   (Windows). The operating system decides who may connect and tells the daemon
   who did. This is the recommended transport for a single host.
2. TLS 1.3 with mutual authentication is available for the TCP listener and is off
   by default.
3. The 256-bit token is required on every transport.
4. No transport ever falls back to another one, in the daemon or in an SDK.

**Rationale.**

- On loopback, the risk is other local processes. File permissions and peer
  identity address that directly; TLS only does so through certificates that
  somebody has to manage.
- TLS serves deployments whose rules demand encryption for every connection.
- A failed login over a local socket belongs to a known user. Rate limits can then
  be kept per user, which closes the v1.0 gap that any local process can block
  logins for everyone
  ([Phase 1, resolved ambiguities](../v1/roadmap/phase-1-wire-and-skeleton.md#resolved-ambiguities)).

**Changes to other decisions.**

- [§2, the SDK does no crypto](../v1/decisions.md#2-sdk-does-no-crypto): still true
  for data and keys. An SDK may use the TLS client of its language's standard
  library.
- [§6, OpenSSL EVP only](../v1/decisions.md#6-crypto-backend): the daemon also links
  `libssl` from the same pinned static build. OpenSSL calls stay inside
  `src/crypto/backends`.

**Rejected alternatives.**

- *Local sockets without the token.* One wrong group membership would then open the
  daemon.
- *TLS with a server certificate only.* It would not add any client authentication
  to the token.
- *`AF_UNIX` on Windows instead of named pipes.* It fits the existing poll loop, but
  gives weaker peer identity and has patchy support in language runtimes. The spike with
  named pipes [went well](transport.md#result-of-the-spike), so there was no need for it.

## Compatibility

- **Default behavior:** unchanged. New transports must be configured.
- **Wire protocol:** unchanged; the same frames run over every transport.
- **Database:** unchanged. Going back to v1.1 needs only the old configuration.
- **Containers:** a shared volume with the socket replaces the shared network
  namespace that [container.md](../container.md#networking) requires today.

## Tasks

- [x] Spike: named pipes in the reactor
  ([result](transport.md#result-of-the-spike)).
- [x] Listener abstraction; several listeners at once.
- [x] Unix domain socket with peer check.
- [x] Named pipe with access list and peer check.
- [x] Rate limit per user on local sockets.
- [x] TLS facade in `src/crypto/backends`, handshakes on threads of the listener.
- [x] Python SDK: `unix`, `pipe` and `tls` addresses.
- [x] Guides: certificates, socket permissions, containers, systemd.

## Release gates

All six gates of [release-clearance.md](../v1/release-clearance.md) again, with the
conformance suite run over **every** transport, plus:

1. A process of a user who is not allowed cannot connect, on both systems.
2. A daemon refuses to start if its socket path or pipe name is already taken by
   someone else, or if the directory is writable by others.
3. An SDK refuses a server that is not the expected one: wrong socket owner, wrong
   pipe owner, wrong certificate.
4. TLS: no client certificate, an expired one, one from another authority, TLS 1.2
   and plaintext on the TLS port are all refused.
5. Failed logins of one user do not delay another user on a local socket.
6. Slow or abandoned TLS handshakes do not delay established connections.
7. The TLS record and handshake input is fuzzed through the daemon's own adapter.

| Gate | Checked by |
| --- | --- |
| all suites over every transport | `integration.*.local` and `.tls`, `python.golden`, `python.keys` and `python.sdk_daemon` with the same endings. The frames of the conformance vectors do not depend on the transport; the golden suite compares them with what the real daemon sends. |
| 1 | `integration.test_local_posix`: `test_other_users_connect`; `integration.test_local_win`: `test_strangers_cannot_connect`; `python.transports`: `test_another_user_cannot_connect`, with a second user on Linux and a second account on Windows |
| 2 | `integration.test_local_posix`: `test_something_else_at_the_path`, `test_directory_that_others_can_change`, `test_things_of_other_users`; `integration.test_local_win`: `test_name_is_taken`; `python.transports`: `test_an_address_that_another_daemon_uses`, `test_a_path_that_others_can_change` |
| 3 | `python.transports`: `test_the_user_of_the_server`, `test_a_wrong_server_gets_not_one_byte`, `test_the_daemon_runs_as_another_user`, `test_wrong_servers` |
| 4 | `python.transports`: `test_client_certificates_that_are_refused`, `test_no_client_certificate`, `test_an_old_version_of_tls`, `test_plaintext_on_the_port_of_tls` |
| 5 | `python.transports`: `test_failed_logins_of_one_user_do_not_delay_another`; `unit.test_auth` |
| 6 | `python.transports`: `test_slow_handshakes_do_not_delay_others`; `integration.test_tls` |
| 7 | the fuzz target `fuzz_tls` |

## Left for later

1. **Access from other machines over TLS.** v1.2.0 does not allow it. It would change the
   threat model, which assumes that nothing outside the host can reach the daemon
   ([security.md §9](../v1/security.md#9-operational-security-notes)).
2. Whether the local socket becomes the default. In v1.2.0 the port on loopback stays it,
   so that nothing changes for existing installations.
