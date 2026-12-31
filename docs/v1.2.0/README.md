# plung v1.2.0 — Transport hardening

> **Status: proposed.** Nothing described here is implemented. The v1.0
> documents in [docs/v1](../v1/README.md) stay in force until decision 17 below
> is accepted.

## Scope

| In v1.2.0 | Not in v1.2.0 |
| --- | --- |
| Unix domain socket on Linux | Access from other machines (open question 1) |
| Named pipe on Windows | Abstract Unix sockets (no file permissions) |
| TLS 1.3 with client certificates on the TCP listener, optional | TLS 1.2 or older, public certificate authorities |
| Python SDK support for all three | Removing loopback TCP with a token |

The design is in [transport.md](transport.md).

## Decision 17 — Local sockets first, TLS as an option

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
  gives weaker peer identity and has patchy support in language runtimes. It is the
  fallback if the spike in the task list fails.

## Compatibility

- **Default behavior:** unchanged. New transports must be configured.
- **Wire protocol:** unchanged; the same frames run over every transport.
- **Database:** unchanged. Going back to v1.1 needs only the old configuration.
- **Containers:** a shared volume with the socket replaces the shared network
  namespace that [container.md](../container.md#networking) requires today.

## Tasks

- [ ] Spike: named pipes in the reactor (transport.md §3.2). Decide before anything
  else is built.
- [ ] Listener abstraction; several listeners at once.
- [ ] Unix domain socket with peer check.
- [ ] Named pipe with access list and peer check.
- [ ] Rate limit per user on local sockets.
- [ ] TLS facade in `src/crypto/backends`, handshakes on the worker pool.
- [ ] Python SDK: `unix`, `pipe` and `tls` addresses.
- [ ] Guides: certificates, socket permissions, containers, systemd.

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

## Open questions

1. **Should TLS allow access from other machines?** This proposal says no. It would
   change the threat model, which today assumes that nothing outside the host can
   reach the daemon ([security.md §9](../v1/security.md#9-operational-security-notes)).
   Without it, TLS adds little on a single host, so it could also wait until remote
   access is decided.
2. Should the local socket become the default in a later release?
