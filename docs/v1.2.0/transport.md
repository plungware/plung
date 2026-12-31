# Transport design (v1.2.0)

> **Status: proposed.** See [README.md](README.md) for scope, decision and gates.

## 1. What each transport protects against

| Threat | TCP + token (v1.0) | Local socket + token | TCP + mutual TLS + token |
| --- | --- | --- | --- |
| Another user connects without the token | refused at login | cannot connect | refused in the handshake |
| Another user has stolen the token | **gets in** | cannot connect | refused without a client key |
| Another user blocks logins by failing on purpose | **possible** | limited to that user | needs a client certificate |
| A false daemon takes the address and collects tokens | **possible** while the daemon is down | prevented by the owner check | prevented by the server certificate |
| Root or Administrator on the host | not protected | not protected | not protected |

## 2. Configuration

`--listen` can be given more than once. `--bind` and `--port` keep their v1.0
meaning.

```sh
plung --token-file PATH --listen unix:/run/plung/plung.sock
plung --token-file PATH --listen pipe:plung
plung --token-file PATH --listen tls:127.0.0.1:7443 \
      --tls-cert PATH --tls-key PATH --tls-client-ca PATH
```

An address the build or the operating system does not support is an error at start.
The daemon starts all listeners or none.

## 3. Local sockets

### 3.1 Linux: Unix domain socket

| Topic | Rule |
| --- | --- |
| Path | Absolute, at most 107 bytes (the limit of `sockaddr_un`). |
| Directory | Must exist, belong to the daemon's user or root, and not be writable by others. |
| Socket mode | `0660`. The group decides who may connect. |
| Creation | Bind under a restrictive `umask`, so the socket is never open to others for a moment. |
| Leftover socket | A lock file next to it shows whether a daemon is running. Only with the lock held, and only if the path is a socket owned by the daemon's user, is it removed. |
| Peer check | `SO_PEERCRED` on every accepted connection. The user or one of the configured groups must be allowed. |
| Client side | The SDK checks that the socket belongs to the expected user before it sends the token. |

The existing `poll()` loop handles these sockets without change.

### 3.2 Windows: named pipe

| Topic | Rule |
| --- | --- |
| Name | `\\.\pipe\plung` by default. |
| First instance | Created with `FILE_FLAG_FIRST_PIPE_INSTANCE`, so the start fails if the name is taken. |
| Remote access | `PIPE_REJECT_REMOTE_CLIENTS`. |
| Access list | Explicit: the service account, SYSTEM, Administrators and the configured client accounts. Never the default list. |
| Peer check | The daemon reads the client's identity from the pipe and compares it with the configured accounts. |
| Client side | The SDK opens the pipe at identification level, so a false server cannot act as the client, and checks the pipe's owner before it sends the token. |

**Main risk.** The reactor waits with `WSAPoll()`, which works only for sockets.
Named pipes need overlapped I/O. The proposal is one extra thread that owns all
pipe I/O and exchanges bytes with the reactor through bounded buffers. The
connection state machine stays on the reactor and does not change. A spike must
show that this keeps backpressure, idle timeouts and clean shutdown. If not, the
fallback is `AF_UNIX` on Windows.

### 3.3 Rate limit

On a local socket the failure counter is kept per user (Linux user id, Windows
account), in a table of fixed size. When the table is full, the oldest entry that is
not blocked makes room; if all are blocked, new users are refused. TCP keeps the one
counter per listener of v1.0.

## 4. TLS

| Topic | Rule |
| --- | --- |
| Version | TLS 1.3 only. |
| Client authentication | Required. Only certificates issued by the configured private authority are accepted. The system's trust store is never used. |
| Server check in SDKs | Always on, against a configured authority and name. There is no option to switch it off. |
| Early data (0-RTT) | Off, because it can be replayed. |
| Session tickets | Off. |
| Private key file | Same loader and permission rules as the token and master key files. |
| Bad or expired server certificate | The daemon refuses to start. |
| Expiry while running | New handshakes fail. A warning is logged from 30 days before. |
| New certificates | Restart the daemon in v1.2.0. |
| Plaintext on the TLS port | Closed without an answer in plaintext. |

- **Structure.** A facade like the crypto one, for example `plung_tls.h`, takes and
  returns bytes through memory buffers. The reactor still owns every socket, and no
  OpenSSL type leaves `src/crypto/backends`.
- **Handshakes** cost public-key operations, so they run on the worker pool. Their
  number at any one time is limited, and the v1.0 handshake deadline covers TLS and
  login together.
- **Limits.** The 1 MiB frame cap applies after decryption. Buffered TLS data per
  connection has its own fixed cap.
- **After the handshake** the client still sends `HELLO` and `AUTH`. The token is
  not replaced by the certificate.

## 5. SDKs

```python
plung.connect("unix:///run/plung/plung.sock", token_file=...)
plung.connect("pipe://plung", token_file=...)
plung.connect("tls://127.0.0.1:7443", token_file=..., ca_file=..., cert_file=..., key_file=...)
```

- Python uses the `ssl` module of its standard library. The rule that an SDK holds no
  data keys and does no field encryption is unchanged. The v1.0 check for crypto
  imports must allow `ssl` and nothing else.
- An address has one transport. If it fails, the SDK reports an error and never tries
  another.

## 6. Tests

- The complete integration and conformance suites, run once per transport.
- Two real users on Linux, and two accounts on Windows, for the access checks.
- Path attacks: a symbolic link, a regular file or a foreign socket at the path; a
  directory writable by others; a pipe name that is already taken.
- A handshake split at every byte, stopped halfway, and many at the same time.
- Certificates made at test time, never committed.
