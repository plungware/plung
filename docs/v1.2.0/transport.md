# Transport design (v1.2.0)

> **Status: implemented, not released yet.** See [README.md](README.md) for scope,
> decision and gates, and [Connections](../transports.md) for how to use it.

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
The daemon starts all listeners or none. Accounts that may use a local socket are named
with `--allow`.

After the scheme, two slashes are optional: `unix:/a` and `unix:///a` are the same.
`plungctl` takes an address with `--connect`.

## 3. Local sockets

### 3.1 Linux: Unix domain socket

| Topic | Rule |
| --- | --- |
| Path | Absolute, at most 107 bytes (the limit of `sockaddr_un`). |
| Directory | Must exist, belong to the daemon's user or root, and not be writable by others. The same goes for all directories above it, except that one of them may be sticky, like `/tmp`. |
| Socket mode | `0600`, or `0660` with one group after `--allow`. |
| Creation | Owner, group and mode are set between `bind()` and `listen()`. Before `listen()`, nobody can connect. |
| Leftover socket | A lock file next to it shows whether a daemon is running. Only with the lock held, and only if the path is a socket owned by the daemon's user, is it removed. |
| Peer check | `SO_PEERCRED` on every accepted connection. The user or one of the configured groups must be allowed. Root and the daemon's own user always are. |
| Client side | The SDK asks with `SO_PEERCRED` who called `listen()`, before it sends the token. The owner of the file at the path would say less: another process may listen on it. |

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

A client gets `GENERIC_READ | FILE_WRITE_DATA`. `GENERIC_WRITE` would include the right to
create further server ends of the pipe, and so to pose as the daemon.

The reactor waits with `WSAPoll()`, which works only for sockets. So the operations on
pipes are overlapped, and the reactor starts and collects them itself. One more thread
waits for their completion. It only notes the result and wakes the reactor, and never
touches the data. An operation that is done at once does not pass through that thread. The
connection state machine did not change.

16 server ends wait for clients. The next one is created before one is handed over, so the
name always belongs to the daemon while it runs.

Every end has two buffers of 64 KiB, one for each direction, because the system writes and
reads them while an operation is pending. So a connection over a pipe takes 128 KiB more
in the daemon than one over a socket, whose buffers belong to the system. Like all buffers
of a connection, they never grow.

#### Result of the spike

| Question | Answer |
| --- | --- |
| Is a name that is taken refused? | Yes, with "access denied". |
| Who connects? | Known before anything is read, with a client at identification level. A client that hides its identity is refused. |
| Backpressure | A write stays pending while nobody reads. |
| Idle timeout | A pending read is cancelled in 0.01 ms. |
| Clean shutdown | After the server has closed its end, the client still gets everything that was written. |
| Speed | 71 µs for a round trip, 1.5 GB/s in one direction. |

One difference to a socket is left: a pipe cannot be closed for one direction only. What
the daemon wrote still arrives, but a client that goes on writing after that gets an error.

### 3.3 Rate limit

On a local socket the failure counter is kept per user (Linux user id, Windows
account), in a table of fixed size. When the table is full, the oldest entry that is
not blocked makes room; if all are blocked, new users are refused. TCP keeps the one
counter per listener of v1.0, and so does TLS.

The table has room for 64 users.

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
- **Handshakes** cost public-key operations, so they run on two threads that belong to the
  listener, and not on the workers of the engine: a handshake cannot wait for a slow
  statement, and no statement for a handshake. At most 16 run at the same time. With 16
  that are not done, the daemon accepts no others on this listener. A local client can
  cause that until the v1.0 handshake deadline, which covers TLS and login together, has
  passed.
- **Certificate files.** Others may read them, but nobody except the daemon's user and the
  administrator may be able to change them. The key has the rules of a master key file.
  OpenSSL keeps it in ordinary memory, which is not locked.
- **Revocation.** There are no lists. A stolen client key means a new authority.
- **Limits.** The 1 MiB frame cap applies after decryption. Buffered TLS data per
  connection has its own fixed cap.
- **After the handshake** the client still sends `HELLO` and `AUTH`. The token is
  not replaced by the certificate.

## 5. SDKs

```python
plung.connect("unix:///run/plung/plung.sock", token_file=..., server_user=...)
plung.connect("pipe://plung", token_file=..., server_user=...)
plung.connect("tls://127.0.0.1:7443", token_file=..., ca_file=..., cert_file=..., key_file=...)
```

- Python uses the `ssl` module of its standard library. The rule that an SDK holds no
  data keys and does no field encryption is unchanged. The v1.0 check for crypto
  imports must allow `ssl` and nothing else.
- Without `server_user`, the daemon has to run as the user of the application, or as the
  administrator of the system.
- The package loads `ssl` only for an address with `tls:`.
- Other SDKs must open a pipe with `GENERIC_READ | FILE_WRITE_DATA`. The functions of some
  runtimes ask for `GENERIC_WRITE` and will be refused.
- An address has one transport. If it fails, the SDK reports an error and never tries
  another.

## 6. Tests

- The complete integration and conformance suites, run once per transport.
- Two real users on Linux, and two accounts on Windows, for the access checks.
- Path attacks: a symbolic link, a regular file or a foreign socket at the path; a
  directory writable by others; a pipe name that is already taken.
- A handshake split at every byte, stopped halfway, and many at the same time.
- Certificates made at test time, never committed.
