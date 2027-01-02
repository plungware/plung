# Connections

This guide describes the ways in which an application connects to the daemon on the same
machine, and how to choose and configure them. Every one of them needs the token, and
none can be reached from another machine.

| | Port on loopback | Unix domain socket | Named pipe | TLS |
| --- | --- | --- | --- | --- |
| Available on | Linux, Windows | Linux | Windows | Linux, Windows |
| Address | `tcp:127.0.0.1:7000` | `unix:/run/plung/plung.sock` | `pipe:plung` | `tls:127.0.0.1:7443` |
| Who can connect | every local program | the users you allow | the accounts you allow | programs with a client certificate |
| A stolen token is enough | yes | only for a user you allow | only for an account you allow | no, a client key is needed as well |
| The client recognises the daemon | no | by its user | by its account | by its certificate |
| Failed logins slow down | all clients | only that user | only that account | all clients with a certificate |
| You have to manage | nothing | a directory and a group | nothing | certificates that expire |

**Use a Unix domain socket or a named pipe if you can.** The operating system then keeps
everybody else out, without certificates. TLS is for installations where a rule demands
that every connection is encrypted. The port stays the default, and nothing changes for an
installation that uses it.

None of this protects against root or an administrator of the machine.

## Addresses

The daemon takes an address after `--listen`. The option can be repeated, and the daemon
then listens on all of them:

```sh
plung --database data.db --master-key-file plung.key --token-file plung.token \
  --listen unix:/run/plung/plung.sock --listen tcp:127.0.0.1:7000
```

- If one of the addresses cannot be used, the daemon does not start. It never listens on
  only some of them.
- `--port` and `--bind` work as before: `--port 7000` is `--listen tcp:127.0.0.1:7000`.
- The host is `127.0.0.1` or `[::1]`. There is no way to name another one.
- The daemon prints one line for each address, for example
  `plung 1.1.0 listening on unix:/run/plung/plung.sock`.

The SDK takes the same address, and two slashes after the colon are allowed in both
places:

```python
plung.connect("unix:///run/plung/plung.sock", token_file="plung.token")
```

It tries nothing else if the connection fails. `plungctl` takes the address after
`--connect`, in place of `--port`:

```sh
plungctl rotate --status --connect unix:/run/plung/plung.sock --token-file plung.token
```

## Unix domain socket

Without further options, only the user that runs the daemon and root can connect. To let
another user in, make a group for the clients and name it:

```sh
plung --database data.db --master-key-file plung.key --token-file plung.token \
  --listen unix:/run/plung/plung.sock --allow plung-clients
```

- `--allow` takes the name or the number of one group. The daemon gives the socket to
  that group, so its user has to be a member. The socket then has the mode `0660`,
  otherwise `0600`.
- The daemon also asks the system which user connects, and closes the connection if that
  user may not.
- The path is absolute and has at most 107 bytes.
- The directory has to exist. It and all directories above it must belong to root or to
  the user of the daemon, and no other user may be able to write to them. A directory like
  `/tmp`, where everybody can only delete what is theirs, is accepted above it, but not as
  the directory itself.
- Next to the socket there is a file with the same name and `.lock`. It shows that a
  daemon is running. Leave it there. After a crash the daemon removes the old socket by
  itself, but it never removes anything else from the path.

### Recognise the daemon on Linux

The SDK asks the system who listens, before it sends the token. Without an option it
expects its own user or root. If the daemon has a user of its own, as it should, name
that user:

```python
plung.connect("unix:///run/plung/plung.sock", token_file="plung.token", server_user="plung")
```

The name or the number of the user is possible. `plungctl` has the option `--server-user`
for the same purpose.

[Service installation](services.md#listen-on-a-unix-domain-socket-with-systemd) has the
commands for systemd.

### Containers

Two containers can share the socket in a volume. They then need no common network, and
the container with plung needs none at all. The
[container guide](container.md#a-socket-instead-of-the-network) has an example. In it, both
run as the same user. If they do not, use numbers: names of users differ between images.

The user of the client has to be visible to the daemon. In a user namespace of its own, a
daemon sees every other user as the same unknown one (65534), and refuses it. For systemd
this means `PrivateUsers=no`.

## Named pipe

Without further options, only the account of the daemon, the system and administrators can
connect. To let others in, name them:

```powershell
plung --database data.db --master-key-file plung.key --token-file plung.token `
  --listen pipe:plung --allow "$env:USERDOMAIN\app"
```

- `--allow` takes an account or a group, by name or as a SID. It can be repeated up to 16
  times.
- The name of the pipe has letters, digits, `-`, `_` and `.`. The full name is
  `\\.\pipe\plung`.
- The daemon refuses to start if there is a pipe with this name already. So nobody can
  take the name before it and wait for clients, unless the daemon is not running.
- Connections from other machines are refused by Windows.
- The daemon learns who a client is, but it can never act as that account.

### Recognise the daemon on Windows

The SDK looks at the owner of the pipe before it sends the token. Without an option it
expects its own account, the system or administrators. For the service, name its account:

```python
plung.connect("pipe://plung", token_file="plung-token", server_user="NT SERVICE\\plung")
```

[Service installation](services.md#listen-on-a-named-pipe-with-the-windows-service) has
the commands for the service.

### Programs without the SDK

A client has only the rights that it needs: it can read and write, but not add a server
end to the pipe. So open the pipe with `GENERIC_READ | FILE_WRITE_DATA`. Windows refuses
`GENERIC_WRITE`, which would include that right, with "access denied".

## TLS

The connection uses TLS 1.3, and both sides show a certificate. The certificates come from
an authority that only you use. The authorities that the system or a browser trusts do not
count, neither for the daemon nor for the SDK.

### Make the certificates

These commands need OpenSSL 3 and create everything in the current directory. On Windows,
run them in Git Bash, which has it:

```sh
export MSYS_NO_PATHCONV=1 # for Git Bash, which would take /CN for a path
new_key="-newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc"
openssl req -x509 $new_key -days 3650 -subj "/CN=plung authority" \
  -keyout ca.key -out ca.pem
issue() { # issue NAME EXTENSION...
  name=$1; shift
  printf '%s\n' "basicConstraints=critical,CA:FALSE" "$@" > "$name.ext"
  openssl req $new_key -subj "/CN=$name" -keyout "$name.key" -out "$name.csr"
  openssl x509 -req -in "$name.csr" -CA ca.pem -CAkey ca.key -days 365 \
    -extfile "$name.ext" -out "$name.pem"
  rm "$name.csr" "$name.ext"
}
issue server "extendedKeyUsage=serverAuth" "subjectAltName=IP:127.0.0.1,IP:::1"
issue client "extendedKeyUsage=clientAuth"
chmod 600 ca.key server.key client.key
```

**Keep `ca.key` away from this machine.** Whoever has it can make a certificate for any
client and for a false daemon. It is needed again only for new certificates.

| File | Who needs it |
| --- | --- |
| `ca.pem` | the daemon and every application |
| `server.pem`, `server.key` | the daemon |
| `client.pem`, `client.key` | the application; best a pair of its own for each |

A key file has the same rules as a token file: nobody but its user, the system and
administrators can read it. On Windows, `chmod` does not do that. Use the `icacls` command
of the [installation guide](installation.md#set-up-and-start-on-windows) for each key. The
`.pem` files are public, but nobody else may be able to change them.

### Use the certificates

```sh
plung --database data.db --master-key-file plung.key --token-file plung.token \
  --listen tls:127.0.0.1:7443 \
  --tls-cert server.pem --tls-key server.key --tls-client-ca ca.pem
```

```python
plung.connect("tls://127.0.0.1:7443", token_file="plung.token",
              ca_file="ca.pem", cert_file="client.pem", key_file="client.key")
```

The certificate of the daemon has to name the address, as `IP:127.0.0.1` above. If it has
another name, give that name as `server_name`. The check cannot be switched off. `plungctl`
has the options `--tls-ca`, `--tls-cert`, `--tls-key` and `--server-name`.

### Replace the certificates

- A daemon with an expired certificate does not start. From 30 days before the end it
  writes a warning at the start, and then once a day. When the certificate expires while
  the daemon runs, existing connections go on and new ones fail.
- To replace a certificate, change the files and restart the daemon.
- There is no list of revoked certificates. If a client key was stolen, make a new
  authority and new certificates for everyone. The stolen key is useless without the token.

## Limits

- All addresses together have room for 64 connections. A user who is allowed to connect can
  take all of them.
- After five failed logins, further ones are refused for a short time. Over a Unix domain
  socket or a named pipe this counts for each user, over a port and TLS for everyone who
  uses that address.
- Over TLS, 16 clients can be in the handshake at the same time. Others wait until one of
  them is done or has used up its time. Connections that are established do not wait.
