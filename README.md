# plung

## Description

plung is open-source security middleware that sits between your application
and its SQLite database. It provides transparent bidirectional field-level
encryption: the values of the columns that you choose are encrypted before they
reach storage and decrypted automatically on read. A single daemon process on the
same machine owns all crypto and policy. The application uses a small SDK in place of
its database driver. The SDK does no crypto, and there is one for Python.

It follows three principles:

1. **CLASSIFIED.** Marked by policy, sealed in storage, silent in logs.
   Protected data opens only for authenticated clients, and the keys stay
   locked inside the daemon. The exact rules are in
   [security.md §1.1](docs/v1/security.md).
2. **SECURE.** plung fails closed everywhere. A missing key, a tampered
   policy, failed AEAD verification, or an ambiguous column map causes a
   refusal; the daemon never degrades to plaintext.
3. **POINTLESS.** The C core is memory-hardened. A mandatory safe-C subset,
   compile-time hardening flags, sanitizers, and fuzzing are release gates.

The core is Apache-2.0 licensed and the SDKs are MIT, so everything that
protects your data can be read, checked, and forked.

Before you trust plung with real data, read
[what it does not protect against](docs/releases/v1.1.0.md#what-it-does-not-protect-against).
Nobody independent has reviewed plung. Deterministic encryption is experimental.

## Quickstart

The quickest way needs no build:

- **Programs for Linux and Windows** on x86-64 are files of every
  [release](https://github.com/plungware/plung/releases). The installation guide shows
  how to [download and check](docs/installation.md#use-a-release) them, and how to go on.
- **The container image** is `ghcr.io/plungware/plung:1.1.0`. The
  [container guide](docs/container.md) shows how to check and use it.

This runs the daemon together with a demo application in Docker Compose:

```sh
git clone --branch v1.1.0 https://github.com/plungware/plung
cd plung/packaging/container
export PLUNG_IMAGE=ghcr.io/plungware/plung:1.1.0
docker compose run --rm protect
docker compose up
```

The rest of this section builds plung from source, protects two columns of a new
database, and uses it from Python. This needs about 15 minutes, most of it for building
OpenSSL. The [installation guide](docs/installation.md) explains every step.

### Linux

You need Python 3.11 or newer and the build tools, on Debian or Ubuntu:

```sh
sudo apt-get install ca-certificates cmake curl g++ gcc git libc6-dev \
  linux-libc-dev make ninja-build perl pkgconf python3 tar unzip zip
```

Build:

```sh
git clone https://github.com/plungware/plung
cd plung
export VCPKG_ROOT=$PWD/build/vcpkg
git init "$VCPKG_ROOT"
git -C "$VCPKG_ROOT" fetch --depth 1 https://github.com/microsoft/vcpkg \
  "$(sed -n 's/.*"builtin-baseline": "\(.*\)".*/\1/p' vcpkg.json)"
git -C "$VCPKG_ROOT" checkout FETCH_HEAD
"$VCPKG_ROOT/bootstrap-vcpkg.sh" -disableMetrics
cmake --preset openssl-linux
cmake --build build/openssl-linux --target plung plungctl
```

Make the token and the master key, set up a database, and choose what to protect:

```sh
mkdir -m 700 build/demo
ln -s "$PWD"/build/openssl-linux/src/{core/plung,ctl/plungctl} build/demo/
cd build/demo
(umask 077
 head -c 32 /dev/urandom | base64 | tr -d '\n' > token
 head -c 32 /dev/urandom | base64 | tr -d '\n' > master_key)
./plung --init --database data.db --master-key-file master_key
python3 -c "import sqlite3; sqlite3.connect('data.db').execute(
  'CREATE TABLE people(id INTEGER PRIMARY KEY, email TEXT, ssn TEXT, city TEXT)')"
./plungctl policy set people.email random --database data.db --master-key-file master_key
./plungctl policy set people.ssn deterministic --database data.db --master-key-file master_key
```

Start the daemon. It keeps running until you press Ctrl+C:

```sh
./plung --database data.db --master-key-file master_key --token-file token --port 7000
```

Run the Python demo in a second terminal, in the directory `plung/build/demo`:

```sh
export PYTHONPATH=../../sdk/python/src PLUNG_PORT=7000 PLUNG_TOKEN_FILE=token
python3 ../../sdk/python/examples/quickstart.py
```

### Windows

You need Python 3.11 or newer, Git, and Visual Studio 2022 or newer with the workload
"Desktop development with C++". Run everything in the **Developer PowerShell** of
Visual Studio. Build:

```powershell
git clone https://github.com/plungware/plung
cd plung
$env:VCPKG_ROOT = "$PWD\build\vcpkg"
git init $env:VCPKG_ROOT
git -C $env:VCPKG_ROOT fetch --depth 1 https://github.com/microsoft/vcpkg `
  (Get-Content vcpkg.json -Raw | ConvertFrom-Json).'builtin-baseline'
git -C $env:VCPKG_ROOT checkout FETCH_HEAD
& "$env:VCPKG_ROOT\bootstrap-vcpkg.bat" -disableMetrics
cmake --preset openssl-windows
cmake --build build/openssl-windows --config Release --target plung plungctl
```

Make the token and the master key, set up a database, and choose what to protect:

```powershell
New-Item -ItemType Directory build\demo
Copy-Item build\openssl-windows\src\*\Release\plung*.exe build\demo
cd build\demo
foreach ($name in "token", "master_key") {
  New-Item -ItemType File $name
  icacls $name /inheritance:r /grant:r "*S-1-3-4:F"
  $bytes = New-Object byte[] 32
  [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
  [IO.File]::WriteAllText("$PWD\$name", [Convert]::ToBase64String($bytes))
}
.\plung.exe --init --database data.db --master-key-file master_key
python -c "import sqlite3; sqlite3.connect('data.db').execute(
  'CREATE TABLE people(id INTEGER PRIMARY KEY, email TEXT, ssn TEXT, city TEXT)')"
.\plungctl.exe policy set people.email random --database data.db --master-key-file master_key
.\plungctl.exe policy set people.ssn deterministic --database data.db --master-key-file master_key
```

Start the daemon. It keeps running until you press Ctrl+C:

```powershell
.\plung.exe --database data.db --master-key-file master_key --token-file token --port 7000
```

Run the Python demo in a second PowerShell, in the directory `plung\build\demo`:

```powershell
$env:PYTHONPATH = "..\..\sdk\python\src"
$env:PLUNG_PORT = "7000"
$env:PLUNG_TOKEN_FILE = "token"
python ..\..\sdk\python\examples\quickstart.py
```

### What you see

```text
ada@example.org Turin
NOT_SEARCHABLE
```

The demo stores a person and finds it again by the `ssn`, which is encrypted in a way that
can be searched. Then it searches by `email`, which nobody can, and the daemon refuses
instead of answering wrongly. In `data.db` neither value can be read.

## Changelog

### Not released yet

- The daemon can listen on a [Unix domain socket](docs/transports.md#unix-domain-socket),
  a [named pipe](docs/transports.md#named-pipe) or with [TLS 1.3](docs/transports.md#tls),
  with `--listen` and also on several addresses. The port on loopback stays the default.
- Over a socket or a pipe, the system lets only the users connect that you name. Failed
  logins of one user do not delay another.
- `plung.connect()` and `plungctl --connect` take the same addresses. They check who the
  daemon is before they send the token.

### v1.1.0

- `plungctl rotate --reencrypt` lets the daemon
  [encrypt old values again](docs/installation.md#re-encryption-of-existing-values) after a key
  change, while applications go on. `--dry-run`, `--status` and `--stop` belong to it.
- Protocol version 1.1, with two messages that only `plungctl` uses. SDKs for version 1.0
  work as before.
- Audit event `ROTATE_REENCRYPT`.
- Fixed: a statement that arrived at the moment its transaction passed a time limit
  never got an answer, and the client waited until it gave up. It gets
  `TXN_ROLLED_BACK` now, as documented. v1.0.0 has this fault.

### v1.0.0

The first release:

- Daemon that listens on loopback only, with token authentication, rate
  limiting and version negotiation.
- Statements on an SQLite database: columns that the signed policy marks as
  protected are encrypted and decrypted on the way, and a statement that uses
  one in an unclear way is refused. Transactions, streamed results and time
  limits.
- Policy that is verified at every start; a change of the policy and the
  re-encryption of the data happen in one transaction.
- `plungctl` for operators: choose the protected columns, change keys, show the
  verified policy, and check and repair a database.
- Audit log of security events in the database. It is hash-chained, so changed
  or missing entries are found, and it contains no values.
- Setup of a database with `plung --init`, and a checked backup before every
  [upgrade](docs/upgrade.md).
- AES-256-GCM, and experimental deterministic encryption with AES-256-SIV, which
  allows searching for equal values.
- A key of its own for each protected column, which can be changed.
- [Python SDK](docs/python.md): a PEP 249 driver without dependencies, a dialect
  for SQLAlchemy, which also serves FastAPI, and a backend for Django.
- plung as a [service](docs/services.md): a unit for systemd, and a start by
  Windows itself, under an account that only the service has.
- Container image, with [examples](docs/container.md#example-with-an-application)
  for Docker Compose and Kubernetes.
- Keys do not stay on the stack after OpenSSL has used them, and the daemon
  ignores the OpenSSL configuration of the machine.
- Builds for Linux and Windows, with sanitizer and fuzzing runs in CI.
- Release pipeline for the documentation, the container image, the Python package
  and archives, with checksums and a proof of where they were built. A bad release can be
  [withdrawn](docs/rollback.md).
- Rules for [versions and compatibility](docs/versioning.md).
- Design proposals for v1.1 to v1.8.

## GitHub page

- Repository: <https://github.com/plungware/plung>
- Documentation site: <https://plungware.github.io/plung/>, always for
  the newest release
