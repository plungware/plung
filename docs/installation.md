# Installation and operation

This guide describes how to install, configure and operate the daemon on Linux and
Windows: obtaining the programs, the initial setup, the selection of protected columns,
key rotation, the audit log, and diagnosis and repair.

The programs are available as a [release](#use-a-release) or can be built from source. The
subsequent steps are the same in both cases.

Before plung is used with production data, read which information
[remains visible](v1/security.md#11-disclosure-rules-principle-classified) in a protected
database and which [risks are accepted](v1/decisions.md#16-accepted-risks-of-v1). plung has
not been reviewed by an independent party.

| Objective | Sections |
| --- | --- |
| Run plung on Linux | [Use a release](#use-a-release) or [Build on Linux](#build-on-linux), then [Set up and start on Linux](#set-up-and-start-on-linux) |
| Run plung on Windows | [Use a release](#use-a-release) or [Build on Windows](#build-on-windows), then [Set up and start on Windows](#set-up-and-start-on-windows) |
| Run plung in a container | [Container image](container.md) |
| Start plung with the operating system | [Service installation](services.md) |

## Use a release

Every release has these files on its
[GitHub page](https://github.com/plungware/plung/releases):

| File | Contents |
| --- | --- |
| `plung-VERSION-linux-x64.tar.gz` | `plung` and `plungctl` for Linux on x86-64 with glibc 2.34 or newer, for example Debian 12, Ubuntu 22.04 or RHEL 9 |
| `plung-VERSION-windows-x64.zip` | `plung.exe` and `plungctl.exe` for 64-bit Windows 10, Windows Server 2016 or newer |
| `plung-VERSION-py3-none-any.whl`, `plung-VERSION.tar.gz` | the [Python SDK](python.md) |
| `plung-VERSION-docs.tar.gz` | this documentation as web pages |
| `SHA256SUMS` | the checksums of the other files |

OpenSSL and SQLite are inside the programs, so there is nothing else to install.

The commands below download a file and check that the pipeline of this repository has
built it from the tag of the release. They use the [GitHub CLI](https://cli.github.com),
which needs a GitHub account for the check: run `gh auth login` once.

### Download and check on Linux

```sh
version=1.1.0
file=plung-$version-linux-x64.tar.gz
gh release download "v$version" --repo plungware/plung --pattern "$file"
gh attestation verify "$file" --repo plungware/plung \
  --signer-workflow plungware/plung/.github/workflows/pipeline.yml \
  --source-ref "refs/tags/v$version"
```

If the last command fails, stop here and do not unpack the file. Otherwise:

```sh
tar -xzf "$file"
cd "plung-$version-linux-x64"
./plung --version
```

Continue in this directory with [Set up and start on Linux](#set-up-and-start-on-linux).

### Download and check on Windows

In PowerShell:

```powershell
$version = "1.1.0"
$file = "plung-$version-windows-x64.zip"
gh release download "v$version" --repo plungware/plung --pattern $file
gh attestation verify $file --repo plungware/plung `
  --signer-workflow plungware/plung/.github/workflows/pipeline.yml `
  --source-ref "refs/tags/v$version"
```

If the last command fails, stop here and do not unpack the file. Otherwise:

```powershell
Expand-Archive $file -DestinationPath .
cd "plung-$version-windows-x64"
.\plung.exe --version
```

The programs carry no Windows signature, so Windows may warn you when you start them.
Continue in this directory with
[Set up and start on Windows](#set-up-and-start-on-windows).

### Scope of the checksums

`sha256sum --check --ignore-missing SHA256SUMS` only finds a damaged download: whoever
can replace a file can replace the checksums as well. On Windows, compare with
`Get-FileHash`.

## Build on Linux

You need Git, CMake 3.25 or newer and a C and C++ compiler. On Debian or Ubuntu:

```sh
sudo apt-get install ca-certificates cmake curl g++ gcc git libc6-dev \
  linux-libc-dev make ninja-build perl pkgconf tar unzip zip
```

plung is linked with a pinned version of OpenSSL, which
[vcpkg](https://github.com/microsoft/vcpkg) builds from source. Get plung, and
vcpkg at the commit that plung expects:

```sh
git clone --branch v1.1.0 https://github.com/plungware/plung
cd plung
export VCPKG_ROOT=$HOME/vcpkg
baseline=$(sed -n 's/.*"builtin-baseline": "\([0-9a-f]*\)".*/\1/p' vcpkg.json)
git init "$VCPKG_ROOT"
git -C "$VCPKG_ROOT" fetch --depth 1 https://github.com/microsoft/vcpkg "$baseline"
git -C "$VCPKG_ROOT" checkout FETCH_HEAD
"$VCPKG_ROOT/bootstrap-vcpkg.sh" -disableMetrics
```

If you use vcpkg already, choose another directory for `VCPKG_ROOT`, so that
your own checkout stays as it is. Then build:

```sh
cmake --preset openssl-linux
cmake --build build/openssl-linux --target plung plungctl
```

The first build takes several minutes because it includes OpenSSL. Put the two programs
into one directory:

```sh
mkdir build/programs
cp build/openssl-linux/src/core/plung build/openssl-linux/src/ctl/plungctl build/programs/
cd build/programs
./plung --version
```

Continue in this directory with [Set up and start on Linux](#set-up-and-start-on-linux).

## Build on Windows

You need Git and Visual Studio 2022 or newer with the workload "Desktop
development with C++", which includes CMake. Run all commands in the
**Developer PowerShell** of Visual Studio.

As on Linux, vcpkg builds the pinned OpenSSL:

```powershell
git clone --branch v1.1.0 https://github.com/plungware/plung
cd plung
$env:VCPKG_ROOT = "$HOME\vcpkg"
$baseline = (Get-Content vcpkg.json -Raw | ConvertFrom-Json).'builtin-baseline'
git init $env:VCPKG_ROOT
git -C $env:VCPKG_ROOT fetch --depth 1 https://github.com/microsoft/vcpkg $baseline
git -C $env:VCPKG_ROOT checkout FETCH_HEAD
& "$env:VCPKG_ROOT\bootstrap-vcpkg.bat" -disableMetrics
```

If you use vcpkg already, choose another directory for `VCPKG_ROOT`, so that
your own checkout stays as it is. Then build:

```powershell
cmake --preset openssl-windows
cmake --build build/openssl-windows --config Release --target plung plungctl
```

The first build takes several minutes because it includes OpenSSL. Put the two programs
into one directory:

```powershell
New-Item -ItemType Directory build\programs
Copy-Item build\openssl-windows\src\*\Release\plung*.exe build\programs
cd build\programs
.\plung.exe --version
```

Continue in this directory with
[Set up and start on Windows](#set-up-and-start-on-windows).

## Required files

The daemon requires three files, which must belong to the user that runs it:

| File | Contents |
| --- | --- |
| token file | base64 of exactly 32 random bytes, no trailing newline; clients present it |
| master key file | the same format; all other keys are derived from it or wrapped by it |
| database | SQLite; set up once with `--init` |

plung refuses a token or master key file that other users can read: on Linux the
mode has to be `0600`, and on Windows nobody but the user, the system and
administrators may be in the access list. The next two sections create all three
files.

**Keep a copy of the master key in a safe place**, and not next to the copies of
the database. Without it nothing in the protected columns can be read again, by
anyone. With it and a copy of the database, everything can.

There are no default locations, so that a wrong path cannot go unnoticed: every
path is an option. These are the ones this documentation uses:

| | To try plung | Service on Linux | Service on Windows | Container |
| --- | --- | --- | --- | --- |
| secrets | `~/plung-data` | `/etc/plung` | `$env:ProgramData\plung` | `/run/plung` |
| database | `~/plung-data` | `/var/lib/plung` | `$env:ProgramData\plung\data` | `/var/lib/plung` |

An application under another account gets a token file of its own, with the same
content and the same rules. Never give it the master key. Put neither into an
environment variable, a command line or a repository.

To replace the token, write a new one, restart the daemon and give the copies to
the applications. The keys of the columns are replaced with `plungctl`, see
[Key rotation](#key-rotation).

`--init` creates the database, or adds plung's own tables to an existing SQLite
database and leaves everything else in it alone. It is the only way to do this:
the daemon never sets up a database in passing, because a wrong path would then
look like an empty one. A second `--init` changes nothing and fails.

## Set up and start on Linux

Run this once, in the directory with `plung` and `plungctl`. The first line lets you call
both from everywhere, until you close the terminal:

```sh
export PATH="$PWD:$PATH"
mkdir -m 700 ~/plung-data
cd ~/plung-data
(umask 077
 head -c 32 /dev/urandom | base64 | tr -d '\n' > plung.token
 head -c 32 /dev/urandom | base64 | tr -d '\n' > plung.key)
plung --init --database data.db --master-key-file plung.key
```

Then start the daemon:

```sh
plung --database data.db --master-key-file plung.key --token-file plung.token --port 7000
```

Continue with [Verify the operation](#verify-the-operation).

## Set up and start on Windows

Run this once in PowerShell, in the directory with `plung.exe` and `plungctl.exe`. The
first line lets you call both from everywhere, until you close the window. Each secret
file is closed to other users before the secret is written to it:

```powershell
$env:PATH = "$PWD;$env:PATH"
New-Item -ItemType Directory "$HOME\plung-data"
cd "$HOME\plung-data"
foreach ($name in "plung.token", "plung.key") {
  $path = Join-Path $PWD $name
  New-Item -ItemType File $path
  icacls $path /inheritance:r /grant:r "*S-1-3-4:F"
  $bytes = New-Object byte[] 32
  [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
  [IO.File]::WriteAllText($path, [Convert]::ToBase64String($bytes))
}
plung --init --database data.db --master-key-file plung.key
```

`S-1-3-4` stands for the owner of the file, whatever the language of Windows.
Do not create the files with `>` or `Out-File`: they add bytes that plung does
not accept.

Then start the daemon:

```powershell
plung --database data.db --master-key-file plung.key --token-file plung.token --port 7000
```

## Verify the operation

The daemon prints one line and keeps running in the foreground:

```text
plung 1.1.0 listening on 127.0.0.1 port 7000
```

It listens on loopback only, so clients have to run on the same machine.
`--bind ::1` uses IPv6 loopback instead, and `--port 0` picks a free port.
`plung --help` lists all options.

Every program on the machine can connect to this port, and only the token keeps it out. A
Unix domain socket or a named pipe lets only the users connect that you name:
[Connections](transports.md).

Next, [select the protected columns](#select-the-protected-columns).

Stop it with Ctrl+C, on Linux also with SIGTERM and on Windows also with
Ctrl+Break or by closing the console. Open transactions are rolled back.

While the daemon runs, no other program should write to the database. plung
notices a changed policy, but not a value that was replaced by another valid
one of the same column.

## Select the protected columns

The daemon encrypts the columns that the policy names, and no others. `plungctl` sets the
policy, while the daemon is stopped. The table has to exist: a new database has none
until an application creates it through plung, as the
[example for Python](python.md#3-store-and-read) does.

Run this in the directory of the database, on Linux and Windows:

```sh
plungctl policy set users.ssn random --database data.db --master-key-file plung.key
```

Write the names in lower case. Values that are in the column already are encrypted in
the same step; if anything fails, nothing is changed.

| Mode | Use it for |
| --- | --- |
| `random` | values that applications do not search for; equal values have different ciphertexts (AES-256-GCM) |
| `deterministic` | values that applications look up with `=`; **experimental**, and anyone who can read the database can see which values are equal (AES-256-SIV) |
| `plaintext` | columns that are not protected |

To remove the protection of a column, add `--allow-plaintext`: this decrypts
all its values. The option is there so that it cannot happen by mistake.
A change does not reach copies: a backup from before a column was protected still
holds its plaintext.

### Columns that cannot be protected

`plungctl` refuses

- both ends of a foreign key,
- columns with a default value other than `NULL`, and generated columns,
- `INTEGER` columns of a primary key,
- in the mode `random`, all columns of a primary key or a `UNIQUE` constraint,
- in a `STRICT` table, columns of another type than `BLOB` or `ANY`.

A `CHECK` constraint sees the ciphertext. If that breaks it, the change fails.

**A database has room for 64 keys**, old ones included, and every protected column has at
least one. So at most 64 columns can be protected. Leave room for one more key, or you
cannot [rotate the keys](#key-rotation).

### Commands and the daemon

Most commands work on the file itself and have no connection to the daemon:

| Command | The daemon |
| --- | --- |
| `policy set TABLE.COLUMN MODE` | must be stopped |
| `rotate --add TABLE.COLUMN` | must be stopped |
| `rotate --retire` | must be stopped |
| `doctor --restore --from PATH` | must be stopped |
| `inspect` | may run |
| `rotate --check` | may run |
| `rotate --reencrypt --dry-run` | may run |
| `audit --verify`, `audit --list` | may run |
| `doctor` | may run |

plungctl makes sure of that: while the daemon or any other program has the
database open, the first four refuse to work, and while one of them works, the
daemon does not start. This is a file lock, so keep the database on a local
disk. Network file systems do not lock reliably.

These ask the daemon, so it must run, and they need `--port` and `--token-file` in place
of `--database`. For a daemon that does not listen on a port, `--connect` takes its
[address](transports.md#addresses):

| Command | Also needs |
| --- | --- |
| `rotate --reencrypt` | `--master-key-file` |
| `rotate --status` | |
| `rotate --stop` | `--master-key-file` |

`plungctl inspect` shows the policy and the keys, but only after it has verified
them. All commands of the first table but `audit` need `--database` and
`--master-key-file`; `audit` needs only `--database`.

## Key rotation

Each protected column has a key of its own, wrapped by the master key. To give a
column a new one:

1. Stop the daemon and run `plungctl rotate --add users.ssn`. In a `deterministic`
   column this encrypts all values with the new key at once, because searching needs a
   single key: go on with step 4. In a `random` column only new values get the new key;
   old ones stay readable.
2. Start the daemon and let it encrypt the old values again:

   ```sh
   plungctl rotate --reencrypt --port 7000 --token-file plung.token --master-key-file plung.key
   plungctl rotate --status --port 7000 --token-file plung.token
   ```

   The first command returns at once. Repeat the second until it says `done`.
   Applications go on meanwhile; see [below](#re-encryption-of-existing-values).
3. `plungctl rotate --check` counts the values under each key. It looks only at
   their headers and decrypts nothing. Exit code 3 means that some values still
   use an old key.
4. When it reports none, stop the daemon and run `plungctl rotate --retire`. It
   counts again, refuses while any value needs an old key, and removes the old
   keys for good. Backups from before that can still be read, because each
   backup contains its keys.

Do this at the latest after 4 billion values (2^32) were written to one column.
plung does not count them. At 1,000 values per second that takes seven weeks.

The master key itself cannot be changed yet.

### Re-encryption of existing values

`rotate --reencrypt` starts a job in the daemon. It works through all `random` columns,
or with `--column users.ssn` through one, in small steps between the statements of the
applications. Triggers do not fire, and a value that an application changes meanwhile
stays as the application wrote it.

- `--dry-run`, with `--database` in place of `--port` and `--token-file`, counts what there
  is to do.
- `--max-rows-per-second 1000` slows it down if the machine is busy.
- `rotate --stop` ends it after the current step. What is done stays done, and the next
  start goes on with the rest. The same goes for a restart of the daemon, which ends the
  job: start it again.
- `deterministic` columns are left out, because all their values have to change at once.
  With `--include-deterministic` each of them gets a new key and is encrypted again, as
  with `rotate --add`, but without stopping the daemon. All writes wait meanwhile, and
  fail if that takes longer than they may wait. `--dry-run` shows how many values it is.

If `--status` ends with exit code 4, some values could not be decrypted. They were left as
they are, and it lists their rows. `--retire` refuses to work as long as they are there:
restore them from a backup, or write them again.

**If a key may have leaked**, the old ciphertext has to go, too. Shortly after the job has
ended, the files of the database have none of it. It is still in every older copy: delete backups and
snapshots that have it, and make new ones after `--retire`. If other programs have
written to the database, also stop the daemon and run `VACUUM` in the `sqlite3` program.

## Audit log

The daemon and `plungctl` write security events into the database: logins,
failed logins, changes of the policy, refused statements, values that could not
be decrypted, and work on the keys. Entries have names of columns and numbers,
never a value, SQL or a key.

```sh
plungctl audit --list --last 20 --database data.db
plungctl audit --verify --database data.db
```

Every entry contains a hash over the one before it. `--verify` computes them
all again and names the first entry that does not fit.

**Scope of the verification.** It detects entries that were changed, removed or
put in between. But the hashes need no key, so whoever can write to the
database and knows plung can also compute a new chain, or cut off the end
together with its hash, and `--verify` accepts that. To notice this as well,
note down the hash of the last entry regularly, somewhere those people cannot
write to. `--verify` prints it, and `--list` shows the hash of every entry: the
one you noted must still be there, with the same number.

The log keeps 100,000 entries or 64 MiB. Then the oldest 1 % is deleted, and an
entry `AUDIT_OVERFLOW` says how many were deleted and up to which number.

Statements never wait for the log. Events are collected in memory and written in
between, usually within a fraction of a second, but not while a client has a
transaction open. This has three consequences:

- If the daemon is killed or the machine stops, the last events may be missing.
  At a normal stop they are written.
- If the log cannot be written, for example because the disk is full or another
  program locks the database, the daemon goes on, prints a warning and keeps up
  to 10,000 events until it works again. Then the oldest ones are dropped, and
  an entry `AUDIT_OVERFLOW` says how many.
- If they still cannot be written when the daemon stops, it says that they are
  lost.

A daemon that refuses to start because the policy was changed says so on the
console only. It does not write to a database that failed verification.

## Diagnosis and repair

`plungctl doctor` checks the key file, the database file, the signed policy, the
protected values and the audit log. With `--port 7000 --token-file plung.token`
it also logs in to the running daemon, once. After five failed logins the daemon
refuses all logins for a second; `doctor` then ends with exit code 6 and does not
try again. Wait, and identify the client that fails.

Keep copies of the database: stop the daemon and copy the file, or use the
`.backup` command of the `sqlite3` program while it runs. If plung's own data is
damaged, a copy can help:

```sh
plungctl doctor --restore --from copy.db --database data.db --master-key-file plung.key
```

This puts the policy and the keys of the copy back, and the recorded end of the
audit log. It verifies the copy first, and it refuses if the policy has changed
since the copy was made or if the values do not belong to these keys. Then
restore the complete copy as in [Restore an earlier version](upgrade.md#restore-an-earlier-version).
Entries of the audit log are never repaired. A break in it is evidence, so keep
a copy of the damaged file before you repair anything.

### Exit codes of plungctl

| Code | Meaning |
| --- | --- |
| 0 | done |
| 1 | failed; the message says why |
| 2 | wrong arguments, or `--allow-plaintext` is missing |
| 3 | values still use an old key |
| 4 | the policy, the values or the audit log failed verification |
| 5 | another program uses the database |
| 6 | the daemon refuses logins for a while |

Messages never repeat an argument, in case a secret got there by mistake.

## Startup failures

plung refuses to start, and reports the reason, if

- it was built without OpenSSL, as with the presets `debug` and `release`,
- a secret file is missing, malformed or accessible to other users,
- the database is missing, was not set up, or was written by a newer version,
- the stored policy was changed in any way, or the master key is not the one it
  was signed with,
- the database is from an older version and the
  [backup before the upgrade](upgrade.md) fails,
- `plungctl` is changing the database,
- the end of the audit log is not recorded,
- another program uses the port.

It warns, and starts, if the master key could not be locked in memory or if a
column uses the experimental deterministic mode.

## Related documents

- [Service installation](services.md): operation under systemd or as a Windows service,
  with a dedicated account.
- [Upgrade and restoration](upgrade.md): effect of a new version on the database.
- [Withdrawn releases](rollback.md): version pinning and the withdrawal of a release.
- [Supported statements and limits](statements.md): SQL that the daemon accepts.
- [Python SDK](python.md): connection of an application.
- [Security model](v1/security.md): protection that plung provides, and its boundaries.
