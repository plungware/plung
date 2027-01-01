# Installing plung

This page takes you from nothing to a running daemon on Linux or Windows.

**plung is in development and not ready for real data.** There is no release to
download yet, so you build it from source, and there is no command yet to say
which columns are protected. The [status](development.md#status) lists what
works. Use this guide to try plung, not to protect anything.

| You want to | Go to |
| --- | --- |
| run plung on Linux | [Build on Linux](#build-on-linux), then [Set up and start on Linux](#set-up-and-start-on-linux) |
| run plung on Windows | [Build on Windows](#build-on-windows), then [Set up and start on Windows](#set-up-and-start-on-windows) |
| run plung in a container | [Container image](container.md) |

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
git clone https://github.com/plungware/plung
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
cmake --build build/openssl-linux --target plung
build/openssl-linux/src/core/plung --version
```

The first build takes several minutes because it includes OpenSSL.

## Build on Windows

You need Git and Visual Studio 2022 or newer with the workload "Desktop
development with C++", which includes CMake. Run all commands in the
**Developer PowerShell** of Visual Studio.

As on Linux, vcpkg builds the pinned OpenSSL:

```powershell
git clone https://github.com/plungware/plung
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
cmake --build build/openssl-windows --config Release --target plung
.\build\openssl-windows\src\core\Release\plung.exe --version
```

The first build takes several minutes because it includes OpenSSL.

## What the daemon needs

Three files, which belong to the user that runs the daemon:

| File | Contents |
| --- | --- |
| token file | base64 of exactly 32 random bytes, no trailing newline; clients present it |
| master key file | the same format; all other keys are derived from it or wrapped by it |
| database | SQLite; set up once with `--init` |

plung refuses a token or master key file that other users can read. The next
two sections create all three files.

**Keep a copy of the master key in a safe place.** Without it nothing in the
protected columns can be read again, by anyone.

`--init` creates the database, or adds plung's own tables to an existing SQLite
database and leaves everything else in it alone. It is the only way to do this:
the daemon never sets up a database in passing, because a wrong path would then
look like an empty one. A second `--init` changes nothing and fails.

## Set up and start on Linux

Run this once, in the directory `plung` that you built in:

```sh
plung=$PWD/build/openssl-linux/src/core/plung
mkdir -m 700 ~/plung-data
cd ~/plung-data
(umask 077
 head -c 32 /dev/urandom | base64 | tr -d '\n' > plung.token
 head -c 32 /dev/urandom | base64 | tr -d '\n' > plung.key)
$plung --init --database data.db --master-key-file plung.key
```

Then start the daemon:

```sh
$plung --database data.db --master-key-file plung.key --token-file plung.token --port 7000
```

Continue with [Check that it runs](#check-that-it-runs).

## Set up and start on Windows

Run this once in PowerShell, in the directory `plung` that you built in. Each
secret file is closed to other users before the secret is written to it:

```powershell
$plung = "$PWD\build\openssl-windows\src\core\Release\plung.exe"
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
& $plung --init --database data.db --master-key-file plung.key
```

`S-1-3-4` stands for the owner of the file, whatever the language of Windows.
Do not create the files with `>` or `Out-File`: they add bytes that plung does
not accept.

Then start the daemon:

```powershell
& $plung --database data.db --master-key-file plung.key --token-file plung.token --port 7000
```

## Check that it runs

The daemon prints one line and keeps running in the foreground:

```text
plung 1.0.0-dev listening on 127.0.0.1 port 7000
```

It listens on loopback only, so clients have to run on the same machine.
`--bind ::1` uses IPv6 loopback instead, and `--port 0` picks a free port.
`plung --help` lists all options.

Stop it with Ctrl+C, on Linux also with SIGTERM and on Windows also with
Ctrl+Break or by closing the console. Open transactions are rolled back.

While the daemon runs, no other program should write to the database. plung
notices a changed policy, but not a value that was replaced by another valid
one of the same column.

## If it does not start

plung refuses to start, and says why, if

- it was built without OpenSSL, as with the presets `debug` and `release`,
- a secret file is missing, malformed or accessible to other users,
- the database is missing, was not set up, or was written by a newer version,
- the stored policy was changed in any way, or the master key is not the one it
  was signed with,
- the database is from an older version and the
  [backup before the upgrade](upgrade.md) fails,
- another program uses the port.

It warns, and starts, if the master key could not be locked in memory or if a
column uses the experimental deterministic mode.

## Next steps

- [Upgrading and going back](upgrade.md): what happens to the database when you
  install another version.
- [What clients can do](development.md#what-clients-can-do): supported
  statements and limits.
- [Python SDK](python.md): connect an application.
- [Security model](v1/security.md): what plung protects against and what not.
