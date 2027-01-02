# Reproducible builds

A build is reproducible if independent builds of the same source produce identical bytes.
Neither party then has to trust the machine of the other. This guide describes how to
rebuild the programs of a release, and states which builds have been compared.

Verification of the origin of a file does not require a rebuild: the
[installation guide](installation.md#use-a-release) describes how to verify its provenance.

## Comparison results

| File | Result |
| --- | --- |
| `plung` and `plungctl` for Linux | The same bytes from two builds with `docker build` and no cache, each in a builder of its own on the same machine. |
| `plung.exe` and `plungctl.exe` for Windows | The same bytes from builds in different directories and with an OpenSSL built twice. All on one machine, with the same compiler and vcpkg in the same directory. |
| The archives | The same bytes for the same programs: order, owner and time of the entries are fixed. |
| The Python package, the image, the documentation | Not reproducible. The Python package has the times of the source files in it, and an image the time of its build. |

Builds on two different machines have not been compared, and no check in CI compares two
builds.

## Factors that affect the output

- **Linux.** The Dockerfile names the base image by its digest and OpenSSL by the
  baseline of vcpkg. But the compiler comes from the Debian 12 archive, which is
  updated from time to time. A later build may use another version and produce other bytes.
- **Windows.** The compiler, the linker and the Windows SDK are those of the machine. The
  path of vcpkg is in the programs, because OpenSSL stores the names of some source files.
  The log of the pipeline shows both, as long as GitHub keeps it.

## Linux

The programs of the archive are the ones of the image:

```sh
git clone --branch v1.2.0 https://github.com/plungware/plung
cd plung
docker build --platform linux/amd64 --no-cache --tag plung:again .
container=$(docker create plung:again)
mkdir again
docker cp "$container:/usr/bin/plung" again/
docker cp "$container:/usr/bin/plungctl" again/
docker cp "$container:/usr/share/doc/openssl/copyright" again/
docker rm "$container"
sha256sum again/*
```

Compare that with the files in the archive of the release. To get the whole archive:

```sh
python3 .github/scripts/release_files.py pack --platform linux-x64 --out again \
  --plung again/plung --plungctl again/plungctl --openssl-license again/copyright
```

## Windows

Build as in the [installation guide](installation.md#build-on-windows), with the same
version of Visual Studio as the pipeline, and with vcpkg in the directory that its log
shows. Then:

```powershell
Get-FileHash build\openssl-windows\src\core\Release\plung.exe
Get-FileHash build\openssl-windows\src\ctl\Release\plungctl.exe
```

The linker option `/Brepro` puts a hash of the content where the time of the build would be.
