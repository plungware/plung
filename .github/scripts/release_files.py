"""The archives of a release: make them, and check them before they are published.

    release_files.py pack --platform linux-x64|windows-x64 --plung FILE
                          --plungctl FILE --openssl-license FILE --out DIRECTORY
    release_files.py check ARCHIVE

pack writes the same bytes for the same files: the order, the owner and the
time of the entries are fixed. The time is SOURCE_DATE_EPOCH, or 1980.

check unpacks the archive in a temporary directory. It fails if a file is missing
or not expected, if a program needs a library that is not part of every system,
or, on the system the programs are for, if they do not start or report another
version. tests/python/test_hardening.py checks how they were compiled.
"""

import argparse
import gzip
import io
import os
import platform
import re
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OLDEST_TIME = 315532800  # 1980-01-01, the first time that a ZIP file can hold

#: Nothing of these has to be installed. OpenSSL and the C runtime of Visual
#: Studio would show up as additional names.
LIBRARIES = {
    "linux-x64": {"libc.so.6", "libm.so.6", "ld-linux-x86-64.so.2"},
    "windows-x64": {"kernel32.dll", "advapi32.dll", "ws2_32.dll", "crypt32.dll", "user32.dll"},
}
#: The oldest glibc the programs run with, as docs/installation.md says.
GLIBC = (2, 34)


def version():
    header = (ROOT / "include/plung/plung_version.h").read_text(encoding="utf-8")
    return re.search(r'^#define PLUNG_VERSION_STRING "(.+)"$', header, re.MULTILINE)[1]


def programs(system):
    return ["plung.exe", "plungctl.exe"] if system == "windows-x64" else ["plung", "plungctl"]


def other_files(system):
    """{name in the archive: file in the repository}"""
    files = {"LICENSE": "LICENSE", "NOTICE": "NOTICE"}
    if system == "linux-x64":
        files["plung.service"] = "packaging/systemd/plung.service"
    return files


def readme(system):
    names = programs(system)
    lines = [
        (names[0], "the daemon"),
        (names[1], "the tool for operators"),
        ("LICENSE-OpenSSL.txt", "the license of OpenSSL"),
    ]
    needs = f"It needs Linux on x86-64 with glibc {GLIBC[0]}.{GLIBC[1]} or newer."
    if system == "windows-x64":
        needs = "It needs 64-bit Windows 10, Windows Server 2016 or newer."
    else:
        lines.insert(2, ("plung.service", "an example of a unit for systemd"))
    number = version()
    values = {
        "VERSION": number,
        "PLATFORM": system,
        "FILES": "\n" + "".join(f"  {name:<20} {what}\n" for name, what in lines),
        "NEEDS": needs,
        "REF": "main" if "-" in number else f"v{number}",
    }
    text = (ROOT / "packaging/archive/README.txt").read_text(encoding="utf-8")
    text = re.sub("@([A-Z]+)@", lambda match: values[match[1]], text)
    return text.replace("\n", "\r\n" if system == "windows-x64" else "\n").encode()


def pack(options):
    """Returns the path of the archive."""
    system = options.platform
    name = f"plung-{version()}-{system}"
    content = {
        programs(system)[0]: options.plung.read_bytes(),
        programs(system)[1]: options.plungctl.read_bytes(),
        "LICENSE-OpenSSL.txt": options.openssl_license.read_bytes(),
        "README.txt": readme(system),
    }
    for target, source in other_files(system).items():
        content[target] = (ROOT / source).read_bytes()
    when = max(int(os.environ.get("SOURCE_DATE_EPOCH", OLDEST_TIME)), OLDEST_TIME)
    options.out.mkdir(parents=True, exist_ok=True)
    if system == "windows-x64":
        path = options.out / f"{name}.zip"
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
            for file in sorted(content):
                entry = zipfile.ZipInfo(f"{name}/{file}", time.gmtime(when)[:6])
                entry.compress_type = zipfile.ZIP_DEFLATED
                entry.create_system = 0
                archive.writestr(entry, content[file])
        return path
    path = options.out / f"{name}.tar.gz"
    # gzip by hand, because tarfile would write the current time into its header.
    with (
        path.open("wb") as raw,
        gzip.GzipFile("", "wb", mtime=when, fileobj=raw) as packed,
        tarfile.open(fileobj=packed, mode="w", format=tarfile.USTAR_FORMAT) as archive,
    ):
        for file in sorted(content):
            entry = tarfile.TarInfo(f"{name}/{file}")
            entry.size = len(content[file])
            entry.mode = 0o755 if file in programs(system) else 0o644
            entry.mtime = when
            archive.addfile(entry, io.BytesIO(content[file]))
    return path


def unpack(path, directory):
    """Returns {name: bytes}, and writes the files. Names with a path in them, links
    and the like are refused."""
    top = path.name.removesuffix(".zip").removesuffix(".tar.gz")
    content = {}
    if path.suffix == ".zip":
        with zipfile.ZipFile(path) as archive:
            entries = [(entry.filename, archive.read(entry)) for entry in archive.infolist()]
    else:
        with tarfile.open(path, "r:gz") as archive:
            members = archive.getmembers()
            assert all(member.isreg() for member in members), "not only files"
            entries = [(member.name, archive.extractfile(member).read()) for member in members]
    for full, data in entries:
        directory_name, _, name = full.partition("/")
        assert directory_name == top, f"{full} is not in {top}"
        assert re.fullmatch(r"[A-Za-z][A-Za-z0-9.-]*", name), f"unexpected name {full}"
        assert name not in content, f"{full} twice"
        content[name] = data
        (directory / name).write_bytes(data)
        (directory / name).chmod(0o755 if name.startswith("plung") else 0o644)
    return content


# --- what a program needs ---------------------------------------------------


def text_at(data, offset):
    return data[offset : data.index(b"\0", offset)].decode("ascii")


def elf_needs(data):
    """(names of libraries, versions of glibc) of a Linux program"""
    assert data[:6] == b"\x7fELF\x02\x01", "not a 64-bit Linux program"
    offset, size, count = (
        struct.unpack_from("<Q", data, 40)[0],
        *struct.unpack_from("<HH", data, 58),
    )
    sections = [struct.unpack_from("<IIQQQQII", data, offset + i * size) for i in range(count)]
    libraries, versions = set(), set()
    for _, kind, _, _, start, length, link, _ in sections:
        if kind not in (6, 0x6FFFFFFE):
            continue
        strings = sections[link][4]
        if kind == 6:  # dynamic section: entries of a tag and a value
            for tag, value in struct.iter_unpack("<QQ", data[start : start + length]):
                if tag == 1:
                    libraries.add(text_at(data, strings + value))
            continue
        here = start  # needed versions: one record per library, each with a list
        while True:
            _, number, _, first, following = struct.unpack_from("<HHIII", data, here)
            at = here + first
            for _ in range(number):
                _, _, _, name, step = struct.unpack_from("<IHHII", data, at)
                versions.add(text_at(data, strings + name))
                at += step
            if not following:
                break
            here += following
    assert libraries, "no library at all: the listing cannot be right"
    return libraries, versions


def pe_needs(data):
    """names of the libraries of a Windows program, also those loaded late"""
    header = struct.unpack_from("<I", data, 60)[0]
    assert data[header : header + 4] == b"PE\0\0", "not a Windows program"
    sections, optional_size = struct.unpack_from("<H12xH", data, header + 6)
    optional = header + 24
    assert struct.unpack_from("<H", data, optional)[0] == 0x20B, "not a 64-bit program"

    def at(address):
        for i in range(sections):
            size, virtual, raw_size, raw = struct.unpack_from(
                "<IIII", data, optional + optional_size + i * 40 + 8
            )
            if virtual <= address < virtual + max(size, raw_size):
                return raw + address - virtual
        raise AssertionError(f"no section has the address {address:#x}")

    found = set()
    for directory, entry_size, name_offset in ((1, 20, 12), (13, 32, 4)):
        address = struct.unpack_from("<I", data, optional + 112 + directory * 8)[0]
        if not address:
            continue
        entry = at(address)
        while name := struct.unpack_from("<I", data, entry + name_offset)[0]:
            found.add(text_at(data, at(name)).lower())
            entry += entry_size
    assert "kernel32.dll" in found, "no kernel32.dll: the listing cannot be right"
    return found


def check_needs(system, data):
    if system == "windows-x64":
        found = pe_needs(data)
    else:
        found, versions = elf_needs(data)
        for name in versions:
            number = re.fullmatch(r"GLIBC_(\d+)\.(\d+)(\.\d+)?", name)
            assert number, f"needs {name}"
            assert (int(number[1]), int(number[2])) <= GLIBC, f"needs a newer glibc: {name}"
    unexpected = found - LIBRARIES[system]
    assert not unexpected, f"needs {', '.join(sorted(unexpected))}"
    return sorted(found)


def check(path):
    match = re.fullmatch(r"plung-(.+)-(linux-x64|windows-x64)(\.tar\.gz|\.zip)", path.name)
    assert match, "the name of the archive is wrong"
    number, system = match[1], match[2]
    assert number == version(), f"the archive is {number}, the source is {version()}"
    with tempfile.TemporaryDirectory() as directory:
        content = unpack(path, Path(directory))
        wanted = {*programs(system), *other_files(system), "LICENSE-OpenSSL.txt", "README.txt"}
        assert set(content) == wanted, f"wrong files: {sorted(set(content) ^ wanted)}"
        for target, source in other_files(system).items():
            assert content[target] == (ROOT / source).read_bytes(), f"{target} was changed"
        assert b"Apache License" in content["LICENSE-OpenSSL.txt"], (
            "not the license of OpenSSL"
        )
        assert content["README.txt"] == readme(system), "README.txt was changed"
        here = {"Linux": "linux-x64", "Windows": "windows-x64"}.get(platform.system())
        for name in programs(system):
            print(f"{path.name}: {name} needs {', '.join(check_needs(system, content[name]))}")
            if here != system:
                continue
            done = subprocess.run(
                [str(Path(directory) / name), "--version"],
                capture_output=True,
                text=True,
                timeout=60,
                check=True,
            )
            expected = f"{name.removesuffix('.exe')} {number}\n"
            assert done.stdout == expected, f"{name} says {done.stdout!r}"
    if here != system:
        print(f"{path.name}: not started, because this is not {system}")
    print(f"{path.name}: OK")


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    packing = commands.add_parser("pack")
    packing.add_argument("--platform", choices=sorted(LIBRARIES), required=True)
    for name in ("plung", "plungctl", "openssl-license", "out"):
        packing.add_argument(f"--{name}", type=Path, required=True)
    checking = commands.add_parser("check")
    checking.add_argument("archive", type=Path)
    options = parser.parse_args()
    if options.command == "pack":
        print(pack(options))
        return 0
    try:
        check(options.archive)
    except AssertionError as error:
        print(f"{options.archive.name}: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
