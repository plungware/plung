"""The protection that the compiler and the linker give, and the rules for the C
code that no compiler checks (docs/v1/security.md, section 8).

The flags are in cmake/PlungCompilerFlags.cmake, but a flag proves little: this
reads the executables that were built, and the command of every source file.
"""

import json
import os
import re
import shlex
import struct
import subprocess
import xml.etree.ElementTree as ElementTree
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
BUILD = Path(os.environ["PLUNG_BUILD_DIR"])
CONFIG = os.environ["PLUNG_BUILD_CONFIG"]
OPTIMIZED = CONFIG in ("Release", "RelWithDebInfo", "MinSizeRel")


@pytest.fixture(params=["PLUNG_BIN", "PLUNGCTL_BIN"])
def binary(request):
    return Path(os.environ[request.param]).read_bytes()


# --- executables ------------------------------------------------------------


def elf(data):
    """(segments as (type, flags), dynamic entries, names of dynamic symbols)"""
    assert data[4:6] == b"\x02\x01", "not a 64-bit little-endian file"
    offset, size, count = (
        struct.unpack_from("<Q", data, 32)[0],
        *struct.unpack_from("<HH", data, 54),
    )
    headers = [struct.unpack_from("<IIQQQQQQ", data, offset + i * size) for i in range(count)]

    def at(address):
        for kind, _, start, virtual, _, length, _, _ in headers:
            if kind == 1 and virtual <= address < virtual + length:
                return start + address - virtual
        raise AssertionError(f"no segment has the address {address:#x}")

    dynamic = {}
    for kind, _, start, _, _, length, _, _ in headers:
        if kind == 2:
            entries = struct.iter_unpack("<QQ", data[start : start + length])
            dynamic.update(reversed([entry for entry in entries if entry[0]]))
    strings = data[at(dynamic[5]) :][: dynamic[10]]
    names = {name.decode("ascii", "replace") for name in strings.split(b"\0")}
    return [(header[0], header[1]) for header in headers], dynamic, names


def check_elf(data):
    segments, dynamic, names = elf(data)
    kinds = {kind for kind, _ in segments}
    write, execute = 2, 1
    assert struct.unpack_from("<H", data, 16)[0] == 3, "no address of its own choice (PIE)"
    assert dynamic.get(0x6FFFFFFB, 0) & 0x08000000, "not marked as PIE"
    assert 0x6474E552 in kinds, "no RELRO"
    assert dynamic.get(0x6FFFFFFB, 0) & 1, "symbols are bound late, so RELRO is partial"
    assert 0x6474E551 in kinds, "the stack may be executable"
    assert not [s for s in segments if s[1] & write and s[1] & execute], "writable code"
    assert 22 not in dynamic, "relocations in the code"
    assert "__stack_chk_fail" in names, "no stack protector"
    if OPTIMIZED:
        assert "__memcpy_chk" in names, "no _FORTIFY_SOURCE"


def pe(data):
    """(characteristics, the load configuration)"""
    header = struct.unpack_from("<I", data, 60)[0]
    assert data[header : header + 4] == b"PE\0\0"
    sections, optional_size = struct.unpack_from("<H12xH", data, header + 6)
    optional = header + 24
    assert struct.unpack_from("<H", data, optional)[0] == 0x20B, "not a 64-bit file"
    characteristics = struct.unpack_from("<H", data, optional + 70)[0]
    address = struct.unpack_from("<I", data, optional + 112 + 10 * 8)[0]
    for i in range(sections):
        size, virtual, raw_size, raw = struct.unpack_from(
            "<IIII", data, optional + optional_size + i * 40 + 8)
        if virtual <= address < virtual + max(size, raw_size):
            return characteristics, data[raw + address - virtual :][:320]
    raise AssertionError("no load configuration")


def check_pe(data):
    characteristics, config = pe(data)
    for bit, what in ((0x20, "64-bit addresses for ASLR"), (0x40, "ASLR"),
                      (0x100, "a stack and heap without code"), (0x4000, "Control Flow Guard")):
        assert characteristics & bit, f"without {what}"
    assert struct.unpack_from("<Q", config, 88)[0], "no security cookie"
    functions, flags = struct.unpack_from("<QI", config, 136)
    assert flags & 0x100 and flags & 0x400 and functions > 100, "calls are not guarded"


def test_executables(binary):
    if binary[:4] == b"\x7fELF":
        check_elf(binary)
    else:
        check_pe(binary)


# --- commands ---------------------------------------------------------------


def sources():
    found = list((ROOT / "src").rglob("*.c"))  # SQLite is not ours and not in there
    assert len(found) > 40
    return found


def commands():
    """{source file: arguments}, from Ninja or Make"""
    found = {}
    for entry in json.loads((BUILD / "compile_commands.json").read_text("utf-8")):
        text = entry["command"]
        words = text.split() if "cl.exe" in text else shlex.split(text)
        found[Path(entry["file"]).resolve()] = words
    return found


def projects():
    """{source file: settings}, from Visual Studio"""
    space = "{http://schemas.microsoft.com/developer/msbuild/2003}"
    found = {}
    for project in BUILD.rglob("*.vcxproj"):
        root = ElementTree.parse(project).getroot()
        files = [item.get("Include") for item in root.iter(f"{space}ClCompile")]
        if not any(files):
            continue
        for group in root.iter(f"{space}ItemDefinitionGroup"):
            if f"'{CONFIG}|" in group.get("Condition", ""):
                settings = {item.tag.removeprefix(space): item.text
                            for item in group.find(f"{space}ClCompile")}
                found.update({Path(file).resolve(): settings for file in files if file})
    return found


def test_every_source_file_is_protected():
    if (BUILD / "compile_commands.json").exists():
        known = commands()
        sample = next(iter(known.values()))
        if "cl.exe" in " ".join(sample):
            wanted = {"/W4", "/WX", "/sdl", "/GS", "/guard:cf"}
        else:
            wanted = {"-Wall", "-Wextra", "-Werror", "-Wformat-security", "-Wvla", "-fPIE",
                      "-fstack-protector-strong", "-fstack-clash-protection"}
            if OPTIMIZED:
                wanted.add("-D_FORTIFY_SOURCE=2")
        unwanted = {"-w", "-fno-stack-protector", "/GS-", "/guard:cf-", "/sdl-",
                    "-Wno-vla", "-fno-pie", "-fno-PIE"}
        for path in known.keys() & set(sources()):
            assert wanted <= set(known[path]), path.name
            assert not unwanted & set(known[path]), path.name
    else:
        known = projects()
        wanted = {"WarningLevel": "Level4", "TreatWarningAsError": "true", "SDLCheck": "true",
                  "BufferSecurityCheck": "true", "ControlFlowGuard": "Guard"}
        for path in known.keys() & set(sources()):
            assert wanted.items() <= known[path].items(), path.name
    other = re.compile(r"_win\.c$" if os.name == "posix" else r"_posix\.c$")
    missing = {path.name for path in sources() if path not in known and not other.search(path.name)}
    # Without OpenSSL its backends are not built, but one that refuses is.
    assert missing <= {"openssl_backend.c", "det_siv_backend.c", "tls_openssl.c", "no_backend.c"}


if os.name == "posix":  # the compiler of Visual Studio does not know them at all

    def test_no_arrays_of_variable_length():
        known = commands()
        for path in known.keys() & set(sources()):
            words = known[path]
            output = words.index("-o")
            rest = [word for word in words[:output] + words[output + 2 :] if word != "-c"]
            check = [*rest, "-fsyntax-only", "-Werror=vla"]
            done = subprocess.run(check, cwd=BUILD, capture_output=True, text=True, timeout=120)
            assert done.returncode == 0, done.stderr


# --- source text ------------------------------------------------------------

UNSAFE = {
    "strcpy", "strncpy", "strcat", "strncat", "sprintf", "vsprintf", "gets", "strtok", "stpcpy",
    "scanf", "sscanf", "fscanf", "atoi", "atol", "atoll", "atof", "alloca", "_alloca",
    "system", "popen", "tmpnam", "mktemp", "rand", "srand", "random", "drand48",
}
ALLOCATORS = {"malloc", "calloc", "realloc", "free", "strdup", "strndup", "reallocarray"}
# In comments too: a comment is how most tools are told to be quiet.
QUIET = re.compile(r"NOLINT|no_sanitize|GCC diagnostic|clang diagnostic|pragma\s+warning|"
                   r"__suppress|_CRT_SECURE_NO|cppcheck-suppress")


def code(text):
    """The text without comments, strings and characters"""
    pattern = r"/\*.*?\*/|//[^\n]*|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])+'"
    return re.sub(pattern, " ", text, flags=re.DOTALL)


def test_rules_for_c_code():
    headers = [path for top in ("src", "include") for path in (ROOT / top).rglob("*.h")]
    for path in sources() + headers:
        text = path.read_text("utf-8")
        called = set(re.findall(r"\b([A-Za-z_]\w*)\s*\(", code(text)))
        assert not called & UNSAFE, path
        if path != ROOT / "src" / "core" / "alloc.c":
            assert not called & ALLOCATORS, path
        assert not QUIET.search(text), path
