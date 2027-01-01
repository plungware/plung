"""Where the keys are, and where they are not (docs/v1/security.md, I3 and §8.5).

Runs the daemon with the known keys of tests/conformance/known_database.py and
looks for them in its memory, in its answers, its files and what plungctl prints.
Needs a daemon with OpenSSL: the toy backend of other builds has no key schedules
and no library that could keep a copy.
"""

import base64
import contextlib
import ctypes
import os
import sys
import time

import pytest
from test_golden import known_server, log_in

from plung_daemon import WINDOWS, run
from recorder import Recorder
from vectors import DIRECTORY

sys.path.insert(0, str(DIRECTORY))

import known_database
import make_golden_vectors as crypto

PATIENCE = 15  # seconds; the daemon closes an idle connection after 30
#: The runtime of a sanitizer reports mlock as successful without locking.
SANITIZER = os.environ.get("PLUNG_TEST_SANITIZER") == "1"

MASTER_KEY = known_database.MASTER_KEY
#: The daemon needs these three until it stops.
LONG_LIVED = {
    "KEK": crypto.hkdf(MASTER_KEY, b"plung.kek"),
    "policy-auth key": crypto.hkdf(MASTER_KEY, b"plung.policy-auth"),
    "token": known_database.TOKEN,
}
#: These are wiped as soon as they have been used.
SHORT_LIVED = {
    "master key": MASTER_KEY,
    "text of the master key": base64.b64encode(MASTER_KEY),
    "text of the token": base64.b64encode(known_database.TOKEN),
}
for number, dek in known_database.DEKS.items():
    SHORT_LIVED[f"DEK {number}"] = dek
    SHORT_LIVED[f"SIV key of DEK {number}"] = crypto.hkdf(dek, b"plung.det.siv", length=64)

UNPROTECTED = "an unprotected value stays where SQLite puts it"


# ---- Memory of another process ----


def linux_regions(pid):
    """(bytes, whether they are locked and left out of core dumps) of all memory that
    can be read."""
    with open(f"/proc/{pid}/smaps") as maps, open(f"/proc/{pid}/mem", "rb", 0) as memory:
        for line in maps:
            words = line.split()
            if not words[0].endswith(":"):  # "from-to rwxp ... name"
                start, end = (int(part, 16) for part in words[0].split("-"))
                readable = (
                    words[1].startswith("r")
                    and "[v" not in line  # of the kernel
                    and end - start < 1 << 30  # shadow memory of a sanitizer
                )
            elif words[0] == "VmFlags:" and readable:
                memory.seek(start)
                with contextlib.suppress(OSError):
                    yield (
                        memory.read(end - start),
                        "dd" in words and ("lo" in words or SANITIZER),
                    )


def windows_regions(pid):
    """The same. Windows has no flag for dumps."""
    pointer = ctypes.c_void_p
    size_t = ctypes.c_size_t

    class Region(ctypes.Structure):
        _fields_ = [
            ("base", size_t),
            ("allocation", size_t),
            ("first_protection", ctypes.c_uint32),
            ("partition", ctypes.c_uint16),
            ("size", size_t),
            ("state", ctypes.c_uint32),
            ("protection", ctypes.c_uint32),
            ("type", ctypes.c_uint32),
        ]

    class Page(ctypes.Structure):
        _fields_ = [("address", size_t), ("flags", size_t)]

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.restype = pointer
    kernel.CloseHandle.argtypes = [pointer]
    kernel.VirtualQueryEx.argtypes = [pointer, pointer, pointer, size_t]
    kernel.VirtualQueryEx.restype = size_t
    kernel.ReadProcessMemory.argtypes = [pointer, pointer, pointer, size_t, pointer]
    kernel.K32QueryWorkingSetEx.argtypes = [pointer, pointer, ctypes.c_uint32]
    process = kernel.OpenProcess(0x0410, False, pid)  # query and read
    assert process, ctypes.get_last_error()
    region = Region()
    address = 0
    while kernel.VirtualQueryEx(process, address, ctypes.byref(region), ctypes.sizeof(region)):
        address = region.base + region.size
        committed = (
            region.state == 0x1000 and not region.protection & 0x101
        )  # guard, no access
        if not committed:
            continue
        data = ctypes.create_string_buffer(region.size)
        page = Page(region.base, 0)
        if kernel.ReadProcessMemory(process, region.base, data, region.size, None):
            kernel.K32QueryWorkingSetEx(process, ctypes.byref(page), ctypes.sizeof(page))
            yield data.raw, bool(page.flags & 1 and page.flags >> 22 & 1)  # valid and locked
    kernel.CloseHandle(process)


def forms(secret):
    """Each 16 bytes, because that is what one register holds, also with the two
    constants that HMAC combines a key with."""
    parts = [secret[at : at + 16] for at in range(0, len(secret) - 15, 16)]
    return parts + [
        bytes(byte ^ pad for byte in part) for part in parts for pad in (0x36, 0x5C)
    ]


def find(pid, secrets):
    """{name of a secret: whether each place where it was found is a protected one}"""
    wanted = [(name, form) for name, secret in secrets.items() for form in forms(secret)]
    found = {}
    for data, kept in (windows_regions if WINDOWS else linux_regions)(pid):
        for name, form in wanted:
            found.setdefault(name, []).extend([kept] * data.count(form))
    return {name: places for name, places in found.items() if places}


def only_the_necessary(pid, secrets):
    """Nothing but the three long-lived keys, each in one protected place. An answer
    can arrive before the thread behind it has cleaned up, so it gets time for that."""
    expected = {name: [True, True] for name in LONG_LIVED}  # two halves
    give_up = time.monotonic() + PATIENCE
    while (found := find(pid, secrets)) != expected and time.monotonic() < give_up:
        pass
    return found == expected or found


# ---- Tests ----


@pytest.fixture
def server(tmp_path):
    made = known_server(tmp_path).start()
    yield made
    made.stop()


def use_every_key(connection, values=None):
    """Encrypt, search and decrypt in every mode. Returns the protected values."""
    values = values or [os.urandom(20).hex() for _ in range(3)]
    cursor = connection.cursor()
    for _ in range(20):
        cursor.execute(
            "INSERT INTO v(d, d2, r, c, p) VALUES (?, ?, ?, ?, ?)",
            [values[0], values[0], values[1], values[2], UNPROTECTED],
        )
    cursor.execute("SELECT d, r, c FROM v WHERE d = ?", [values[0]])
    assert set(cursor.fetchall()) == {tuple(values)}
    return values


def test_memory_of_the_daemon(server):
    """Nothing but the three keys that it cannot do without, each in one place that
    does not reach the swap file. No copy is left by plung, SQLite or OpenSSL, and
    none of the protected values either."""
    secrets = {**LONG_LIVED, **SHORT_LIVED}
    process = server.running.process.pid
    assert only_the_necessary(process, secrets) is True
    values = None
    for _ in range(3):  # several connections, to reach more than one worker
        with contextlib.closing(log_in(server.port)) as connection:
            values = use_every_key(connection, values)
    secrets |= {f"value {number}": value.encode() for number, value in enumerate(values)}
    assert only_the_necessary(process, secrets) is True
    with contextlib.closing(log_in(server.port)) as connection:
        use_every_key(connection, values)
        assert only_the_necessary(process, secrets) is True
        # Idle for too long, it would have been closed and its memory given back.
        connection.cursor().execute("SELECT 1")
    # The search does find a value in ordinary memory.
    assert False in find(process, {"control": UNPROTECTED.encode()})["control"]


def test_nothing_else_has_a_key(server):
    """Not the answers, the log, the database, its WAL or what plungctl prints."""
    keys = {**LONG_LIVED, **SHORT_LIVED}
    seen = {}
    with (
        Recorder(server.port) as recorder,
        contextlib.closing(log_in(recorder.port)) as connection,
    ):
        use_every_key(connection)
    for side in ("client", "daemon"):
        seen[side] = b"".join(payload for _, payload in recorder.sent_by(side))
    for path in server.database.parent.glob(server.database.name + "*"):
        seen[path.name] = path.read_bytes()
    assert {"data.db", "data.db-wal"} <= seen.keys()
    code, out, err = server.running.stop()
    assert code == 0
    seen["log"] = (out + err).encode()
    store = ["--database", server.database, "--master-key-file", server.key_file]
    for command in (
        ["inspect", *store],
        ["rotate", "--check", *store],
        ["rotate", "--add", "v.r", *store],
        ["policy", "set", "v.p", "random", *store],
        ["doctor", *store],
        ["audit", "--list", "--database", server.database],
    ):
        result = run(*command, program="PLUNG_CTL_BIN")
        assert result.returncode in (0, 3), result.stderr
        seen[" ".join(command[:2])] = (result.stdout + result.stderr).encode()
    seen["database after plungctl"] = server.database.read_bytes()
    for where, data in seen.items():
        for name, key in keys.items():
            for form in forms(key):
                texts = [
                    form.hex().encode(),
                    form.hex().upper().encode(),
                    base64.b64encode(form)[:20],
                ]
                leaks = [text for text in (form, *texts) if text in data]
                allowed = where == "client" and name == "token"  # that is what it is for
                assert not leaks or allowed, (where, name)
