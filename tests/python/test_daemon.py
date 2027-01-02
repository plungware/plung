"""Tests of the plung executable: start-up checks, the handshake as seen by an
independent client written from docs/v1/wire-spec.md, statements on a protected
table, and a clean stop. plung_daemon.py says which programs are used.
"""

import base64
import os
import re
import signal
import socket
import struct
import sys
import time
from pathlib import Path

import pytest

from plung_daemon import (AVAILABLE, LIMIT, WINDOWS, Daemon, Setup, restrict, run,
                          strip_lock_warning, write_secret)

if not AVAILABLE:
    pytest.skip("PLUNG_DAEMON_BIN is not set; run through ctest", allow_module_level=True)

VERSION = next(
    line.split('"')[1]
    for line in (Path(__file__).parents[2] / "include/plung/plung_version.h")
    .read_text(encoding="utf-8")
    .splitlines()
    if line.startswith("#define PLUNG_VERSION_STRING")
)


HAS_CRYPTO = os.environ["PLUNG_BIN"] == os.environ["PLUNG_DAEMON_BIN"]


@pytest.fixture
def setup(tmp_path):
    made = Setup(tmp_path)
    result = made.init()
    assert (result.returncode, result.stdout) == (0, "plung: the database is set up\n")
    assert strip_lock_warning(result.stderr) == ""
    return made


class Client:
    def __init__(self, port, host="127.0.0.1"):
        self.sock = socket.create_connection((host, port), timeout=LIMIT)

    def send(self, kind, payload=b"", version=1):
        self.sock.sendall(struct.pack(">IBB", len(payload) + 2, version, kind) + payload)

    def exactly(self, count):
        data = b""
        while len(data) < count:
            piece = self.sock.recv(count - len(data))
            if not piece:
                assert not data, "connection ended inside a frame"
                return None
            data += piece
        return data

    def receive(self):
        """(type, payload), or None when the daemon has closed."""
        head = self.exactly(4)
        if head is None:
            return None
        body = self.exactly(struct.unpack(">I", head)[0])
        assert body[0] == 1
        return body[1], body[2:]

    def error(self, message=None):
        kind, payload = message or self.receive()
        assert kind == 0x0A
        code, flags, length = struct.unpack(">HBH", payload[:5])
        assert len(payload) == 9 + length
        payload[5:5 + length].decode("ascii")
        return code, flags, struct.unpack(">I", payload[5 + length:])[0]

    def hello(self, low=(1, 0), high=(1, 0)):
        self.send(1, bytes([*low, *high]))

    def login(self, token):
        self.hello()
        assert self.receive() == (1, bytes([1, 0, 1, 1]))
        self.send(2, token)
        kind, payload = self.receive()
        assert kind == 3 and payload[:2] == bytes([1, 0]) and len(payload) == 6

    def prepare(self, sql, columns=()):
        """Statement id and number of parameters, or an error. The names of the
        result columns are in `names`."""
        text = sql.encode()
        payload = struct.pack(">I", len(text)) + text + struct.pack(">H", len(columns))
        self.send(4, payload + b"".join(map(encode, columns)))
        kind, payload = self.receive()
        if kind != 5:
            return self.error((kind, payload))
        count, data = struct.unpack(">H", payload[6:8])[0], payload[8:]
        self.names = []
        while data:
            name, data = decode(data)
            self.names.append(name)
        assert len(self.names) == count
        return struct.unpack(">IH", payload[:6])

    def execute(self, sql, params=(), columns=()):
        """(rows, row count), or an error."""
        prepared = self.prepare(sql, columns)
        if len(prepared) != 2:
            return prepared
        assert prepared[1] == len(params)
        self.send(6, struct.pack(">I", prepared[0]) + b"".join(map(encode, params)))
        rows = []
        while True:
            kind, payload = self.receive()
            if kind == 7:
                rows += decode_rows(payload, len(self.names))
            elif kind == 8:
                return rows, struct.unpack(">Q", payload)[0]
            else:
                return self.error((kind, payload))

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.sock.close()


def encode(value):
    if value is None:
        return b"\x00"
    if isinstance(value, int):
        return struct.pack(">Bq", 1, value)
    if isinstance(value, str):
        return struct.pack(">BI", 3, len(value.encode())) + value.encode()
    return struct.pack(">BI", 4, len(value)) + value


def decode(data):
    if data[0] == 0:
        return None, data[1:]
    if data[0] == 1:
        return struct.unpack(">q", data[1:9])[0], data[9:]
    end = 5 + struct.unpack(">I", data[1:5])[0]
    assert data[0] in (3, 4)
    return data[5:end].decode() if data[0] == 3 else data[5:end], data[end:]


def decode_rows(payload, width):
    count, data = struct.unpack(">H", payload[:2])[0], payload[2:]
    values = []
    while data:
        value, data = decode(data)
        values.append(value)
    assert width * count == len(values)
    return [tuple(values[i:i + width]) for i in range(0, len(values), width)]


@pytest.mark.parametrize("name", ["plung", "plungctl"])
def test_version_is_exactly_name_and_number(name):
    result = run("--version", program=f"{name.upper()}_BIN")
    assert (result.returncode, result.stdout, result.stderr) == (0, f"{name} {VERSION}\n", "")


@pytest.mark.skipif(HAS_CRYPTO, reason="only a build without OpenSSL refuses")
def test_without_openssl_nothing_starts(tmp_path):
    made = Setup(tmp_path)
    for args in (made.args(), ["--init", *made.store]):
        result = run(*args, program="PLUNG_BIN")
        assert (result.returncode, result.stdout) == (1, "")
        assert "no cryptography" in result.stderr
    assert not made.database.exists()


STORE = ["--database", "x", "--master-key-file", "x"]
ALL = [*STORE, "--token-file", "x", "--port", "0"]


@pytest.mark.parametrize("args", [
    [],
    STORE,
    ALL[2:],
    [*ALL[:2], *ALL[4:]],
    [*STORE, "--token-file", "x"],
    [*STORE, "--port", "0"],
    [*STORE, "--token-file"],
    [*STORE, "--token-file", "x", "--port", "65536"],
    [*STORE, "--token-file", "x", "--port", "-1"],
    [*STORE, "--token-file", "x", "--port", ""],
    [*ALL, "--bind", "0.0.0.0"],
    [*ALL, "--bind", "localhost"],
    [*ALL, "--unknown", "SECRET"],
    ["--init"],
    ["--init", *STORE[:2]],
    ["--init", *ALL],
    ["--init", *STORE, "--bind", "127.0.0.1"],
    ["--init", *STORE, "--service-log", "x"],
    [*ALL, "--service-log"],
    ["--version", "extra"],
])
def test_bad_options(args):
    result = run(*args)
    assert result.returncode == 2
    assert result.stdout == ""
    assert "usage:" in result.stderr
    assert "SECRET" not in result.stderr


def test_service_only_by_windows(setup, tmp_path):
    """Nobody else can start it as a service, and other systems have no such option."""
    log = tmp_path / "service.log"
    result = run(*setup.args(), "--service-log", log)
    assert (result.returncode, result.stdout) == (1 if WINDOWS else 2, "")
    assert ("only for a start by Windows" if WINDOWS else "unknown option") in result.stderr
    assert not log.exists()


def test_ignores_the_configuration_of_openssl(setup, tmp_path, monkeypatch):
    """It could replace algorithms and load a library into the daemon."""
    config = tmp_path / "openssl.cnf"
    library = (tmp_path / "missing.so").as_posix()
    config.write_text("openssl_conf = all\n[all]\nproviders = list\n[list]\nother = other\n"
                      f"[other]\nmodule = {library}\nactivate = 1\n")
    monkeypatch.setenv("OPENSSL_CONF", str(config))
    with Daemon(setup) as daemon:
        assert daemon.stop()[0] == 0


GOOD = base64.b64encode(bytes(range(32)))


@pytest.mark.parametrize("content", [
    b"", GOOD[:-1], GOOD + b"\n", base64.b64encode(bytes(31)), base64.b64encode(bytes(33)),
    b"!" * 44, GOOD * 1000, bytes(range(32)),
], ids=["empty", "short", "newline", "31-bytes", "33-bytes", "alphabet", "oversized", "raw"])
@pytest.mark.parametrize("which", ["token_file", "key_file"])
def test_refuses_bad_secret_content(setup, which, content):
    path = getattr(setup, which)
    path.unlink()
    path.write_bytes(content)
    restrict(path)
    result = run(*setup.args())
    assert result.returncode == 1
    assert result.stdout == ""  # it never got as far as listening
    assert "refusing to start" in result.stderr


@pytest.mark.parametrize("which", ["token_file", "key_file"])
def test_refuses_missing_directory_and_readable_secret(setup, tmp_path, which):
    path = getattr(setup, which)
    path.unlink()
    assert run(*setup.args()).returncode == 1
    setattr(setup, which, tmp_path)
    assert run(*setup.args()).returncode == 1
    setattr(setup, which, path)
    path.write_bytes(GOOD)
    restrict(path, everyone=True)
    result = run(*setup.args())
    assert result.returncode == 1
    assert "refusing to start" in result.stderr
    assert GOOD.decode() not in result.stderr


def test_init(tmp_path):
    made = Setup(tmp_path)
    result = run(*made.args())  # never sets up a database in passing
    assert result.returncode == 1
    assert not made.database.exists()
    made.sql("CREATE TABLE mine(a)", "INSERT INTO mine VALUES (1)")
    result = run(*made.args())
    assert result.returncode == 1
    assert "has not been set up" in result.stderr
    assert made.init().returncode == 0
    before = made.database.read_bytes()
    result = made.init()
    assert result.returncode == 1
    assert "set up already; nothing was changed" in result.stderr
    assert made.database.read_bytes() == before
    assert made.sql("SELECT * FROM mine") == [[(1,)]]


# Exit criterion 2 of phase 3, and what else is wrong with a policy or a key.
@pytest.mark.parametrize("change", [
    "UPDATE plunged_policy SET mode = 0, algo = 0, key_id = 0",
    "UPDATE plunged_policy SET column_name = 'name'",
    "UPDATE plunged_policy SET signature = zeroblob(32)",
    "DELETE FROM plunged_policy",
    "DROP TABLE plunged_policy",
    "UPDATE plunged_meta SET value = value + 1 WHERE name = 'policy_version'",
    None,
])
def test_refuses_tampered_policy(setup, change):
    setup.sql("CREATE TABLE patients(name, diagnosis)")
    setup.protect("patients.diagnosis", "random")
    if change is None:
        setup.key_file.unlink()
        write_secret(setup.key_file, os.urandom(32))
    else:
        setup.sql(change)
    before = setup.sql("SELECT * FROM plunged_meta", "SELECT * FROM sqlite_schema")
    result = run(*setup.args())
    assert (result.returncode, result.stdout) == (1, "")
    assert strip_lock_warning(result.stderr) == (
        "plung: refusing to start: the stored policy failed verification: it was changed, or "
        "this is not its master key\n")
    for detail in ("patients", "diagnosis", str(setup.database), str(setup.key_file)):
        assert detail not in result.stderr
    assert setup.sql("SELECT * FROM plunged_meta", "SELECT * FROM sqlite_schema") == before


def test_refuses_newer_database(setup):
    setup.sql("UPDATE plunged_meta SET value = 2 WHERE name = 'schema_version'")
    before = setup.database.read_bytes()
    result = run(*setup.args())
    assert result.returncode == 1
    assert "newer version" in result.stderr
    assert setup.database.read_bytes() == before


def test_protected_table(setup):
    setup.sql("CREATE TABLE users(id INTEGER PRIMARY KEY, ssn, note)")
    setup.protect("users.ssn", "deterministic")
    setup.protect("users.note", "random")
    with Daemon(setup) as daemon:
        with Client(daemon.port) as client:
            client.login(setup.token)
            columns = ["users.id", "users.ssn", "users.note"]
            for row in [(1, "123-45-6789", "first"), (2, "987-65-4321", None)]:
                assert client.execute("INSERT INTO users(id, ssn, note) VALUES (?, ?, ?)", row,
                                      [None, *columns[1:]]) == ([], 1)
            assert client.execute("SELECT id, ssn, note FROM users WHERE ssn = ?",
                                  ["123-45-6789"], [None, *columns[1:]]) == (
                                      [(1, "123-45-6789", "first")], 1)
            assert client.execute("SELECT * FROM users") == (
                [(1, "123-45-6789", "first"), (2, "987-65-4321", None)], 2)
            assert client.names == ["id", "ssn", "note"]
            large = "first" * 100000  # above the chunk limit of 64 KiB
            assert client.execute("UPDATE users SET note = ? WHERE id = 2", [large]) == ([], 1)
            assert client.execute("SELECT note FROM users WHERE id = 2") == ([(large,)], 1)
            assert client.execute("UPDATE users SET note = NULL WHERE id = 2") == ([], 1)
            assert client.execute("INSERT INTO users(id) VALUES (1)")[0] == 0x000B
            assert client.execute("SELECT id FROM users WHERE note = ?", ["first"])[0] == 0x0009
            assert client.execute("SELECT upper(note) FROM users")[0] == 0x0007
            assert client.execute("SELECT * FROM plunged_policy")[0] == 0x000A
        returncode, _, err = daemon.stop()
    assert returncode == 0
    assert err.startswith("plung: warning: deterministic encryption is in use")
    stored = setup.sql("SELECT id, typeof(ssn), typeof(note) FROM users")[0]
    assert stored == [(1, "blob", "blob"), (2, "blob", "null")]
    for file in setup.database.parent.glob("data.db*"):
        assert b"123-45-6789" not in file.read_bytes()
        assert b"first" not in file.read_bytes()


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="reads /proc")
def test_keys_stay_in_memory(setup):
    """The keys do not reach the swap file or a core dump: the policy with the key that
    opens all others, the key that signs the policy, and the token."""
    with Daemon(setup) as daemon:
        process = Path(f"/proc/{daemon.process.pid}")
        limits = (process / "limits").read_text()
        assert re.search(r"^Max core file size +0 +0 ", limits, re.MULTILINE)
        allowed = re.search(r"^Max locked memory +(\S+)", limits, re.MULTILINE)[1]
        if allowed != "unlimited" and int(allowed) < 65536:
            pytest.skip("this system does not let the daemon lock memory")
        pages = re.findall(
            r"^Size: +(\d+) kB$.*?^VmFlags:(.*?)$", (process / "smaps").read_text(),
            re.MULTILINE | re.DOTALL)
        locked = sum(int(size) for size, flags in pages if " lo" in flags and " dd" in flags)
        dumped = sum(int(size) for size, flags in pages if " dd" in flags)
        if os.environ.get("PLUNG_TEST_SANITIZER") == "1":
            # The runtime of a sanitizer reports mlock as successful without
            # locking (Linux, gcc and clang), so the pages carry only the dump
            # protection. CTest sets the variable for a sanitizer build.
            assert dumped >= 16
        else:
            assert locked >= 16  # two pages for the policy, one for each of the others


def test_session_and_clean_stop(setup):
    token = setup.token
    with Daemon(setup) as daemon:
        assert daemon.banner == f"plung {VERSION} listening on 127.0.0.1 port {daemon.port}\n"
        with Client(daemon.port) as client:
            client.login(token)
            # An error names its statement, and a broken frame ends everything.
            client.send(6, struct.pack(">I", 77))
            assert client.error() == (0x000A, 0, 77)
            client.send(4, b"")
            assert client.error() == (0x000A, 1, 0xFFFFFFFF)
            assert client.receive() is None
        with Client(daemon.port) as client:
            client.login(token)
            client.send(9, b"\xff" * 4)
            assert client.receive() is None
        # Stop with one client connected and another one half-way in.
        with Client(daemon.port) as ready, Client(daemon.port) as waiting:
            ready.login(token)
            waiting.hello()
            assert waiting.receive()[0] == 1
            returncode, out, err = daemon.stop()
            assert (returncode, out, err) == (0, "", "")
            assert ready.receive() is None
            assert waiting.receive() is None
        with pytest.raises(OSError):
            Client(daemon.port)


@pytest.mark.skipif(WINDOWS, reason="Ctrl+C cannot be sent to one process group")
def test_sigint_stops_too(setup):
    with Daemon(setup) as daemon:
        assert daemon.stop(signal.SIGINT) == (0, "", "")


def test_rejections(setup):
    token = setup.token
    with Daemon(setup) as daemon:
        for low, high in [((2, 0), (2, 1)), ((0, 1), (0, 9)), ((1, 1), (1, 0))]:
            with Client(daemon.port) as client:
                client.hello(low, high)
                assert client.error() == (0x0002, 1, 0xFFFFFFFF)
                assert client.receive() is None
        with Client(daemon.port) as client:  # nothing works before HELLO
            client.send(2, token)
            assert client.error() == (0x0002, 1, 0xFFFFFFFF)
        with Client(daemon.port) as client:  # 1 MiB + 1
            client.login(token)
            client.sock.sendall(struct.pack(">IBB", (1 << 20) + 1, 1, 6))
            assert client.error() == (0x0003, 1, 0xFFFFFFFF)
            assert client.receive() is None
        for attempt in range(6):
            with Client(daemon.port) as client:
                client.hello()
                client.receive()
                client.send(2, bytes([token[0] ^ 1]) + token[1:])
                code, flags, _ = client.error()
                if attempt < 5:
                    assert (code, flags) == (0x0001, 1)
                    assert client.receive() is None
                else:  # may already be over on a very slow machine
                    assert (code, flags) in [(0x0005, 2), (0x0001, 1)]
        # The right token is accepted again after the backoff.
        deadline = time.monotonic() + LIMIT
        while True:
            with Client(daemon.port) as client:
                client.hello()
                client.receive()
                client.send(2, token)
                kind, payload = client.receive()
            if kind == 3:
                break
            assert payload[:2] == b"\x00\x05"
            assert time.monotonic() < deadline
            time.sleep(0.1)
        assert daemon.stop()[0] == 0


def test_only_loopback_is_reachable(setup):
    with Daemon(setup) as daemon:
        addresses = {info[4][0] for info in socket.getaddrinfo(socket.gethostname(), None,
                                                               socket.AF_INET)}
        for address in addresses:
            if address.startswith("127."):
                continue
            with pytest.raises(OSError):
                socket.create_connection((address, daemon.port), timeout=5).close()


def test_ipv6_loopback(setup):
    try:
        with socket.socket(socket.AF_INET6) as probe:
            probe.bind(("::1", 0))
    except OSError:
        pytest.skip("no IPv6 loopback here")
    with Daemon(setup, "--bind", "::1") as daemon:
        assert " on ::1 port " in daemon.banner
        with Client(daemon.port, "::1") as client:
            client.login(setup.token)


def test_port_in_use(setup):
    with Daemon(setup) as daemon:
        result = run(*setup.args(daemon.port))
        assert result.returncode == 1
        assert "cannot listen" in result.stderr
