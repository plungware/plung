"""Tests of the plung executable: start-up checks, the handshake as seen by an
independent client written from docs/v1/wire-spec.md, and a clean stop.

CTest sets PLUNG_BIN and PLUNGCTL_BIN. PLUNG_TEST_WRAPPER may hold a command
to run the daemon under, for example valgrind.
"""

import base64
import os
import shlex
import signal
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

import pytest

WINDOWS = sys.platform == "win32"
LIMIT = 120  # seconds until a hanging daemon fails the test

if "PLUNG_BIN" not in os.environ:
    pytest.skip("PLUNG_BIN is not set; run through ctest", allow_module_level=True)

WRAPPER = shlex.split(os.environ.get("PLUNG_TEST_WRAPPER", ""))
VERSION = next(
    line.split('"')[1]
    for line in (Path(__file__).parents[2] / "include/plung/plung_version.h")
    .read_text(encoding="utf-8")
    .splitlines()
    if line.startswith("#define PLUNG_VERSION_STRING")
)


def run(*args, program="PLUNG_BIN"):
    return subprocess.run(
        [*WRAPPER, os.environ[program], *map(str, args)],
        capture_output=True, text=True, timeout=LIMIT, stdin=subprocess.DEVNULL,
    )


def restrict(path, everyone=False):
    """Give the file the permissions plung wants, or ones it must refuse."""
    if WINDOWS:
        grants = ["*S-1-3-4:F"] + (["*S-1-1-0:R"] if everyone else [])
        subprocess.run(["icacls", str(path), "/inheritance:r", "/grant:r", *grants],
                       check=True, capture_output=True)
    else:
        path.chmod(0o644 if everyone else 0o600)


@pytest.fixture
def secret(tmp_path):
    """A fresh random 256-bit token and the file that holds it."""
    value = os.urandom(32)
    path = tmp_path / "client_secret"
    path.write_bytes(base64.b64encode(value))
    restrict(path)
    return value, path


class Daemon:
    def __init__(self, path, *extra):
        flags = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if WINDOWS else {}
        self.process = subprocess.Popen(
            [*WRAPPER, os.environ["PLUNG_BIN"], "--token-file", str(path), "--port", "0", *extra],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            stdin=subprocess.DEVNULL, **flags,
        )
        self.banner = self.process.stdout.readline()
        assert self.banner, self.process.communicate(timeout=LIMIT)[1]
        self.port = int(self.banner.split()[-1])

    def stop(self, how=None):
        self.process.send_signal(how or (signal.CTRL_BREAK_EVENT if WINDOWS else signal.SIGTERM))
        out, err = self.process.communicate(timeout=LIMIT)
        return self.process.returncode, out, err

    def __enter__(self):
        return self

    def __exit__(self, *_):
        if self.process.poll() is None:
            self.process.kill()
        self.process.communicate()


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

    def error(self):
        kind, payload = self.receive()
        assert kind == 0x0A
        code, flags, length = struct.unpack(">HBH", payload[:5])
        assert len(payload) == 9 + length
        payload[5:5 + length].decode("ascii")
        return code, flags, struct.unpack(">I", payload[5 + length:])[0]

    def hello(self, low=(1, 0), high=(1, 0)):
        self.send(1, bytes([*low, *high]))

    def login(self, token):
        self.hello()
        assert self.receive() == (1, bytes([1, 0, 1, 0]))
        self.send(2, token)
        kind, payload = self.receive()
        assert kind == 3 and payload[:2] == bytes([1, 0]) and len(payload) == 6

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.sock.close()


@pytest.mark.parametrize("name", ["plung", "plungctl"])
def test_version_is_exactly_name_and_number(name):
    result = run("--version", program=f"{name.upper()}_BIN")
    assert (result.returncode, result.stdout, result.stderr) == (0, f"{name} {VERSION}\n", "")


def test_plungctl_has_no_commands_yet():
    assert run("rotate", program="PLUNGCTL_BIN").returncode == 2
    assert run(program="PLUNGCTL_BIN").returncode == 2


@pytest.mark.parametrize("args", [
    [],
    ["--token-file"],
    ["--token-file", "x"],
    ["--port", "0"],
    ["--token-file", "x", "--port", "65536"],
    ["--token-file", "x", "--port", "-1"],
    ["--token-file", "x", "--port", ""],
    ["--token-file", "x", "--port", "0", "--bind", "0.0.0.0"],
    ["--token-file", "x", "--port", "0", "--bind", "localhost"],
    ["--token-file", "x", "--port", "0", "--unknown", "SECRET"],
    ["--version", "extra"],
])
def test_bad_options(args):
    result = run(*args)
    assert result.returncode == 2
    assert result.stdout == ""
    assert "usage:" in result.stderr
    assert "SECRET" not in result.stderr


GOOD = base64.b64encode(bytes(range(32)))


@pytest.mark.parametrize("content", [
    b"", GOOD[:-1], GOOD + b"\n", base64.b64encode(bytes(31)), base64.b64encode(bytes(33)),
    b"!" * 44, GOOD * 1000, bytes(range(32)),
], ids=["empty", "short", "newline", "31-bytes", "33-bytes", "alphabet", "oversized", "raw"])
def test_refuses_bad_secret_content(tmp_path, content):
    path = tmp_path / "client_secret"
    path.write_bytes(content)
    restrict(path)
    result = run("--token-file", path, "--port", 0)
    assert result.returncode == 1
    assert result.stdout == ""  # it never got as far as listening
    assert "refusing to start" in result.stderr


def test_refuses_missing_directory_and_readable_secret(tmp_path):
    path = tmp_path / "client_secret"
    assert run("--token-file", path, "--port", 0).returncode == 1
    assert run("--token-file", tmp_path, "--port", 0).returncode == 1
    path.write_bytes(GOOD)
    restrict(path, everyone=True)
    result = run("--token-file", path, "--port", 0)
    assert result.returncode == 1
    assert GOOD.decode() not in result.stderr


def test_session_and_clean_stop(secret):
    token, path = secret
    with Daemon(path) as daemon:
        assert daemon.banner == f"plung {VERSION} listening on 127.0.0.1 port {daemon.port}\n"
        with Client(daemon.port) as client:
            client.login(token)
            # No statement engine yet: each statement fails, naming itself.
            client.send(6, struct.pack(">I", 77))
            assert client.error() == (0x000A, 0, 77)
            client.send(4, b"")
            assert client.error() == (0x000A, 0, 0xFFFFFFFF)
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
def test_sigint_stops_too(secret):
    with Daemon(secret[1]) as daemon:
        assert daemon.stop(signal.SIGINT) == (0, "", "")


def test_rejections(secret):
    token, path = secret
    with Daemon(path) as daemon:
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


def test_only_loopback_is_reachable(secret):
    with Daemon(secret[1]) as daemon:
        addresses = {info[4][0] for info in socket.getaddrinfo(socket.gethostname(), None,
                                                               socket.AF_INET)}
        for address in addresses:
            if address.startswith("127."):
                continue
            with pytest.raises(OSError):
                socket.create_connection((address, daemon.port), timeout=5).close()


def test_ipv6_loopback(secret):
    try:
        with socket.socket(socket.AF_INET6) as probe:
            probe.bind(("::1", 0))
    except OSError:
        pytest.skip("no IPv6 loopback here")
    token, path = secret
    with Daemon(path, "--bind", "::1") as daemon:
        assert " on ::1 port " in daemon.banner
        with Client(daemon.port, "::1") as client:
            client.login(token)


def test_port_in_use(secret):
    with Daemon(secret[1]) as daemon:
        result = run("--token-file", secret[1], "--port", daemon.port)
        assert result.returncode == 1
        assert "cannot listen" in result.stderr
