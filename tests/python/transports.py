"""Runs the Python tests over one kind of connection.

PLUNG_TEST_TRANSPORT is "tcp" (the default), "local" (a Unix domain socket on
Linux, a named pipe on Windows) or "tls". A daemon that a test starts then listens
in this way and in no other, so nothing can fall back to TCP unnoticed.

Most tests know their daemon by its port. For the other transports, `LISTENING`
translates: the "port" is only a number for a place.
"""

import atexit
import itertools
import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path

ROOT = Path(__file__).parents[2]
WINDOWS = sys.platform == "win32"
TRANSPORT = os.environ.get("PLUNG_TEST_TRANSPORT", "tcp")
assert TRANSPORT in ("tcp", "local", "tls")
HAS_CERTIFICATES = "PLUNG_CERTS_BIN" in os.environ


@dataclass
class Place:
    """Where a daemon listens, and what a client needs besides the token."""

    address: str
    options: dict = field(default_factory=dict)


#: "Port" -> Place. Real ports that the system gives out are far above.
LISTENING = {}
_numbers = itertools.count(1)


@cache
def _directory():
    """Short, because the path of a socket has at most 107 bytes."""
    path = Path(tempfile.mkdtemp(prefix="plung-"))
    atexit.register(shutil.rmtree, path, ignore_errors=True)
    return path


def restrict(path, everyone=False):
    """Give the file the permissions plung wants, or ones it must refuse."""
    if WINDOWS:
        grants = ["*S-1-3-4:F"] + (["*S-1-1-0:R"] if everyone else [])
        subprocess.run(["icacls", str(path), "/inheritance:r", "/grant:r", *grants],
                       check=True, capture_output=True)
    else:
        path.chmod(0o644 if everyone else 0o600)


@cache
def certificates():
    """A directory with the files of tests/harness/certs_tool.c."""
    path = _directory() / "certificates"
    path.mkdir()
    subprocess.run([os.environ["PLUNG_CERTS_BIN"], str(path)], check=True, timeout=120)
    for file in path.iterdir():
        restrict(file, everyone=file.suffix == ".pem")
    return path


def server_files(name="server", authority="ca"):
    """Options of the daemon."""
    path = certificates()
    return ["--tls-cert", path / f"{name}.pem", "--tls-key", path / f"{name}.key",
            "--tls-client-ca", path / f"{authority}.pem"]


def client_files(name="client", authority="ca"):
    """Options of plung.connect()."""
    path = certificates()
    return {"ca_file": path / f"{authority}.pem", "cert_file": path / f"{name}.pem",
            "key_file": path / f"{name}.key"}


def local_address():
    """A new one."""
    name = f"{os.getpid()}-{next(_numbers)}"
    return f"pipe:plung-test-{name}" if WINDOWS else f"unix:{_directory()}/{name}.sock"


def listen_options(transport=TRANSPORT, port=0):
    """What makes the daemon listen."""
    if transport == "local":
        return ["--listen", local_address()]
    if transport == "tls":
        return ["--listen", f"tls:127.0.0.1:{port}", *server_files()]
    return ["--port", port]


def register(banner):
    """Take the address out of the line "plung X listening on ...", and return the
    number that stands for it."""
    where = banner.rstrip("\n").split(" listening on ")[1]
    if " port " in where:
        return int(where.split()[-1])
    number = next(_numbers)
    options = client_files() if where.startswith("tls:") else {}
    LISTENING[number] = Place(where, options)
    return number


def translate(connect):
    """plung.connect() for the numbers of `register`."""
    def connect_to_place(*args, port=None, host=None, **options):
        place = LISTENING.get(port)
        if place is None:
            if port is not None:
                options["port"] = port
            if host is not None:
                options["host"] = host
            return connect(*args, **options)
        return connect(place.address, **place.options, **options)
    return connect_to_place
