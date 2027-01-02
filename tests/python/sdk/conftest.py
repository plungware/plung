"""Fixtures of the SDK tests. ../plung_daemon.py says which programs are used.

The package comes from sdk/python/src, or is the installed one if
PLUNG_SDK_INSTALLED is set. With PLUNG_REQUIRE_ALL set, as in CI, a missing
daemon or framework is a failure instead of a skipped test.
"""

import importlib.util
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[3]
sys.path.insert(0, str(Path(__file__).parents[1]))
if "PLUNG_SDK_INSTALLED" not in os.environ:
    sys.path.insert(0, str(ROOT / "sdk/python/src"))

import transports

import plung
from plung_daemon import AVAILABLE, Daemon, Setup

if "PLUNG_SDK_INSTALLED" not in os.environ and importlib.util.find_spec("sqlalchemy"):
    # The installed package has an entry point for this.
    from sqlalchemy.dialects import registry

    registry.register("plung", "plung.sqlalchemy", "PlungDialect")

if transports.TRANSPORT != "tcp":
    plung.connect = transports.translate(plung.connect)

REQUIRE_ALL = bool(os.environ.get("PLUNG_REQUIRE_ALL"))


def missing(what):
    if REQUIRE_ALL:
        pytest.fail(f"{what} is required here")
    pytest.skip(f"{what} is not available")


def need(*packages):
    """Skip a whole file whose packages are not installed."""
    for name in packages:
        if importlib.util.find_spec(name) is None:
            if REQUIRE_ALL:
                raise ImportError(f"{name} is required here")
            pytest.skip(f"{name} is not installed", allow_module_level=True)


class Server(Setup):
    """A database whose daemon can be stopped and started again."""

    def __init__(self, directory):
        super().__init__(directory)
        self.running = None

    def start(self):
        self.running = Daemon(self)
        return self

    def stop(self):
        if self.running:
            self.running.__exit__()
            self.running = None

    def protect_all(self, rules):
        for column, mode in rules.items():
            self.protect(column, mode)

    @property
    def port(self):
        return self.running.port

    def connect(self, **options):
        return plung.connect(port=self.port, token_file=self.token_file, **options)


def run_example(server, name):
    """Run a program of sdk/python/examples, or another one, as a user would."""
    if transports.TRANSPORT != "tcp":
        pytest.skip("the examples use TCP")
    environment = {
        **os.environ,
        "PLUNG_PORT": str(server.port),
        "PLUNG_TOKEN_FILE": str(server.token_file),
        "PYTHONPATH": str(Path(plung.__file__).parents[1]),
    }
    done = subprocess.run(
        [sys.executable, ROOT / "sdk/python/examples" / name],
        capture_output=True,
        text=True,
        timeout=120,
        env=environment,
    )
    assert (done.returncode, done.stderr) == (0, "")
    return done.stdout


@pytest.fixture
def server(tmp_path):
    """A new database, without a running daemon."""
    if not AVAILABLE:
        missing("PLUNG_DAEMON_BIN")
    made = Server(tmp_path)
    result = made.init()
    assert result.returncode == 0, result.stderr
    yield made
    made.stop()
