"""Starts plung the way an operator does, for every test that needs a daemon.

    setup = Setup(directory)                      # token, master key, paths
    setup.init()                                  # plung --init
    setup.sql("CREATE TABLE users(id, ssn)")      # plain SQLite, before the start
    setup.protect("users.ssn", "deterministic")   # or random, plaintext
    with Daemon(setup) as daemon:
        ...                                       # daemon.port, setup.token

The programs come from the environment, where CTest puts them: PLUNG_BIN and
PLUNGCTL_BIN are the ones that are shipped. PLUNG_DAEMON_BIN is the daemon to
run, which is another one in a build without OpenSSL, because the shipped one
refuses to start there. PLUNG_POLICY_BIN sets the rule of a column; operators
get a command for that with plungctl. PLUNG_TEST_WRAPPER may hold a command to
run them all under, for example valgrind.
"""

import base64
import os
import shlex
import signal
import sqlite3
import subprocess
import sys

WINDOWS = sys.platform == "win32"
LIMIT = 120  # seconds until a hanging daemon fails the test
AVAILABLE = "PLUNG_DAEMON_BIN" in os.environ
WRAPPER = shlex.split(os.environ.get("PLUNG_TEST_WRAPPER", ""))


def run(*args, program="PLUNG_DAEMON_BIN"):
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


def write_secret(path, value):
    path.write_bytes(base64.b64encode(value))
    restrict(path)


class Setup:
    """A directory with a fresh token, a fresh master key and a database."""

    def __init__(self, directory):
        self.token = os.urandom(32)
        self.token_file = directory / "client_secret"
        self.key_file = directory / "main_secret"
        self.database = directory / "data.db"
        write_secret(self.token_file, self.token)
        write_secret(self.key_file, os.urandom(32))
        self.store = ["--database", self.database, "--master-key-file", self.key_file]

    def args(self, port=0):
        return [*self.store, "--token-file", self.token_file, "--port", port]

    def init(self):
        return run("--init", *self.store)

    def sql(self, *statements):
        """Plain SQLite, behind plung's back."""
        db = sqlite3.connect(self.database, timeout=LIMIT)
        rows = [db.execute(statement).fetchall() for statement in statements]
        db.commit()
        db.close()
        return rows

    def protect(self, column, mode):
        result = run(self.database, self.key_file, column, mode, program="PLUNG_POLICY_BIN")
        assert (result.returncode, result.stderr) == (0, "")


def strip_lock_warning(text):
    """Whether memory can be locked depends on the machine."""
    return text.replace("plung: warning: the master key could not be locked in memory and may "
                        "reach the swap file\n", "")


class Daemon:
    def __init__(self, setup, *extra):
        flags = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if WINDOWS else {}
        self.process = subprocess.Popen(
            [*WRAPPER, os.environ["PLUNG_DAEMON_BIN"], *map(str, setup.args()), *extra],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            stdin=subprocess.DEVNULL, **flags,
        )
        self.banner = self.process.stdout.readline()
        assert self.banner, self.process.communicate(timeout=LIMIT)[1]
        self.port = int(self.banner.split()[-1])

    def stop(self, how=None):
        self.process.send_signal(how or (signal.CTRL_BREAK_EVENT if WINDOWS else signal.SIGTERM))
        out, err = self.process.communicate(timeout=LIMIT)
        return self.process.returncode, out, strip_lock_warning(err)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        if self.process.poll() is None:
            self.process.kill()
        self.process.communicate()
