"""Tests of the plungctl executable: every command against real databases, next
to a running daemon or kept away from one, and with data somebody changed.
"""

import base64
import hashlib
import hmac
import os
import re
import shutil
import signal
import socket
import sqlite3
import struct
import subprocess
import threading
import time

import pytest

from plung_daemon import AVAILABLE, LIMIT, WINDOWS, WRAPPER, Daemon, Setup, run, write_secret

if not AVAILABLE:
    pytest.skip("PLUNG_DAEMON_BIN is not set; run through ctest", allow_module_level=True)

from test_daemon import HAS_CRYPTO, Client

DONE, FAILED, USAGE, OLD_KEYS, UNVERIFIED, IN_USE, RATE_LIMITED = range(7)
LOCK_WARNING = ("plungctl: warning: the master key could not be locked in memory and may reach "
                "the swap file\n")
DET_WARNING = ("plungctl: warning: deterministic encryption is experimental, and everybody who "
               "sees the database sees which values of the column are equal\n")
STOP_DAEMON = "plungctl: another program uses the database: stop the daemon first\n"
BAD_POLICY = ("plungctl: the stored policy failed verification: it was changed, or this is not "
              "its master key\n")


def ctl(*args):
    """(exit code, stdout, stderr)"""
    result = run(*args, program="PLUNG_CTL_BIN")
    return result.returncode, result.stdout, result.stderr.replace(LOCK_WARNING, "")


def dump(path):
    """Everything in the database, to see that nothing was changed."""
    db = sqlite3.connect(path, timeout=LIMIT)
    lines = list(db.iterdump())
    db.close()
    return lines


def tables(setup):
    """Everything except the audit log and its head."""
    return [line for line in dump(setup.database)
            if "audit" not in line.split("VALUES")[0] and "'audit_head'" not in line]


def events(setup):
    """The lines of the audit log without time and hash."""
    code, out, err = ctl("audit", "--list", "--database", setup.database)
    assert (code, err) == (DONE, "")
    lines = [line.split(" ") for line in out.splitlines()]
    for number, line in enumerate(lines, int(lines[0][0]) if lines else 1):
        assert int(line[0]) == number
        assert re.fullmatch(r"20\d\d-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z", line[1])
        assert re.fullmatch(r"hash=[0-9a-f]{64}", line[-1])
    return [" ".join(line[2:-1]) for line in lines]


def verify(setup):
    return ctl("audit", "--verify", "--database", setup.database)


@pytest.fixture
def setup(tmp_path):
    made = Setup(tmp_path)
    assert made.init().returncode == 0
    made.sql("CREATE TABLE users(id INTEGER PRIMARY KEY, ssn, note)")
    return made


@pytest.fixture
def rows(setup):
    setup.sql(*(f"INSERT INTO users VALUES ({i}, 'secret-{i}', 'private-{i}')"
                for i in range(1, 6)))
    return setup


def protect(setup, column, mode):
    code, out, err = ctl("policy", "set", column, mode, *setup.store)
    assert (code, err) == (DONE, DET_WARNING if mode == "deterministic" else "")
    return out


# ---- command line ----

STORE = ["--database", "x", "--master-key-file", "x"]
ASK = ["--token-file", "x", "--port", "1"]


@pytest.mark.parametrize("args", [
    [],
    ["SECRET"],
    ["policy", *STORE],
    ["policy", "set", *STORE],
    ["policy", "set", "a.b", *STORE],
    ["policy", "set", "SECRET", "random", *STORE],
    ["policy", "set", ".b", "random", *STORE],
    ["policy", "set", "a.", "random", *STORE],
    ["policy", "set", "a.SECRET", "random", *STORE],
    ["policy", "set", "a" * 300 + ".b", "random", *STORE],
    ["policy", "set", "a.b", "SECRET", *STORE],
    ["policy", "set", "a.b", "random", "SECRET", *STORE],
    ["policy", "set", "a.b", "random", "--database", "x"],
    ["rotate", *STORE],
    ["rotate", "--add", *STORE],
    ["rotate", "--check", "--retire", *STORE],
    ["rotate", "--check", "--allow-plaintext", *STORE],
    ["audit", "--verify"],
    ["audit", "--verify", *STORE],  # needs no key, so it takes none
    ["audit", "--list", "--database", "x", "--last", "0"],
    ["audit", "--list", "--database", "x", "--last", "-1"],
    ["inspect", "--database", "x", "--database", "x", "--master-key-file", "x"],
    ["inspect", "--database", "x", "--master-key-file"],
    ["inspect", *STORE, "--unknown", "SECRET"],
    ["doctor", *STORE, "--port", "1"],
    ["doctor", *STORE, "--token-file", "x"],
    ["doctor", *STORE, "--token-file", "x", "--port", "65536"],
    ["doctor", *STORE, "--token-file", "x", "--port", "0"],
    ["doctor", *STORE, "--token-file", "x", "--port", "1", "--bind", "0.0.0.0"],
    ["doctor", *STORE, "--bind", "::1"],
    ["doctor", "--restore", *STORE],
    ["rotate", "--reencrypt", "--master-key-file", "x"],  # asks nobody
    ["rotate", "--reencrypt", *STORE],
    ["rotate", "--reencrypt", *STORE, *ASK],  # asks the daemon or looks itself, not both
    ["rotate", "--reencrypt", *STORE, *ASK, "--dry-run"],
    ["rotate", "--reencrypt", *STORE, "--dry-run", "--max-rows-per-second", "1"],
    ["rotate", "--reencrypt", *ASK],
    ["rotate", "--reencrypt", *ASK, "--master-key-file", "x", "--column", "SECRET"],
    ["rotate", "--reencrypt", *ASK, "--master-key-file", "x", "--max-rows-per-second", "0"],
    ["rotate", "--reencrypt", *ASK, "--master-key-file", "x", "--max-rows-per-second",
     "4294967296"],
    ["rotate", "--check", *STORE, "--dry-run"],
    ["rotate", "--status"],
    ["rotate", "--status", *ASK, "--master-key-file", "x"],  # needs no key, so it takes none
    ["rotate", "--stop", *ASK],
    ["--version", "SECRET"],
    ["--help", "SECRET"],
])
def test_bad_arguments(args):
    code, out, err = ctl(*args)
    assert (code, out) == (USAGE, "")
    assert "usage:" in err or "--help" in err
    assert "SECRET" not in err


def test_help():
    code, out, err = ctl("--help")
    assert (code, err) == (DONE, "")
    for word in ("policy set", "rotate --add", "rotate --check", "rotate --retire",
                 "rotate --reencrypt", "rotate --status", "rotate --stop",
                 "audit --verify", "audit --list", "inspect", "doctor --restore", "Exit codes"):
        assert word in out


COMMANDS = {
    "inspect": ["inspect"],
    "check": ["rotate", "--check"],
    "doctor": ["doctor"],
    "policy": ["policy", "set", "users.ssn", "random"],
    "add": ["rotate", "--add", "users.note"],
    "retire": ["rotate", "--retire"],
}
AUDIT = {"verify": ["audit", "--verify"], "list": ["audit", "--list"]}
CHANGES = ["policy", "add", "retire"]


@pytest.mark.parametrize("name", COMMANDS)
def test_missing_files(setup, tmp_path, name):
    before = dump(setup.database)
    missing = tmp_path / "missing"
    for store in (["--database", setup.database, "--master-key-file", missing],
                  ["--database", missing, "--master-key-file", setup.key_file]):
        code, _, err = ctl(*COMMANDS[name], *store)
        assert code == FAILED
        assert str(missing) not in err
        assert dump(setup.database) == before
    assert not missing.exists()


@pytest.mark.parametrize("name", [*COMMANDS, *AUDIT])
def test_database_of_somebody_else(setup, tmp_path, name):
    other = tmp_path / "other.db"
    sqlite3.connect(other).execute("CREATE TABLE users(ssn, note)").connection.close()
    content = other.read_bytes()
    key = ["--master-key-file", setup.key_file] if name in COMMANDS else []
    code, out, err = ctl(*{**COMMANDS, **AUDIT}[name], "--database", other, *key)
    assert code == FAILED
    assert "has not been set up" in out + err
    assert "audit log" not in out
    assert other.read_bytes() == content


def test_other_versions(setup):
    for version, text in (("2", "newer version"), ("'x'", "failed verification")):
        setup.sql(f"UPDATE plunged_meta SET value = {version} WHERE name = 'schema_version'")
        before = dump(setup.database)
        for name in CHANGES:
            code, _, err = ctl(*COMMANDS[name], *setup.store)
            assert code == (FAILED if version == "2" else UNVERIFIED)
            assert text in err
        assert dump(setup.database) == before
    setup.sql("DROP TABLE plunged_policy")
    for command in AUDIT.values():
        code, out, err = ctl(*command, "--database", setup.database)
        assert (code, out) == (UNVERIFIED, "")
        assert "plung's tables are missing or were changed" in err


# ---- policy ----

def test_policy_set(rows):
    setup = rows
    assert protect(setup, "users.ssn", "deterministic") == (
        "users.ssn: deterministic, AES-256-SIV, key 1\n")
    algo = protect(setup, "users.note", "random").split(", ")[1]
    assert algo in ("AES-256-GCM", "ChaCha20-Poly1305")
    assert ctl("inspect", *setup.store) == (DONE, (
        "policy version 3, signatures verified\n\n"
        "rules: 2\n"
        f"  users.note: random, {algo}, key 2\n"
        "  users.ssn: deterministic, AES-256-SIV, key 1\n\n"
        "keys: 2\n"
        "  1: AES-256-SIV, active\n"
        f"  2: {algo}, active\n"), "")
    # The old values are gone, also from free pages and from the WAL.
    for file in setup.database.parent.glob("data.db*"):
        assert b"secret-" not in file.read_bytes()
        assert b"private-" not in file.read_bytes()
    with Daemon(setup) as daemon:
        with Client(daemon.port) as client:
            client.login(setup.token)
            assert client.execute("SELECT id FROM users WHERE ssn = ?", ["secret-3"]) == ([(3,)], 1)
            assert client.execute("SELECT note FROM users WHERE id = 4") == ([("private-4",)], 1)
        daemon.stop()
    before = tables(setup)
    code, out, err = ctl("policy", "set", "users.note", "random", *setup.store)
    assert (code, err) == (DONE, "")
    assert out.endswith("nothing was changed\n")
    assert tables(setup) == before
    assert events(setup) == [
        "POLICY_LOADED column=users.ssn key=1 algo=AES-256-SIV",
        f"POLICY_LOADED column=users.note key=2 algo={algo}",
        "POLICY_LOADED", "AUTH_OK conn=1"]


def test_removing_protection_needs_a_flag(rows):
    setup = rows
    protect(setup, "users.ssn", "random")
    before = dump(setup.database)
    command = ["policy", "set", "users.ssn", "plaintext", *setup.store]
    code, out, err = ctl(*command)
    assert (code, out) == (USAGE, "")
    assert "--allow-plaintext" in err
    assert dump(setup.database) == before
    assert ctl(*command, "--allow-plaintext") == (DONE, "users.ssn: plaintext\n", "")
    assert setup.sql("SELECT ssn FROM users WHERE id = 2") == [[("secret-2",)]]
    # Nothing is decrypted here, so this needs no flag.
    assert ctl("policy", "set", "users.note", "plaintext", *setup.store)[0] == DONE


@pytest.mark.parametrize("column, mode", [
    ("users.missing", "random"), ("missing.ssn", "random"), ("users.id", "random"),
    ("plunged_meta.value", "random"), ("sqlite_schema.sql", "random"),
])
def test_impossible_rules(rows, column, mode):
    before = dump(rows.database)
    code, out, _ = ctl("policy", "set", column, mode, *rows.store)
    assert (code, out) == (FAILED, "")
    assert dump(rows.database) == before


# Exit criterion 7: a policy that fails verification is neither shown nor used.
@pytest.mark.parametrize("change", [
    "UPDATE plunged_policy SET mode = 0, algo = 0, key_id = 0",
    "UPDATE plunged_policy SET column_name = 'note'",
    "UPDATE plunged_policy SET signature = zeroblob(32)",
    "DELETE FROM plunged_policy",
    "DELETE FROM plunged_keyring",
    "DROP TABLE plunged_policy",
    "UPDATE plunged_meta SET value = value + 1 WHERE name = 'policy_version'",
    None,
])
def test_tampered_policy_is_refused(rows, change):
    setup = rows
    protect(setup, "users.ssn", "random")
    if change is None:
        setup.key_file.unlink()
        write_secret(setup.key_file, os.urandom(32))
    else:
        setup.sql(change)
    before = dump(setup.database)
    for name, command in COMMANDS.items():
        code, out, err = ctl(*command, *setup.store)
        assert code == UNVERIFIED, name
        if name == "doctor":
            assert "FAILED  the policy or the keys were changed" in out
        else:
            assert (out, err) == ("", BAD_POLICY), name
    assert dump(setup.database) == before


# ---- running next to a daemon, or not ----

def test_daemon_keeps_changes_away(rows):
    setup = rows
    protect(setup, "users.note", "random")
    with Daemon(setup) as daemon:
        with Client(daemon.port) as client:
            client.login(setup.token)
            before = tables(setup)
            for command in [*(COMMANDS[name] for name in CHANGES),
                            ["doctor", "--restore", "--from", setup.database]]:
                assert ctl(*command, *setup.store) == (IN_USE, "", STOP_DAEMON)
            assert tables(setup) == before
            # A command that only reads disturbs nobody, nor does a transaction
            # of a client disturb it.
            assert client.execute("BEGIN") == ([], 0)
            assert client.execute("DELETE FROM users WHERE id = 1") == ([], 1)
            assert ctl("inspect", *setup.store)[0] == DONE
            assert verify(setup)[0] == DONE
            assert ctl("doctor", *setup.store)[0] == DONE
            assert client.execute("ROLLBACK") == ([], 0)
            assert ctl("rotate", "--check", *setup.store)[0] == DONE
            assert client.execute("SELECT count(*) FROM users") == ([(5,)], 1)
        assert daemon.stop() == (0, "", "")


def suspend(process, on):
    if WINDOWS:
        import ctypes
        handle = ctypes.c_void_p(int(process._handle))
        name = "NtSuspendProcess" if on else "NtResumeProcess"
        assert getattr(ctypes.windll.ntdll, name)(handle) == 0
    else:
        process.send_signal(signal.SIGSTOP if on else signal.SIGCONT)


def wait_for_writes(setup, process):
    """Wait until the command is in the middle of its change, without opening
    the database: that alone would keep the command away."""
    wal = setup.database.with_name("data.db-wal")
    while not (wal.exists() and wal.stat().st_size > 0):
        assert process.poll() is None, "it was done before it could be looked at"


def is_locked(path):
    db = sqlite3.connect(path, timeout=0)
    try:
        db.execute("SELECT count(*) FROM sqlite_schema").fetchall()
        return False
    except sqlite3.OperationalError:
        return True
    finally:
        db.close()


def test_change_keeps_the_daemon_away(setup):
    setup.sql("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 100000) "
              "INSERT INTO users SELECT i, 'secret-' || i, NULL FROM n")
    with subprocess.Popen(
            [*WRAPPER, os.environ["PLUNG_CTL_BIN"], "policy", "set", "users.ssn", "random",
             *map(str, setup.store)], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE) as process:
        try:
            wait_for_writes(setup, process)
            suspend(process, True)
            assert is_locked(setup.database)
            result = run(*setup.args())
            assert (result.returncode, result.stdout) == (1, "")
            assert "another program keeps the database locked" in result.stderr
            assert ctl("rotate", "--retire", *setup.store)[0] == IN_USE
            assert ctl("inspect", *setup.store)[0] == IN_USE
            suspend(process, False)
            process.communicate(timeout=LIMIT)
            assert process.returncode == DONE
        finally:
            process.kill()
    with Daemon(setup) as daemon:
        with Client(daemon.port) as client:
            client.login(setup.token)
            assert client.execute("SELECT ssn FROM users WHERE id = 100000") == (
                [("secret-100000",)], 1)


def test_killed_change_leaves_nothing(setup):
    setup.sql("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 100000) "
              "INSERT INTO users SELECT i, 'secret-' || i, NULL FROM n")
    before = dump(setup.database)
    with subprocess.Popen(
            [*WRAPPER, os.environ["PLUNG_CTL_BIN"], "policy", "set", "users.ssn", "random",
             *map(str, setup.store)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL) as process:
        wait_for_writes(setup, process)
        process.kill()
    assert dump(setup.database) == before
    assert protect(setup, "users.ssn", "random")


# ---- keys: clearance gate 1 ----

def test_rotation(rows):
    setup = rows
    algo = protect(setup, "users.ssn", "random").split(", ")[1]
    check = ["rotate", "--check", *setup.store]
    head = "column\tkey\tvalues\tstate\n"
    assert ctl(*check) == (DONE, f"{head}users.ssn\t1\t5\tcurrent\n", "")
    assert ctl("rotate", "--retire", *setup.store) == (
        DONE, "there is no old key; nothing was changed\n", "")
    assert ctl("rotate", "--add", "users.note", *setup.store)[0] == FAILED  # not encrypted
    assert ctl("rotate", "--add", "users.ssn", *setup.store) == (
        DONE, f"users.ssn: random, {algo}, key 2\n", "")
    old = f"{head}users.ssn\t1\t5\told\nusers.ssn\t2\t0\tcurrent\n"
    still = ("plungctl: some values still use an old key; they get the current one when an "
             "application writes them again\n")
    assert ctl(*check) == (OLD_KEYS, old, still)
    before = dump(setup.database)
    assert ctl("rotate", "--retire", *setup.store) == (
        OLD_KEYS, "", still + "plungctl: no key was removed: see rotate --check\n")
    assert dump(setup.database) == before
    with Daemon(setup) as daemon:
        with Client(daemon.port) as client:
            client.login(setup.token)
            for i in range(1, 6):
                rows_read, _ = client.execute(f"SELECT ssn FROM users WHERE id = {i}")
                assert rows_read == [(f"secret-{i}",)]
                code, out, _ = ctl(*check)
                assert code == OLD_KEYS
                assert f"users.ssn\t1\t{6 - i}\told\nusers.ssn\t2\t{i - 1}\tcurrent\n" in out
                assert client.execute("UPDATE users SET ssn = ? WHERE id = ?",
                                      [rows_read[0][0], i]) == ([], 1)
            assert ctl(*check) == (DONE, f"{head}users.ssn\t2\t5\tcurrent\n", "")
            assert ctl("rotate", "--retire", *setup.store)[0] == IN_USE
        daemon.stop()
    assert ctl("rotate", "--retire", *setup.store) == (DONE, "key 1: removed\n", "")
    assert f"keys: 1\n  2: {algo}, active\n" in ctl("inspect", *setup.store)[1]
    with Daemon(setup) as daemon:
        with Client(daemon.port) as client:
            client.login(setup.token)
            assert client.execute("SELECT ssn FROM users WHERE id = 5") == ([("secret-5",)], 1)
    found = events(setup)
    assert [line for line in found if "ROTATE" in line] == [
        "ROTATE_CHECK", *(f"ROTATE_CHECK count={count}" for count in (5, 5, 4, 3, 2, 1)),
        "ROTATE_CHECK", f"ROTATE_RETIRE key=1 algo={algo}"]
    assert verify(setup)[0] == DONE


# ---- re-encryption by the daemon ----

def asking(setup, daemon):
    return ["--token-file", setup.token_file, "--port", daemon.port]


def reencrypt(setup, daemon, *options):
    return ctl("rotate", "--reencrypt", *asking(setup, daemon),
               "--master-key-file", setup.key_file, *options)


def status(setup, daemon):
    return ctl("rotate", "--status", *asking(setup, daemon))


def wait_for_end(setup, daemon):
    """What --status says in the end, without the time."""
    give_up = time.monotonic() + LIMIT
    while True:
        code, out, err = status(setup, daemon)
        if not out.startswith("running, "):
            assert re.match(r"[a-z]+, \d+ s\n\n", out)
            return code, re.sub(r", \d+ s\n\n", "\n", out, count=1), err
        assert code == DONE and time.monotonic() < give_up


def values(setup, daemon):
    with Client(daemon.port) as client:
        client.login(setup.token)
        return client.execute("SELECT id, ssn FROM users ORDER BY id")[0]


STATUS_HEAD = "column\tkey\tvalues\tbytes\tunreadable\tstate\n"


def test_reencryption(rows):
    setup = rows
    algo = protect(setup, "users.ssn", "random").split(", ")[1]
    size = setup.sql("SELECT sum(length(ssn)) FROM users")[0][0][0]
    dry = ["rotate", "--reencrypt", "--dry-run", *setup.store]
    head = "column\tvalues\tbytes\tunreadable\tstate\n"
    assert ctl(*dry) == (DONE, f"{head}users.ssn\t0\t0\t0\twould be encrypted again\n", "")
    assert ctl("rotate", "--add", "users.ssn", *setup.store)[0] == DONE
    before = dump(setup.database)
    assert ctl(*dry, "--column", "users.ssn") == (
        DONE, f"{head}users.ssn\t5\t{size}\t0\twould be encrypted again\n", "")
    assert ctl(*dry, "--column", "users.note")[0] == FAILED  # not encrypted
    assert dump(setup.database) == before
    with Daemon(setup) as daemon:
        assert status(setup, daemon) == (DONE, "no re-encryption since the start of the daemon\n",
                                         "")
        assert reencrypt(setup, daemon) == (DONE, "started, columns: 1; see rotate --status\n", "")
        assert wait_for_end(setup, daemon) == (
            DONE, f"done\n{STATUS_HEAD}users.ssn\t2\t5\t{size}\t0\tdone\n", "")
        assert values(setup, daemon) == [(i, f"secret-{i}") for i in range(1, 6)]
        assert ctl("rotate", "--check", *setup.store)[0] == DONE
        returncode, _, err = daemon.stop()
        assert (returncode, err) == (0, "")
    assert ctl("rotate", "--retire", *setup.store) == (DONE, "key 1: removed\n", "")
    with Daemon(setup) as daemon:
        assert values(setup, daemon) == [(i, f"secret-{i}") for i in range(1, 6)]
    assert [line for line in events(setup) if "REENCRYPT" in line] == [
        f"ROTATE_REENCRYPT column=users.ssn key=2 algo={algo} phase=started",
        f"ROTATE_REENCRYPT column=users.ssn key=2 algo={algo} phase=finished count=5"]
    assert verify(setup)[0] == DONE


def test_reencryption_of_a_deterministic_column(rows):
    setup = rows
    protect(setup, "users.ssn", "deterministic")
    dry = ["rotate", "--reencrypt", "--dry-run", *setup.store]
    assert "\tleft out without --include-deterministic\n" in ctl(*dry)[1]
    assert re.search(r"\nusers.ssn\t5\t\d+\t0\twould get a new key while writes wait\n",
                     ctl(*dry, "--include-deterministic")[1])
    with Daemon(setup) as daemon:
        for column, text in (([], "there is no such encrypted column"),
                             (["--column", "users.ssn"], "the column is deterministic")):
            code, out, err = reencrypt(setup, daemon, *column)
            assert (code, out) == (FAILED, "") and text in err
        assert reencrypt(setup, daemon, "--include-deterministic")[0] == DONE
        code, out, err = wait_for_end(setup, daemon)
        assert (code, err) == (DONE, "") and "\nusers.ssn\t2\t5\t" in out
        with Client(daemon.port) as client:
            client.login(setup.token)
            assert client.execute("SELECT id FROM users WHERE ssn = ?", ["secret-3"]) == ([(3,)], 1)


def test_reencryption_leaves_damaged_values(rows):
    """Their rows are shown to the operator, and are in no log."""
    setup = rows
    protect(setup, "users.ssn", "random")
    assert ctl("rotate", "--add", "users.ssn", *setup.store)[0] == DONE
    setup.sql("UPDATE users SET id = 7654321, ssn = zeroblob(60) WHERE id = 4")
    with Daemon(setup) as daemon:
        assert reencrypt(setup, daemon)[0] == DONE
        code, out, err = wait_for_end(setup, daemon)
        assert code == UNVERIFIED and err == (
            "plungctl: some values cannot be decrypted; they were left as they are\n")
        assert out.startswith(f"failed\n{STATUS_HEAD}users.ssn\t2\t4\t")
        assert out.endswith("\t1\tfailed\n\nvalues that cannot be decrypted (at most 100 are "
                            "listed):\n  users.ssn, row 7654321\n")
        _, log, errors = daemon.stop()
    assert setup.sql("SELECT ssn FROM users WHERE id = 7654321")[0] == [(bytes(60),)]
    found = "\n".join(events(setup))
    assert "DECRYPT_FAIL column=users.ssn" in found and "phase=failed count=4" in found
    assert "7654321" not in found + log + errors


def test_reencryption_is_stopped(rows):
    setup = rows
    protect(setup, "users.ssn", "random")
    assert ctl("rotate", "--add", "users.ssn", *setup.store)[0] == DONE
    with Daemon(setup) as daemon:
        stop = ["rotate", "--stop", *asking(setup, daemon), "--master-key-file", setup.key_file]
        assert ctl(*stop) == (FAILED, "", "plungctl: no re-encryption is running\n")
        # The next value after the first would come in hours.
        assert reencrypt(setup, daemon, "--max-rows-per-second", "1")[0] == DONE
        code, out, err = reencrypt(setup, daemon)
        assert (code, out) == (FAILED, "") and "is running already" in err
        code, out, err = status(setup, daemon)
        assert (code, err) == (DONE, "") and out.startswith("running, ")
        assert ctl(*stop) == (DONE, "it stops after the current batch; see rotate --status\n", "")
        code, out, err = wait_for_end(setup, daemon)
        assert (code, err) == (DONE, "") and out.startswith("stopped\n")
        assert values(setup, daemon) == [(i, f"secret-{i}") for i in range(1, 6)]
    assert "phase=stopped" in "\n".join(events(setup))


def test_who_may_start_it(rows, tmp_path):
    setup = rows
    protect(setup, "users.ssn", "random")
    other = tmp_path / "other_secret"
    write_secret(other, os.urandom(32))
    with Daemon(setup) as daemon:
        ask = ["rotate", "--reencrypt", "--port", daemon.port]
        assert ctl(*ask, "--token-file", setup.token_file, "--master-key-file", other) == (
            FAILED, "", "plungctl: the daemon uses another master key\n")
        assert ctl(*ask, "--token-file", other, "--master-key-file", setup.key_file) == (
            FAILED, "", "plungctl: the daemon has another token\n")
        assert status(setup, daemon)[1].startswith("no re-encryption")
        daemon.stop()
        code, out, err = status(setup, daemon)
        assert (code, out) == (FAILED, "") and "the daemon has to run" in err


def test_older_daemon(setup):
    """One that speaks only version 1.0 is never sent a request."""
    received = []

    def serve():
        peer = listener.accept()[0]
        with peer:
            peer.sendall(HELLO + frame(3, struct.pack(">HI", 0x0100, 1)))
            while data := peer.recv(4096):
                received.append(data)

    with socket.create_server(("127.0.0.1", 0)) as listener:
        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        code, out, err = ctl("rotate", "--status", "--token-file", setup.token_file,
                             "--port", listener.getsockname()[1])
        thread.join(LIMIT)
    assert (code, out) == (FAILED, "") and "the daemon is older than plungctl" in err
    assert b"".join(received) == frame(1, bytes([1, 0, 1, 1])) + frame(2, setup.token)


@pytest.mark.skipif(not HAS_CRYPTO, reason="the proof needs real cryptography")
def test_control_messages_as_documented(rows):
    """A client of its own, written from docs/v1.1.0/control.md."""
    setup = rows
    protect(setup, "users.ssn", "random")
    assert ctl("rotate", "--add", "users.ssn", *setup.store)[0] == DONE
    master_key = base64.b64decode(setup.key_file.read_bytes())
    extracted = hmac.digest(bytes(32), master_key, "sha256")
    auth_key = hmac.digest(extracted, b"plung.policy-auth\x01", "sha256")

    def ask(request, challenge=None):
        if challenge is not None:
            request += hmac.digest(auth_key, b"plung.control.rq.v1\0" + challenge + request, "sha256")
        client.send(11, request)
        kind, payload = client.receive()
        assert kind == 12
        return payload[0], payload[1:17], payload[17:]

    with Daemon(setup) as daemon, Client(daemon.port) as client:
        client.hello(high=(1, 1))
        assert client.receive() == (1, bytes([1, 0, 1, 1]))
        client.send(2, setup.token)
        kind, payload = client.receive()
        assert kind == 3 and payload[:2] == bytes([1, 1])
        result, challenge, rest = ask(b"\x01")
        assert (result, rest) == (0, bytes(2 + 8 + 2 + 2))
        name = b"users.ssn"
        start = b"\x02\x00" + struct.pack(">I", 0) + b"\x03" + struct.pack(">I", len(name)) + name
        assert ask(start, bytes(16))[0] == 1  # not the challenge
        result, challenge, _ = ask(b"\x01")
        result, used, rest = ask(start, challenge)
        assert result == 0 and used != challenge
        while rest[0] == 1:
            result, _, rest = ask(b"\x01")
        state, reason, _, count = struct.unpack(">BBQH", rest[:12])
        assert (state, reason, count) == (2, 0, 1)
        assert rest[12:17 + len(name)] == b"\x03" + struct.pack(">I", len(name)) + name
        state, reason, key, done, _, failed = struct.unpack(">BBQQQQ", rest[17 + len(name):-2])
        assert (state, reason, key, done, failed) == (2, 0, 2, 5, 0)
        assert rest[-2:] == bytes(2)


def test_reencryption_survives_kills(setup):
    """The daemon is killed in the middle, again and again. Nothing is lost, and
    in the end everything has the new key."""
    count = 3000
    setup.sql("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < "
              f"{count}) INSERT INTO users SELECT i, 'secret-' || i, NULL FROM n")
    protect(setup, "users.ssn", "random")
    assert ctl("rotate", "--add", "users.ssn", *setup.store)[0] == DONE
    expected = [(i, f"secret-{i}") for i in range(1, count + 1)]
    current = "SELECT count(*) FROM users WHERE substr(ssn, 6, 8) = x'0000000000000002'"
    done = 0
    for delay in (0, 0.05, 0.1):
        with Daemon(setup) as daemon:
            assert reencrypt(setup, daemon, "--max-rows-per-second", "2000")[0] == DONE
            give_up = time.monotonic() + LIMIT
            while setup.sql(current)[0][0][0] <= done:
                assert time.monotonic() < give_up
            time.sleep(delay)  # only to be killed at another point each time
            daemon.process.kill()
            daemon.process.wait(LIMIT)
        before, done = done, setup.sql(current)[0][0][0]
        assert before < done
        with Daemon(setup) as daemon:
            assert values(setup, daemon) == expected
    with Daemon(setup) as daemon:
        assert reencrypt(setup, daemon)[0] == DONE
        code, out, _ = wait_for_end(setup, daemon)
        assert code == DONE and f"users.ssn\t2\t{count - done}\t" in out
        assert values(setup, daemon) == expected
    assert setup.sql(current)[0][0][0] == count
    assert verify(setup)[0] == DONE


def test_numbers_of_keys_never_return(rows):
    setup = rows
    protect(setup, "users.ssn", "random")
    assert ctl("policy", "set", "users.ssn", "plaintext", "--allow-plaintext",
               *setup.store)[0] == DONE
    assert ctl("rotate", "--retire", *setup.store) == (
        DONE, "key 1: retired; its entry stays, so that no other key gets its number\n", "")
    assert ctl("rotate", "--retire", *setup.store)[1].startswith("there is no old key")
    assert "1: " in ctl("inspect", *setup.store)[1]
    assert protect(setup, "users.ssn", "random").endswith("key 2\n")
    assert ctl("rotate", "--retire", *setup.store)[1] == "key 1: removed\n"


@pytest.mark.parametrize("value, line", [
    ("'plain'", "users.ssn\t-\t1\tnot encrypted\n"), ("7", "users.ssn\t-\t1\tnot encrypted\n"),
    ("x'0102'", "users.ssn\t-\t1\tnot encrypted\n"), (None, "users.ssn\t?\t1\tunknown key\n"),
])
def test_values_that_do_not_belong(rows, value, line):
    setup = rows
    protect(setup, "users.ssn", "random")
    ctl("rotate", "--add", "users.ssn", *setup.store)
    if value is None:  # a key with a number that is not in the keyring
        blob = bytearray(setup.sql("SELECT ssn FROM users WHERE id = 1")[0][0][0])
        place = blob.index(struct.pack(">Q", 1))
        blob[place:place + 8] = struct.pack(">Q", 99)
        value = f"x'{blob.hex()}'"
    setup.sql(f"UPDATE users SET ssn = {value} WHERE id = 1")
    code, out, err = ctl("rotate", "--check", *setup.store)
    assert code == UNVERIFIED
    assert line in out
    assert "not encrypted with a key of this database" in err
    before = dump(setup.database)
    assert ctl("rotate", "--retire", *setup.store)[0] == UNVERIFIED
    assert dump(setup.database) == before
    code, out, _ = ctl("doctor", *setup.store)
    assert code == UNVERIFIED
    assert "FAILED  1 values of encrypted columns" in out


# ---- audit log: clearance gate 2 ----

def chain(setup):
    return setup.sql("SELECT seq, prev_hash, hash, event_type, ts, metadata FROM plunged_audit "
                     "ORDER BY seq")[0]


def digest(previous, seq, kind, ts, metadata):
    return hashlib.sha256(previous + struct.pack(">Qqq", seq, kind, ts) + metadata).digest()


def fill_log(setup, logins):
    with Daemon(setup) as daemon:
        for _ in range(logins):
            with Client(daemon.port) as client:
                client.login(setup.token)
        daemon.stop()


def test_log_survives_restarts_and_kills(setup):
    fill_log(setup, 3)
    assert events(setup) == ["POLICY_LOADED", *(f"AUTH_OK conn={i}" for i in (1, 2, 3))]
    for _ in range(3):
        with Daemon(setup) as daemon:
            with Client(daemon.port) as client:
                client.login(setup.token)
            daemon.process.kill()
    fill_log(setup, 1)
    code, out, err = verify(setup)
    assert (code, err) == (DONE, "")
    last = chain(setup)[-1]
    assert re.fullmatch(rf"the audit log is intact: {last[0]} entries, 1 to {last[0]}, checked "
                        rf"in \d+ ms\nhash of the last entry: {last[2].hex()}\n", out)
    assert setup.sql("SELECT value FROM plunged_meta WHERE name = 'audit_head'") == [[(last[2],)]]
    code, out, _ = ctl("audit", "--list", "--last", "2", "--database", setup.database)
    assert [line.split()[0] for line in out.splitlines()] == [str(last[0] - 1), str(last[0])]


def test_log_while_everybody_writes(rows):
    """plungctl appends to the chain of a daemon under load."""
    setup = rows
    protect(setup, "users.ssn", "random")
    stop = threading.Event()

    def reject(port):
        with Client(port) as client:
            client.login(setup.token)
            while not stop.is_set():
                assert client.execute("SELECT upper(ssn) FROM users")[0] == 7

    with Daemon(setup) as daemon:
        threads = [threading.Thread(target=reject, args=(daemon.port,)) for _ in range(3)]
        for thread in threads:
            thread.start()
        try:
            for _ in range(5):
                assert ctl("rotate", "--check", *setup.store)[0] == DONE
                code, out, _ = verify(setup)
                assert code == DONE
        finally:
            stop.set()
            for thread in threads:
                thread.join()
        daemon.stop()
    found = events(setup)
    assert sum(line == "ROTATE_CHECK" for line in found) == 5
    assert sum(line.startswith("MAP_REJECTED") for line in found) > 5
    assert verify(setup)[0] == DONE


@pytest.mark.skipif(not HAS_CRYPTO, reason="the toy backend has another hash")
def test_log_as_an_outsider_reads_it(setup):
    """The chain is what plung_audit.h says, and events of a later version do
    not disturb anybody."""
    fill_log(setup, 2)
    previous = bytes(32)
    for seq, stored, mine, kind, ts, metadata in chain(setup):
        assert stored == previous
        previous = digest(previous, seq, kind, ts, metadata)
        assert mine == previous
    for kind, metadata in ((13, b""), (1 << 40, b"\xc8\x00\x03abc\x01\x00\x08" + bytes(8))):
        seq = chain(setup)[-1][0] + 1
        mine = digest(previous, seq, kind, 1, metadata)
        setup.sql(f"INSERT INTO plunged_audit VALUES ({seq}, x'{previous.hex()}', "
                  f"x'{mine.hex()}', {kind}, 1, x'{metadata.hex()}')",
                  f"UPDATE plunged_meta SET value = x'{mine.hex()}' WHERE name = 'audit_head'")
        previous = mine
    assert verify(setup)[0] == DONE
    out = ctl("audit", "--list", "--database", setup.database)[1]
    assert " 1970-01-01T00:00:00.000001Z event 13 hash=" in out
    assert f" event {1 << 40} hash=" in out
    fill_log(setup, 1)
    assert verify(setup)[0] == DONE


@pytest.mark.parametrize("change, text", [
    ("UPDATE plunged_audit SET ts = ts + 1 WHERE seq = 4", "4: its content was changed"),
    ("UPDATE plunged_audit SET event_type = 3 WHERE seq = 4", "4: its content was changed"),
    ("UPDATE plunged_audit SET metadata = x'' WHERE seq = 4", "4: its content was changed"),
    ("UPDATE plunged_audit SET hash = zeroblob(32) WHERE seq = 4", "4: its content was changed"),
    ("UPDATE plunged_audit SET prev_hash = zeroblob(32) WHERE seq = 4",
     "4: it does not continue from the entry before it"),
    ("DELETE FROM plunged_audit WHERE seq = 4", "5: entries before it are missing"),
    ("DELETE FROM plunged_audit WHERE seq < 4",
     "4: the entries before it are missing, and no entry says why"),
    ("DELETE FROM plunged_audit WHERE seq = (SELECT max(seq) FROM plunged_audit)",
     "6: it is not the last one that was written"),
])
def test_broken_log(setup, change, text):
    fill_log(setup, 6)
    setup.sql(change)
    before = dump(setup.database)
    assert verify(setup) == (UNVERIFIED, f"entry {text}\n",
                             "plungctl: the audit log is broken\n")
    code, out, _ = ctl("doctor", *setup.store)
    assert code == UNVERIFIED
    assert "FAILED  the audit log is broken: see audit --verify\n" in out
    assert dump(setup.database) == before


def test_any_changed_bit_is_found(setup):
    """One bit of every column of an entry, each reported at that entry."""
    fill_log(setup, 4)
    good = setup.database.read_bytes()
    _, previous, mine, _, _, metadata = chain(setup)[2]
    for column, value in (("prev_hash", previous), ("hash", mine), ("metadata", metadata)):
        for place in {0, len(value) // 2, len(value) - 1}:
            changed = bytearray(value)
            changed[place] ^= 1 << (place % 8)
            setup.sql(f"UPDATE plunged_audit SET {column} = x'{changed.hex()}' WHERE seq = 3")
            code, out, _ = verify(setup)
            assert (code, out.split(":")[0]) == (UNVERIFIED, "entry 3")
            setup.database.write_bytes(good)
    assert verify(setup)[0] == DONE


# ---- doctor ----

def doctor(setup, port, token_file=None):
    return ctl("doctor", *setup.store, "--port", port, "--token-file",
               token_file or setup.token_file)


SOUND = ("ok      the master key file is usable\n"
         "ok      the database file is sound\n"
         "ok      the policy and the keys are signed with this master key\n"
         "ok      all values of encrypted columns are encrypted with a known key\n"
         "ok      the audit log is intact\n")


def test_doctor(rows, tmp_path):
    setup = rows
    protect(setup, "users.ssn", "random")
    assert ctl("doctor", *setup.store) == (DONE, SOUND, "")
    ctl("rotate", "--add", "users.ssn", *setup.store)
    assert "note    some values use an old key: see rotate --check\n" in (
        ctl("doctor", *setup.store)[1])
    with Daemon(setup) as daemon:
        port = daemon.port
        code, out, _ = doctor(setup, port)
        assert (code, out.splitlines()[-1]) == (
            DONE, "ok      the daemon answers and accepts the token")
        wrong = tmp_path / "other_secret"
        write_secret(wrong, os.urandom(32))
        code, out, _ = doctor(setup, port, wrong)
        assert (code, out.splitlines()[-1]) == (FAILED, "FAILED  the daemon has another token")
        assert doctor(setup, port, tmp_path / "missing")[0] == FAILED
    code, out, _ = doctor(setup, port)
    assert (code, out.splitlines()[-1]) == (
        FAILED, "FAILED  nothing listens at this address, or it does not accept this user: the "
        "daemon has to run")


REFUSES_LOGINS = ("FAILED  after too many failed logins the daemon refuses all of them for a while: "
                  "wait before you try again")


def test_rate_limited(setup):
    """Exit criterion 6: an exit code of its own."""
    stop = threading.Event()

    def fail_logins(port):
        while not stop.is_set():
            with Client(port) as client:
                client.hello()
                client.receive()
                client.send(2, bytes(32))
                client.receive()

    with Daemon(setup) as daemon:
        thread = threading.Thread(target=fail_logins, args=(daemon.port,))
        thread.start()
        try:
            deadline = time.monotonic() + LIMIT
            code = DONE
            while code == DONE:  # between two blocks the right token is accepted
                code, out, err = doctor(setup, daemon.port)
                assert time.monotonic() < deadline
        finally:
            stop.set()
            thread.join()
        assert (code, out.splitlines()[-1], err) == (RATE_LIMITED, REFUSES_LOGINS, "")
        daemon.stop()
    assert "RATE_LIMITED" in " ".join(events(setup))


def frame(kind, payload):
    return struct.pack(">IBB", len(payload) + 2, 1, kind) + payload


HELLO = frame(1, bytes([1, 0, 1, 0]))
LIMITED = HELLO + frame(10, struct.pack(">HBHI", 5, 2, 0, 0xFFFFFFFF))
NO_DAEMON = "FAILED  what listens at this address does not answer like the daemon"


def doctor_with_answer(setup, answer):
    """Whatever the answer is, plungctl does not try again."""
    peers = []

    def serve():
        peers.append(listener.accept()[0])
        if answer is not None:
            peers[0].sendall(answer)
            peers[0].shutdown(socket.SHUT_WR)

    with socket.create_server(("127.0.0.1", 0)) as listener:
        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        code, out, _ = doctor(setup, listener.getsockname()[1])
        thread.join(LIMIT)
        listener.settimeout(0)
        with pytest.raises(BlockingIOError):
            listener.accept()
    peers[0].close()
    return code, out.splitlines()


@pytest.mark.parametrize("answer, code, text", [
    (LIMITED, RATE_LIMITED, REFUSES_LOGINS),
    (HELLO + frame(10, b"\x00"), FAILED, NO_DAEMON),
    (HELLO, FAILED, NO_DAEMON),
    (frame(3, bytes(6)), FAILED, NO_DAEMON),  # AUTH_OK without a handshake
    (b"HTTP/1.1 400 Bad Request\r\n\r\n", FAILED, NO_DAEMON),
    (b"", FAILED, NO_DAEMON),
    (None, FAILED, NO_DAEMON),
], ids=["rate-limited", "bad-error", "half-way", "no-handshake", "http", "nothing", "silence"])
def test_one_login_and_no_more(setup, answer, code, text):
    result = doctor_with_answer(setup, answer)
    assert (result[0], result[1][-1]) == (code, text)


def test_worst_finding_decides(setup):
    setup.sql("UPDATE plunged_meta SET value = value + 1 WHERE name = 'policy_version'")
    code, lines = doctor_with_answer(setup, LIMITED)
    assert (code, lines[-1]) == (UNVERIFIED, REFUSES_LOGINS)


# ---- restore ----

@pytest.fixture
def copied(rows, tmp_path):
    """A database in use for a while, a copy of it, and use after that."""
    setup = rows
    protect(setup, "users.ssn", "random")
    fill_log(setup, 2)
    setup.copy = tmp_path / "copy.db"
    setup.sql(f"VACUUM INTO '{setup.copy.as_posix()}'")
    fill_log(setup, 3)
    return setup


def restore(setup, source=None):
    return ctl("doctor", "--restore", *setup.store, "--from", source or setup.copy)


def check_repaired(setup, log=""):
    code, out, _ = ctl("doctor", *setup.store)
    assert out == SOUND.replace("ok      the audit log is intact\n", log or
                                "ok      the audit log is intact\n")
    assert code == (UNVERIFIED if log else DONE)
    with Daemon(setup) as daemon:
        with Client(daemon.port) as client:
            client.login(setup.token)
            assert client.execute("SELECT ssn FROM users WHERE id = 2") == ([("secret-2",)], 1)
        assert daemon.stop()[0] == 0


def test_restore_changes_nothing_without_need(copied):
    before = dump(copied.database)
    assert restore(copied) == (DONE, "there is nothing to repair; nothing was changed\n", "")
    assert dump(copied.database) == before


@pytest.mark.parametrize("damage", [
    "UPDATE plunged_policy SET mode = 0, algo = 0, key_id = 0",
    "DELETE FROM plunged_policy",
    "DELETE FROM plunged_keyring",
    "UPDATE plunged_keyring SET data = x'00'",
    "DELETE FROM plunged_meta WHERE name = 'policy_seal'",
    "DELETE FROM plunged_meta WHERE name = 'schema_version'",
])
def test_restore_policy(copied, damage):
    setup = copied
    entries = len(events(setup))
    setup.sql(damage)
    assert run(*setup.args()).returncode == 1
    code, out, err = restore(setup)
    assert (code, err) == (DONE, "")
    assert "the policy and the keys will be those of the copy" in out
    assert out.endswith("repaired; run doctor to check the result\n")
    assert events(setup)[entries:] == ["POLICY_LOADED"]
    check_repaired(setup)


def test_restore_end_of_log(copied):
    setup = copied
    setup.sql("DELETE FROM plunged_meta WHERE name = 'audit_head'")
    result = run(*setup.args())
    assert result.returncode == 1
    assert "the end of the audit log is not recorded (see plungctl doctor)" in result.stderr
    code, out, err = restore(setup)
    assert (code, err) == (DONE, "")
    assert "the audit log will go on from its last entry" in out
    check_repaired(setup)
    # The newest entry is gone: the log goes on, and the operator was told.
    setup.sql("DELETE FROM plunged_audit WHERE seq = (SELECT max(seq) FROM plunged_audit)")
    assert verify(setup)[0] == UNVERIFIED
    code, out, _ = restore(setup)
    assert code == DONE
    assert "may have been lost" in out.replace("\n", " ")
    check_repaired(setup)


def test_restore_never_hides_a_break(copied):
    """Entries of the log are evidence and stay as they are."""
    setup = copied
    setup.sql("UPDATE plunged_audit SET ts = 1 WHERE seq = 8",
              "DELETE FROM plunged_policy")
    broken = verify(setup)
    assert broken[1] == "entry 8: its content was changed\n"
    code, out, _ = restore(setup)
    assert code == DONE
    assert "the audit log is broken" in out
    assert verify(setup) == broken
    check_repaired(setup, "FAILED  the audit log is broken: see audit --verify\n")
    assert verify(setup) == broken


@pytest.mark.parametrize("damage, text", [
    # the log lost what the copy has, or is another one
    (["DELETE FROM plunged_audit WHERE seq > 2", "DELETE FROM plunged_policy"],
     "the last entry of the copy is not in the audit log"),
    (["DELETE FROM plunged_audit", "DELETE FROM plunged_meta WHERE name = 'audit_head'"],
     "the last entry of the copy is not in the audit log"),
    # the policy of the copy is another one
    (["UPDATE plunged_meta SET value = value + 1 WHERE name = 'policy_version'"],
     "the copy has another version of the policy"),
    (["DELETE FROM plunged_policy", "UPDATE users SET ssn = 'plain' WHERE id = 1"],
     "the values do not belong to the policy of the copy"),
])
def test_restore_refuses(copied, damage, text):
    setup = copied
    setup.sql(*damage)
    before = dump(setup.database)
    code, _, err = restore(setup)
    assert code == UNVERIFIED
    assert text in err
    assert "nothing was changed" in err
    assert dump(setup.database) == before


def test_restore_refuses_missing_tables(copied):
    copied.sql("DROP TABLE plunged_keyring")
    before = dump(copied.database)
    assert restore(copied) == (UNVERIFIED, "", (
        "plungctl: plung's tables are missing or were changed: restore the complete copy of the "
        "database\n"))
    assert dump(copied.database) == before


def test_restore_refuses_newer_database(copied):
    copied.sql("UPDATE plunged_meta SET value = 2 WHERE name = 'schema_version'",
               "DELETE FROM plunged_policy")
    before = dump(copied.database)
    code, out, err = restore(copied)
    assert (code, out) == (FAILED, "")
    assert "newer version" in err
    assert dump(copied.database) == before


def test_restore_refuses_old_policy(copied):
    """The copy is from before a change, so its policy does not fit."""
    setup = copied
    protect(setup, "users.note", "random")
    setup.sql("UPDATE plunged_policy SET signature = zeroblob(32)")
    before = dump(setup.database)
    code, _, err = restore(setup)
    assert code == UNVERIFIED
    assert "another version of the policy" in err
    assert dump(setup.database) == before


def test_restore_needs_a_good_copy(copied, tmp_path):
    setup = copied
    setup.sql("DELETE FROM plunged_policy")
    before = dump(setup.database)
    (tmp_path / "foreign").mkdir()
    foreign = Setup(tmp_path / "foreign")  # new keys, so the copy is not theirs
    assert foreign.init().returncode == 0
    shutil.copy(setup.copy, tmp_path / "broken.db")
    db = sqlite3.connect(tmp_path / "broken.db")
    db.execute("UPDATE plunged_audit SET ts = 1 WHERE seq = 2")
    db.commit()
    db.close()
    for source, code in ((tmp_path / "missing.db", FAILED), (tmp_path / "broken.db", UNVERIFIED),
                         (setup.database, UNVERIFIED), (setup.token_file, FAILED)):
        result = restore(setup, source)
        assert (result[0], result[1]) == (code, ""), source
        assert "the copy itself cannot be verified; nothing was changed" in result[2]
    assert ctl("doctor", "--restore", *foreign.store, "--from", setup.copy)[0] == UNVERIFIED
    assert dump(setup.database) == before


def test_doctor_finds_a_damaged_file(rows):
    setup = rows
    setup.sql("CREATE INDEX by_ssn ON users(ssn)")
    content = bytearray(setup.database.read_bytes())
    place = content.rindex(b"secret-3")
    content[place:place + 8] = b"SECRET-9"
    setup.database.write_bytes(content)
    code, out, err = ctl("doctor", *setup.store)
    assert code == UNVERIFIED
    assert "FAILED  the database file is damaged\n" in out
    assert "ecret" not in (out + err).replace("the secret", "")
