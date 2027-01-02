"""Nothing a client sends and nothing that is stored may appear in a log line,
an error message, an entry of the audit log or the output of plungctl
(docs/v1/security.md §6 and §7, clearance gate 4).

Everything secret in here contains a canary: values, SQL, tokens, file names and
wrong arguments. Column names are not secret; events and plungctl show them.
"""

import base64
import os
import random
import socket
import sqlite3
import struct

import pytest

from plung_daemon import AVAILABLE, Daemon, Setup, run, write_secret

if not AVAILABLE:
    pytest.skip("PLUNG_DAEMON_BIN is not set; run through ctest", allow_module_level=True)

from test_daemon import Client, encode

ALL_CODES = set(range(1, 13))
# ENCRYPT_FAIL cannot be caused from outside; test_encrypt_fail() in
# integration/test_auditor.c does the same for it.
ALL_EVENTS = set(range(1, 13)) - {6}
QUEUE = 10000


class Watch:
    """Collects everything that comes out, and knows what must not."""

    def __init__(self, *secrets):
        self.codes = set()
        self.seen = []
        self.forms = set()
        for secret in secrets:
            self.forms |= self.make_forms(secret)

    @staticmethod
    def make_forms(secret):
        """The secret as somebody might have written it: 8 bytes are enough, and
        they are searched for in lower case."""
        forms = set()
        for start in range(0, len(secret) - 8, 4):
            part = secret[start:start + 9]
            forms |= {part, part.hex().encode(), part.decode("latin-1").encode("utf-16-le"),
                      base64.b64encode(part)}
        return {form.lower() for form in forms}

    def check(self, data, what):
        data = data.encode("utf-8", "surrogateescape") if isinstance(data, str) else data
        low = data.lower()
        for form in self.forms:
            assert form not in low, what
        self.seen.append(what)

    def finish(self, daemon, how=None):
        code, out, err = daemon.stop()
        self.check(out + err, "log")
        assert code == 0 or how
        return err

    def ctl(self, *args):
        result = run(*args, program="PLUNG_CTL_BIN")
        self.check(result.stdout + result.stderr, f"plungctl {args[0]}")
        return result.returncode

    def audit(self, setup):
        kinds = set()
        for kind, metadata in setup.sql("SELECT event_type, metadata FROM plunged_audit")[0]:
            kinds.add(kind)
            self.check(metadata, f"event {kind}")
        return kinds


class WatchedClient(Client):
    """Checks every error it gets."""

    def __init__(self, port, watch):
        super().__init__(port)
        self.watch = watch

    def receive(self):
        message = super().receive()
        if message is not None and message[0] == 0x0A:
            self.watch.codes.add(struct.unpack(">H", message[1][:2])[0])
            self.watch.check(message[1], "error")
        return message

    def must_fail(self, code, sql, params=(), columns=()):
        result = self.execute(sql, params, columns)
        assert result[0] == code, result


@pytest.fixture
def canary():
    return f"cnry{os.urandom(12).hex()}"


@pytest.fixture
def setup(tmp_path, canary):
    directory = tmp_path / canary
    directory.mkdir()
    made = Setup(directory)
    assert made.init().returncode == 0
    made.sql("CREATE TABLE people(id INTEGER PRIMARY KEY, ssn UNIQUE, note, plain)",
             f"INSERT INTO people VALUES (1, '{canary}1', '{canary}2', '{canary}3')",
             f"INSERT INTO people VALUES (2, '{canary}4', '{canary}5', x'{canary.encode().hex()}')")
    made.protect("people.ssn", "deterministic")
    made.protect("people.note", "random")
    return made


@pytest.fixture
def watch(setup, canary):
    return Watch(canary.encode(), setup.token, base64.b64decode(setup.key_file.read_bytes()))


def test_watch_finds_what_it_should(canary):
    watch = Watch(canary.encode())
    for leak in (canary, canary.upper(), f"near '{canary[5:20]}'", canary.encode().hex(),
                 canary.encode("utf-16-le"), base64.b64encode(canary.encode())):
        with pytest.raises(AssertionError):
            watch.check(leak, "leak")


def break_handshake(daemon, watch, canary):
    for messages in ([(1, b"\xff" * 4)], [(2, canary.encode())], [(1, canary.encode())],
                     [(1, bytes([1, 0, 1, 0])), (2, canary.encode()[:32].ljust(32, b"x"))]):
        with WatchedClient(daemon.port, watch) as client:
            for kind, payload in messages:
                client.send(kind, payload)
                client.receive()
    for first in (canary.encode(), struct.pack(">IBB", (1 << 20) + 1, 1, 6) + canary.encode()):
        with WatchedClient(daemon.port, watch) as client:
            client.sock.sendall(first)
            client.receive()


def break_statements(client, canary, setup):
    fail = client.must_fail
    for sql in (canary, f"SELECT {canary} FROM people", f"SELECT * FROM {canary}",
                f"SELECT '{canary}", f"SELECT {canary}()", f"/* {canary} */ DELETE FROM",
                f"INSERT INTO people({canary}) VALUES (1)", f"ATTACH '{canary}' AS {canary}",
                f"PRAGMA {canary}", f"SELECT 1; SELECT '{canary}'"):
        result = client.execute(sql)
        assert len(result) == 3, sql
    fail(0x000A, f"SELECT json('{canary}')")
    fail(0x000A, "SELECT json(?)", [canary])
    fail(0x0007, f"SELECT upper(ssn) || '{canary}' FROM people")
    fail(0x0009, "SELECT id FROM people WHERE note = ?", [canary])
    fail(0x000B, "INSERT INTO people(ssn) VALUES (?)", [canary + "1"])
    fail(0x000B, "INSERT INTO people(id, plain) VALUES (1, ?)", [canary])
    fail(0x000A, f"SELECT '{canary}' FROM plunged_policy")
    assert client.execute("BEGIN") == ([], 0)
    fail(0x000B, "INSERT OR ROLLBACK INTO people(id, plain) VALUES (1, ?)", [canary])
    fail(0x000C, f"SELECT '{canary}'")
    assert client.execute("ROLLBACK") == ([], 0)
    client.must_fail(0x0007, f"SELECT '{canary}', ssn FROM people", (), [canary])
    # Stored values that were changed behind plung's back.
    assert client.execute("INSERT INTO people(id, note) VALUES (9, ?)", [canary]) == ([], 1)
    for value in (f"'{canary}'", f"x'{canary.encode().hex()}'", "substr(note, 1, 40)",
                  f"CAST(note || '{canary}' AS BLOB)", "123456789"):
        setup.sql(f"UPDATE people SET note = {value} WHERE id = 9")
        fail(0x0008, "SELECT note FROM people WHERE id = 9")
    assert client.execute("DELETE FROM people WHERE id = 9") == ([], 1)


def test_errors_events_and_logs(setup, watch, canary):
    """Each of the 12 codes and every event, caused on purpose."""
    with Daemon(setup) as daemon:
        with WatchedClient(daemon.port, watch) as client:
            client.login(setup.token)
            break_statements(client, canary, setup)
            # More events than there is room for while the log is locked.
            lock = sqlite3.connect(setup.database, isolation_level=None)
            lock.execute("BEGIN IMMEDIATE")
            client.must_fail(0x0006, "INSERT INTO people(plain) VALUES (?)", [canary])
            sql = f"SELECT upper(ssn) || '{canary}' FROM people".encode()
            request = struct.pack(">IBBI", len(sql) + 8, 1, 4, len(sql)) + sql + b"\x00\x00"
            for _ in range(0, QUEUE + 500, 100):
                client.sock.sendall(request * 100)
                for _ in range(100):
                    assert client.error()[0] == 0x0007
            lock.execute("ROLLBACK")
            lock.close()
        break_handshake(daemon, watch, canary)
        for _ in range(8):
            with WatchedClient(daemon.port, watch) as client:
                client.hello()
                client.receive()
                client.send(2, canary.encode()[:32].ljust(32, b"x"))
                client.receive()
        watch.finish(daemon)
    with Daemon(setup) as daemon:
        with WatchedClient(daemon.port, watch) as client:
            client.login(setup.token)
            setup.sql("UPDATE plunged_meta SET value = value + 1 WHERE name = 'policy_version'")
            client.must_fail(0x0004, f"SELECT '{canary}'")
        watch.finish(daemon, "tampered")
    setup.sql("UPDATE plunged_meta SET value = value - 1 WHERE name = 'policy_version'")
    use_plungctl(setup, watch, canary)
    assert watch.codes == ALL_CODES
    assert watch.audit(setup) == ALL_EVENTS


def use_plungctl(setup, watch, canary):
    """Every command, when it works and when it does not."""
    store = setup.store
    assert watch.ctl("rotate", "--add", "people.note", *store) == 0
    assert watch.ctl("rotate", "--check", *store) == 3
    assert watch.ctl("rotate", "--retire", *store) == 3
    assert watch.ctl("policy", "set", "people.plain", "random", *store) == 0
    assert watch.ctl("policy", "set", "people.plain", "plaintext", *store) == 2
    assert watch.ctl("policy", "set", "people.plain", "plaintext", "--allow-plaintext",
                     *store) == 0
    assert watch.ctl("rotate", "--retire", *store) == 3
    setup.sql("UPDATE people SET note = NULL")
    assert watch.ctl("rotate", "--retire", *store) == 0
    assert watch.ctl("inspect", *store) == 0
    assert watch.ctl("doctor", *store) == 0
    for command in ("--verify", "--list"):
        assert watch.ctl("audit", command, "--database", setup.database) == 0
    for args in ([canary], ["policy", "set", canary, "random"], ["policy", "set", "people.note",
                 canary], ["policy", "set", f"{canary}.note", "random", *store],
                 ["policy", "set", f"people.{canary}", "random", *store],
                 ["inspect", f"--{canary}", canary], ["inspect", *store, canary],
                 ["inspect", "--database", canary, "--master-key-file", canary],
                 ["doctor", *store, "--port", canary, "--token-file", canary],
                 ["audit", "--list", "--database", setup.database, "--last", canary]):
        assert watch.ctl(*args) in (1, 2)
    good = setup.key_file.read_bytes()
    for content in (canary.encode(), base64.b64encode(canary.encode()[:32].ljust(32, b"x"))):
        setup.key_file.unlink()
        setup.key_file.write_bytes(content)
        if len(content) == 44:
            setup.key_file.unlink()
            write_secret(setup.key_file, canary.encode()[:32].ljust(32, b"x"))
        for command in (["inspect"], ["doctor"], ["rotate", "--retire"],
                        ["doctor", "--restore", "--from", setup.database]):
            assert watch.ctl(*command, *store) in (1, 4)
        result = run(*setup.args())
        assert result.returncode == 1
        watch.check(result.stdout + result.stderr, "log")
    setup.key_file.unlink()
    write_secret(setup.key_file, base64.b64decode(good))
    # Data that is neither ciphertext nor an audit log.
    copy = setup.database.with_name("copy.db")
    setup.sql(f"VACUUM INTO '{copy.as_posix()}'")
    db = sqlite3.connect(copy)
    db.execute("UPDATE people SET ssn = ? || id", (canary,))
    db.commit()
    other = ["--database", copy, "--master-key-file", setup.key_file]
    assert watch.ctl("rotate", "--check", *other) == 4
    assert watch.ctl("rotate", "--retire", *other) == 4
    assert watch.ctl("doctor", *other) == 4
    db.execute("UPDATE plunged_audit SET metadata = ? WHERE seq = (SELECT max(seq) FROM "
               "plunged_audit)", (b"\x03\x00\x1c" + canary.encode(),))
    db.execute("UPDATE plunged_policy SET column_name = ? WHERE column_name = 'note'", (canary,))
    db.commit()
    db.close()
    assert watch.ctl("inspect", *other) == 4
    assert watch.ctl("doctor", *other) == 4
    assert watch.ctl("rotate", "--check", *other) == 4
    assert watch.ctl("audit", "--verify", "--database", copy) == 4
    assert watch.ctl("doctor", "--restore", *store, "--from", copy) == 4
    reencrypt(setup, watch, canary)


def reencrypt(setup, watch, canary):
    """The job of the daemon, with values that it cannot decrypt."""
    store = setup.store
    setup.sql(f"INSERT INTO people(ssn) VALUES ('{canary}')")
    assert watch.ctl("rotate", "--reencrypt", "--dry-run", *store) == 0
    with Daemon(setup) as daemon:
        ask = ["--token-file", setup.token_file, "--port", daemon.port]
        start = ["rotate", "--reencrypt", *ask, "--master-key-file", setup.key_file]
        assert watch.ctl(*start, "--column", f"people.{canary.lower()}") == 1
        assert watch.ctl(*start, "--max-rows-per-second", canary) == 2
        assert watch.ctl(*start, "--include-deterministic") == 0
        while (code := watch.ctl("rotate", "--status", *ask)) == 0:
            pass  # ends with the value that is not encrypted
        assert code == 4
        assert watch.ctl("rotate", "--stop", *ask, "--master-key-file", setup.key_file) == 1
        watch.finish(daemon)


@pytest.fixture
def rng():
    seed = int.from_bytes(os.urandom(4), "big")
    print("seed", seed)  # shown if the test fails
    return random.Random(seed)


def noise(rng, canary):
    """A few random bytes around the canary or a part of it."""
    start = rng.randrange(8)
    return (rng.randbytes(rng.randrange(6)) + canary.encode()[start:start + rng.randint(9, 28)]
            + rng.randbytes(rng.randrange(6)))


def test_random_logins(setup, watch, canary, rng):
    """Frames before and instead of a login."""
    hello = struct.pack(">IBB", 6, 1, 1) + bytes([1, 0, 1, 0])
    with Daemon(setup) as daemon:
        for _ in range(300):
            content = noise(rng, canary)
            token = rng.choice([content, content[:32].ljust(32, b"x"), setup.token[:-1],
                                setup.token + content, setup.token[::-1]])
            frames = [hello, struct.pack(">IBB", len(token) + 2, 1, 2) + token,
                      struct.pack(">IBB", len(content) + 2, 1, rng.randrange(256)) + content]
            stream = rng.choice([b"", hello, hello]) + b"".join(
                rng.choices(frames, k=rng.randint(1, 3)))
            if rng.random() < 0.3:
                at = rng.randrange(len(stream))
                stream = stream[:at] + rng.randbytes(1) + stream[at + 1:]
            with WatchedClient(daemon.port, watch) as client:
                client.sock.sendall(stream)
                client.sock.shutdown(socket.SHUT_WR)
                try:
                    while client.receive() is not None:
                        pass
                except ConnectionError:
                    pass  # closed while something was still on its way
        watch.finish(daemon)
    assert {0x0001, 0x0003, 0x0005} <= watch.codes
    assert watch.seen.count("error") > 200


def test_random_stored_data(setup, watch, canary, rng):
    """The policy, the audit log and encrypted values with random changes, read by
    plungctl and by the daemon."""
    changes = {
        "plunged_policy": ["column_name", "table_name", "mode"],
        "plunged_keyring": ["data"],
        "plunged_meta": ["value"],
        "plunged_audit": ["metadata", "hash", "prev_hash", "event_type"],
        "people": ["ssn", "note"],
    }
    commands = [["inspect"], ["doctor"], ["rotate", "--check"], ["rotate", "--add", "people.note"],
                ["policy", "set", "people.plain", "random"],
                ["doctor", "--restore", "--from", setup.database]]
    copy = setup.database.with_name("changed.db")
    store = ["--database", copy, "--master-key-file", setup.key_file]
    codes = set()
    taken = socket.create_server(("127.0.0.1", 0))
    for _ in range(25):
        copy.unlink(missing_ok=True)
        setup.sql(f"VACUUM INTO '{copy.as_posix()}'")
        db = sqlite3.connect(copy)
        for _ in range(rng.randint(1, 3)):
            table = rng.choice(list(changes))
            column = rng.choice(changes[table])
            content = noise(rng, canary)
            value = rng.choice([content, canary, rng.randrange(-9, 300),
                                b"\x03\x00" + bytes([len(content)]) + content])
            try:
                db.execute(f"UPDATE {table} SET {column} = ? WHERE random() % 2", (value,))
            except sqlite3.DatabaseError:
                pass  # wrong type, or the same name twice
        db.commit()
        db.close()
        for command in rng.sample(commands, 2):
            codes.add(watch.ctl(*command, *store))
        for command in ("--verify", "--list"):
            codes.add(watch.ctl("audit", command, "--database", copy))
        # The port is taken, so the daemon stops here even if it likes the database.
        result = run(*store, "--token-file", setup.token_file, "--port", taken.getsockname()[1])
        assert result.returncode == 1
        watch.check(result.stdout + result.stderr, "log")
    taken.close()
    assert codes - {0, 1, 2, 3} == {4}


def test_random_input(setup, watch, canary, rng):
    """Statements, parameters and frames put together at random, always with the
    canary in them."""
    words = ["SELECT", "INSERT INTO", "UPDATE", "DELETE FROM", "people", "ssn", "note", "plain",
             "id", "FROM", "WHERE", "SET", "VALUES", "=", "(", ")", ",", "?", "*", "'", '"', "--",
             "/*", "||", "upper", "json", "CAST", "AS", "INTEGER", "ORDER BY", "abs", "NULL", "1",
             "BEGIN", "ROLLBACK", ";", "RETURNING", "JOIN", "x'", "%s", "%n", canary,
             f"'{canary}'", f'"{canary}"', f"[{canary}]", f"/*{canary}*/"]
    values = [canary, canary.encode(), canary.encode() * 50, None, 7, canary + "\x00", "\n" + canary]
    with Daemon(setup) as daemon:
        client = WatchedClient(daemon.port, watch)
        client.login(setup.token)
        for _ in range(1500):
            choice = rng.random()
            if choice < 0.3:
                sql = " ".join(rng.choices(words, k=rng.randint(1, 12)))
            elif choice < 0.7:
                # Well-formed, so that they get past the parser.
                one, two = rng.choices(["id", "ssn", "note", "plain"], k=2)
                compare = rng.choice(["=", "<", "LIKE", "IS"])
                sql = rng.choice([
                    f"SELECT {one} FROM people WHERE {two} {compare} ?",
                    f"SELECT upper({one}) || '{canary}' FROM people WHERE {two} = ?",
                    f"INSERT INTO people({one}) VALUES (?)",
                    f"UPDATE people SET {one} = ? WHERE {two} {compare} '{canary}'"])
            else:
                sql = rng.choice([
                    f"SELECT {rng.choice(words)} FROM people WHERE {rng.choice(words)} = ?",
                    f"INSERT INTO people({rng.choice(words)}, plain) VALUES (?, '{canary}')",
                    f"UPDATE people SET {rng.choice(words)} = ? WHERE id = '{canary}'",
                    f"SELECT json(?) || '{canary}' FROM people"])
            prepared = client.prepare(sql)
            if len(prepared) == 2:
                params = b"".join(encode(rng.choice(values)) for _ in range(prepared[1]))
                if rng.random() < 0.1:
                    params = params[:-1] + canary.encode()
                client.send(6, struct.pack(">I", prepared[0]) + params)
                message = client.receive()
                while message is not None and message[0] == 7:
                    message = client.receive()
                if message is not None and (message[0] != 0x0A or not message[1][2] & 1):
                    continue
                client.sock.close()
                client = WatchedClient(daemon.port, watch)
                client.login(setup.token)
        for _ in range(100):
            with WatchedClient(daemon.port, watch) as other:
                other.login(setup.token)
                other.send(rng.randrange(256), rng.randbytes(rng.randrange(8)) + canary.encode(),
                           rng.choice([1, 1, 1, 0, 2]))
                try:
                    other.receive()
                except ConnectionError:
                    pass
        client.sock.close()
        watch.finish(daemon)
    assert watch.ctl("audit", "--list", "--database", setup.database) == 0
    watch.audit(setup)
    assert {0x0007, 0x0009, 0x000A, 0x000B} <= watch.codes
    assert watch.seen.count("error") > 500
