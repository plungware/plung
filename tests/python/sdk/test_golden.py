"""The golden suite: the SDK against the real daemon, byte by byte.

The cases of tests/conformance/daemon.json say what a daemon with known keys has
to answer and to store. What an SDK cannot do on its own, such as sending a frame
that is too large, follows below. Each case is recorded in the file that
PLUNG_GOLDEN_RESULTS names; tests/conformance/compare_results.py compares the files
of two systems.

Needs a daemon with OpenSSL, because the ciphertexts are real ones.
"""

import datetime as dt
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import time
from contextlib import closing
from decimal import Decimal

import pytest

import plung
from conftest import Server, missing
from plung import _connection, _wire
from plung_daemon import AVAILABLE, LIMIT, write_secret
from recorder import Recorder, summarize
from test_conformance import CLASSES
from vectors import DIRECTORY, exact_rows, to_python

sys.path.insert(0, str(DIRECTORY))

import compare_results
import known_database
import make_daemon_vectors
import make_vectors

VECTORS = (DIRECTORY / "daemon.json").read_bytes()
GROUPS = json.loads(VECTORS)
CASES = [entry for group in GROUPS.values() for entry in group]
PREPARED, ERR = make_vectors.PREPARED, make_vectors.ERR
NO_STATEMENT = 0xFFFFFFFF


# ---- Results ----


class Results:
    """What the suite has seen, for the comparison with another system."""

    def __init__(self):
        self.cases = {}

    def add(self, name, frames=(), stored=(), **more):
        assert name not in self.cases
        self.cases[name] = {"frames": list(frames), "stored": list(stored), **more}


@pytest.fixture(scope="module")
def results(request):
    collected = Results()
    failed_before = request.session.testsfailed
    yield collected
    path = os.environ.get("PLUNG_GOLDEN_RESULTS")
    if path:
        content = {
            "vectors": hashlib.sha256(VECTORS).hexdigest(),
            "expected": sum(
                "results" in item.fixturenames
                for item in request.session.items
                if item.path == request.path
            ),
            "failed": request.session.testsfailed - failed_before,
            "cases": collected.cases,
        }
        text = json.dumps(content, indent=1, sort_keys=True)
        with open(path, "w", encoding="ascii", newline="\n") as file:
            file.write(text + "\n")


# ---- Daemon ----


def close_frame(handle):
    return make_vectors.frame(make_vectors.CLOSE, handle.to_bytes(4, "big"))


def known_server(directory, rules=known_database.RULES):
    """A daemon whose keys, token and policy are known."""
    if not AVAILABLE:
        missing("PLUNG_DAEMON_BIN")
    made = Server(directory)
    made.token = known_database.TOKEN
    for path, secret in (
        (made.token_file, made.token),
        (made.key_file, known_database.MASTER_KEY),
    ):
        path.unlink()
        write_secret(path, secret)
    result = made.init()
    assert result.returncode == 0, result.stderr
    known_database.write(made.database, rules)
    return made


@pytest.fixture(scope="module")
def golden(tmp_path_factory):
    made = known_server(tmp_path_factory.mktemp("golden")).start()
    yield made
    made.stop()


def log_in(port, **options):
    return plung.connect(port=port, token=known_database.TOKEN, autocommit=True, **options)


def without_login(frames):
    """Login aside, because the number of the connection depends on the order of the
    tests."""
    kinds = [kind for _, kind, _ in frames[:4]]
    assert kinds == [1, 1, 2, 3]
    return frames[4:]


def refused(action, code):
    """The exception for an error of the daemon."""
    with pytest.raises(plung.Error) as caught:
        action()
    name = plung.ErrorCode(code).name
    assert caught.value.code == code and type(caught.value) is CLASSES[name]
    fatal = make_vectors.ERRORS[code - 1][1] & make_vectors.FATAL
    assert caught.value.connection_closed or not fatal
    return caught.value


# ---- The cases of daemon.json ----


def test_the_committed_vectors_are_what_the_generator_writes():
    script = DIRECTORY / "make_daemon_vectors.py"
    subprocess.run([sys.executable, "-B", script, "--check"], check=True)


def run_step(connection, step):
    """Execute one statement and compare what the application sees."""
    outcome = step["outcome"]
    parameters = [to_python(value) for value in step["parameters"]]
    cursor = connection.cursor()

    def execute():
        cursor.execute(step["sql"], parameters, colmap=step["column_map"] or None)

    if outcome["kind"] == "error":
        error = refused(execute, outcome["code"])
        assert error.retryable == outcome["retryable"]
        assert connection.closed == outcome["closed"]
        return
    execute()
    assert [column[0] for column in cursor.description or ()] == outcome["columns"]
    assert cursor.rowcount == int(outcome["row_count"])
    if outcome["columns"]:
        expected = [[to_python(value) for value in row] for row in outcome["rows"]]
        assert exact_rows(cursor.fetchall()) == exact_rows(expected)


def check_frames(steps, frames):
    """Every byte in both directions, as the encoder in make_vectors.py has it. Only
    the numbers of the statements and the texts of errors are up to the daemon."""
    waiting = list(frames)
    handles = {}  # the SDK prepares a statement once
    obsolete = []

    def take(side):
        found, kind, payload = waiting.pop(0)
        assert found == side
        return kind, payload

    def expect(side, frame):
        assert take(side) == (frame[5], frame[6:])

    def is_error(step, message, handle):
        kind, payload = message
        if step["outcome"]["kind"] != "error" or kind != ERR:
            return False
        code = step["outcome"]["code"]
        assert payload[:3] == bytes([0, code, make_vectors.ERRORS[code - 1][1]])
        assert payload[-4:] == handle.to_bytes(4, "big")
        return True

    for step in steps:
        key = (step["sql"], *step["column_map"])
        if key not in handles:
            while obsolete:
                expect("client", close_frame(obsolete.pop()))
            expect("client", make_vectors.prepare(step["sql"], step["column_map"]))
            answer = take("daemon")
            if is_error(step, answer, NO_STATEMENT):
                continue
            handles[key] = int.from_bytes(answer[1][:4], "big")
            if step["outcome"]["kind"] != "error":
                expected = make_vectors.prepared(
                    handles[key], len(step["parameters"]), step["outcome"]["columns"]
                )
                assert answer == (PREPARED, expected[6:])
        expect("client", make_vectors.execute(handles[key], step["parameters"]))
        if step["outcome"]["kind"] == "error":
            assert is_error(step, take("daemon"), handles[key])
            if step["outcome"]["code"] == plung.ErrorCode.INTERNAL:
                obsolete.append(handles.pop(key))  # the SDK prepares it again
            continue
        for frame in make_daemon_vectors.frames_of(step):
            expect("daemon", frame)
    expect("client", close_frame(NO_STATEMENT))
    assert not waiting


@pytest.mark.parametrize(
    "case", [pytest.param(case, id=case["name"].replace(" ", "-")) for case in CASES]
)
def test_case(golden, results, case):
    with Recorder(golden.port) as recorder:
        connection = log_in(recorder.port)
        for step in case["steps"]:
            run_step(connection, step)
        connection.close()
    frames = without_login(recorder.frames)
    check_frames(case["steps"], frames)
    stored = []
    for entry in case["stored"]:
        found = golden.sql(entry["sql"])[0]
        expected = [[to_python(value) for value in row] for row in entry["rows"]]
        assert [list(row) for row in found] == expected
        stored.append([[v.hex() if isinstance(v, bytes) else v for v in row] for row in found])
    results.add(case["name"], [summarize(*frame) for frame in frames], stored)


def test_random_ciphertexts_follow_the_format(golden, results):
    """What the daemon seals with a random nonce, the independent implementation
    computes again from that nonce."""
    text = "sealed by the daemon"
    with log_in(golden.port) as connection:
        connection.cursor().execute("INSERT INTO v(id, r) VALUES (7000, ?)", (text,))
    (((blob,),),) = golden.sql("SELECT r FROM v WHERE id = 7000")
    encoded = make_vectors.encode(make_vectors.string(text))
    assert blob == known_database.crypto.gcm_blob(
        known_database.DEKS[1], 1, blob[14:26], b"v.r", encoded
    )
    results.add("random ciphertext", length=len(blob))


def test_moments_in_any_time_zone(golden, results):
    """An aware datetime is stored as UTC, and a naive one is not sent at all."""
    moment = dt.datetime(2026, 3, 29, 1, 30, 0, 1, dt.UTC)
    zones = [
        dt.timezone(dt.timedelta(hours=h, minutes=m)) for h, m in ((5, 45), (-9, 30), (14, 0))
    ]
    with Recorder(golden.port) as recorder, closing(log_in(recorder.port)) as connection:
        cursor = connection.cursor()
        for number, zone in enumerate(zones, 7100):
            there = moment.astimezone(zone)
            cursor.execute("INSERT INTO v(id, d) VALUES (?, ?)", (number, there))
            found = cursor.execute("SELECT d FROM v WHERE id = ?", (number,)).fetchone()[0]
            assert found == there and found.utcoffset() == dt.timedelta(0)
        before = len(recorder.frames)
        with pytest.raises(plung.DataError):
            cursor.execute("INSERT INTO v(d) VALUES (?)", (moment.replace(tzinfo=None),))
        # PREPARE and its answer, but no EXEC
        assert [kind for _, kind, _ in recorder.frames[before:]] == [4, 5]
        cursor.execute("SELECT count(*) FROM v WHERE d = ? AND id > 7099", (moment,))
        assert cursor.fetchone() == (3,)
    stored = golden.sql("SELECT d FROM v WHERE id BETWEEN 7100 AND 7199")[0]
    micros = make_vectors.encode(make_vectors.moment("2026-03-29T01:30:00.000001Z"))
    assert stored == [(known_database.deterministic("v.d", micros),)] * 3
    results.add(
        "time zones",
        [summarize(*frame) for frame in without_login(recorder.frames)],
        [blob.hex() for (blob,) in stored],
    )


def test_decimals_do_not_become_floats(golden, results):
    texts = ["0.1", "0.10", "123456789012345678.9", "-1E-18"]
    values = [Decimal(text) for text in texts]
    with Recorder(golden.port) as recorder, closing(log_in(recorder.port)) as connection:
        cursor = connection.cursor()
        for number, value in enumerate(values, 7200):
            cursor.execute("INSERT INTO v(id, d) VALUES (?, ?)", (number, value))
        cursor.execute("SELECT d FROM v WHERE id BETWEEN 7200 AND 7299 ORDER BY id")
        assert [str(value) for (value,) in cursor.fetchall()] == texts
        for value in (Decimal("1E-19"), Decimal("9223372036854775808"), Decimal("NaN")):
            with pytest.raises(plung.DataError):
                cursor.execute("INSERT INTO v(d) VALUES (?)", (value,))
    results.add("decimals", [summarize(*frame) for frame in without_login(recorder.frames)])


# ---- Limits that an SDK does not exceed on its own ----


def error_payload(answer, code):
    """What an error that is not about a statement has to look like, whatever its
    text says."""
    flags = make_vectors.ERRORS[code - 1][1]
    return ERR, make_vectors.error(code, flags, answer[1][5:-4].decode("ascii"))[6:]


def above_the_limit(connection):
    """EXEC of 1 MiB and one byte."""
    blob = b"x" * (2**20 - 2 - 4 - 5 + 1)
    connection.cursor().execute("INSERT INTO v(r) VALUES (?)", (blob,))


def test_a_frame_above_1_mib(golden, results, monkeypatch):
    with log_in(golden.port) as connection:
        with pytest.raises(plung.DataError) as caught:
            above_the_limit(connection)
        assert caught.value.code is None and not connection.closed  # refused by the SDK
    monkeypatch.setattr(_wire, "MAX_PAYLOAD", _wire.MAX_PAYLOAD + 1)
    with Recorder(golden.port) as recorder:
        connection = log_in(recorder.port)
        error = refused(lambda: above_the_limit(connection), 3)
        assert error.connection_closed and connection.closed
    answers = recorder.sent_by("daemon")[3:]  # after HELLO, AUTH_OK and PREPARED
    assert answers == [error_payload(answers[0], 3)]
    # Nothing longer than the largest value that fits, with its tag, header and tag.
    assert golden.sql("SELECT count(*) FROM v WHERE length(r) > 1048565 + 5 + 42")[0] == [(0,)]
    results.add("frame above 1 MiB", [summarize("daemon", *frame) for frame in answers])


def test_a_statement_that_the_daemon_has_dropped(golden, results, monkeypatch):
    """256 statements are kept, and the one used least recently goes first."""
    monkeypatch.setattr(_connection, "_MAX_STATEMENTS", 1000)
    with Recorder(golden.port) as recorder:
        connection = log_in(recorder.port)
        cursor = connection.cursor()

        def ask(number):
            return cursor.execute(f"SELECT {number} AS a").fetchall()

        for number in range(256):
            assert ask(number) == [(number,)]
        assert ask(0) == [(0,)]  # now 1 is the oldest
        assert ask(256) == [(256,)]
        assert ask(0) == [(0,)]
        error = refused(lambda: ask(1), 10)
        assert not error.connection_closed and not error.retryable
        assert ask(1) == [(1,)]  # prepared again, which drops 2
        assert ask(3) == [(3,)]
        refused(lambda: ask(2), 10)
        connection.close()
    frames = without_login(recorder.frames)
    errors = [frame for frame in frames if frame[1] == ERR]
    asked = [payload for _, kind, payload in frames if kind == make_vectors.EXEC]
    assert len(errors) == 2 and all(payload[-4:] in asked for _, _, payload in errors)
    results.add("dropped statement", [summarize(*frame) for frame in frames])


# ---- Versions, tokens and the flag of the deterministic mode ----


@pytest.fixture
def other(tmp_path):
    """A daemon for one test."""
    made = known_server(tmp_path).start()
    yield made
    made.stop()


def refused_login(port, code, token=known_database.TOKEN):
    """The answers of the daemon until it closes the connection."""
    with Recorder(port) as recorder:
        refused(lambda: plung.connect(port=recorder.port, token=token), code)
    answers = recorder.sent_by("daemon")
    assert answers[-1] == error_payload(answers[-1], code)
    return [summarize("daemon", *answer) for answer in answers]


@pytest.mark.parametrize(
    ("low", "high"), [(0x0200, 0x0200), (0x0200, 0x0305), (0x0001, 0x00FF), (0x0102, 0x0107)]
)
def test_no_version_in_common(golden, results, monkeypatch, low, high):
    offer = make_vectors.hello(low, high)[6:]
    monkeypatch.setattr(_wire, "encode_hello", lambda: offer)
    answers = refused_login(golden.port, 2)
    assert len(answers) == 1
    results.add(f"versions {low:04x} to {high:04x}", answers)


def test_a_range_that_contains_the_version(golden, results, monkeypatch):
    offer = make_vectors.hello(0x0001, 0x0300)[6:]
    monkeypatch.setattr(_wire, "encode_hello", lambda: offer)
    with Recorder(golden.port) as recorder, closing(log_in(recorder.port)) as connection:
        assert connection.cursor().execute("SELECT 1").fetchone() == (1,)
    answers = recorder.sent_by("daemon")
    assert answers[0][1] == make_vectors.hello(0x0100, 0x0101)[6:]
    assert answers[1][1][:2] == b"\x01\x01"
    results.add("versions 0001 to 0300", [summarize("daemon", *answers[0])])


def test_wrong_tokens_until_the_limit(other, results):
    wrong = bytes(32)
    failed = [refused_login(other.port, 1, wrong) for _ in range(5)]
    assert all(answers == failed[0] for answers in failed)
    # On a very slow machine the block is over already, and the count starts again.
    deadline = time.monotonic() + LIMIT
    while True:
        try:
            limited = refused_login(other.port, 5, wrong)
            break
        except AssertionError:
            assert time.monotonic() < deadline
    while True:  # the right token works again after the block
        try:
            other.connect().close()
            break
        except plung.OperationalError as error:
            if error.code is not plung.ErrorCode.RATE_LIMITED or time.monotonic() > deadline:
                raise
    results.add("wrong tokens", [*failed[0], *limited])


def test_without_the_flag_nothing_is_deterministic(tmp_path, golden, results):
    """No rule asks for the deterministic mode, so the daemon keeps it off. It refuses
    even a value that somebody sealed in this mode with the right key."""
    encoded = make_vectors.encode(make_vectors.string("x"))
    value = known_database.deterministic("v.r", encoded)
    off = known_server(tmp_path, known_database.RULES_WITHOUT_DET)
    off.sql(f"INSERT INTO v(id, r) VALUES (1, x'{value.hex()}')")
    off.start()
    try:
        with Recorder(off.port) as recorder:
            connection = log_in(recorder.port)
            cursor = connection.cursor()
            refused(lambda: cursor.execute("SELECT r FROM v WHERE id = 1"), 8)
            cursor.executemany("INSERT INTO v(id, r) VALUES (?, ?)", [(2, "x"), (3, "x")])
            refused(lambda: cursor.execute("SELECT id FROM v WHERE r = ?", ("x",)), 9)
            connection.close()
        sealed = [blob for (blob,) in off.sql("SELECT r FROM v WHERE id > 1")[0]]
    finally:
        off.stop()
    assert sealed[0] != sealed[1] and {blob[13] for blob in sealed} == {1}
    # With the flag, the same value can be read: it was the flag that refused it.
    golden.sql(f"INSERT INTO v(id, r) VALUES (7300, x'{value.hex()}')")
    with log_in(golden.port) as connection:
        cursor = connection.cursor().execute("SELECT r FROM v WHERE id = 7300")
        assert cursor.fetchall() == [("x",)]
    results.add("flag off", [summarize(*frame) for frame in without_login(recorder.frames)])


# ---- The errors that need more than one statement ----


def test_remaining_errors(other, results):
    """DECRYPT_FAILED, TXN_ROLLED_BACK, DB_ERROR and POLICY_TAMPERED, the last of which
    ends the connection."""
    with Recorder(other.port) as recorder:
        connection = plung.connect(port=recorder.port, token=known_database.TOKEN)
        cursor = connection.cursor()
        cursor.execute("INSERT INTO v(id, r) VALUES (1, ?)", ("x",))
        connection.commit()
        other.sql("UPDATE v SET r = substr(r, 1, 40) || x'00' WHERE id = 1")
        refused(lambda: cursor.execute("SELECT r FROM v"), 8)
        connection.begin()
        refused(lambda: cursor.execute("INSERT OR ROLLBACK INTO v(id) VALUES (1)"), 11)
        refused(lambda: cursor.execute("SELECT 1"), 12)
        connection.rollback()
        lock = sqlite3.connect(other.database, isolation_level=None)
        lock.execute("BEGIN IMMEDIATE")
        try:
            assert refused(lambda: cursor.execute("INSERT INTO v(id) VALUES (2)"), 6).retryable
        finally:
            lock.execute("ROLLBACK")
            lock.close()
        other.sql("UPDATE plunged_meta SET value = value + 1 WHERE name = 'policy_version'")
        refused(lambda: cursor.execute("SELECT 1"), 4)
        assert connection.closed
    results.add("remaining errors", [summarize(*f) for f in without_login(recorder.frames)])


def test_every_code_has_been_seen(results):
    """Stands at the end: the suite as a whole covers the error model."""
    seen = {
        int(line.split()[3][:4], 16)
        for case in results.cases.values()
        for line in case["frames"]
        if line.startswith(f"daemon {ERR} ")
    }
    assert seen == set(plung.ErrorCode)
    results.add("error codes", codes=sorted(seen))


# ---- The comparison of two systems ----


def test_comparison():
    def result(**changes):
        cases = {"a": {"frames": ["x"], "stored": []}, "b": {"frames": [], "stored": [["00"]]}}
        return {"vectors": "v", "expected": 2, "failed": 0, "cases": cases, **changes}

    assert compare_results.differences(result(), result()) == []
    other = result()
    other["cases"] = {**other["cases"], "b": {"frames": [], "stored": [["01"]]}}
    assert compare_results.differences(result(), other) == ["b"]
    assert compare_results.differences(result(), result(cases={"a": other["cases"]["a"]})) == [
        "b"
    ]
    assert compare_results.differences(result(), result(vectors="w"))


@pytest.mark.parametrize(
    "change", [{"failed": 1}, {"expected": 3}, {"cases": {}, "expected": 0}]
)
def test_an_incomplete_result_is_refused(tmp_path, change):
    content = {"vectors": "v", "expected": 1, "failed": 0, "cases": {"a": {}}, **change}
    (tmp_path / "r.json").write_text(json.dumps(content), encoding="ascii")
    with pytest.raises(SystemExit, match="did not pass"):
        compare_results.load(tmp_path / "r.json")
