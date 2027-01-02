"""The vectors of tests/conformance against the SDK and the daemon's codec."""

import os
import re
import subprocess
import sys

import pytest

import plung
from conftest import missing
from fake_daemon import TOKEN, FakeDaemon
from plung import _errors, _types, _wire
from vectors import DIRECTORY, FRAMES, SESSIONS, VALUES, exact, exact_rows, expand, to_python

SPECIFICATION = DIRECTORY.parents[1] / "docs/v1/wire-spec.md"


def named(entries):
    return [pytest.param(entry, id=entry["name"].replace(" ", "-")) for entry in entries]


def test_the_committed_vectors_are_what_the_generator_writes():
    subprocess.run(
        [sys.executable, "-B", DIRECTORY / "make_vectors.py", "--check"], check=True
    )


# ---- Values ----


@pytest.mark.parametrize("entry", named(VALUES["valid"]))
def test_value(entry):
    encoded = bytes.fromhex(entry["encoded"])
    decoded, end = _types.decode_value(encoded, 0)
    assert end == len(encoded)
    if entry.get("text", "") is None:
        assert decoded is _types.UNREPRESENTABLE
        return
    value = to_python(entry)
    assert exact(decoded) == exact(value)
    assert _types.encode_value(value) == encoded


@pytest.mark.parametrize("entry", named(VALUES["invalid"]))
def test_malformed_value(entry):
    with pytest.raises(_types.Malformed):
        _types.decode_value(bytes.fromhex(entry["encoded"]), 0)


def test_every_type_has_a_vector():
    tags = {bytes.fromhex(entry["encoded"])[0] for entry in VALUES["valid"]}
    assert tags == set(range(9))


# ---- Frames ----


def encode(entry):
    """The frame as the SDK builds it."""
    kind = _wire.Message[entry["message"]]
    if kind is _wire.Message.AUTH:
        payload = bytes.fromhex(entry["token"])
    elif kind is _wire.Message.PREPARE:
        names = [_types.encode_value(name) for name in entry["column_map"]]
        payload = _wire.encode_prepare(entry["sql"].encode(), names)
    elif kind is _wire.Message.HELLO:
        payload = entry["client_min"].to_bytes(2, "big") + entry["client_max"].to_bytes(
            2, "big"
        )
    else:
        payload = _wire.encode_statement_id(entry["stmt_id"])
        payload += b"".join(
            _types.encode_value(to_python(value)) for value in entry.get("parameters", ())
        )
    return _wire.encode_frame(kind, payload)


@pytest.mark.parametrize("entry", named(FRAMES["client"]))
def test_frame_of_the_client(entry):
    assert encode(entry) == expand(entry["frame"])


@pytest.mark.parametrize("entry", named(FRAMES["daemon"]))
def test_frame_of_the_daemon(entry):
    raw = expand(entry["frame"])
    kind, payload = entry["message"], raw[6:]
    assert raw[5] == _wire.Message[kind]
    if kind == "HELLO":
        assert _wire.decode_hello(payload) == (entry["daemon_min"], entry["daemon_max"])
    elif kind == "AUTH_OK":
        assert _wire.decode_auth_ok(payload) == (entry["server_version"], entry["conn_id"])
    elif kind == "PREPARED":
        assert _wire.decode_prepared(payload) == (
            entry["stmt_id"],
            entry["param_count"],
            tuple(entry["columns"]),
        )
    elif kind == "ROWS":
        flat = [to_python(value) for row in entry["rows"] for value in row]
        assert _wire.decode_rows(payload, entry["column_count"]) == flat
    elif kind == "DONE":
        assert _wire.decode_done(payload) == int(entry["row_count"])
    else:
        error, statement = _wire.decode_error(payload)
        assert (error.code, error.code.name) == (entry["code"], entry["code_name"])
        assert (error.connection_closed, error.retryable) == (
            entry["fatal"],
            entry["retryable"],
        )
        assert (error.diagnostic, statement) == (entry["msg"], entry["stmt_id"])


@pytest.mark.parametrize("entry", named(FRAMES["invalid"]))
def test_impossible_frame(entry):
    def play(peer):
        peer.login()
        peer.read()
        peer.send(expand(entry["frame"]))
        assert peer.rest() == b""

    with FakeDaemon(play) as daemon:
        connection = plung.connect(port=daemon.port, token=TOKEN)
        with pytest.raises(plung.InterfaceError) as caught:
            connection.cursor().execute("SELECT 1")
        assert caught.value.connection_closed and connection.closed


# ---- Errors ----

CLASSES = {
    "AUTH_FAILED": plung.OperationalError,
    "VERSION_MISMATCH": plung.NotSupportedError,
    "FRAME_TOO_LARGE": plung.DataError,
    "POLICY_TAMPERED": plung.OperationalError,
    "RATE_LIMITED": plung.OperationalError,
    "DB_ERROR": plung.OperationalError,
    "POLICY_MAP_UNAVAILABLE": plung.ProgrammingError,
    "DECRYPT_FAILED": plung.InternalError,
    "NOT_SEARCHABLE": plung.ProgrammingError,
    "INTERNAL": plung.InternalError,
    "CONSTRAINT_FAILED": plung.IntegrityError,
    "TXN_ROLLED_BACK": plung.TransactionLostError,
}


def test_codes_are_those_of_the_specification():
    table = re.findall(
        r"^\| `0x([0-9A-F]{4})` \| `([A-Z_]+)` \|[^|]*\| (.*) \|$",
        SPECIFICATION.read_text(encoding="utf-8"),
        re.MULTILINE,
    )
    specified = {name: (int(code, 16), flag.strip("`")) for code, name, flag in table}
    assert len(specified) == 12
    assert {code.name: code.value for code in plung.ErrorCode} == {
        name: code for name, (code, _) in specified.items()
    }
    listed = {
        entry["code_name"]: (
            entry["code"],
            "FATAL_CONN"
            if entry["fatal"]
            else "RETRYABLE"
            if entry["retryable"]
            else "\u2014",
        )
        for entry in FRAMES["daemon"]
        if entry["name"].startswith("error ") and entry["msg"]
    }
    assert listed == specified


@pytest.mark.parametrize("name", CLASSES)
def test_exception_of_a_code(name):
    error = _errors.error_from_daemon(plung.ErrorCode[name], 0, "internal detail")
    assert type(error) is CLASSES[name]
    assert name in str(error)
    assert "internal detail" not in str(error) + repr(error)


# ---- Sessions ----


def play_steps(steps):
    def play(peer):
        for step in steps:
            expected = expand(step["bytes"])
            if step["from"] == "daemon":
                peer.send(expected)
            else:
                assert peer.exactly(len(expected)) == expected
        # CLOSE of the connection, or nothing if the connection broke.
        assert peer.rest() in (b"", bytes.fromhex("000000060109ffffffff"))

    return play


def request(connection, session):
    asked = session["request"]
    if asked is None:
        return None
    parameters = [to_python(value) for value in asked["parameters"]]
    return connection.cursor().execute(
        asked["sql"], parameters, colmap=asked["column_map"] or None
    )


def check_result(cursor, outcome):
    names = [column[0] for column in cursor.description or ()]
    assert names == outcome["columns"]
    assert cursor.rowcount == int(outcome["row_count"])
    if names:
        expected = [[to_python(value) for value in row] for row in outcome["rows"]]
        assert exact_rows(cursor.fetchall()) == exact_rows(expected)


@pytest.mark.parametrize(
    "session", named(session for group in SESSIONS.values() for session in group)
)
def test_session(session):
    outcome = session["outcome"]
    kind = outcome["kind"]
    connection = error = None
    with FakeDaemon(play_steps(session["steps"])) as daemon:
        try:
            connection = plung.connect(port=daemon.port, token=TOKEN, autocommit=True)
            cursor = request(connection, session)
        except plung.Error as raised:
            error = raised
        closed = connection is None or connection.closed
        if connection is not None:
            connection.close()
    if kind in ("connected", "result"):
        if error:
            raise error
        assert not closed
        if kind == "connected":
            assert connection.connection_id == outcome["conn_id"]
        else:
            check_result(cursor, outcome)
        return
    assert error is not None
    if kind == "error":
        assert error.code == outcome["code"]
        assert type(error) is CLASSES[outcome["code_name"]]
        assert error.retryable == outcome["retryable"]
        assert closed == error.connection_closed == outcome["closed"]
        return
    assert closed and error.connection_closed and error.code is None
    if kind == "no_common_version":
        assert type(error) is plung.NotSupportedError
    else:
        assert kind == "protocol_error"
        # An autocommit write without a usable answer may have been stored.
        write = session["request"] and session["request"]["sql"].startswith("DELETE")
        assert type(error) is (plung.OutcomeUnknownError if write else plung.InterfaceError)


# ---- The same vectors against the daemon's codec ----


def codec(requests):
    """Answers of the C code, one for each request."""
    if "PLUNG_CODEC_BIN" not in os.environ:
        missing("PLUNG_CODEC_BIN")
    lines = "".join(f"{command} {data.hex()}\n" for command, data in requests)
    done = subprocess.run(
        [os.environ["PLUNG_CODEC_BIN"]],
        input=lines,
        text=True,
        capture_output=True,
        check=True,
        timeout=120,
    )
    answers = done.stdout.splitlines()
    assert len(answers) == len(requests)
    return answers


def test_codec_of_the_daemon_reads_the_values():
    valid = [bytes.fromhex(entry["encoded"]) for entry in VALUES["valid"]]
    assert codec([("value", raw) for raw in valid]) == [
        f"{raw[0]} {raw.hex()}" for raw in valid
    ]
    invalid = [bytes.fromhex(entry["encoded"]) for entry in VALUES["invalid"]]
    assert codec([("value", raw) for raw in invalid]) == ["refused"] * len(invalid)


def test_codec_of_the_daemon_reads_the_frames():
    good = [expand(entry["frame"]) for entry in FRAMES["client"] + FRAMES["daemon"]]
    assert codec([("frames", raw) for raw in good]) == [
        f"{raw[5]}:{len(raw) - 6}" for raw in good
    ]
    # Type 0x0b came with version 1.1. Clients that speak 1.0 have to refuse it.
    invalid = [entry for entry in FRAMES["invalid"] if entry["name"] != "type 0x0b"]
    bad = [expand(entry["frame"]) for entry in invalid]
    assert codec([("frames", raw) for raw in bad]) == ["refused"] * len(bad)
    errors = [
        expand(entry["frame"])[6:] for entry in FRAMES["daemon"] if entry["message"] == "ERR"
    ]
    assert codec([("error", raw) for raw in errors]) == [raw.hex() for raw in errors]


def test_codec_of_the_daemon_reads_the_sessions():
    sessions = [
        session
        for name, group in SESSIONS.items()
        if name != "violations"
        for session in group
    ]
    for side in ("client", "daemon"):
        sent = [
            [expand(step["bytes"]) for step in session["steps"] if step["from"] == side]
            for session in sessions
        ]
        expected = [" ".join(f"{raw[5]}:{len(raw) - 6}" for raw in frames) for frames in sent]
        assert codec([("frames", b"".join(frames)) for frames in sent]) == expected


def test_codec_of_the_daemon_agrees_on_versions():
    ranges = [
        (_wire.VERSION_MIN, _wire.VERSION_MAX),
        (0x0100, 0x0107),
        (0x0100, 0x0200),
        (0x0200, 0x0300),
        (0x0101, 0x0107),
        (0x0200, 0x0100),
        (0, 0xFFFF),
        (0, 0),
        (0x00FF, 0x0100),
    ]
    pairs = [(own, other) for own in ranges if own[0] <= own[1] for other in ranges]
    requests = [
        ("versions", b"".join(v.to_bytes(2, "big") for v in (*own, *other)))
        for own, other in pairs
    ]
    chosen = [_wire.choose_version(*other, *own) for own, other in pairs]
    assert codec(requests) == ["refused" if v is None else f"{v:04x}" for v in chosen]
