"""Broken, hostile and silent daemons: every answer ends in a result or in an
exception of the package, in limited time, and a broken answer closes the
connection."""

import random
import socket
import struct
import threading
import time

import pytest

import plung
from fake_daemon import (
    AUTH,
    AUTH_OK,
    HELLO,
    LIMIT,
    PREPARE,
    ROWS,
    TOKEN,
    FakeDaemon,
    done,
    error,
    frame,
    prepared,
    text,
)
from plung import _wire
from plung._connection import Connection
from vectors import SESSIONS, expand, to_python


class ScriptedSocket:
    """Stands for a socket: gives one answer for each frame that is sent, cut into
    pieces, and then the end of the connection or silence."""

    def __init__(self, answers, cut, then_end=True):
        self.answers = list(answers)
        self.cut = cut
        self.then_end = then_end
        self.incoming = b""
        self.timeout = None

    def settimeout(self, timeout):
        self.timeout = timeout

    def sendall(self, data):
        if self.answers:
            self.incoming += self.answers.pop(0)

    def recv(self, size):
        if self.incoming:
            size = min(size, self.cut.randrange(1, 40) if self.cut else size)
            piece, self.incoming = self.incoming[:size], self.incoming[size:]
            return piece
        if self.timeout == 0:
            raise BlockingIOError
        if self.then_end:
            return b""
        raise TimeoutError

    def close(self):
        pass


def execute(answers, session, cut=None, then_end=True):
    """Run the statement of a session against these answers."""
    channel = _wire.Channel(ScriptedSocket(answers, cut, then_end))
    connection = Connection(channel, 1, 1.0, True)
    asked = session["request"]
    try:
        cursor = connection.cursor().execute(
            asked["sql"],
            [to_python(value) for value in asked["parameters"]],
            colmap=asked["column_map"] or None,
        )
        return connection, cursor.fetchall() if cursor.description else cursor.rowcount
    except plung.Error as error:
        return connection, error


def answers_of(session):
    """What the daemon sends after PREPARE and after EXEC."""
    steps = session["steps"][4:]
    sent, current = [], b""
    for step in steps[1:]:
        if step["from"] == "client":
            sent.append(current)
            current = b""
        else:
            current += expand(step["bytes"])
    return [*sent, current]


SMALL = [
    session
    for name in ("results", "errors")
    for session in SESSIONS[name]
    if sum(map(len, answers_of(session))) < 5000
]


def test_how_the_stream_is_cut_does_not_matter():
    seeded = random.Random(1)  # noqa: S311
    for session in SMALL:
        _, expected = execute(answers_of(session), session)
        for _ in range(5):
            _, found = execute(answers_of(session), session, seeded)
            assert repr(found) == repr(expected)


@pytest.mark.parametrize("then_end", [True, False], ids=["end", "silence"])
def test_an_answer_cut_off_anywhere(then_end):
    for session in SMALL:
        answers = answers_of(session)
        for which, answer in enumerate(answers):
            for length in range(len(answer)):
                connection, found = execute(
                    [*answers[:which], answer[:length]], session, then_end=then_end
                )
                assert isinstance(found, plung.OperationalError), session["name"]
                assert connection.closed and found.connection_closed
                write = which == 1 and session["request"]["sql"].startswith(("INS", "DEL"))
                assert found.outcome_unknown == write


def test_mutated_answers():
    seeded = random.Random(2)  # noqa: S311
    outcomes = {"result": 0, "refused": 0}
    for _ in range(40_000):
        session = seeded.choice(SMALL)
        answers = [bytearray(answer) for answer in answers_of(session)]
        for _ in range(seeded.choice((1, 1, 2, 5))):
            target = seeded.choice(answers)
            at = seeded.randrange(len(target))
            action = seeded.randrange(5)
            if action == 0:
                target[at] ^= 1 << seeded.randrange(8)
            elif action == 1:
                target[at] = seeded.choice((0, 1, 0x7F, 0x80, 0xFF))
            elif action == 2:
                del target[at : at + seeded.randrange(1, 9)]
            elif action == 3:
                target[at:at] = seeded.randbytes(seeded.randrange(1, 9))
            else:
                target[at:at] = target[seeded.randrange(len(target)) :][:40]
            if not target:
                target.append(0)
        connection, found = execute(map(bytes, answers), session, seeded)
        if isinstance(found, plung.Error):
            outcomes["refused"] += 1
            # If the connection is still open, the answer was a legal one: an error
            # of the daemon, a date that Python cannot hold, or another number of
            # parameters.
            assert (
                connection.closed
                or found.code
                or type(found) is plung.DataError
                or "values were given" in str(found)
            )
        else:
            outcomes["result"] += 1
    assert min(outcomes.values()) > 1000


@pytest.mark.parametrize("version", [0, 2, 255])
def test_the_right_message_in_another_version(version):
    def play(peer):
        peer.login()
        peer.expect(PREPARE)
        answer = bytearray(prepared())
        answer[4] = version
        peer.send(bytes(answer))
        assert peer.rest() == b""

    with FakeDaemon(play) as daemon:
        connection = plung.connect(port=daemon.port, token=TOKEN)
        with pytest.raises(plung.InterfaceError, match="version"):
            connection.cursor().execute("SELECT 1")
        assert connection.closed


def test_random_bytes():
    seeded = random.Random(3)  # noqa: S311
    session = SESSIONS["results"][1]
    for _ in range(5000):
        connection, found = execute(
            [seeded.randbytes(seeded.randrange(1, 60))], session, seeded
        )
        assert isinstance(found, plung.Error) and connection.closed


def test_a_result_that_python_cannot_hold():
    session = SESSIONS["results"][1]
    row = struct.pack(">HBqB", 1, 6, 2**63 - 1, 0)
    connection, found = execute(
        [prepared(1, 1, ("at", "b")), frame(ROWS, row) + done(1)], session
    )
    assert type(found) is plung.DataError and not connection.closed
    assert "executed" in str(found)


# ---- Time ----


def timed(function):
    start = time.monotonic()
    with pytest.raises(plung.OperationalError, match="in time") as caught:
        function()
    assert caught.value.connection_closed
    return time.monotonic() - start


def test_silence_while_connecting():
    with FakeDaemon(lambda peer: peer.rest()) as daemon:
        took = timed(lambda: plung.connect(port=daemon.port, token=TOKEN, connect_timeout=0.3))
    assert 0.2 < took < 10


def test_silence_after_the_login():
    def play(peer):
        peer.expect(HELLO)
        peer.send(frame(HELLO, struct.pack(">HH", 0x0100, 0x0100)))
        peer.expect(AUTH)
        peer.rest()

    with FakeDaemon(play) as daemon:
        timed(lambda: plung.connect(port=daemon.port, token=TOKEN, connect_timeout=0.3))


def drip(peer, data):
    """One byte at a time, each long before the time limit."""
    for byte in data:
        try:
            peer.send(bytes((byte,)))
        except OSError:
            return
        time.sleep(0.02)
    peer.rest()


def test_a_slow_frame_does_not_stretch_the_limit():
    def play(peer):
        peer.login()
        peer.read()
        drip(peer, prepared(1, 0, [f"column{i}" for i in range(500)]))

    with FakeDaemon(play) as daemon:
        connection = plung.connect(port=daemon.port, token=TOKEN, timeout=0.5)
        assert 0.4 < timed(lambda: connection.cursor().execute("SELECT 1")) < 10


def test_a_daemon_that_does_not_read():
    """Sending has a limit, too."""

    def play(peer):
        peer.login()
        assert release.wait(30)

    release = threading.Event()
    with FakeDaemon(play) as daemon:
        connection = plung.connect(port=daemon.port, token=TOKEN, timeout=0.5)
        sql = "SELECT '" + "x" * 1_000_000 + "'"

        def send_until_full():
            for _ in range(100):
                connection._channel.send(
                    _wire.encode_frame(_wire.Message.PREPARE, sql.encode()), 0.5
                )

        timed(send_until_full)
        release.set()


def test_nobody_listens():
    with socket.create_server(("127.0.0.1", 0)) as listener:
        port = listener.getsockname()[1]
    with pytest.raises(plung.OperationalError) as caught:
        plung.connect(port=port, token=TOKEN, connect_timeout=5)
    assert caught.value.connection_closed


# ---- Data that nobody asked for ----


@pytest.mark.parametrize("together", [True, False])
def test_an_answer_before_the_request(together):
    """It may come with the end of the login, and is then read with it, or later."""
    connected = threading.Event()

    def play(peer):
        peer.expect(HELLO)
        peer.send(frame(HELLO, struct.pack(">HH", 0x0100, 0x0100)))
        peer.expect(AUTH)
        confirmed = frame(AUTH_OK, struct.pack(">HI", 0x0100, 1))
        if together:
            peer.send(confirmed, error(10))
        else:
            peer.send(confirmed)
            assert connected.wait(LIMIT)
            peer.send(error(10))
        assert peer.rest() == b""

    with FakeDaemon(play) as daemon:
        connection = plung.connect(port=daemon.port, token=TOKEN)
        channel = connection._channel
        assert bool(channel._received) is together
        connected.set()
        if not together:
            channel._socket.settimeout(LIMIT)
            assert channel._socket.recv(1, socket.MSG_PEEK)
        with pytest.raises(plung.InterfaceError, match="without a request"):
            connection.cursor().execute("SELECT 1")
        assert connection.closed


def test_two_answers_to_one_request():
    def play(peer):
        peer.login()
        peer.prepare(columns=("a",))
        peer.read()
        peer.send(frame(ROWS, struct.pack(">H", 1) + text("x")), done(1), done(1))
        assert peer.rest() == b""

    with FakeDaemon(play) as daemon:
        connection = plung.connect(port=daemon.port, token=TOKEN)
        assert connection.cursor().execute("SELECT 1").fetchall() == [("x",)]
        with pytest.raises(plung.InterfaceError, match="without a request"):
            connection.cursor().execute("SELECT 1")


# ---- Own frames ----


@pytest.mark.parametrize("length", [2**20 - 2 - 4 - 5, 2**20 - 2 - 4 - 5 + 1])
def test_frames_above_the_limit_are_not_sent(length):
    def play(peer):
        peer.login()
        peer.prepare(parameters=1, columns=("a",))
        if length % 2:
            assert len(peer.read()[1]) == 2**20 - 2
            peer.send(done())
        assert len(peer.rest()) == 10  # CLOSE

    with FakeDaemon(play) as daemon:
        connection = plung.connect(port=daemon.port, token=TOKEN)
        cursor = connection.cursor()
        if length % 2:
            cursor.execute("SELECT ?", (b"x" * length,))
        else:
            with pytest.raises(plung.DataError, match="1 MiB"):
                cursor.execute("SELECT ?", (b"x" * length,))
        connection.close()
