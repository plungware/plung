"""The daemon's side of a connection, played by a test."""

import contextlib
import socket
import struct
import threading
from collections.abc import Iterator

LIMIT = 30  # seconds until a hanging test fails
TOKEN = bytes(range(32))
HELLO, AUTH, AUTH_OK, PREPARE, PREPARED, EXEC, ROWS, DONE, CLOSE, ERR = range(1, 11)


def frame(kind, payload=b""):
    return struct.pack(">IBB", len(payload) + 2, 1, kind) + payload


def text(value):
    raw = value.encode()
    return b"\x03" + struct.pack(">I", len(raw)) + raw


def prepared(handle=1, parameters=0, columns=()):
    return frame(
        PREPARED,
        struct.pack(">IHH", handle, parameters, len(columns)) + b"".join(map(text, columns)),
    )


def done(count=0):
    return frame(DONE, struct.pack(">Q", count))


def error(code, flags=0, message="", handle=0xFFFFFFFF):
    raw = message.encode()
    return frame(
        ERR, struct.pack(">HBH", code, flags, len(raw)) + raw + struct.pack(">I", handle)
    )


class Peer:
    """One accepted connection."""

    def __init__(self, connected):
        self.socket = connected
        self.socket.settimeout(LIMIT)

    def exactly(self, count):
        data = b""
        while len(data) < count:
            piece = self.socket.recv(min(count - len(data), 1 << 20))
            if not piece:
                raise EOFError("the client closed the connection")
            data += piece
        return data

    def read(self):
        """The next frame as (type, payload)."""
        length, version, kind = struct.unpack(">IBB", self.exactly(6))
        assert version == 1
        return kind, self.exactly(length - 2)

    def expect(self, kind):
        found, payload = self.read()
        assert found == kind, f"expected message {kind}, got {found}"
        return payload

    def send(self, *frames):
        self.socket.sendall(b"".join(frames))

    def login(self):
        self.expect(HELLO)
        self.send(frame(HELLO, struct.pack(">HH", 0x0100, 0x0100)))
        assert self.expect(AUTH) == TOKEN
        self.send(frame(AUTH_OK, struct.pack(">HI", 0x0100, 1)))

    def prepare(self, handle=1, parameters=0, columns=()):
        """Answer PREPARE and return the SQL."""
        payload = self.expect(PREPARE)
        length = struct.unpack_from(">I", payload)[0]
        self.send(prepared(handle, parameters, columns))
        return payload[4 : 4 + length].decode()

    def reset(self):
        """End the connection the hard way, with RST."""
        self.socket.setsockopt(
            socket.SOL_SOCKET,
            socket.SO_LINGER,
            struct.pack("hh" if hasattr(socket, "SO_EXCLUSIVEADDRUSE") else "ii", 1, 0),
        )
        self.socket.close()

    def rest(self):
        """What else the client sends before it closes the connection."""
        data = b""
        with contextlib.suppress(ConnectionError):
            while piece := self.socket.recv(1 << 16):
                data += piece
        return data


class FakeDaemon:
    """Runs `play(peer)` for one connection. What fails there fails the test.
    It listens on loopback, if `tls` is a context with TLS, or at the path `unix`."""

    def __init__(self, play, tls=None, unix=None):
        self.play = play
        self.failure = None
        self.tls = tls
        self.unix = unix
        if unix:
            self.listener = socket.socket(socket.AF_UNIX)
            self.listener.bind(str(unix))
            self.listener.listen()
        else:
            self.listener = socket.create_server(("127.0.0.1", 0))
            self.port = self.listener.getsockname()[1]
        self.listener.settimeout(LIMIT)
        self.thread = threading.Thread(target=self.run, daemon=True)

    def run(self):
        try:
            connected, _ = self.listener.accept()
            connected.settimeout(LIMIT)
            if self.tls:
                try:
                    connected = self.tls.wrap_socket(connected, server_side=True)
                except OSError:  # the client has refused
                    connected.close()
                    return
            with connected:
                self.play(Peer(connected))
        except BaseException as error:
            self.failure = error

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, kind, error, trace):
        self.thread.join(LIMIT)
        self.listener.close()
        if self.unix:
            self.unix.unlink()
        if kind is None:
            assert not self.thread.is_alive(), "the client left the connection open"
            if self.failure:
                raise self.failure


class Database:
    """Answers statements from a table of SQL texts: a list of frames for EXEC, or
    a function of the peer that ends the connection. `log` has what the client
    did. Unknown statements are writes that change one row."""

    def __init__(self, answers=None, columns=None):
        self.answers = answers or {}
        self.columns = columns or {}
        self.log = []

    def __call__(self, peer):
        peer.login()
        statements = {}
        handle = 0
        while True:
            try:
                kind, payload = peer.read()
            except (EOFError, ConnectionError):
                self.log.append("gone")
                return
            number = struct.unpack_from(">I", payload)[0]
            if kind == PREPARE:
                sql = payload[4 : 4 + number].decode()
                handle += 1
                statements[handle] = sql
                self.log.append(f"prepare {sql}")
                peer.send(prepared(handle, sql.count("?"), self.columns.get(sql, ())))
            elif kind == EXEC:
                sql = statements[number]
                self.log.append(sql)
                answer = self.answers.get(sql, [done(1)])
                if isinstance(answer, Iterator):
                    answer = next(answer)
                if callable(answer):
                    answer(peer)
                    return
                peer.send(*answer)
            else:
                assert kind == CLOSE
                if number == 0xFFFFFFFF:
                    self.log.append("goodbye")
                    return
                self.log.append(f"close {statements.pop(number)}")

    @property
    def executed(self):
        """The statements that were executed, in order."""
        return [
            entry
            for entry in self.log
            if not entry.startswith(("prepare ", "close ", "goodbye", "gone"))
        ]
