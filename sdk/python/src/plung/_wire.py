"""Frames on a socket (docs/v1/wire-spec.md, sections 2 to 4 and 6 to 12).

Every length is checked before it is used. Anything unexpected closes the
connection: after that, nobody can say where the next frame starts.
"""

from __future__ import annotations

import contextlib
import enum
import struct
import time
from collections.abc import Iterator
from typing import Any

from ._errors import (
    FATAL_CONN,
    RETRYABLE,
    DataError,
    Error,
    ErrorCode,
    InterfaceError,
    NotSupportedError,
    OperationalError,
    error_from_daemon,
)
from ._links import Link, Target, open_link
from ._types import STRING, Malformed, decode_text, decode_value, decode_values

MAX_FRAME = 1024 * 1024
MAX_PAYLOAD = MAX_FRAME - 2
MAX_ROWS = 64
NO_STATEMENT = 0xFFFFFFFF

#: Protocol versions this SDK speaks, as major << 8 | minor.
VERSION_MIN = 0x0100
VERSION_MAX = 0x0100

_head = struct.Struct(">IBB")
_hello = struct.Struct(">HH")
_auth_ok = struct.Struct(">HI")
_prepared = struct.Struct(">IHH")
_error_head = struct.Struct(">HBH")
_uint16 = struct.Struct(">H")
_uint32 = struct.Struct(">I")
_uint64 = struct.Struct(">Q")
_PIECE = 64 * 1024


class Message(enum.IntEnum):
    """Type byte of a frame."""

    HELLO = 0x01
    AUTH = 0x02
    AUTH_OK = 0x03
    PREPARE = 0x04
    PREPARED = 0x05
    EXEC = 0x06
    ROWS = 0x07
    DONE = 0x08
    CLOSE = 0x09
    ERR = 0x0A


_FROM_DAEMON = frozenset(
    (Message.HELLO, Message.AUTH_OK, Message.PREPARED, Message.ROWS, Message.DONE, Message.ERR)
)

# --------------------------------------------------------------------------
# Payloads
# --------------------------------------------------------------------------


def encode_frame(kind: Message, payload: bytes) -> bytes:
    """One frame, or DataError if it would be too large."""
    if len(payload) > MAX_PAYLOAD:
        raise DataError("the statement or its parameters are larger than a frame of 1 MiB")
    return _head.pack(len(payload) + 2, VERSION_MAX >> 8, kind) + payload


def encode_hello() -> bytes:
    """Payload of HELLO."""
    return _hello.pack(VERSION_MIN, VERSION_MAX)


def encode_statement_id(statement: int) -> bytes:
    """Payload of CLOSE, and the start of the one of EXEC."""
    return _uint32.pack(statement)


def encode_prepare(sql: bytes, column_map: list[bytes]) -> bytes:
    """Payload of PREPARE; the entries of the map are encoded values."""
    if len(column_map) > 0xFFFF:
        raise DataError("the column map has too many entries")
    if len(sql) > MAX_PAYLOAD:
        raise DataError("the statement is larger than a frame of 1 MiB")
    parts = (_uint32.pack(len(sql)), sql, _uint16.pack(len(column_map)), *column_map)
    return b"".join(parts)


def choose_version(
    daemon_min: int, daemon_max: int, own_min: int = VERSION_MIN, own_max: int = VERSION_MAX
) -> int | None:
    """The highest version that both sides speak, or None."""
    if daemon_min > daemon_max:
        return None
    chosen = min(own_max, daemon_max)
    return chosen if chosen >= max(own_min, daemon_min) else None


def _fixed(layout: struct.Struct, payload: bytes) -> tuple[Any, ...]:
    if len(payload) != layout.size:
        raise Malformed("a message has the wrong length")
    return layout.unpack(payload)


def decode_hello(payload: bytes) -> tuple[int, int]:
    """Lowest and highest version of the daemon."""
    low, high = _fixed(_hello, payload)
    return low, high


def decode_auth_ok(payload: bytes) -> tuple[int, int]:
    """Version and number of the connection."""
    version, connection = _fixed(_auth_ok, payload)
    return version, connection


def decode_prepared(payload: bytes) -> tuple[int, int, tuple[str, ...]]:
    """Handle of the statement, number of its parameters and names of its result
    columns."""
    if len(payload) < _prepared.size:
        raise Malformed("a message has the wrong length")
    statement, parameters, count = _prepared.unpack_from(payload)
    names = []
    at = _prepared.size
    for _ in range(count):
        if payload[at : at + 1] != bytes((STRING,)):
            raise Malformed("the name of a column is not a string")
        name, at = decode_value(payload, at)
        names.append(name)
    if at != len(payload):
        raise Malformed("a message has the wrong length")
    return statement, parameters, tuple(names)


def decode_done(payload: bytes) -> int:
    """Number of rows."""
    count: int = _fixed(_uint64, payload)[0]
    return count


def decode_rows(payload: bytes, width: int) -> list[Any]:
    """All values of a chunk, whose rows have `width` columns, in one list. A chunk
    is normally at most 64 KiB, but one large row may fill a whole frame."""
    if len(payload) < _uint16.size:
        raise Malformed("a message has the wrong length")
    count = _uint16.unpack_from(payload)[0]
    if not 1 <= count <= MAX_ROWS:
        raise Malformed("a chunk has no rows or too many")
    values = decode_values(payload, _uint16.size)
    if len(values) != count * width:
        raise Malformed("the rows of a chunk do not have the columns of the statement")
    return values


def decode_error(payload: bytes) -> tuple[Error, int]:
    """The exception for an ERR frame and the statement it is about."""
    fixed = _error_head.size + _uint32.size
    if len(payload) < fixed:
        raise Malformed("a message has the wrong length")
    code, flags, length = _error_head.unpack_from(payload)
    if len(payload) != fixed + length:
        raise Malformed("a message has the wrong length")
    if flags & ~(FATAL_CONN | RETRYABLE):
        raise Malformed("an error has unknown flags")
    if code not in ErrorCode.__members__.values():
        raise Malformed("an error has an unknown code")
    text = decode_text(payload[_error_head.size : _error_head.size + length])
    statement = _uint32.unpack_from(payload, len(payload) - _uint32.size)[0]
    return error_from_daemon(ErrorCode(code), flags, text), statement


# --------------------------------------------------------------------------
# The channel
# --------------------------------------------------------------------------


def _lost(text: str) -> OperationalError:
    error = OperationalError(text)
    error.connection_closed = True
    return error


def _describe(error: OSError) -> str:
    if "ALERT" in str(getattr(error, "reason", "")):  # only an error of TLS has it
        return (
            "the daemon has refused the TLS connection; is the certificate of this client "
            "valid, and from the authority that the daemon knows?"
        )
    return "the connection to the daemon is lost"


def violation(text: str) -> InterfaceError:
    """The other side broke the protocol."""
    error = InterfaceError(f"the answer is not what the protocol allows: {text}")
    error.connection_closed = True
    return error


class Channel:
    """Sends and receives frames. The first failure of any kind closes it."""

    def __init__(self, link: Link) -> None:
        self._link = link
        self._received = bytearray()
        self.closed = False

    def close(self) -> None:
        """Close the link and forget what it had received."""
        self.closed = True
        self._received.clear()
        self._link.close()

    @contextlib.contextmanager
    def closing_on_failure(self) -> Iterator[None]:
        """Turns every failure into an exception of this package and closes. Also
        for KeyboardInterrupt: an answer that nobody read must not be taken for
        the answer to the next request."""
        try:
            yield
        except Malformed as error:
            self.close()
            raise violation(str(error)) from None
        except TimeoutError:
            self.close()
            raise _lost(
                "the daemon did not answer in time; the connection is closed"
            ) from None
        except OSError as error:
            self.close()
            raise _lost(_describe(error)) from error
        except BaseException:
            self.close()
            raise

    def check_silent(self) -> None:
        """Notice a connection that has ended, or data that nobody asked for,
        while it is still certain that the next request was not sent."""
        with self.closing_on_failure():
            self._link.settimeout(0)
            try:
                more = self._link.recv(1)
            except BlockingIOError:
                more = None
            if more == b"":
                raise ConnectionResetError
            if more or self._received:
                raise Malformed("there is an answer without a request")

    def send(self, frame: bytes, timeout: float) -> None:
        """Send one frame."""
        with self.closing_on_failure():
            self._link.settimeout(timeout)
            self._link.sendall(frame)

    def _receive_until(self, length: int, deadline: float) -> None:
        while len(self._received) < length:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError
            self._link.settimeout(left)
            piece = self._link.recv(_PIECE)
            if not piece:
                raise ConnectionResetError
            self._received += piece

    def receive(self, timeout: float) -> tuple[Message, bytes]:
        """Wait for one complete frame. The time limit is for the whole frame, so
        single bytes cannot stretch it."""
        deadline = time.monotonic() + timeout
        with self.closing_on_failure():
            self._receive_until(_uint32.size, deadline)
            if not 2 <= _uint32.unpack_from(self._received)[0] <= MAX_FRAME:
                raise Malformed("a frame has an impossible length")
            self._receive_until(_head.size, deadline)
            length, version, kind = _head.unpack_from(self._received)
            if version != VERSION_MAX >> 8:
                raise Malformed("a frame has another protocol version")
            if kind not in _FROM_DAEMON:
                raise Malformed("a frame has a type that the daemon never sends")
            end = _head.size + length - 2
            self._receive_until(end, deadline)
            payload = bytes(self._received[_head.size : end])
            del self._received[:end]
            return Message(kind), payload


def _expect(channel: Channel, expected: Message, timeout: float) -> bytes:
    kind, payload = channel.receive(timeout)
    if kind is Message.ERR:
        with channel.closing_on_failure():
            error, _ = decode_error(payload)
        channel.close()
        error.connection_closed = True
        raise error
    if kind is not expected:
        channel.close()
        raise violation("a message came out of order")
    return payload


def _open(target: Target, timeout: float) -> Channel:
    try:
        return Channel(open_link(target, timeout))
    except Error as error:
        error.connection_closed = True
        raise
    except TimeoutError:
        raise _lost("the daemon did not answer in time; the connection is closed") from None
    except OSError as error:
        where = (
            "this address and port"
            if target.address.port
            else "this address, or they do not accept this user"
        )
        raise _lost(f"nothing accepts connections at {where}") from error


def open_channel(target: Target, token: bytes, timeout: float) -> tuple[Channel, int]:
    """Connect and log in. Returns the channel and the number that the daemon gave
    to the connection. The time limit is for everything together."""
    deadline = time.monotonic() + timeout

    def left() -> float:
        return max(deadline - time.monotonic(), 0.001)

    channel = _open(target, timeout)
    with channel.closing_on_failure():
        channel.send(encode_frame(Message.HELLO, encode_hello()), left())
        low, high = decode_hello(_expect(channel, Message.HELLO, left()))
        version = choose_version(low, high)
        if version is None:
            refused = NotSupportedError(
                "the daemon and this SDK have no protocol version in common"
            )
            refused.connection_closed = True
            raise refused
        channel.send(encode_frame(Message.AUTH, token), left())
        confirmed, number = decode_auth_ok(_expect(channel, Message.AUTH_OK, left()))
        if not low <= confirmed <= high or confirmed >> 8 != version >> 8:
            raise Malformed("the daemon confirms another protocol version")
        return channel, number
