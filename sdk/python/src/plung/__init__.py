"""Python SDK of plung: a PEP 249 driver for the plung daemon.

    import plung

    connection = plung.connect(port=7000, token_file="plung.token")
    with connection, connection.cursor() as cursor:
        cursor.execute("INSERT INTO users(name, ssn) VALUES (?, ?)", ("Ada", "123-45-6789"))

The SDK encrypts nothing and holds no keys. It sends values to the daemon, which
decides by its policy what to encrypt. docs/python.md is the guide.
"""

from __future__ import annotations

import datetime as _dt
import os as _os
from decimal import Decimal as _Decimal

from ._connection import ColumnMap, Connection, Cursor, Parameters
from ._errors import (
    DatabaseError,
    DataError,
    Error,
    ErrorCode,
    IntegrityError,
    InterfaceError,
    InternalError,
    NotSupportedError,
    OperationalError,
    OutcomeUnknownError,
    ProgrammingError,
    TransactionLostError,
    Warning,
)
from ._token import TOKEN_LENGTH as _TOKEN_LENGTH
from ._token import read_token as _read_token
from ._wire import LOOPBACK as _LOOPBACK
from ._wire import open_channel as _open_channel

__version__ = "1.0.0.dev0"

apilevel = "2.0"
#: Threads may share the module, but not connections.
threadsafety = 1
#: "?" with a sequence; ":name" with a mapping works as well.
paramstyle = "qmark"

__all__ = [
    "BINARY",
    "DATETIME",
    "NUMBER",
    "ROWID",
    "STRING",
    "Binary",
    "ColumnMap",
    "Connection",
    "Cursor",
    "DataError",
    "DatabaseError",
    "Date",
    "DateFromTicks",
    "Error",
    "ErrorCode",
    "IntegrityError",
    "InterfaceError",
    "InternalError",
    "NotSupportedError",
    "OperationalError",
    "OutcomeUnknownError",
    "Parameters",
    "ProgrammingError",
    "Time",
    "TimeFromTicks",
    "Timestamp",
    "TimestampFromTicks",
    "TransactionLostError",
    "Warning",
    "apilevel",
    "connect",
    "paramstyle",
    "threadsafety",
]


def connect(
    *,
    port: int,
    host: str = "127.0.0.1",
    token_file: str | _os.PathLike[str] | None = None,
    token: bytes | None = None,
    autocommit: bool = False,
    connect_timeout: float = 10.0,
    timeout: float = 90.0,
) -> Connection:
    """Connect to a daemon on this machine.

    host             "127.0.0.1" or "::1"; plung is reachable on loopback only
    token_file       the token file of the daemon, or a copy that this user owns
    token            the 32 bytes themselves, instead of a file
    autocommit       store every write on its own, without commit()
    connect_timeout  seconds for connecting and logging in together
    timeout          seconds to wait for each part of an answer. A statement may
                     wait 30 s for its turn and then run for 30 s, so a much
                     lower limit gives up on statements that are still running
    """
    if host not in _LOOPBACK:
        raise InterfaceError('the host must be "127.0.0.1" or "::1"')
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise InterfaceError("the port must be a number from 1 to 65535")
    for limit in (connect_timeout, timeout):
        if not 0 < limit <= 86_400:
            raise InterfaceError("a time limit must be above 0 and at most a day")
    if (token_file is None) == (token is None):
        raise InterfaceError("give either token_file or token")
    if token_file is not None:
        secret = _read_token(token_file)
    elif isinstance(token, bytes | bytearray) and len(token) == _TOKEN_LENGTH:
        secret = bytes(token)
    else:
        raise InterfaceError("the token must be 32 bytes; decode the base64 of a token file")
    channel, number = _open_channel(host, port, secret, connect_timeout)
    return Connection(channel, number, timeout, autocommit)


# --------------------------------------------------------------------------
# Type objects and constructors of PEP 249
# --------------------------------------------------------------------------


class _TypeObject:
    """Equal to the types that `Cursor.description` names for a kind of column."""

    def __init__(self, *types: type) -> None:
        self._types = types

    def __eq__(self, other: object) -> bool:
        if isinstance(other, _TypeObject):
            return self is other
        return other in self._types

    def __hash__(self) -> int:
        return hash(self._types)


STRING = _TypeObject(str)
BINARY = _TypeObject(bytes)
NUMBER = _TypeObject(int, float, _Decimal, bool)
DATETIME = _TypeObject(_dt.datetime, _dt.date)
ROWID = _TypeObject()

Date = _dt.date
Binary = bytes


def Timestamp(
    year: int, month: int, day: int, hour: int = 0, minute: int = 0, second: int = 0
) -> _dt.datetime:
    """A point in time, given in UTC."""
    return _dt.datetime(year, month, day, hour, minute, second, tzinfo=_dt.UTC)


def DateFromTicks(ticks: float) -> _dt.date:
    """The date in UTC, seconds after the epoch."""
    return TimestampFromTicks(ticks).date()


def TimestampFromTicks(ticks: float) -> _dt.datetime:
    """The point in time, seconds after the epoch."""
    return _dt.datetime.fromtimestamp(ticks, _dt.UTC)


def Time(hour: int, minute: int, second: int) -> _dt.time:
    """Required by PEP 249, but the protocol has no time without a date."""
    raise NotSupportedError("plung has no type for a time without a date")


def TimeFromTicks(ticks: float) -> _dt.time:
    """Required by PEP 249, but the protocol has no time without a date."""
    raise NotSupportedError("plung has no type for a time without a date")
