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

from ._address import Address as _Address
from ._address import Kind as _Kind
from ._address import parse_address as _parse_address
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
from ._links import LOOPBACK as _LOOPBACK
from ._links import Target as _Target
from ._token import TOKEN_LENGTH as _TOKEN_LENGTH
from ._token import read_token as _read_token
from ._wire import open_channel as _open_channel

__version__ = "1.1.0"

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
    address: str | None = None,
    *,
    port: int | None = None,
    host: str | None = None,
    token_file: str | _os.PathLike[str] | None = None,
    token: bytes | None = None,
    autocommit: bool = False,
    connect_timeout: float = 10.0,
    timeout: float = 90.0,
    server_user: str | int | None = None,
    ca_file: str | _os.PathLike[str] | None = None,
    cert_file: str | _os.PathLike[str] | None = None,
    key_file: str | _os.PathLike[str] | None = None,
    server_name: str | None = None,
) -> Connection:
    """Connect to a daemon on this machine.

    address          where the daemon listens, as for its option --listen:
                     "unix:///run/plung/plung.sock" on Linux, "pipe://plung" on
                     Windows, "tls://127.0.0.1:7443" or "tcp://127.0.0.1:7000"
    port, host       instead of an address of the last kind; the host is
                     "127.0.0.1", which is the default, or "::1"
    token_file       the token file of the daemon, or a copy that this user owns
    token            the 32 bytes themselves, instead of a file
    autocommit       store every write on its own, without commit()
    connect_timeout  seconds for connecting and logging in together
    timeout          seconds to wait for each part of an answer. A statement may
                     wait 30 s for its turn and then run for 30 s, so a much
                     lower limit gives up on statements that are still running

    Only for unix and pipe:

    server_user      the user that the daemon runs as: a name or number on Linux, a
                     name or SID on Windows. Without it, the daemon must run as
                     this user or as the administrator of the system

    Only for tls, where the first three are necessary:

    ca_file          the authority that the certificate of the daemon comes from
    cert_file        the certificate of this client
    key_file         its key, in a file that only this user has access to
    server_name      the name in the certificate of the daemon, if it is not the
                     address

    The token is sent only after the daemon was recognised. If the connection
    cannot be made, no other kind of connection is tried.
    """
    if address is not None:
        if port is not None or host is not None:
            raise InterfaceError("give either an address, or a port and a host")
        where = _parse_address(address)
    else:
        where = _loopback_address(host, port)
    target = _Target(where, server_user, server_name, ca_file, cert_file, key_file)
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
    channel, number = _open_channel(target, secret, connect_timeout)
    return Connection(channel, number, timeout, autocommit)


def _loopback_address(host: str | None, port: int | None) -> _Address:
    if host is None:
        host = "127.0.0.1"
    if host not in _LOOPBACK:
        raise InterfaceError('the host must be "127.0.0.1" or "::1"')
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise InterfaceError("the port must be a number from 1 to 65535")
    return _Address(_Kind.TCP, host=host, port=port)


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
