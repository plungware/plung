"""Where a daemon listens (docs/v1.2.0/transport.md, section 2).

An address names one kind of connection and is never turned into another one.
There is no way to name a machine.
"""

from __future__ import annotations

import enum
import re
from dataclasses import dataclass

from ._errors import InterfaceError

#: What fits into the address of a Unix domain socket. Pipes have the same limit.
NAME_MAX = 107

_LOOPBACK = re.compile(r"(?:(127\.0\.0\.1)|\[(::1)\]):([0-9]{1,5})")
_PIPE = re.compile(r"[A-Za-z0-9._-]+")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


class Kind(enum.Enum):
    """Kinds of connections, with the word that an address starts with."""

    TCP = "tcp"
    TLS = "tls"
    UNIX = "unix"
    PIPE = "pipe"


@dataclass(frozen=True, slots=True)
class Address:
    """`host` and `port` of TCP and TLS, or `name` of a local socket."""

    kind: Kind
    host: str = ""
    port: int = 0
    name: str = ""


def _parse(text: str) -> Address | None:
    scheme, colon, rest = text.partition(":")
    if not colon or scheme not in Kind._value2member_map_:
        return None
    kind = Kind(scheme)
    rest = rest.removeprefix("//")
    if kind in (Kind.TCP, Kind.TLS):
        found = _LOOPBACK.fullmatch(rest)
        if not found or not 1 <= int(found[3]) <= 65535:
            return None
        return Address(kind, host=found[1] or found[2], port=int(found[3]))
    if not 1 <= len(rest.encode("utf-8", "surrogateescape")) <= NAME_MAX:
        return None
    if kind is Kind.PIPE:
        good = _PIPE.fullmatch(rest) is not None
    else:
        good = rest[0] == "/" and rest[-1] != "/" and not _CONTROL.search(rest)
    return Address(kind, name=rest) if good else None


def parse_address(text: str) -> Address:
    """Read an address, or raise InterfaceError."""
    address = _parse(text) if isinstance(text, str) else None
    if address is None:
        raise InterfaceError(
            'the address must be like "unix:///run/plung/plung.sock", "pipe://plung", '
            '"tls://127.0.0.1:7443" or "tcp://127.0.0.1:7000"; only 127.0.0.1 and [::1] '
            "are possible, and a path must be absolute"
        )
    return address
