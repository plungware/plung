"""Connections to the daemon, before anything of the protocol is sent.

The server at the other end of a local socket, or of TLS, is checked here: the
token goes only to the daemon that the application means. If a connection
cannot be made, no other kind is tried.
"""

from __future__ import annotations

import os
import socket
import struct
import sys
import time
from dataclasses import dataclass
from typing import Protocol

from ._address import Address, Kind
from ._errors import InterfaceError, NotSupportedError, OperationalError

LOOPBACK = {"127.0.0.1": socket.AF_INET, "::1": socket.AF_INET6}


class Link(Protocol):
    """What the channel needs; a socket has it."""

    def settimeout(self, value: float, /) -> None:
        """Limit for each of the next calls, in seconds. With 0, `recv` raises
        BlockingIOError instead of waiting."""

    def recv(self, size: int, /) -> bytes:
        """Some bytes, or none if the other side has ended the connection."""

    def sendall(self, data: bytes, /) -> None:
        """Send everything."""

    def close(self) -> None:
        """End the connection."""


@dataclass(frozen=True, slots=True)
class Target:
    """A daemon, and how to recognise it."""

    address: Address
    server_user: str | int | None = None
    server_name: str | None = None
    ca_file: str | os.PathLike[str] | None = None
    cert_file: str | os.PathLike[str] | None = None
    key_file: str | os.PathLike[str] | None = None

    def __post_init__(self) -> None:
        kind = self.address.kind
        files = (self.ca_file, self.cert_file, self.key_file)
        if kind is Kind.TLS:
            if None in files:
                raise InterfaceError("TLS needs ca_file, cert_file and key_file")
        elif self.server_name is not None or files != (None, None, None):
            raise InterfaceError(
                "ca_file, cert_file, key_file and server_name are for a tls address"
            )
        if self.server_user is not None and kind not in (Kind.UNIX, Kind.PIPE):
            raise InterfaceError("server_user is for a unix or pipe address")
        if self.server_user == "" or self.server_name == "":
            raise InterfaceError("server_user and server_name must not be empty")


def refuse_server() -> OperationalError:
    """The error for a server that runs as somebody else."""
    return OperationalError(
        "what listens at this address belongs to another user than the daemon should; if "
        "that is right, name the user with server_user. The token was not sent"
    )


def refuse_account() -> OperationalError:
    """The error for a server_user that the system does not know."""
    return OperationalError("the system knows no user with the name given as server_user")


def _open_loopback(address: Address, timeout: float) -> socket.socket:
    connected = socket.socket(LOOPBACK[address.host], socket.SOCK_STREAM)
    try:
        connected.settimeout(timeout)
        connected.connect((address.host, address.port))
        connected.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except BaseException:
        connected.close()
        raise
    return connected


if sys.platform == "linux":
    import pwd

    _credentials = struct.Struct("iII")  # process, user, group

    def _find_user(name: str | int) -> int:
        text = str(name)
        if text.isascii() and text.isdigit():
            return int(text)
        try:
            return pwd.getpwnam(text).pw_uid
        except KeyError:
            raise refuse_account() from None

    def _connect_local(connecting: socket.socket, path: str, deadline: float) -> None:
        while True:
            try:
                connecting.connect(path)
                return
            except BlockingIOError:
                # The daemon has no room for more connections at the moment, and
                # the system has no way to wait for that with a time limit.
                if time.monotonic() >= deadline:
                    raise TimeoutError from None
                time.sleep(0.01)

    def _open_local(target: Target, timeout: float) -> Link:
        user = target.server_user
        expected = {os.geteuid(), 0} if user is None else {_find_user(user)}
        connected = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            connected.settimeout(timeout)
            _connect_local(connected, target.address.name, time.monotonic() + timeout)
            # Who called listen(). A file at the path says nothing about that.
            peer = connected.getsockopt(
                socket.SOL_SOCKET, socket.SO_PEERCRED, _credentials.size
            )
            if _credentials.unpack(peer)[1] not in expected:
                raise refuse_server()
        except BaseException:
            connected.close()
            raise
        return connected

    _LOCAL = Kind.UNIX
elif sys.platform == "win32":

    def _open_local(target: Target, timeout: float) -> Link:
        from ._pipe_windows import open_pipe

        return open_pipe(target.address.name, target.server_user, timeout)

    _LOCAL = Kind.PIPE
else:

    def _open_local(target: Target, timeout: float) -> Link:
        raise NotImplementedError

    _LOCAL = None


def open_link(target: Target, timeout: float) -> Link:
    """Connect and check the server. Raises Error or OSError."""
    kind = target.address.kind
    if kind is Kind.TCP:
        return _open_loopback(target.address, timeout)
    if kind is Kind.TLS:
        from . import _tls  # not loaded by an application that does not use it

        deadline = time.monotonic() + timeout
        context = _tls.make_context(target)
        connected = _open_loopback(target.address, timeout)
        left = max(deadline - time.monotonic(), 0.001)
        name = target.server_name or target.address.host
        return _tls.shake_hands(context, connected, name, left)
    if kind is not _LOCAL:
        raise NotSupportedError(
            "this system does not have such connections: unix is for Linux, pipe for Windows"
        )
    return _open_local(target, timeout)
