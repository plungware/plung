"""The token file, with the format and the permissions that the daemon asks for.

The file holds base64 of exactly 32 bytes and nothing else. Only the user who
runs the application, and the system itself, may have access to it.
"""

from __future__ import annotations

import base64
import binascii
import os
import stat
import sys

from ._errors import OperationalError

TOKEN_LENGTH = 32
_TEXT_LENGTH = 44
#: One byte more than the token needs, to notice a longer file.
_READ_LENGTH = _TEXT_LENGTH + 1


_PRIVATE = (
    "must be a regular file that only this user has access to: mode 0600 on Linux, an access "
    "list with only this user, the system and administrators on Windows"
)


if sys.platform == "win32":
    from ._token_windows import read_checked_file
else:

    def read_checked_file(path: str, size: int, *, secret: bool) -> bytes | None:
        """The start of the file, or None if others may read it (if it is a secret)
        or change it."""
        # A FIFO must not block the open. In the place of a secret, a symlink is
        # refused; programs for certificates leave links to the newest one.
        flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOCTTY
        file = os.open(path, flags | (os.O_NOFOLLOW if secret else 0))
        try:
            status = os.fstat(file)
            mode = stat.S_IMODE(status.st_mode)
            if (
                not stat.S_ISREG(status.st_mode)
                or (mode != 0o600 if secret else mode & 0o022)
                or status.st_uid not in (os.geteuid(), 0)
            ):
                return None
            return os.read(file, size)
        finally:
            os.close(file)


def check_private_file(path: str) -> None:
    """Refuse the file of a TLS key with the rules for a token file."""
    if read_checked_file(path, 1, secret=True) is None:
        raise OperationalError(f"the file with the TLS key {_PRIVATE}")


def check_trusted_file(path: str) -> None:
    """Refuse a file with certificates that others can change."""
    if read_checked_file(path, 1, secret=False) is None:
        raise OperationalError(
            "a file with TLS certificates must be a regular file that only this user, the "
            "system and administrators can change"
        )


def _decode(text: bytes) -> bytes | None:
    """The token, or None if the text is not the one correct encoding of it."""
    try:
        token = base64.b64decode(text, validate=True)
    except binascii.Error:
        return None
    if len(token) != TOKEN_LENGTH or base64.b64encode(token) != text:
        return None
    return token


def read_token(path: str | os.PathLike[str]) -> bytes:
    """Read and check a token file."""
    try:
        text = read_checked_file(os.fspath(path), _READ_LENGTH, secret=True)
    except OSError as error:
        raise OperationalError("the token file cannot be opened or read") from error
    if text is None:
        raise OperationalError(f"the token file {_PRIVATE}")
    token = _decode(text)
    if token is None:
        raise OperationalError(
            "the token file must contain base64 of exactly 32 bytes and nothing else, not "
            "even a line break at the end"
        )
    return token
