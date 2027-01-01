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
READ_LENGTH = _TEXT_LENGTH + 1


def refuse_permissions() -> OperationalError:
    """The error for a file that others might read or replace."""
    return OperationalError(
        "the token file must be a regular file that only this user has access to: mode 0600 "
        "on Linux, an access list with only this user, the system and administrators on "
        "Windows"
    )


if sys.platform == "win32":
    from ._token_windows import read_private_file
else:

    def read_private_file(path: str) -> bytes:
        """The start of the file, after a check of its owner and mode."""
        # A symlink is refused, and a FIFO must not block the open.
        file = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY)
        try:
            status = os.fstat(file)
            if (
                not stat.S_ISREG(status.st_mode)
                or stat.S_IMODE(status.st_mode) != 0o600
                or status.st_uid not in (os.geteuid(), 0)
            ):
                raise refuse_permissions()
            return os.read(file, READ_LENGTH)
        finally:
            os.close(file)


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
        text = read_private_file(os.fspath(path))
    except OSError as error:
        raise OperationalError("the token file cannot be opened or read") from error
    token = _decode(text)
    if token is None:
        raise OperationalError(
            "the token file must contain base64 of exactly 32 bytes and nothing else, not "
            "even a line break at the end"
        )
    return token
