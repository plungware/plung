"""Exceptions of PEP 249, and how the errors of the daemon map to them.

No exception text contains a value, a statement or the token. The texts are
literals of this module; the text that the daemon sends is for operators only
and is kept apart in `Error.diagnostic` (docs/v1/wire-spec.md, section 9).
"""

from __future__ import annotations

import enum


class Warning(Exception):
    """Important warnings. plung raises none."""


class Error(Exception):
    """Base class of all errors of this package."""

    #: Error code of the daemon, or None if the error did not come from it.
    code: ErrorCode | None = None
    #: The same request may succeed later. Nothing is ever retried automatically.
    retryable: bool = False
    #: The connection cannot be used any more.
    connection_closed: bool = False
    #: A write may or may not have been stored; only the database can tell.
    outcome_unknown: bool = False
    #: What the daemon said, for the log of an operator. Do not show it to users.
    diagnostic: str | None = None


class InterfaceError(Error):
    """The SDK was used wrongly, or the other side does not speak the protocol."""


class DatabaseError(Error):
    """Base class of the errors that have to do with the database."""


class DataError(DatabaseError):
    """A value has no exact counterpart on the other side."""


class OperationalError(DatabaseError):
    """Something outside the program: the connection, a limit, another client."""


class IntegrityError(DatabaseError):
    """A constraint of the database would be violated."""


class InternalError(DatabaseError):
    """The daemon refused the statement or failed to run it, for example because of
    a mistake in the SQL. `diagnostic` has more."""


class ProgrammingError(DatabaseError):
    """The statement is wrong, or is not possible on a protected column."""


class NotSupportedError(DatabaseError):
    """plung does not have this feature."""


class TransactionLostError(OperationalError):
    """The daemon has rolled the transaction back. Nothing of it was stored.

    Every statement fails like this until `rollback()`. Then the whole
    transaction can be run again.
    """


class OutcomeUnknownError(OperationalError):
    """The connection ended before the answer to a write or a commit arrived.

    The data may or may not have been stored. Look before you repeat it.
    """

    outcome_unknown = True


class ErrorCode(enum.IntEnum):
    """Error codes of the protocol."""

    AUTH_FAILED = 0x0001
    VERSION_MISMATCH = 0x0002
    FRAME_TOO_LARGE = 0x0003
    POLICY_TAMPERED = 0x0004
    RATE_LIMITED = 0x0005
    DB_ERROR = 0x0006
    POLICY_MAP_UNAVAILABLE = 0x0007
    DECRYPT_FAILED = 0x0008
    NOT_SEARCHABLE = 0x0009
    INTERNAL = 0x000A
    CONSTRAINT_FAILED = 0x000B
    TXN_ROLLED_BACK = 0x000C


FATAL_CONN = 0x01
RETRYABLE = 0x02

_BY_CODE: dict[ErrorCode, tuple[type[Error], str]] = {
    ErrorCode.AUTH_FAILED: (OperationalError, "the daemon did not accept the token"),
    ErrorCode.VERSION_MISMATCH: (
        NotSupportedError,
        "the daemon and this SDK have no protocol version in common",
    ),
    ErrorCode.FRAME_TOO_LARGE: (DataError, "the request is larger than a frame may be"),
    ErrorCode.POLICY_TAMPERED: (
        OperationalError,
        "the daemon found its policy changed and refuses to work",
    ),
    ErrorCode.RATE_LIMITED: (
        OperationalError,
        "too many failed logins; the daemon accepts none for a while",
    ),
    ErrorCode.DB_ERROR: (OperationalError, "the database is busy or reported an error"),
    ErrorCode.POLICY_MAP_UNAVAILABLE: (
        ProgrammingError,
        "the daemon cannot tell for certain how the statement uses a protected column; "
        "simplify it or pass a column map",
    ),
    ErrorCode.DECRYPT_FAILED: (
        InternalError,
        "a stored value of a protected column cannot be decrypted",
    ),
    ErrorCode.NOT_SEARCHABLE: (
        ProgrammingError,
        "a protected column cannot be searched like this",
    ),
    ErrorCode.INTERNAL: (
        InternalError,
        "the daemon refused the statement or could not run it; is there a mistake in the SQL?",
    ),
    ErrorCode.CONSTRAINT_FAILED: (IntegrityError, "a constraint of the database is violated"),
    ErrorCode.TXN_ROLLED_BACK: (
        TransactionLostError,
        "the transaction was rolled back, for example at the time limit of the daemon; "
        "nothing of it was stored",
    ),
}


def error_from_daemon(code: ErrorCode, flags: int, text: str) -> Error:
    """The exception for an ERR frame."""
    kind, message = _BY_CODE[code]
    error = kind(f"{message} [{code.name}]")
    error.code = code
    error.retryable = bool(flags & RETRYABLE)
    error.connection_closed = bool(flags & FATAL_CONN)
    error.diagnostic = text
    return error
