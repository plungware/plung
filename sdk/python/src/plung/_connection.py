"""Connections and cursors of PEP 249."""

from __future__ import annotations

import contextlib
import os
import threading
from collections import OrderedDict
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from types import TracebackType
from typing import Any, Self

from . import _errors
from ._errors import (
    DataError,
    Error,
    ErrorCode,
    InterfaceError,
    InternalError,
    OutcomeUnknownError,
    ProgrammingError,
)
from ._sql import Kind, classify, number_parameters, tokenize
from ._types import UNREPRESENTABLE, Malformed, encode_value
from ._wire import (
    NO_STATEMENT,
    Channel,
    Message,
    decode_done,
    decode_error,
    decode_prepared,
    decode_rows,
    encode_frame,
    encode_prepare,
    encode_statement_id,
    violation,
)

#: Values of a statement: in order, or by name for parameters like :name.
Parameters = Sequence[Any] | Mapping[str, Any]
#: "table.column" or None for each parameter of a write or each result of a query.
ColumnMap = Sequence[str | None]
Row = tuple[Any, ...]

# Fewer than the 256 that the daemon keeps, so that it never drops one on its own.
_MAX_STATEMENTS = 128
_MAX_CACHED_SQL = 16 * 1024


@dataclass(slots=True)
class _Prepared:
    """A statement that the daemon has prepared."""

    handle: int
    kind: Kind
    parameters: int
    names: tuple[str, ...] | None
    #: Names of the result columns; empty if it returns no rows.
    columns: tuple[str, ...]


@dataclass(slots=True)
class _Result:
    columns: tuple[str, ...] = ()
    rows: list[Row] = field(default_factory=list)
    count: int = 0


def _encode_map(column_map: ColumnMap | None) -> list[bytes]:
    if isinstance(column_map, str):
        raise ProgrammingError("the column map must be a sequence of names")
    entries = []
    for name in column_map or ():
        if name is not None and not (
            isinstance(name, str) and name.count(".") == 1 and name == name.lower()
        ):
            raise ProgrammingError(
                'an entry of the column map must be None or "table.column" in lower case'
            )
        entries.append(encode_value(name))
    return entries


def _is_named(parameters: object) -> bool:
    if isinstance(parameters, Mapping):
        return True
    if isinstance(parameters, Sequence) and not isinstance(
        parameters, str | bytes | bytearray | memoryview
    ):
        return False
    raise ProgrammingError("parameters must be a sequence, or a mapping for names like :name")


def _in_order(statement: _Prepared, parameters: Parameters) -> Sequence[Any]:
    if isinstance(parameters, Mapping):
        names = statement.names or ()
        if all(name in parameters for name in names):
            return [parameters[name] for name in names]
        raise ProgrammingError("a named parameter of the statement has no value")
    if len(parameters) != statement.parameters:
        raise ProgrammingError(
            f"the statement has {statement.parameters} parameters, but {len(parameters)} "
            "values were given"
        )
    return parameters


def _encode_execution(statement: _Prepared, parameters: Parameters) -> bytes:
    """The complete EXEC frame, so that a bad value shows before anything is sent."""
    values = map(encode_value, _in_order(statement, parameters))
    return encode_frame(
        Message.EXEC, b"".join((encode_statement_id(statement.handle), *values))
    )


class Connection:
    """A connection to the daemon. Made by `plung.connect()`.

    Without autocommit, the first statement that writes begins a transaction,
    which `commit()` or `rollback()` ends. Reading alone begins none.
    """

    # Optional extension of PEP 249: the exceptions as attributes.
    Warning = _errors.Warning
    Error = _errors.Error
    InterfaceError = _errors.InterfaceError
    DatabaseError = _errors.DatabaseError
    DataError = _errors.DataError
    OperationalError = _errors.OperationalError
    IntegrityError = _errors.IntegrityError
    InternalError = _errors.InternalError
    ProgrammingError = _errors.ProgrammingError
    NotSupportedError = _errors.NotSupportedError

    def __init__(
        self, channel: Channel, number: int, timeout: float, autocommit: bool
    ) -> None:
        self._channel = channel
        self._number = number
        self._timeout = timeout
        self._autocommit = autocommit
        self._in_transaction = False
        self._statements: OrderedDict[tuple[object, ...], _Prepared] = OrderedDict()
        self._obsolete: list[_Prepared] = []
        self._busy = threading.Lock()
        self._process = os.getpid()

    def __repr__(self) -> str:
        state = "closed" if self.closed else "open"
        return f"<plung.Connection number={self._number} {state}>"

    # ----------------------------------------------------------------------
    # State
    # ----------------------------------------------------------------------

    @property
    def closed(self) -> bool:
        """Whether the connection was closed, by either side."""
        return self._channel.closed

    @property
    def connection_id(self) -> int:
        """The number under which the daemon knows this connection."""
        return self._number

    @property
    def in_transaction(self) -> bool:
        """Whether a transaction has begun. The daemon may have ended it since."""
        return self._in_transaction and not self.closed

    @property
    def autocommit(self) -> bool:
        """Whether every write is stored on its own, without `commit()`."""
        return self._autocommit

    @autocommit.setter
    def autocommit(self, value: bool) -> None:
        with self._exclusive():
            if self._in_transaction:
                raise ProgrammingError("end the transaction before changing autocommit")
            self._autocommit = bool(value)

    @contextlib.contextmanager
    def _exclusive(self) -> Iterator[None]:
        """One statement at a time. Two threads, or a parent and its forked child,
        would otherwise read each other's rows."""
        if self._process != os.getpid():
            raise ProgrammingError("a connection cannot be used in a forked process")
        if not self._busy.acquire(blocking=False):
            raise ProgrammingError("a connection cannot be used by two threads at a time")
        try:
            if self.closed:
                error = InterfaceError("the connection is closed")
                error.connection_closed = True
                raise error
            yield
        except Exception:
            raise
        except BaseException:
            # Interrupted, for example by Ctrl+C: what this object knows about the
            # transaction may not be true any more.
            self._channel.close()
            raise
        finally:
            self._busy.release()

    # ----------------------------------------------------------------------
    # PEP 249
    # ----------------------------------------------------------------------

    def cursor(self) -> Cursor:
        """A new cursor."""
        with self._exclusive():
            return Cursor(self)

    def commit(self) -> None:
        """Store the transaction. If this raises, nothing was stored, except after
        OutcomeUnknownError, which says that nobody knows."""
        with self._exclusive():
            self._commit()

    def rollback(self) -> None:
        """Undo the transaction. Also ends one that the daemon has rolled back."""
        with self._exclusive():
            self._rollback()

    def begin(self) -> None:
        """Begin a transaction now, before the first write (not in PEP 249).

        Use it to read a value and write another one that depends on it: other
        clients cannot write in between. They wait, so be quick.
        """
        with self._exclusive():
            self._begin("BEGIN")

    def close(self) -> None:
        """Close the connection. An open transaction is rolled back."""
        if self.closed:
            return
        if self._process == os.getpid():
            with contextlib.suppress(Error):
                goodbye = encode_frame(Message.CLOSE, encode_statement_id(NO_STATEMENT))
                self._channel.send(goodbye, min(self._timeout, 1.0))
        self._channel.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        kind: type[BaseException] | None,
        error: BaseException | None,
        trace: TracebackType | None,
    ) -> None:
        """Commit, or roll back after an exception. The connection stays open."""
        if kind is None:
            self.commit()
            return
        with contextlib.suppress(Error):  # the first error is the one that matters
            self.rollback()

    # ----------------------------------------------------------------------
    # Transactions
    # ----------------------------------------------------------------------

    def _begin(self, sql: str) -> None:
        if self._in_transaction:
            raise ProgrammingError("a transaction has begun already")
        self._run_plain(sql)
        self._in_transaction = True

    def _commit(self) -> None:
        if not self._in_transaction:
            return
        try:
            self._run_plain("COMMIT")
        except Error:
            # The daemon refused, so nothing is stored. Leave no transaction open
            # that the application believes to be over.
            if not self.closed:
                self._end_refused_transaction()
            raise
        self._in_transaction = False

    def _end_refused_transaction(self) -> None:
        """After a refused COMMIT, the daemon may or may not have a transaction
        left. If it has none, it answers with INTERNAL, which means nothing. After
        any other error the transaction may still be there."""
        try:
            self._run_plain("ROLLBACK")
        except Error as error:
            if error.code is not ErrorCode.INTERNAL:
                self._channel.close()  # which rolls back for certain
        self._in_transaction = False

    def _rollback(self) -> None:
        if not self._in_transaction:
            return
        try:
            self._run_plain("ROLLBACK")
        except Error as error:
            self._channel.close()  # which rolls back for certain
            error.connection_closed = True
            raise
        self._in_transaction = False

    # ----------------------------------------------------------------------
    # Statements
    # ----------------------------------------------------------------------

    def _run_plain(self, sql: str) -> _Result:
        statement = self._prepare(sql, False, None)
        return self._run(statement, _encode_execution(statement, ()))

    def _receive(self, *expected: Message) -> tuple[Message, bytes]:
        """The next message. An error of the daemon is raised."""
        kind, payload = self._channel.receive(self._timeout)
        if kind is Message.ERR:
            with self._channel.closing_on_failure():
                error, _ = decode_error(payload)
            if error.connection_closed:
                self._channel.close()
            raise error
        if kind not in expected:
            self._channel.close()
            raise violation("a message came out of order")
        return kind, payload

    def _close_obsolete(self) -> None:
        """Let the daemon forget statements. CLOSE has no answer."""
        while len(self._statements) >= _MAX_STATEMENTS:
            self._obsolete.append(self._statements.popitem(last=False)[1])
        while self._obsolete:
            payload = encode_statement_id(self._obsolete.pop().handle)
            self._channel.send(encode_frame(Message.CLOSE, payload), self._timeout)

    def _prepare(self, sql: str, named: bool, column_map: ColumnMap | None) -> _Prepared:
        """Prepare a statement, or find it among the ones prepared before."""
        if not isinstance(sql, str):
            raise ProgrammingError("a statement must be a string")
        entries = _encode_map(column_map)
        key = (sql, named, *(column_map or ()))
        known = self._statements.get(key)
        if known is not None:
            self._statements.move_to_end(key)
            return known
        tokens = tokenize(sql)
        kind = classify(tokens)
        text, names = number_parameters(sql, tokens) if named else (sql, None)
        payload = encode_prepare(_encode_sql(text), entries)
        frame = encode_frame(Message.PREPARE, payload)
        self._channel.check_silent()
        self._close_obsolete()
        self._channel.send(frame, self._timeout)
        _, answer = self._receive(Message.PREPARED)
        with self._channel.closing_on_failure():
            handle, parameters, columns = decode_prepared(answer)
        statement = _Prepared(handle, kind, parameters, names, columns)
        if len(sql) <= _MAX_CACHED_SQL:
            self._statements[key] = statement
        else:
            self._obsolete.append(statement)
        if names is not None and len(names) != parameters:
            raise InternalError("the daemon reads the parameters of the statement differently")
        return statement

    def _drop(self, statement: _Prepared) -> None:
        """Prepare this statement again when it is used the next time. The daemon may
        have dropped the handle, or the schema changed and with it the columns."""
        for key, known in self._statements.items():
            if known is statement:
                del self._statements[key]
                self._obsolete.append(statement)
                return

    def _run(self, statement: _Prepared, frame: bytes) -> _Result:
        """Execute a prepared statement and read the complete answer."""
        stores = statement.kind is Kind.COMMIT or (
            statement.kind is Kind.WRITE and not self._in_transaction
        )
        self._channel.check_silent()
        try:
            self._channel.send(frame, self._timeout)
            return self._read_result(statement.columns)
        except Error as error:
            # An answer of the daemon is certain, a missing or broken one is not.
            if stores and error.code is None and error.connection_closed:
                unknown = OutcomeUnknownError(
                    "the connection ended before the daemon confirmed the write; it may or "
                    "may not be stored, so look before repeating it"
                )
                unknown.connection_closed = True
                raise unknown from error
            if error.code is ErrorCode.INTERNAL:
                self._drop(statement)
            raise

    def _read_result(self, columns: tuple[str, ...]) -> _Result:
        result = _Result(columns)
        representable = True
        while True:
            kind, payload = self._receive(Message.ROWS, Message.DONE)
            with self._channel.closing_on_failure():
                if kind is Message.DONE:
                    result.count = decode_done(payload)
                    if columns and result.count != len(result.rows):
                        raise Malformed("the number of rows is wrong")
                    break
                if not columns:
                    raise Malformed("there are rows for a statement that returns none")
                values = decode_rows(payload, len(columns))
                representable = representable and UNREPRESENTABLE not in values
                result.rows.extend(zip(*[iter(values)] * len(columns), strict=True))
        if not representable:
            raise DataError(
                "the statement was executed, but a date or time in its result is outside the "
                "years 1 to 9999, which Python cannot represent"
            )
        return result

    def _execute(
        self, sql: str, parameters: Parameters, column_map: ColumnMap | None
    ) -> _Result:
        """Execute one statement for a cursor."""
        statement = self._prepare(sql, _is_named(parameters), column_map)
        frame = _encode_execution(statement, parameters)
        if statement.kind is Kind.COMMIT:
            self._commit()
        elif statement.kind is Kind.ROLLBACK:
            self._rollback()
        elif statement.kind is Kind.BEGIN:
            self._begin(sql)
        else:
            self._begin_for(statement)
            return self._run(statement, frame)
        return _Result()

    def _execute_many(
        self, sql: str, rows: Sequence[Parameters], column_map: ColumnMap | None
    ) -> _Result:
        """Execute a write once for each set of parameters."""
        if not rows:
            return _Result()
        named = {_is_named(row) for row in rows}
        if len(named) != 1:
            raise ProgrammingError("all sets of parameters must be of the same kind")
        statement = self._prepare(sql, named.pop(), column_map)
        if statement.kind is not Kind.WRITE:
            raise ProgrammingError("executemany() is for statements that write")
        frames = [_encode_execution(statement, row) for row in rows]
        self._begin_for(statement)
        total = _Result(statement.columns)
        for frame in frames:
            result = self._run(statement, frame)
            total.rows += result.rows
            total.count += result.count
        return total

    def _begin_for(self, statement: _Prepared) -> None:
        """Begin a transaction if this statement needs one. Not before reading:
        the daemon has only one writer, and BEGIN takes it."""
        if (
            statement.kind in (Kind.WRITE, Kind.SAVEPOINT)
            and not self._in_transaction
            and not self._autocommit
        ):
            self._begin("BEGIN")


def _encode_sql(sql: str) -> bytes:
    try:
        return sql.encode("utf-8")
    except UnicodeEncodeError:  # it carries the statement, so it must not be chained
        pass
    raise ProgrammingError("the statement contains surrogates and has no UTF-8 form")


#: name, type_code, display_size, internal_size, precision, scale, null_ok
Description = tuple[str, type | None, None, None, None, None, None]


def _describe(result: _Result) -> list[Description] | None:
    if not result.columns:
        return None
    description: list[Description] = []
    for i, name in enumerate(result.columns):
        value = next((row[i] for row in result.rows if row[i] is not None), None)
        kind = None if value is None else type(value)
        description.append((name, kind, None, None, None, None, None))
    return description


class Cursor:
    """Executes statements and holds their rows. Made by `Connection.cursor()`.

    The rows of a result are complete in memory when `execute()` returns, so
    limit queries that can return very many.
    """

    def __init__(self, connection: Connection) -> None:
        self._connection = connection
        self._rows: list[Row] | None = None
        self._at = 0
        self._description: list[Description] | None = None
        self._rowcount = -1
        self._closed = False
        #: Number of rows that `fetchmany()` returns by default.
        self.arraysize = 1

    @property
    def connection(self) -> Connection:
        """The connection of this cursor."""
        return self._connection

    @property
    def description(self) -> list[Description] | None:
        """Name and Python type of each result column, or None without a result.
        The type is None if all values are NULL."""
        return self._description

    @property
    def rowcount(self) -> int:
        """Number of rows returned, or changed by a statement that returns none; -1
        before the first statement."""
        return self._rowcount

    @property
    def lastrowid(self) -> None:
        """Always None: the protocol does not carry it. Use INSERT ... RETURNING."""
        return None

    def _reset(self) -> None:
        if self._closed:
            raise InterfaceError("the cursor is closed")
        self._rows = None
        self._at = 0
        self._description = None
        self._rowcount = -1

    def _keep(self, result: _Result) -> None:
        self._description = _describe(result)
        self._rows = None if self._description is None else result.rows
        self._rowcount = result.count

    def execute(
        self, sql: str, params: Parameters = (), /, colmap: ColumnMap | None = None
    ) -> Self:
        """Execute one statement.

        `params` is a sequence for "?" or a mapping for ":name". `colmap` names the
        protected columns; only statements on more than one table need it.
        """
        self._reset()
        connection = self._connection
        with connection._exclusive():
            self._keep(connection._execute(sql, params, colmap))
        return self

    def executemany(
        self, sql: str, seq_of_params: Sequence[Parameters], /, colmap: ColumnMap | None = None
    ) -> Self:
        """Execute a write once for each set of parameters. All of them are checked
        before the first one is sent."""
        self._reset()
        connection = self._connection
        with connection._exclusive():
            self._keep(connection._execute_many(sql, list(seq_of_params), colmap))
        return self

    def _result(self) -> list[Row]:
        if self._closed:
            raise InterfaceError("the cursor is closed")
        if self._rows is None:
            raise ProgrammingError("there is no result to fetch from")
        return self._rows

    def fetchone(self) -> Row | None:
        """The next row, or None at the end."""
        rows = self._result()
        if self._at >= len(rows):
            return None
        self._at += 1
        return rows[self._at - 1]

    def fetchmany(self, size: int | None = None) -> list[Row]:
        """The next rows, at most `size` or `arraysize`."""
        rows = self._result()
        count = self.arraysize if size is None else size
        if count < 0:
            raise ProgrammingError("the number of rows must not be negative")
        piece = rows[self._at : self._at + count]
        self._at += len(piece)
        return piece

    def fetchall(self) -> list[Row]:
        """All remaining rows."""
        rows = self._result()
        piece = rows[self._at :]
        self._at = len(rows)
        return piece

    def __iter__(self) -> Self:
        return self

    def __next__(self) -> Row:
        row = self.fetchone()
        if row is None:
            raise StopIteration
        return row

    def close(self) -> None:
        """Forget the result. The cursor cannot be used any more."""
        self._closed = True
        self._rows = None
        self._description = None

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        kind: type[BaseException] | None,
        error: BaseException | None,
        trace: TracebackType | None,
    ) -> None:
        self.close()

    def setinputsizes(self, sizes: object) -> None:
        """Does nothing, as PEP 249 allows."""

    def setoutputsize(self, size: int, column: int | None = None) -> None:
        """Does nothing, as PEP 249 allows."""
