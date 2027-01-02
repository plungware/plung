"""SQLAlchemy dialect.

    create_engine("plung://127.0.0.1:7000/?token_file=/run/secrets/plung.token")
    create_engine("plung:///?address=unix:///run/plung/plung.sock&token_file=...")

The URL names the token file, never the token: URLs end up in logs. A token
that is in memory goes into `connect_args={"token": ...}`.

The dialect speaks the SQL of SQLite. What the daemon refuses, for example some
ways to look at the schema, is an exception and never an empty answer.
"""

from __future__ import annotations

import datetime as dt
import re
import weakref
from collections.abc import Callable, Sequence
from decimal import Decimal
from types import ModuleType
from typing import Any

from sqlalchemy import exc, types
from sqlalchemy.dialects.sqlite.base import SQLiteDialect
from sqlalchemy.engine import URL, Connection, Engine, reflection
from sqlalchemy.schema import Column, Table
from sqlalchemy.sql import Select
from sqlalchemy.sql.selectable import Join

import plung

from ._convert import pad_scale, to_bool, to_date, to_datetime, to_decimal

_Processor = Callable[[Any], Any]

# --------------------------------------------------------------------------
# Types: the exact ones of the protocol, not the text that SQLite would need
# --------------------------------------------------------------------------


class _DateTime(types.DateTime):
    """Always with a time zone, whatever the column says."""

    def bind_processor(self, dialect: Any) -> _Processor:
        def process(value: Any) -> Any:
            if value is not None and not isinstance(value, dt.datetime):
                raise TypeError("a DateTime column takes a datetime")
            return value

        return process

    def result_processor(self, dialect: Any, coltype: object) -> _Processor:
        return to_datetime


class _Date(types.Date):
    def bind_processor(self, dialect: Any) -> _Processor:
        def process(value: Any) -> Any:
            if isinstance(value, dt.datetime):
                raise TypeError("a Date column takes a date, not a datetime")
            return value

        return process

    def result_processor(self, dialect: Any, coltype: object) -> _Processor:
        return to_date


class _Boolean(types.Boolean):
    def bind_processor(self, dialect: Any) -> _Processor:
        def process(value: Any) -> bool | None:
            if value is None:
                return None
            if not isinstance(value, int) or value not in (0, 1):
                raise TypeError("a Boolean column takes True, False or None")
            return bool(value)

        return process

    def result_processor(self, dialect: Any, coltype: object) -> _Processor:
        return to_bool


class _Numeric(types.Numeric[Any]):
    def bind_processor(self, dialect: Any) -> _Processor | None:
        if not self.asdecimal:
            return None
        scale = self.scale

        def process(value: Any) -> Any:
            if isinstance(value, int | float) and not isinstance(value, bool):
                value = Decimal(repr(value))
            return pad_scale(value, scale) if isinstance(value, Decimal) else value

        return process

    def result_processor(self, dialect: Any, coltype: object) -> _Processor:
        as_decimal = self.asdecimal
        scale = self.scale if as_decimal else None

        def process(value: Any) -> Any:
            number = to_decimal(value, scale)
            return number if as_decimal or number is None else float(number)

        return process


# --------------------------------------------------------------------------
# Column maps for queries on several tables
# --------------------------------------------------------------------------

_ColumnMap = tuple[str | None, ...]
_maps: weakref.WeakKeyDictionary[Any, _ColumnMap | None] = weakref.WeakKeyDictionary()


def _name_of(objects: Sequence[Any]) -> str | None:
    """The table.column a result comes from, or None for an expression."""
    for item in objects:
        if not isinstance(item, Column):
            continue
        for column in item.base_columns:
            if isinstance(column, Column) and isinstance(column.table, Table):
                return f"{column.table.name}.{column.name}".lower()
    return None


def _make_map(compiled: Any) -> _ColumnMap | None:
    statement = getattr(compiled, "statement", None)
    if not isinstance(statement, Select):
        return None
    sources = statement.get_final_froms()
    if len(sources) < 2 and not any(isinstance(source, Join) for source in sources):
        return None
    return tuple(_name_of(entry.objects or ()) for entry in compiled._result_columns)


def _find_map(context: Any) -> _ColumnMap | None:
    """The map that the application gives, or one for a query on several tables. The
    daemon reads statements on a single table itself."""
    given = context.execution_options.get("plung_colmap")
    if given is not None:
        return tuple(given)
    compiled = context.compiled
    if compiled is None:
        return None
    if compiled not in _maps:
        _maps[compiled] = _make_map(compiled)
    return _maps[compiled]


# --------------------------------------------------------------------------
# Dialect
# --------------------------------------------------------------------------

_URL_OPTIONS: dict[str, Callable[[str], Any]] = {
    "token_file": str,
    "connect_timeout": float,
    "timeout": float,
    "address": str,
    "server_user": str,
    "server_name": str,
    "ca_file": str,
    "cert_file": str,
    "key_file": str,
}


class PlungDialect(SQLiteDialect):
    """Connects SQLAlchemy to the plung daemon."""

    name = "plung"
    driver = "plung"
    default_paramstyle = "qmark"
    supports_statement_cache = True
    returns_native_bytes = True
    supports_native_decimal = True
    # New keys come back with INSERT ... RETURNING; the protocol has no lastrowid.
    postfetch_lastrowid = False
    favor_returning_over_lastrowid = True

    colspecs = {
        **SQLiteDialect.colspecs,
        types.DateTime: _DateTime,
        types.Date: _Date,
        types.Boolean: _Boolean,
        types.Numeric: _Numeric,
    }

    def __init__(self, *, dbapi: ModuleType | None = None, **options: Any) -> None:
        # SQLiteDialect would ask the module for the version of its SQLite, but
        # that one is in the daemon.
        super().__init__(**options)
        self.dbapi = dbapi

    @classmethod
    def import_dbapi(cls) -> ModuleType:
        return plung

    @classmethod
    def engine_created(cls, engine: Engine) -> None:
        """Keep parameters out of exceptions and of the log of statements."""
        engine.hide_parameters = True

    def create_connect_args(self, url: URL) -> tuple[list[Any], dict[str, Any]]:
        # No message repeats the URL, in case there is a secret in it.
        if url.username or url.password or "token" in url.query:
            raise exc.ArgumentError(
                "a plung URL must not contain a user, a password or a token; name the token "
                'file with token_file=..., or pass connect_args={"token": ...}'
            )
        if url.database:
            raise exc.ArgumentError(
                "a plung URL has no database name: the daemon has only one"
            )
        if (url.port is None) != ("address" in url.query) or (url.port is None and url.host):
            raise exc.ArgumentError(
                "a plung URL needs either a port, as in plung://127.0.0.1:7000/, or an "
                "address, as in plung:///?address=unix:///run/plung/plung.sock"
            )
        options: dict[str, Any] = {}
        if url.port is not None:
            options = {"host": url.host or "127.0.0.1", "port": url.port}
        for name, value in url.query.items():
            convert = _URL_OPTIONS.get(name)
            if convert is None or not isinstance(value, str):
                raise exc.ArgumentError(
                    "a plung URL takes each of these options once: " + ", ".join(_URL_OPTIONS)
                )
            options[name] = convert(value)
        return [], options

    def is_disconnect(self, e: Any, connection: Any, cursor: Any) -> bool:
        return isinstance(e, plung.Error) and e.connection_closed

    def do_execute(
        self, cursor: Any, statement: str, parameters: Any, context: Any = None
    ) -> None:
        column_map = None if context is None else _find_map(context)
        cursor.execute(statement, parameters, colmap=column_map)

    # Transactions ---------------------------------------------------------

    def get_isolation_level_values(self, dbapi_conn: Any) -> list[Any]:
        return ["SERIALIZABLE", "AUTOCOMMIT"]

    def set_isolation_level(self, dbapi_connection: Any, level: str) -> None:
        dbapi_connection.autocommit = level == "AUTOCOMMIT"

    def get_isolation_level(self, dbapi_connection: Any) -> Any:
        return "AUTOCOMMIT" if dbapi_connection.autocommit else "SERIALIZABLE"

    def get_default_isolation_level(self, dbapi_conn: Any) -> Any:
        return "SERIALIZABLE"

    def detect_autocommit_setting(self, dbapi_conn: Any) -> bool:
        return bool(dbapi_conn.autocommit)

    # Schema ---------------------------------------------------------------

    def _get_server_version_info(self, connection: Connection) -> tuple[int, ...]:
        version = connection.exec_driver_sql("SELECT sqlite_version()").scalar_one()
        return tuple(map(int, re.findall(r"\d+", version)))

    def get_schema_names(self, connection: Connection, **kw: Any) -> list[str]:
        return ["main"]  # clients cannot attach others

    @reflection.cache
    def get_table_names(
        self,
        connection: Connection,
        schema: str | None = None,
        sqlite_include_internal: bool = False,
        **kw: Any,
    ) -> list[str]:
        names: list[str] = super().get_table_names(  # type: ignore[no-untyped-call]
            connection, schema, sqlite_include_internal, **kw
        )
        return [name for name in names if not name.lower().startswith("plunged_")]

    def _get_table_pragma(
        self, connection: Connection, pragma: str, table_name: str, schema: str | None = None
    ) -> Sequence[Any]:
        # SQLiteDialect looks for temporary tables as well, which the daemon refuses.
        quote = self.identifier_preparer.quote_identifier
        statement = f"PRAGMA {quote(schema or 'main')}.{pragma}({quote(table_name)})"
        return connection.exec_driver_sql(statement).fetchall()

    def _get_table_sql(
        self, connection: Connection, table_name: str, schema: str | None = None, **kw: Any
    ) -> Any:
        rows = connection.exec_driver_sql(
            "SELECT sql FROM sqlite_master WHERE name = ? AND type IN ('table', 'view')",
            (table_name,),
        ).fetchall()
        if not rows and not table_name.lower().startswith("sqlite_"):
            raise exc.NoSuchTableError(table_name)
        return rows[0][0] if rows else None
