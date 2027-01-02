"""The classes that Django looks for in a database backend."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import contextmanager
from datetime import date, datetime
from decimal import Decimal
from typing import Any, NoReturn, Self

from django.conf import settings
from django.core.exceptions import ImproperlyConfigured
from django.db import DataError, NotSupportedError
from django.db.backends.base.creation import BaseDatabaseCreation
from django.db.backends.base.schema import BaseDatabaseSchemaEditor
from django.db.backends.sqlite3 import base as sqlite
from django.db.backends.sqlite3.client import DatabaseClient as SQLiteClient
from django.db.backends.sqlite3.features import DatabaseFeatures as SQLiteFeatures
from django.db.backends.sqlite3.introspection import (
    DatabaseIntrospection as SQLiteIntrospection,
)
from django.db.backends.sqlite3.operations import DatabaseOperations as SQLiteOperations
from django.db.backends.sqlite3.schema import DatabaseSchemaEditor as SQLiteSchemaEditor
from django.db.backends.utils import CursorDebugWrapper
from django.db.models.expressions import Col
from django.utils import timezone

import plung

from .._convert import pad_scale, to_bool, to_date, to_datetime, to_decimal

_PLACEHOLDER = re.compile(r"%(.)", re.DOTALL)


def _refuse(what: str) -> NoReturn:
    raise NotSupportedError(f"the plung backend does not support {what}")


# --------------------------------------------------------------------------
# Cursor
# --------------------------------------------------------------------------


def _to_qmark(match: re.Match[str]) -> str:
    if match[1] == "s":
        return "?"
    return "%" if match[1] == "%" else match[0]


def _convert(sql: str, names: Mapping[str, Any] | None) -> str:
    """From Django's %s and %(name)s to ? and :name."""
    if names is None:
        return _PLACEHOLDER.sub(_to_qmark, sql)
    return sql % {name: f":{name}" for name in names}


class Cursor(plung.Cursor):
    """Takes Django's placeholders, and column maps that travel with the SQL."""

    def execute(
        self,
        sql: str,
        params: plung.Parameters | None = None,
        /,
        colmap: plung.ColumnMap | None = None,
    ) -> Self:
        colmap = colmap or getattr(sql, "colmap", None)
        if params is None:
            return super().execute(str(sql), (), colmap=colmap)
        names = params if isinstance(params, Mapping) else None
        return super().execute(_convert(sql, names), params, colmap=colmap)

    def executemany(
        self,
        sql: str,
        seq_of_params: Any,
        /,
        colmap: plung.ColumnMap | None = None,
    ) -> Self:
        rows = list(seq_of_params)
        names = rows[0] if rows and isinstance(rows[0], Mapping) else None
        return super().executemany(_convert(sql, names), rows, colmap=colmap)


class DebugCursor(CursorDebugWrapper):
    """Logs statements without their parameters."""

    @contextmanager
    def debug_sql(
        self,
        sql: str | None = None,
        params: Any = None,
        use_last_executed_query: bool = False,
        many: bool = False,
    ) -> Iterator[None]:
        hidden = ("<hidden>",) * len(params) if hasattr(params, "__len__") else None
        with super().debug_sql(sql, hidden, use_last_executed_query, many):
            yield


# --------------------------------------------------------------------------
# What the backend can do
# --------------------------------------------------------------------------


class DatabaseFeatures(SQLiteFeatures):
    """SQLite without the Python functions that Django adds to it."""

    supports_timezones = True
    supports_temporal_subtraction = False
    can_defer_constraint_checks = False
    can_clone_databases = False
    supports_json_field = True
    can_introspect_json_field = False
    has_json_object_function = True
    supports_uuid4_function = False
    supports_uuid7_function = False
    supports_uuid4_function_in_default = False
    max_query_params = 32766

    @property
    def supports_aggregate_order_by_clause(self) -> bool:  # type: ignore[override]
        # The version that counts is the one in the daemon.
        return self.connection.get_database_version() >= (3, 44)


def _no_date_parts(self: Any, *args: Any) -> NoReturn:
    _refuse("parts of dates in queries; compare with a range of dates")


def _no_date_calculations(self: Any, *args: Any) -> NoReturn:
    _refuse("calculations with dates in queries")


class DatabaseOperations(SQLiteOperations):
    """Exact values instead of text, and clear refusals."""

    compiler_module = "plung.django.compiler"

    # Parameters -----------------------------------------------------------

    def adapt_datetimefield_value(self, value: Any) -> Any:
        if isinstance(value, datetime) and timezone.is_naive(value):
            raise ValueError("the plung backend takes datetimes with a time zone only")
        return value

    def adapt_datefield_value(self, value: date | None) -> Any:
        return value

    def adapt_decimalfield_value(
        self, value: Any, max_digits: int | None = None, decimal_places: int | None = None
    ) -> Any:
        return pad_scale(value, decimal_places) if isinstance(value, Decimal) else value

    def last_executed_query(self, cursor: Any, sql: Any, params: Any) -> str:
        return str(sql)

    # Results --------------------------------------------------------------

    def _checked(self, convert: Callable[[Any], Any]) -> Callable[[Any, Any, Any], Any]:
        def converter(value: Any, expression: Any, connection: Any) -> Any:
            try:
                return convert(value)
            except plung.DataError as error:
                raise DataError(str(error)) from None

        return converter

    def convert_datetimefield_value(self, value: Any, expression: Any, connection: Any) -> Any:
        return self._checked(to_datetime)(value, expression, connection)

    def convert_datefield_value(self, value: Any, expression: Any, connection: Any) -> Any:
        return self._checked(to_date)(value, expression, connection)

    def convert_booleanfield_value(self, value: Any, expression: Any, connection: Any) -> Any:
        return self._checked(to_bool)(value, expression, connection)

    def get_decimalfield_converter(self, expression: Any) -> Any:
        is_column = isinstance(expression, Col)
        scale = expression.output_field.decimal_places if is_column else None
        return self._checked(lambda value: to_decimal(value, scale))

    # Functions that Django defines in Python, and the daemon does not have ----

    date_extract_sql: Any = _no_date_parts
    date_trunc_sql: Any = _no_date_parts
    datetime_cast_date_sql: Any = _no_date_parts
    datetime_cast_time_sql: Any = _no_date_parts
    datetime_extract_sql: Any = _no_date_parts
    datetime_trunc_sql: Any = _no_date_parts
    time_extract_sql: Any = _no_date_parts
    time_trunc_sql: Any = _no_date_parts
    combine_duration_expression: Any = _no_date_calculations
    subtract_temporals: Any = _no_date_calculations

    def regex_lookup(self, lookup_type: str) -> NoReturn:
        _refuse("regular expressions in queries")

    def combine_expression(self, connector: str, sub_expressions: Any) -> str:
        if connector in ("^", "#"):
            _refuse("powers and exclusive or in queries")
        return super().combine_expression(connector, sub_expressions)


class DatabaseIntrospection(SQLiteIntrospection):
    """The schema as the application sees it, without plung's own tables."""

    def get_table_list(self, cursor: Any) -> Any:
        tables = super().get_table_list(cursor)
        return [table for table in tables if not table.name.lower().startswith("plunged_")]


class DatabaseSchemaEditor(SQLiteSchemaEditor):
    """Creates and drops tables, columns and indexes.

    SQLite can change a table in other ways only by copying it, which needs
    foreign keys switched off; the daemon always enforces them.
    """

    def __enter__(self) -> Any:
        return BaseDatabaseSchemaEditor.__enter__(self)

    def __exit__(self, exc_type: Any, exc_value: Any, traceback: Any) -> None:
        BaseDatabaseSchemaEditor.__exit__(self, exc_type, exc_value, traceback)

    def _remake_table(self, model: Any, *args: Any, **kwargs: Any) -> NoReturn:
        _refuse(
            f"this change of the table {model._meta.db_table}, because SQLite would have to "
            "copy it; docs/python.md says how to migrate"
        )


class DatabaseCreation(BaseDatabaseCreation):
    """Databases are made by `plung --init`, not by a client."""

    def create_test_db(self, *args: Any, **kwargs: Any) -> NoReturn:
        _refuse(
            "creating a test database; start a daemon with an empty database for the tests, "
            "and use unittest.TestCase or a test runner without databases"
        )


class DatabaseClient(SQLiteClient):
    """There is no shell for the daemon."""

    def runshell(self, parameters: Any) -> NoReturn:
        _refuse("dbshell")


# --------------------------------------------------------------------------
# Wrapper
# --------------------------------------------------------------------------

_OPTIONS = (
    "token_file",
    "token",
    "connect_timeout",
    "timeout",
    "address",
    "server_user",
    "server_name",
    "ca_file",
    "cert_file",
    "key_file",
)
_NO_REGEX = {
    lookup: sql
    for lookup, sql in sqlite.DatabaseWrapper.operators.items()
    if lookup not in ("regex", "iregex")
}


class DatabaseWrapper(sqlite.DatabaseWrapper):
    """A connection of Django to the daemon."""

    # Django picks the SQL of its expressions by the vendor.
    vendor = "sqlite"
    display_name = "plung"
    Database = plung
    # A protected column holds no valid JSON.
    data_type_check_constraints = {
        kind: check
        for kind, check in sqlite.DatabaseWrapper.data_type_check_constraints.items()
        if kind != "JSONField"
    }
    operators = _NO_REGEX
    SchemaEditorClass = DatabaseSchemaEditor
    client_class = DatabaseClient
    creation_class: Any = DatabaseCreation
    features_class = DatabaseFeatures
    introspection_class = DatabaseIntrospection
    ops_class = DatabaseOperations

    _version: tuple[int, ...] | None = None

    # Connection -----------------------------------------------------------

    def get_connection_params(self) -> dict[str, Any]:
        given = self.settings_dict
        for name in ("NAME", "USER", "PASSWORD"):
            if given[name]:
                raise ImproperlyConfigured(
                    f"the plung backend does not take {name}: the daemon has one database, "
                    'and the token belongs into OPTIONS, as "token_file" or "token"'
                )
        if not settings.USE_TZ:
            raise ImproperlyConfigured("the plung backend needs USE_TZ = True")
        options = dict(given["OPTIONS"])
        if not set(options) <= set(_OPTIONS):
            raise ImproperlyConfigured("OPTIONS can have these keys: " + ", ".join(_OPTIONS))
        if "address" in options:
            if given["HOST"] or given["PORT"]:
                raise ImproperlyConfigured(
                    'the plung backend takes either a PORT or an "address" in OPTIONS'
                )
            return options
        try:
            port = int(given["PORT"])
        except ValueError:
            raise ImproperlyConfigured(
                'the plung backend needs a PORT, or an "address" in OPTIONS'
            ) from None
        return {"host": given["HOST"] or "127.0.0.1", "port": port, **options}

    def get_new_connection(self, conn_params: dict[str, Any]) -> plung.Connection:
        return plung.connect(**conn_params, autocommit=True)

    def get_database_version(self) -> tuple[int, ...]:
        if self._version is None:
            with self.temporary_connection() as cursor:
                cursor.execute("SELECT sqlite_version()")
                self._version = tuple(map(int, cursor.fetchone()[0].split(".")))
        return self._version

    def create_cursor(self, name: str | None = None) -> Cursor:
        return Cursor(self.connection)

    def make_debug_cursor(self, cursor: Any) -> DebugCursor:
        return DebugCursor(cursor, self)

    def is_in_memory_db(self) -> bool:
        return False

    def is_usable(self) -> bool:
        try:
            self.connection.cursor().execute("SELECT 1")
        except plung.Error:
            return False
        return True

    # Transactions ---------------------------------------------------------

    def _set_autocommit(self, autocommit: bool) -> None:
        with self.wrap_database_errors:
            self.connection.autocommit = autocommit

    def _start_transaction_under_autocommit(self) -> None:
        # BEGIN follows before the first write.
        self._set_autocommit(False)

    def _savepoint_allowed(self) -> bool:
        return bool(self.features.uses_savepoints and not self.get_autocommit())

    # Foreign keys: the daemon always enforces them, at the latest on COMMIT ----

    def disable_constraint_checking(self) -> bool:
        return False

    def enable_constraint_checking(self) -> None:
        pass

    def check_constraints(self, table_names: Iterable[str] | None = None) -> None:
        pass
