"""Compilers that name the columns of queries on several tables."""

from __future__ import annotations

from typing import Any

from django.db.models.expressions import Col
from django.db.models.sql import compiler
from django.db.models.sql.compiler import (
    SQLAggregateCompiler,
    SQLDeleteCompiler,
    SQLInsertCompiler,
    SQLUpdateCompiler,
)

__all__ = [
    "SQLAggregateCompiler",
    "SQLCompiler",
    "SQLDeleteCompiler",
    "SQLInsertCompiler",
    "SQLUpdateCompiler",
]


class MappedSQL(str):
    """A query together with its column map. Anything that changes the text makes
    an ordinary string of it; the daemon then refuses it if it needs the map."""

    colmap: tuple[str | None, ...]

    def __new__(cls, sql: str, colmap: tuple[str | None, ...]) -> MappedSQL:
        mapped = super().__new__(cls, sql)
        mapped.colmap = colmap
        return mapped


class SQLCompiler(compiler.SQLCompiler):
    """The daemon reads queries on one table itself, and gets a map for joins."""

    _tables = 0

    def get_from_clause(self) -> tuple[list[str], Any]:
        # Afterwards, as_sql() forgets the joins of select_related().
        query = self.query
        self._tables = sum(query.alias_refcount[alias] > 0 for alias in query.alias_map)
        return super().get_from_clause()

    def as_sql(self, *args: Any, **kwargs: Any) -> tuple[str, Any]:
        sql, params = super().as_sql(*args, **kwargs)
        if self._tables < 2 or self.query.combinator or not self.select:
            return sql, params
        return MappedSQL(sql, tuple(self._name_of(entry[0]) for entry in self.select)), params

    def _name_of(self, expression: Any) -> str | None:
        """The table.column a result comes from, or None for an expression."""
        if not isinstance(expression, Col):
            return None
        table = self.query.alias_map[expression.alias].table_name
        return f"{table}.{expression.target.column}".lower()
