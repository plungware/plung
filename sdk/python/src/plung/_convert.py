"""Values of a declared type, for the framework integrations.

A protected column returns exactly what was stored. An unprotected one returns
what SQLite made of it: text for dates and decimals, numbers for bools. A
framework knows the type of a column, so it can turn both into the same thing.

Exceptions name the type only, and the ones of the standard library, which
carry the value, are not chained.
"""

from __future__ import annotations

import datetime as dt
import decimal
from decimal import Decimal
from typing import Any

from ._errors import DataError

# Enough digits for every decimal of the protocol, whatever the application has set.
_CONTEXT = decimal.Context(prec=60)


def _not_a(kind: str) -> DataError:
    return DataError(f"a stored value is not a {kind}")


def to_datetime(value: Any) -> dt.datetime | None:
    """A point in time in UTC. Text without an offset is in UTC already: that is
    how the daemon writes it."""
    if value is None:
        return None
    if isinstance(value, str):
        try:
            value = dt.datetime.fromisoformat(value)
        except ValueError:
            value = None
    if not isinstance(value, dt.datetime):
        raise _not_a("datetime")
    return value.replace(tzinfo=dt.UTC) if value.tzinfo is None else value.astimezone(dt.UTC)


def to_date(value: Any) -> dt.date | None:
    """A date."""
    if value is None:
        return None
    if isinstance(value, str):
        try:
            value = dt.date.fromisoformat(value)
        except ValueError:
            value = None
    if not isinstance(value, dt.date) or isinstance(value, dt.datetime):
        raise _not_a("date")
    return value


def to_bool(value: Any) -> bool | None:
    """A bool, also from 0 and 1."""
    if value is None:
        return None
    if not isinstance(value, int) or value not in (0, 1):
        raise _not_a("bool")
    return bool(value)


def to_decimal(value: Any, scale: int | None) -> Decimal | None:
    """A decimal with at least `scale` digits after the point. SQLite may have made
    a floating-point number of it, which is rounded to the scale."""
    if value is None:
        return None
    if isinstance(value, float):
        number = Decimal(repr(value))
        if scale is not None and number.is_finite():
            return number.quantize(Decimal(1).scaleb(-scale), context=_CONTEXT)
        return number
    if isinstance(value, int | str):
        try:
            value = Decimal(value)
        except decimal.InvalidOperation:
            value = None
    if not isinstance(value, Decimal):
        raise _not_a("decimal")
    return pad_scale(value, scale)


def pad_scale(value: Decimal, scale: int | None) -> Decimal:
    """The same number with at least `scale` digits after the point. 10.5 and 10.50
    are different values in a deterministic column, so a column with a scale should
    always get the same form. Never rounds."""
    exponent = value.as_tuple().exponent
    if scale is None or not isinstance(exponent, int) or exponent <= -scale:
        return value
    return value.quantize(Decimal(1).scaleb(-scale), context=_CONTEXT)
