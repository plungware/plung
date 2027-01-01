"""Values as bytes and back (docs/v1/wire-spec.md, section 5).

Every conversion is exact. A value without an exact counterpart is a
`DataError`, whose text names the type but never the value. Exceptions of the
standard library that carry the value are not chained to it.
"""

from __future__ import annotations

import datetime as dt
import struct
from decimal import Decimal
from typing import Any

from ._errors import DataError

NULL = 0x00
INT64 = 0x01
FLOAT64 = 0x02
STRING = 0x03
BYTES = 0x04
BOOL = 0x05
DATETIME = 0x06
DECIMAL = 0x07
DATE = 0x08

MAX_SCALE = 18
_MAX_DIGITS = 19  # of an int64
_INT64_MIN = -(2**63)
_INT64_MAX = 2**63 - 1
_UINT32_MAX = 2**32 - 1
_EPOCH = dt.datetime(1970, 1, 1, tzinfo=dt.UTC)
_EPOCH_DAY = _EPOCH.toordinal()
_LAST_DAY = dt.date.max.toordinal()
_DAY_MICROS = 86_400_000_000
_FIRST_MICRO = (1 - _EPOCH_DAY) * _DAY_MICROS
_LAST_MICRO = (_LAST_DAY + 1 - _EPOCH_DAY) * _DAY_MICROS - 1

_tagged_int = struct.Struct(">Bq").pack
_tagged_float = struct.Struct(">Bd").pack
_tagged_len = struct.Struct(">BI").pack
_tagged_decimal = struct.Struct(">BqB").pack
_tagged_date = struct.Struct(">Bi").pack
_int64 = struct.Struct(">q").unpack_from
_float64 = struct.Struct(">d").unpack_from
_uint32 = struct.Struct(">I").unpack_from
_decimal = struct.Struct(">qB").unpack_from
_int32 = struct.Struct(">i").unpack_from


class Malformed(Exception):
    """The bytes break the protocol. The text says where, never what."""


# --------------------------------------------------------------------------
# Python to bytes
# --------------------------------------------------------------------------


def _encode_int(value: int) -> bytes:
    if not _INT64_MIN <= value <= _INT64_MAX:
        raise DataError("an integer does not fit in 64 bits")
    return _tagged_int(INT64, value)


def _encode_text(value: str) -> bytes:
    try:
        raw = value.encode("utf-8")
    except UnicodeEncodeError:  # it carries the text, so it must not be chained
        raw = None
    if raw is None:
        raise DataError("a string contains surrogates and has no UTF-8 form")
    return _encode_length(STRING, len(raw)) + raw


def _encode_bytes(value: bytes | bytearray | memoryview) -> bytes:
    raw = bytes(value)
    return _encode_length(BYTES, len(raw)) + raw


def _encode_length(tag: int, length: int) -> bytes:
    if length > _UINT32_MAX:
        raise DataError("a value is longer than a frame may be")
    return _tagged_len(tag, length)


def _encode_datetime(value: dt.datetime) -> bytes:
    if value.utcoffset() is None:
        raise DataError(
            "a datetime has no time zone; plung stores points in time, so say which one is "
            "meant, for example with tzinfo=datetime.timezone.utc"
        )
    delta = value - _EPOCH
    micros = (delta.days * 86_400 + delta.seconds) * 1_000_000 + delta.microseconds
    if not _FIRST_MICRO <= micros <= _LAST_MICRO:
        raise DataError("a datetime is outside the years 1 to 9999 in UTC")
    return _tagged_int(DATETIME, micros)


def _encode_date(value: dt.date) -> bytes:
    return _tagged_date(DATE, value.toordinal() - _EPOCH_DAY)


def _encode_decimal(value: Decimal) -> bytes:
    sign, digits, exponent = value.as_tuple()
    if not isinstance(exponent, int):
        raise DataError("a decimal is infinite or not a number")
    if exponent < -MAX_SCALE:
        raise DataError("a decimal has more than 18 digits after the point")
    unscaled = 0
    if any(digits):
        if len(digits) + max(exponent, 0) > _MAX_DIGITS:
            raise DataError("a decimal has too many digits")
        unscaled = int("".join(map(str, digits)) + "0" * exponent)
    if sign:
        unscaled = -unscaled
    if not _INT64_MIN <= unscaled <= _INT64_MAX:
        raise DataError("a decimal has too many digits")
    return _tagged_decimal(DECIMAL, unscaled, max(-exponent, 0))


def encode_value(value: Any) -> bytes:
    """The tagged encoding of one value, or DataError."""
    if value is None:
        return b"\x00"
    if isinstance(value, bool):  # a bool is an int, too
        return b"\x05\x01" if value else b"\x05\x00"
    if isinstance(value, int):
        return _encode_int(value)
    if isinstance(value, str):
        return _encode_text(value)
    if isinstance(value, float):
        return _tagged_float(FLOAT64, value)
    if isinstance(value, bytes | bytearray | memoryview):
        return _encode_bytes(value)
    if isinstance(value, Decimal):
        return _encode_decimal(value)
    if isinstance(value, dt.datetime):  # a datetime is a date, too
        return _encode_datetime(value)
    if isinstance(value, dt.date):
        return _encode_date(value)
    raise DataError(f"values of the type {type(value).__name__} are not supported")


# --------------------------------------------------------------------------
# Bytes to Python
# --------------------------------------------------------------------------


class Unrepresentable:
    """Stands for a legal value that Python has no object for."""


UNREPRESENTABLE = Unrepresentable()


def decode_text(raw: bytes) -> str:
    """UTF-8 as the protocol has it."""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:  # it carries the bytes, so it must not be chained
        pass
    raise Malformed("a string is not UTF-8")


def _decode_datetime(micros: int) -> dt.datetime | Unrepresentable:
    if not _FIRST_MICRO <= micros <= _LAST_MICRO:
        return UNREPRESENTABLE
    return _EPOCH + dt.timedelta(microseconds=micros)


def _decode_date(days: int) -> dt.date | Unrepresentable:
    ordinal = days + _EPOCH_DAY
    return dt.date.fromordinal(ordinal) if 1 <= ordinal <= _LAST_DAY else UNREPRESENTABLE


def _decode_decimal(unscaled: int, scale: int) -> Decimal:
    if scale > MAX_SCALE:
        raise Malformed("a decimal has a scale above 18")
    # Built from its parts, because arithmetic would round to the caller's context.
    return Decimal((int(unscaled < 0), tuple(map(int, str(abs(unscaled)))), -scale))


# Length of the body behind the tag; strings and bytes have their length in front.
_SIZES = {
    NULL: 0,
    INT64: 8,
    FLOAT64: 8,
    STRING: 4,
    BYTES: 4,
    BOOL: 1,
    DATETIME: 8,
    DECIMAL: 9,
    DATE: 4,
}


def decode_value(data: bytes, at: int) -> tuple[Any, int]:
    """The value at an offset and the offset behind it. A value that Python cannot
    hold is UNREPRESENTABLE."""
    if at >= len(data):
        raise Malformed("a value is missing")
    tag = data[at]
    at += 1
    size = _SIZES.get(tag)
    if size is None:
        raise Malformed("a value has an unknown type")
    end = at + size
    if end > len(data):
        raise Malformed("a value is cut off")
    if tag in (STRING, BYTES):
        start = end
        end += _uint32(data, at)[0]
        if end > len(data):
            raise Malformed("a value is longer than its frame")
        raw = data[start:end]
        return (decode_text(raw) if tag == STRING else raw), end
    if tag == INT64:
        return _int64(data, at)[0], end
    if tag == NULL:
        return None, end
    if tag == FLOAT64:
        return _float64(data, at)[0], end
    if tag == BOOL:
        if data[at] > 1:
            raise Malformed("a bool is neither 0 nor 1")
        return data[at] == 1, end
    if tag == DATETIME:
        return _decode_datetime(_int64(data, at)[0]), end
    if tag == DECIMAL:
        return _decode_decimal(*_decimal(data, at)), end
    return _decode_date(_int32(data, at)[0]), end


def decode_values(data: bytes, at: int) -> list[Any]:
    """All values from an offset to the end."""
    values = []
    while at < len(data):
        value, at = decode_value(data, at)
        values.append(value)
    return values
