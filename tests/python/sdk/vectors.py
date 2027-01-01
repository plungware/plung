"""Reads the vectors of tests/conformance into Python values."""

import datetime as dt
import json
import struct
from decimal import Decimal
from pathlib import Path

DIRECTORY = Path(__file__).parents[2] / "conformance"
VALUES = json.loads((DIRECTORY / "values.json").read_text(encoding="ascii"))
FRAMES = json.loads((DIRECTORY / "frames.json").read_text(encoding="ascii"))
SESSIONS = json.loads((DIRECTORY / "sessions.json").read_text(encoding="ascii"))


def expand(data):
    """The bytes of a hex string or of a list of parts."""
    if isinstance(data, str):
        return bytes.fromhex(data)
    return b"".join(
        bytes.fromhex(part)
        if isinstance(part, str)
        else bytes.fromhex(part["repeat"]) * part["times"]
        for part in data
    )


def to_python(value):
    """The Python object for a value, or None if Python has none for it."""
    kind = value["type"]
    if kind == "int64":
        return int(value["value"])
    if kind == "float64":
        return struct.unpack(">d", bytes.fromhex(value["bits"]))[0]
    if kind in ("string", "bool"):
        return value["value"]
    if kind == "bytes":
        return expand(value["value"])
    if kind == "datetime" and value["text"]:
        return dt.datetime.fromisoformat(value["text"])
    if kind == "decimal":
        unscaled = int(value["unscaled"])
        digits = tuple(int(digit) for digit in str(abs(unscaled)))
        return Decimal((int(unscaled < 0), digits, -value["scale"]))
    if kind == "date" and value["text"]:
        return dt.date.fromisoformat(value["text"])
    return None


def exact(value):
    """Something that is equal only for the same type and the same value: 10.5 and
    10.50 differ, 0.0 and -0.0 as well, and NaN is equal to itself."""
    if isinstance(value, float):
        return float, struct.pack(">d", value)
    if isinstance(value, Decimal):
        return Decimal, value.as_tuple()
    if isinstance(value, dt.datetime):
        assert value.utcoffset() is not None
        return dt.datetime, value.astimezone(dt.UTC).isoformat()
    return type(value), value


def exact_rows(rows):
    return [tuple(map(exact, row)) for row in rows]
