"""Python values that the vectors cannot hold, and values that must be refused."""

import datetime as dt
import decimal
import enum
import random
from decimal import Decimal

import pytest

import plung
from plung._types import decode_value, encode_value
from vectors import exact

UTC = dt.UTC


def round_trip(value):
    encoded = encode_value(value)
    decoded, end = decode_value(encoded, 0)
    assert end == len(encoded)
    return decoded


def test_bool_and_datetime_are_not_taken_for_their_base_classes():
    assert encode_value(True)[0] == 5 and encode_value(1)[0] == 1
    assert encode_value(dt.datetime(2024, 1, 1, tzinfo=UTC))[0] == 6
    assert encode_value(dt.date(2024, 1, 1))[0] == 8


def test_a_datetime_is_the_same_point_in_time_in_utc():
    zone = dt.timezone(dt.timedelta(hours=5, minutes=45, microseconds=1))
    value = dt.datetime(2024, 2, 29, 1, 2, 3, 456789, tzinfo=zone)
    decoded = round_trip(value)
    assert decoded == value and decoded.tzinfo is dt.UTC


def test_subclasses_and_buffers():
    class Color(enum.IntEnum):
        RED = 3

    assert exact(round_trip(Color.RED)) == (int, 3)
    assert round_trip(bytearray(b"ab")) == round_trip(memoryview(b"ab")) == b"ab"
    assert round_trip(memoryview(b"abcdef")[::2]) == b"ace"


def test_decimals_do_not_depend_on_the_context():
    value = Decimal("1234567890.123456789")
    with decimal.localcontext(decimal.Context(prec=3, traps=[decimal.Inexact])):
        assert exact(round_trip(value)) == exact(value)


@pytest.mark.parametrize(
    ("value", "stored"),
    [
        ("1E+3", "1000"),
        ("1.5E+2", "150"),
        ("-0.00", "0.00"),
        ("0E+30", "0"),
        ("0E-18", "0E-18"),
        ("9223372036854775807", "9223372036854775807"),
        ("-9.223372036854775808", "-9.223372036854775808"),
    ],
)
def test_decimal_forms(value, stored):
    assert exact(round_trip(Decimal(value))) == exact(Decimal(stored))


SECRET = "31337"  # must not be in any message

REFUSED = {
    "int above 64 bit": 2**63,
    "int below 64 bit": -(2**63) - 1,
    "huge int": 10**5000,
    "naive datetime": dt.datetime(2024, 1, 2),
    "datetime before year 1 in UTC": dt.datetime(
        1, 1, 1, tzinfo=dt.timezone(dt.timedelta(hours=1))
    ),
    "datetime after year 9999 in UTC": dt.datetime(
        9999, 12, 31, 23, 30, tzinfo=dt.timezone(-dt.timedelta(hours=1))
    ),
    "decimal NaN": Decimal("NaN31337"),
    "signalling NaN": Decimal("sNaN31337"),
    "infinite decimal": Decimal("-Infinity"),
    "scale 19": Decimal("0.0000000000000031337"),
    "scale 19 with zeros": Decimal("1.0000000000000000000"),
    "decimal of 20 digits": Decimal("31337313373133731337"),
    "decimal just above 64 bit": Decimal("9223372036854775808"),
    "decimal with a large exponent": Decimal("31337E+999999"),
    "surrogate": "31337\ud800",
    "time": dt.time(3, 13, 37),
    "timedelta": dt.timedelta(31337),
    "list": [31337],
    "complex": 31337j,
}


@pytest.mark.parametrize("value", REFUSED.values(), ids=[k.replace(" ", "-") for k in REFUSED])
def test_refused_before_sending_without_naming_the_value(value):
    with pytest.raises(plung.DataError) as caught:
        encode_value(value)
    error = caught.value
    assert error.__cause__ is None and error.__context__ is None
    assert SECRET not in str(error) + repr(error)


def test_random_values_round_trip():
    seeded = random.Random(4)  # noqa: S311
    for _ in range(3000):
        bits = seeded.randrange(1, 64)
        number = seeded.randrange(-(2**bits), 2**bits)
        text = "".join(
            chr(seeded.choice((seeded.randrange(0xD800), seeded.randrange(0xE000, 0x110000))))
            for _ in range(seeded.randrange(6))
        )
        micros = seeded.randrange(-62_135_596_800_000_000, 253_402_300_800_000_000)
        for value in (
            number,
            text,
            text.encode(),
            seeded.random() * 10.0 ** seeded.randrange(-300, 300),
            Decimal(number).scaleb(-seeded.randrange(19), decimal.Context(prec=30)),
            dt.datetime(1970, 1, 1, tzinfo=UTC) + dt.timedelta(microseconds=micros),
            dt.date.fromordinal(seeded.randrange(1, 3_652_060)),
        ):
            assert exact(round_trip(value)) == exact(value)
