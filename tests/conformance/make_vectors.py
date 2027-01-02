"""Write the conformance vectors, values.json, frames.json and sessions.json.

    python tests/conformance/make_vectors.py [--check]

This is an encoder of its own, written from docs/v1/wire-spec.md. It shares no
code with plung or with an SDK, so that none of them checks itself. README.md
describes the files. With --check nothing is written and a difference to the
committed files is an error.
"""

import json
import sys
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

HERE = Path(__file__).parent
EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
MIB = 1024 * 1024
TOKEN = bytes(range(32))

HELLO, AUTH, AUTH_OK, PREPARE, PREPARED, EXEC, ROWS, DONE, CLOSE, ERR = range(1, 11)
NAMES = [
    "HELLO",
    "AUTH",
    "AUTH_OK",
    "PREPARE",
    "PREPARED",
    "EXEC",
    "ROWS",
    "DONE",
    "CLOSE",
    "ERR",
]
FATAL, RETRY = 1, 2
ERRORS = [
    ("AUTH_FAILED", FATAL),
    ("VERSION_MISMATCH", FATAL),
    ("FRAME_TOO_LARGE", FATAL),
    ("POLICY_TAMPERED", FATAL),
    ("RATE_LIMITED", RETRY),
    ("DB_ERROR", RETRY),
    ("POLICY_MAP_UNAVAILABLE", 0),
    ("DECRYPT_FAILED", 0),
    ("NOT_SEARCHABLE", 0),
    ("INTERNAL", 0),
    ("CONSTRAINT_FAILED", 0),
    ("TXN_ROLLED_BACK", 0),
]


def u(value, size):
    return value.to_bytes(size, "big")


def s(value, size):
    return value.to_bytes(size, "big", signed=True)


# ---- Values (section 5) ----


def null():
    return {"type": "null"}


def int64(value):
    return {"type": "int64", "value": str(value)}


def float64(bits):
    return {"type": "float64", "bits": bits}


def string(value):
    return {"type": "string", "value": value}


def octets(value):
    return {"type": "bytes", "value": value}


def boolean(value):
    return {"type": "bool", "value": value}


def moment(text):
    """A datetime from YYYY-MM-DDTHH:MM:SS.ffffffZ."""
    micros = (
        datetime.strptime(text, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=UTC) - EPOCH
    ) // timedelta(microseconds=1)
    return {"type": "datetime", "micros": str(micros), "text": text}


def moment_beyond(micros):
    return {"type": "datetime", "micros": str(micros), "text": None}


def decimal(unscaled, scale):
    return {"type": "decimal", "unscaled": str(unscaled), "scale": scale}


def day(text):
    days = (date.fromisoformat(text) - EPOCH.date()).days
    return {"type": "date", "days": days, "text": text}


def day_beyond(days):
    return {"type": "date", "days": days, "text": None}


def encode(value):
    kind = value["type"]
    if kind == "null":
        return b"\x00"
    if kind == "int64":
        return b"\x01" + s(int(value["value"]), 8)
    if kind == "float64":
        return b"\x02" + bytes.fromhex(value["bits"])
    if kind == "string":
        raw = value["value"].encode("utf-8")
        return b"\x03" + u(len(raw), 4) + raw
    if kind == "bytes":
        raw = expand(value["value"])
        return b"\x04" + u(len(raw), 4) + raw
    if kind == "bool":
        return b"\x05\x01" if value["value"] else b"\x05\x00"
    if kind == "datetime":
        return b"\x06" + s(int(value["micros"]), 8)
    if kind == "decimal":
        return b"\x07" + s(int(value["unscaled"]), 8) + u(value["scale"], 1)
    assert kind == "date"
    return b"\x08" + s(value["days"], 4)


VALUES = [
    ("null", null()),
    ("zero", int64(0)),
    ("one", int64(1)),
    ("minus one", int64(-1)),
    ("byte order", int64(0x0102030405060708)),
    ("largest int64", int64(2**63 - 1)),
    ("smallest int64", int64(-(2**63))),
    ("float zero", float64("0000000000000000")),
    ("float minus zero", float64("8000000000000000")),
    ("float one", float64("3ff0000000000000")),
    ("float minus two and a half", float64("c004000000000000")),
    ("float one tenth", float64("3fb999999999999a")),
    ("float pi", float64("400921fb54442d18")),
    ("largest float", float64("7fefffffffffffff")),
    ("smallest float above zero", float64("0000000000000001")),
    ("infinity", float64("7ff0000000000000")),
    ("minus infinity", float64("fff0000000000000")),
    ("not a number", float64("7ff8000000000000")),
    ("empty string", string("")),
    ("ASCII", string("plung")),
    ("one to four bytes per character", string("a\u00e9\u20ac\U0001f512")),
    ("a NUL inside a string", string("a\x00b")),
    ("decomposed character stays as it is", string("e\u0301")),
    ("last code points around the surrogates", string("\ud7ff\ue000\U0010ffff")),
    ("empty bytes", octets("")),
    ("bytes that are no UTF-8", octets("00ff80c328")),
    ("false", boolean(False)),
    ("true", boolean(True)),
    ("epoch", moment("1970-01-01T00:00:00.000000Z")),
    ("one microsecond before the epoch", moment("1969-12-31T23:59:59.999999Z")),
    ("leap day with microseconds", moment("2024-02-29T12:34:56.789012Z")),
    ("after 2038", moment("2038-01-19T03:14:08.000001Z")),
    ("first microsecond of year 1", moment("0001-01-01T00:00:00.000000Z")),
    ("last microsecond of year 9999", moment("9999-12-31T23:59:59.999999Z")),
    ("latest datetime of the protocol", moment_beyond(2**63 - 1)),
    ("earliest datetime of the protocol", moment_beyond(-(2**63))),
    ("10.50 keeps its scale", decimal(1050, 2)),
    ("10.5 is another value", decimal(105, 1)),
    ("decimal without a fraction", decimal(-42, 0)),
    ("zero with a scale", decimal(0, 2)),
    ("smallest decimal above zero", decimal(1, 18)),
    ("largest decimal", decimal(2**63 - 1, 0)),
    ("smallest decimal", decimal(-(2**63), 18)),
    ("first day", day("1970-01-01")),
    ("the day before", day("1969-12-31")),
    ("leap day", day("2024-02-29")),
    ("first day of year 1", day("0001-01-01")),
    ("last day of year 9999", day("9999-12-31")),
    ("latest date of the protocol", day_beyond(2**31 - 1)),
    ("earliest date of the protocol", day_beyond(-(2**31))),
]

INVALID_VALUES = [
    ("nothing", ""),
    ("unknown tag 0x09", "09"),
    ("unknown tag 0xff", "ff"),
    ("int64 cut off", "0100000000000000"),
    ("float64 cut off", "02"),
    ("string without its length", "03000000"),
    ("string longer than the data", "030000000261"),
    ("string with the largest length", "03ffffffff61"),
    ("overlong UTF-8", "0300000002c0af"),
    ("surrogate in UTF-8", "0300000003eda080"),
    ("code point above U+10FFFF", "0300000004f4908080"),
    ("incomplete UTF-8", "0300000002e282"),
    ("UTF-8 continuation byte alone", "030000000180"),
    ("bytes longer than the data", "0400000001"),
    ("bool without a body", "05"),
    ("bool 2", "0502"),
    ("bool 0xff", "05ff"),
    ("datetime cut off", "0600000000000000"),
    ("decimal without its scale", "070000000000000001"),
    ("decimal with scale 19", "07000000000000000113"),
    ("decimal with scale 255", "070000000000000001ff"),
    ("date cut off", "08000000"),
]


# ---- Frames (sections 2, 7 to 9 and 12) ----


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


def compact(data):
    """A hex string, or a list of parts if a long run of one byte is in the data."""
    parts, at = [], 0
    while at < len(data):
        run = at
        while run < len(data) and data[run] == data[at]:
            run += 1
        if run - at >= 256:
            parts.append({"repeat": data[at : at + 1].hex(), "times": run - at})
        elif parts and isinstance(parts[-1], str):
            parts[-1] += data[at:run].hex()
        else:
            parts.append(data[at:run].hex())
        at = run
    return parts[0] if len(parts) == 1 and isinstance(parts[0], str) else parts or ""


def frame(kind, payload=b"", version=1):
    return u(len(payload) + 2, 4) + u(version, 1) + u(kind, 1) + payload


def hello(low=0x0100, high=0x0100):
    return frame(HELLO, u(low, 2) + u(high, 2))


def auth_ok(version=0x0100, number=7):
    return frame(AUTH_OK, u(version, 2) + u(number, 4))


def prepare(sql, column_map=()):
    raw = sql.encode("utf-8")
    entries = b"".join(encode(null() if name is None else string(name)) for name in column_map)
    return frame(PREPARE, u(len(raw), 4) + raw + u(len(column_map), 2) + entries)


def prepared(handle, parameters, columns=()):
    names = b"".join(encode(string(name)) for name in columns)
    return frame(PREPARED, u(handle, 4) + u(parameters, 2) + u(len(columns), 2) + names)


def execute(handle, parameters=()):
    return frame(EXEC, u(handle, 4) + b"".join(map(encode, parameters)))


def rows(chunk):
    return frame(ROWS, u(len(chunk), 2) + b"".join(encode(v) for row in chunk for v in row))


def done(count):
    return frame(DONE, u(count, 8))


def error(code, flags, text="", handle=0xFFFFFFFF):
    raw = text.encode("utf-8")
    return frame(ERR, u(code, 2) + u(flags, 1) + u(len(raw), 2) + raw + u(handle, 4))


def frames():
    ids = {"stmt_id": 0x01020304}
    sample = list(
        {
            value["type"]: value for _, value in VALUES if value.get("text", "") is not None
        }.values()
    )
    client = [
        ("version range", {"client_min": 0x0100, "client_max": 0x0100}, hello()),
        (
            "version range with minor versions",
            {"client_min": 0x0100, "client_max": 0x0203},
            hello(0x0100, 0x0203),
        ),
        ("token", {"token": TOKEN.hex()}, frame(AUTH, TOKEN)),
        (
            "statement without a column map",
            {"sql": "SELECT 1", "column_map": []},
            prepare("SELECT 1"),
        ),
        (
            "statement with a column map",
            {
                "sql": "SELECT u.ssn, count(*) FROM users u JOIN o ON o.u = u.id",
                "column_map": ["users.ssn", None],
            },
            prepare(
                "SELECT u.ssn, count(*) FROM users u JOIN o ON o.u = u.id", ["users.ssn", None]
            ),
        ),
        (
            "statement in UTF-8",
            {"sql": "SELECT '\u20ac'", "column_map": []},
            prepare("SELECT '\u20ac'"),
        ),
        ("no parameters", {**ids, "parameters": []}, execute(0x01020304)),
        (
            "one parameter of each type",
            {**ids, "parameters": sample},
            execute(0x01020304, sample),
        ),
        ("close a statement", ids, frame(CLOSE, u(0x01020304, 4))),
    ]
    daemon = [
        ("version range", {"daemon_min": 0x0100, "daemon_max": 0x0100}, hello()),
        (
            "logged in",
            {"server_version": 0x0100, "conn_id": 0xFFFFFFFE},
            auth_ok(0x0100, 0xFFFFFFFE),
        ),
        (
            "statement without a result",
            {**ids, "param_count": 3, "columns": []},
            prepared(0x01020304, 3),
        ),
        (
            "columns, two with the same name",
            {**ids, "param_count": 65535, "columns": ["id", "na\u00efve", "id", ""]},
            prepared(0x01020304, 65535, ["id", "na\u00efve", "id", ""]),
        ),
        (
            "two rows of two columns",
            {"column_count": 2, "rows": [[int64(1), null()], [int64(2), string("x")]]},
            rows([[int64(1), null()], [int64(2), string("x")]]),
        ),
        ("no rows", {"row_count": "0"}, done(0)),
        ("largest number of rows", {"row_count": str(2**64 - 1)}, done(2**64 - 1)),
    ]
    daemon += [
        (
            f"error {name}",
            {
                "code": code,
                "code_name": name,
                "fatal": bool(flags & FATAL),
                "retryable": bool(flags & RETRY),
                "msg": "text for an operator",
                "stmt_id": 0xFFFFFFFF,
            },
            error(code, flags, "text for an operator"),
        )
        for code, (name, flags) in enumerate(ERRORS, 1)
    ]
    daemon.append(
        (
            "error about a statement",
            {
                "code": 9,
                "code_name": "NOT_SEARCHABLE",
                "fatal": False,
                "retryable": False,
                "msg": "",
                "stmt_id": 5,
            },
            error(9, 0, "", 5),
        )
    )
    invalid = [
        ("length without room for version and type", u(1, 4) + b"\x01"),
        ("length zero", u(0, 4)),
        ("one byte above 1 MiB", u(MIB + 1, 4) + b"\x01\x07"),
        ("largest length", b"\xff\xff\xff\xff\x01\x07"),
        ("version 0", frame(DONE, bytes(8), version=0)),
        ("version 2", frame(DONE, bytes(8), version=2)),
        ("type 0x00", frame(0x00)),
        ("type 0x0b", frame(0x0B)),
        ("type 0x0d", frame(0x0D)),
        ("type 0xff", frame(0xFF)),
    ]

    def listed(entries):
        return [
            {"name": name, "message": NAMES[raw[5] - 1], **fields, "frame": compact(raw)}
            for name, fields, raw in entries
        ]

    return {
        "client": listed(client),
        "daemon": listed(daemon),
        "invalid": [{"name": name, "frame": compact(raw)} for name, raw in invalid],
    }


# ---- Sessions ----

SELECT = "SELECT id, name FROM t WHERE id > ?"
LOGIN = [
    ("client", hello()),
    ("daemon", hello()),
    ("client", frame(AUTH, TOKEN)),
    ("daemon", auth_ok()),
]


def session(name, steps, outcome, request=None):
    return {
        "name": name,
        "request": request,
        "steps": [{"from": side, "bytes": compact(raw)} for side, raw in steps],
        "outcome": outcome,
    }


def query(
    name, chunks, outcome, sql=SELECT, parameters=(), columns=("id", "name"), column_map=()
):
    """Log in, prepare and execute one statement, which gets these answers."""
    request = {"sql": sql, "column_map": list(column_map), "parameters": list(parameters)}
    steps = [
        *LOGIN,
        ("client", prepare(sql, column_map)),
        ("daemon", prepared(1, len(parameters), columns)),
        ("client", execute(1, parameters)),
        *(("daemon", chunk) for chunk in chunks),
    ]
    return session(name, steps, outcome, request)


def result(columns, given, count):
    return {"kind": "result", "columns": list(columns), "rows": given, "row_count": str(count)}


def failure(code):
    name, flags = ERRORS[code - 1]
    return {
        "kind": "error",
        "code": code,
        "code_name": name,
        "retryable": bool(flags & RETRY),
        "closed": bool(flags & FATAL),
    }


PROTOCOL_ERROR = {"kind": "protocol_error"}
NO_VERSION = {"kind": "no_common_version"}


def negotiation():
    first = LOGIN[0]
    made = []
    for name, low, high in [
        ("only the same version", 0x0100, 0x0100),
        ("daemon with newer minor versions", 0x0100, 0x0107),
        ("daemon with a newer major version", 0x0100, 0x0200),
    ]:
        steps = [first, ("daemon", hello(low, high)), LOGIN[2], LOGIN[3]]
        made.append(session(name, steps, {"kind": "connected", "conn_id": 7}))
    for name, low, high in [
        ("daemon without version 1", 0x0200, 0x0300),
        ("daemon that starts at 1.1", 0x0101, 0x0107),
        ("inverted range", 0x0200, 0x0100),
    ]:
        made.append(session(name, [first, ("daemon", hello(low, high))], NO_VERSION))
    made.append(
        session("daemon refuses the range", [first, ("daemon", error(2, FATAL))], failure(2))
    )
    made.append(session("wrong token", [*LOGIN[:3], ("daemon", error(1, FATAL))], failure(1)))
    made.append(
        session(
            "too many wrong tokens",
            [*LOGIN[:3], ("daemon", error(5, RETRY))],
            {**failure(5), "closed": True},
        )
    )
    return made


def results():
    many = [[int64(i), string(f"name {i}")] for i in range(131)]
    pair = ("id", "name")
    every = [value for _, value in VALUES if value.get("text", "") is not None]
    wide = tuple(f"c{i}" for i in range(len(every)))
    full = octets([{"repeat": "61", "times": 32 * 1024 - 20}])
    large = octets([{"repeat": "62", "times": 64 * 1024}])
    largest = octets([{"repeat": "63", "times": MIB - 2 - 2 - 5}])
    return [
        query("no rows", [done(0)], result(pair, [], 0), parameters=[int64(9)]),
        query(
            "one row",
            [rows(many[:1]), done(1)],
            result(pair, many[:1], 1),
            parameters=[int64(0)],
        ),
        query(
            "131 rows in three chunks",
            [rows(many[:64]), rows(many[64:128]), rows(many[128:]), done(131)],
            result(pair, many, 131),
            parameters=[int64(-1)],
        ),
        query(
            "chunks of different sizes",
            [rows(many[:1]), rows(many[1:3]), rows(many[3:10]), done(10)],
            result(pair, many[:10], 10),
            parameters=[int64(-1)],
        ),
        query(
            "a chunk of almost 64 KiB",
            [rows([[full], [full]]), done(2)],
            result(["b"], [[full], [full]], 2),
            sql="SELECT b FROM t",
            columns=["b"],
        ),
        query(
            "a row above 64 KiB between small ones",
            [rows([[octets("01")]]), rows([[large]]), rows([[octets("02")]]), done(3)],
            result(["b"], [[octets("01")], [large], [octets("02")]], 3),
            sql="SELECT b FROM t",
            columns=["b"],
        ),
        query(
            "a row that fills the largest frame",
            [rows([[largest]]), done(1)],
            result(["b"], [[largest]], 1),
            sql="SELECT b FROM t",
            columns=["b"],
        ),
        query(
            "every type in a result",
            [rows([every]), done(1)],
            result(wide, [every], 1),
            sql="SELECT * FROM v",
            columns=wide,
        ),
        query(
            "every type as a parameter",
            [done(1)],
            result([], [], 1),
            sql="INSERT INTO v VALUES (" + ", ".join("?" * len(every)) + ")",
            parameters=every,
            columns=(),
        ),
        query(
            "names that repeat",
            [rows([[int64(1), int64(2)]]), done(1)],
            result(["id", "id"], [[int64(1), int64(2)]], 1),
            sql="SELECT a.id, b.id FROM a, b",
            columns=("id", "id"),
        ),
        query(
            "column map",
            [rows([[string("s"), int64(3)]]), done(1)],
            result(["ssn", "n"], [[string("s"), int64(3)]], 1),
            sql="SELECT u.ssn, o.n FROM users u JOIN o ON o.u = u.id",
            columns=("ssn", "n"),
            column_map=["users.ssn", None],
        ),
        query(
            "write without a result",
            [done(3)],
            result([], [], 3),
            sql="DELETE FROM t WHERE id > ?",
            parameters=[int64(1)],
            columns=(),
        ),
        query(
            "write with a result",
            [rows(many[:2]), done(2)],
            result(pair, many[:2], 2),
            sql="DELETE FROM t WHERE id < ? RETURNING id, name",
            parameters=[int64(2)],
        ),
    ]


def refusals():
    one = [[int64(1), null()]]
    made = [
        query(
            f"statement fails with {name}",
            [error(code, flags, "for operators", 1)],
            failure(code),
            parameters=[int64(1)],
        )
        for code, (name, flags) in enumerate(ERRORS, 1)
        if code not in (1, 2)
    ]
    steps = [*LOGIN, ("client", prepare("SELEC")), ("daemon", error(10, 0))]
    made.append(
        session(
            "statement cannot be prepared",
            steps,
            failure(10),
            {"sql": "SELEC", "column_map": [], "parameters": []},
        )
    )
    made.append(
        query(
            "error after some rows",
            [rows(one), error(8, 0, "", 1)],
            failure(8),
            parameters=[int64(1)],
        )
    )
    return made


def violations():
    one = [[int64(1), null()]]
    first, second = LOGIN[0], LOGIN[:3]
    made = [
        session(
            "HELLO too short", [first, ("daemon", frame(HELLO, bytes(3)))], PROTOCOL_ERROR
        ),
        session(
            "HELLO too long",
            [first, ("daemon", frame(HELLO, u(0x0100, 2) * 3))],
            PROTOCOL_ERROR,
        ),
        session("logged in without HELLO", [first, ("daemon", auth_ok())], PROTOCOL_ERROR),
        session(
            "AUTH_OK too short",
            [*second, ("daemon", frame(AUTH_OK, bytes(5)))],
            PROTOCOL_ERROR,
        ),
        session(
            "another version after the handshake",
            [*second, ("daemon", auth_ok(0x0200))],
            PROTOCOL_ERROR,
        ),
        session("rows instead of AUTH_OK", [*second, ("daemon", rows(one))], PROTOCOL_ERROR),
    ]
    request = {"sql": SELECT, "column_map": [], "parameters": [int64(1)]}
    good = prepared(1, 1, ("id", "name"))[6:]
    for name, payload in [
        ("PREPARED without column names", good[:8]),
        ("PREPARED cut off in a name", good[:-1]),
        ("PREPARED with data behind the names", good + b"\x00"),
        ("PREPARED of the old form", good[:6]),
        ("column name that is NULL", u(1, 4) + u(1, 2) + u(1, 2) + b"\x00"),
        ("column name that is not UTF-8", u(1, 4) + u(1, 2) + u(1, 2) + b"\x03\0\0\0\x01\xff"),
    ]:
        made.append(
            session(
                name,
                [*LOGIN, ("client", prepare(SELECT)), ("daemon", frame(PREPARED, payload))],
                PROTOCOL_ERROR,
                request,
            )
        )
    row = b"".join(map(encode, one[0]))
    for name, chunks in [
        ("row without its last value", [frame(ROWS, u(1, 2) + row[:-1])]),
        ("row with one value more", [frame(ROWS, u(1, 2) + row + b"\x00")]),
        ("fewer rows than announced", [frame(ROWS, u(2, 2) + row)]),
        ("chunk of no rows", [frame(ROWS, u(0, 2))]),
        ("chunk of 65 rows", [rows(one * 65)]),
        ("ROWS without a count", [frame(ROWS, b"\x00")]),
        ("malformed value in a row", [frame(ROWS, u(1, 2) + b"\x05\x02\x00")]),
        ("DONE too short", [rows(one), frame(DONE, bytes(7))]),
        ("DONE with another number of rows", [rows(one), done(2)]),
        ("PREPARED instead of a result", [prepared(1, 1, ("id", "name"))]),
        ("message that only clients send", [frame(CLOSE, u(1, 4))]),
        ("error with an unknown code", [error(13, 0)]),
        ("error with code 0", [error(0, 0)]),
        ("error with reserved flags", [error(10, 4)]),
        ("error with a wrong length", [frame(ERR, u(10, 2) + b"\0" + u(9, 2) + u(1, 4))]),
        (
            "error text that is not UTF-8",
            [frame(ERR, u(10, 2) + b"\0" + u(1, 2) + b"\xff" + u(1, 4))],
        ),
    ]:
        made.append(query(name, chunks, PROTOCOL_ERROR, parameters=[int64(1)]))
    made.append(
        query(
            "rows for a statement without a result",
            [rows(one), done(1)],
            PROTOCOL_ERROR,
            sql="DELETE FROM t",
            columns=(),
        )
    )
    return made


# ---- Files ----


def write(entries):
    """JSON with one entry per line, so that a change is easy to read."""
    text = json.dumps(entries, ensure_ascii=True, separators=(", ", ": "))
    if isinstance(entries, dict):
        parts = [
            f" {json.dumps(key)}: [\n"
            + ",\n".join("  " + json.dumps(entry, ensure_ascii=True) for entry in listed)
            + "\n ]"
            for key, listed in entries.items()
        ]
        text = "{\n" + ",\n".join(parts) + "\n}\n"
    assert json.loads(text) == json.loads(json.dumps(entries))
    return text


def main():
    values = {
        "valid": [
            {"name": name, **value, "encoded": encode(value).hex()} for name, value in VALUES
        ],
        "invalid": [{"name": name, "encoded": raw} for name, raw in INVALID_VALUES],
    }
    sessions = {
        "negotiation": negotiation(),
        "results": results(),
        "errors": refusals(),
        "violations": violations(),
    }
    for name, content in [
        ("values.json", values),
        ("frames.json", frames()),
        ("sessions.json", sessions),
    ]:
        path, text = HERE / name, write(content)
        if sys.argv[1:] == ["--check"]:
            if path.read_text(encoding="ascii") != text:
                raise SystemExit(f"{name} does not match this script")
        else:
            path.write_text(text, encoding="ascii", newline="\n")


if __name__ == "__main__":
    main()
