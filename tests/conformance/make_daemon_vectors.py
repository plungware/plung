"""Write the vectors for a running daemon, daemon.json.

    python tests/conformance/make_daemon_vectors.py [--check]

Each case is a list of statements that an SDK executes against a real daemon,
whose database known_database.py has filled, and what has to come back and to be
stored. Everything follows from docs/v1/wire-spec.md and docs/v1/security.md;
nothing in the file is output of plung. README.md describes the format. With
--check nothing is written and a difference to the committed file is an error.
"""

import json
import sys
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE))

import known_database
from make_vectors import (
    MIB,
    VALUES,
    decimal,
    encode,
    failure,
    int64,
    moment,
    null,
    octets,
    rows,
    string,
)
from make_vectors import done as done_frame
from make_vectors import execute as exec_frame

CHUNK_ROWS, CHUNK_BYTES = 64, 64 * 1024
NUMBERS = "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?) "


def repeated(byte, times):
    return octets([{"repeat": byte, "times": times}] if times else "")


# ---- Statements and their outcome ----


def chunks(given):
    """Rows per ROWS frame (section 6): as many as fit into 64 rows and 64 KiB, and
    a larger row alone."""
    sizes, waiting = [], []
    for row in given:
        if waiting and (
            len(waiting) == CHUNK_ROWS or len(rows([*waiting, row])) > CHUNK_BYTES
        ):
            sizes.append(len(waiting))
            waiting = []
        waiting.append(row)
    return [*sizes, len(waiting)] if waiting else sizes


def returns(sql, columns, given, parameters=(), column_map=()):
    return {
        "sql": sql,
        "column_map": list(column_map),
        "parameters": list(parameters),
        "outcome": {
            "kind": "result",
            "columns": list(columns),
            "rows": given,
            "row_count": str(len(given)),
            "chunks": chunks(given),
        },
    }


def changes(sql, parameters=(), count=1):
    """A statement without a result."""
    step = returns(sql, [], [], parameters)
    step["outcome"]["row_count"] = str(count)
    return step


def fails(code, sql, parameters=(), column_map=()):
    return {
        "sql": sql,
        "column_map": list(column_map),
        "parameters": list(parameters),
        "outcome": failure(code),
    }


def case(name, steps, stored=()):
    return {
        "name": name,
        "steps": steps,
        "stored": [{"sql": sql, "rows": given} for sql, given in stored],
    }


def blob(column, value):
    """What is stored for a value in a deterministic column."""
    if value["type"] == "null":
        return null()
    return octets(known_database.deterministic(column, encode(value)).hex())


# ---- Cases ----


def chunking():
    made = []
    for count in (1, 63, 64, 65, 127, 128, 129):
        given = [[int64(i)] for i in range(1, count + 1)]
        made.append(
            case(
                f"{count} rows",
                [returns(NUMBERS + "SELECT i FROM n", ["i"], given, [int64(count)])],
            )
        )
    made.append(case("no rows", [returns("SELECT id FROM v WHERE id < 0", ["id"], [])]))
    # Header 6, number of rows 2, tag and length 5 for each row.
    half = (CHUNK_BYTES - 8) // 2 - 5
    for name, sizes in [
        ("two rows of exactly 64 KiB", [half, half]),
        ("two rows one byte above 64 KiB", [half, half + 1]),
        ("one row of exactly 64 KiB", [CHUNK_BYTES - 13, 1]),
        ("one row one byte above 64 KiB", [1, CHUNK_BYTES - 12, 1]),
    ]:
        sql = " UNION ALL ".join(["SELECT zeroblob(?) AS b"] * len(sizes))
        given = [[repeated("00", size)] for size in sizes]
        made.append(case(name, [returns(sql, ["b"], given, map(int64, sizes))]))
    # The last one fills an EXEC frame: statement, id, NULL, tag and length.
    sizes = [40_000, 20_000, 70_000, 10, 30_000, 30_000, 30_000, MIB - 2 - 4 - 9 - 1 - 5]
    values = [repeated(f"{number:02x}", size) for number, size in enumerate(sizes, 1)]
    write = "INSERT INTO v(id, r, c) VALUES (?, ?, ?)"
    steps = [
        changes(
            write,
            [
                int64(1000 + number),
                value if number % 2 else null(),
                null() if number % 2 else value,
            ],
        )
        for number, value in enumerate(values)
    ]
    given = [
        [int64(1000 + number), value] if number % 2 else [int64(1000 + number), null()]
        for number, value in enumerate(values)
    ]
    sql = "SELECT id, {} FROM v WHERE id BETWEEN 1000 AND 1099 ORDER BY id"
    steps.append(returns(sql.format("r"), ["id", "r"], given))
    given = [
        [int64(1000 + number), null()] if number % 2 else [int64(1000 + number), value]
        for number, value in enumerate(values)
    ]
    steps.append(returns(sql.format("c"), ["id", "c"], given))
    made.append(case("large values of protected columns", steps))
    return made


def frame_limit():
    """The largest EXEC: 1 MiB without its length field."""
    sql = "INSERT INTO v(id, r) VALUES (1100, ?)"
    value = repeated("5a", MIB - 2 - 4 - 5)
    assert len(exec_frame(1, [value])) == MIB + 4
    row = repeated("00", MIB - 2 - 2 - 5)
    assert len(rows([[row]])) == MIB + 4
    size = [int64(MIB - 2 - 2 - 5)]
    above = [int64(MIB - 2 - 2 - 5 + 1)]
    return [
        case(
            "request of exactly 1 MiB",
            [
                changes(sql, [value]),
                returns("SELECT r FROM v WHERE id = 1100", ["r"], [[value]]),
            ],
        ),
        case(
            "row of exactly 1 MiB",
            [returns("SELECT zeroblob(?) AS b", ["b"], [[row]], size)],
        ),
        case(
            "row one byte above 1 MiB",
            [
                fails(10, "SELECT zeroblob(?) AS b", above),
                returns("SELECT 1 AS a", ["a"], [[int64(1)]]),
            ],
        ),
    ]


def types():
    """Every value of values.json that every language has, in each kind of protected
    column, and its ciphertext in the deterministic one."""
    made = []
    usable = [(name, value) for name, value in VALUES if value.get("text", "") is not None]
    for number, (name, value) in enumerate(usable, 2000):
        key = [int64(number)]
        steps = [
            changes(
                "INSERT INTO v(id, d, d2, r, c) VALUES (?, ?, ?, ?, ?)", [*key, *[value] * 4]
            ),
            returns(
                "SELECT d, d2, r, c FROM v WHERE id = ?",
                ["d", "d2", "r", "c"],
                [[value] * 4],
                key,
            ),
        ]
        if value["type"] != "null":
            # No other value of these has the same bytes.
            steps.append(
                returns(
                    "SELECT id FROM v WHERE d = ? AND id >= 2000 AND id < 2100",
                    ["id"],
                    [key],
                    [value],
                )
            )
        stored = (
            f"SELECT d, d2 FROM v WHERE id = {number}",
            [[blob("v.d", value), blob("v.d2", value)]],
        )
        made.append(case(f"value {name}", steps, [stored]))
    return made


def deterministic_mode():
    """The four properties of release gate 3."""
    ada, bob = string("ada@example.org"), string("bob@example.org")
    insert = "INSERT INTO v(id, d) VALUES (?, ?)"
    first = blob("v.d", ada)
    assert first != blob("v.d", bob)
    search = "SELECT id FROM v WHERE d = ? AND id BETWEEN 3000 AND 3099 ORDER BY id"
    return [
        case(
            "equal values give equal ciphertexts",
            [
                changes(insert, [int64(3000), ada]),
                changes(insert, [int64(3001), ada]),
                returns(search, ["id"], [[int64(3000)], [int64(3001)]], [ada]),
            ],
            [("SELECT d FROM v WHERE id IN (3000, 3001)", [[first], [first]])],
        ),
        case(
            "different values give different ciphertexts",
            [
                changes(insert, [int64(3010), ada]),
                changes(insert, [int64(3011), bob]),
                returns(search, ["id"], [[int64(3011)]], [bob]),
            ],
            [
                (
                    "SELECT d FROM v WHERE id IN (3010, 3011) ORDER BY id",
                    [[first], [blob("v.d", bob)]],
                ),
                (
                    "SELECT count(DISTINCT d) FROM v WHERE id IN (3010, 3011)",
                    [[int64(2)]],
                ),
            ],
        ),
        case(
            "the column is part of the ciphertext",
            [
                changes(insert, [int64(3100), ada]),
                changes("INSERT INTO w(id, d) VALUES (3100, ?)", [ada]),
            ],
            [
                ("SELECT d FROM v WHERE id = 3100", [[first]]),
                ("SELECT d FROM w WHERE id = 3100", [[blob("w.d", ada)]]),
            ],
        ),
        case(
            "NULL is not encrypted",
            [
                changes(insert, [int64(3200), null()]),
                changes("INSERT INTO v(id) VALUES (3201)"),
                returns(
                    "SELECT d, r FROM v WHERE id IN (3200, 3201)",
                    ["d", "r"],
                    [[null(), null()]] * 2,
                ),
                returns(
                    "SELECT id FROM v WHERE d IS NULL AND id IN (3200, 3201) ORDER BY id",
                    ["id"],
                    [[int64(3200)], [int64(3201)]],
                ),
            ],
            [("SELECT d FROM v WHERE id IN (3200, 3201)", [[null()], [null()]])],
        ),
        case(
            "a unique column refuses the same value",
            [
                changes("INSERT INTO w(id, d) VALUES (3300, ?)", [bob]),
                fails(11, "INSERT INTO w(id, d) VALUES (3301, ?)", [bob]),
            ],
            [("SELECT count(*) FROM w WHERE id IN (3300, 3301)", [[int64(1)]])],
        ),
    ]


def random_mode():
    value = string("the same text")
    return [
        case(
            "equal values in randomly encrypted columns",
            [
                changes(
                    "INSERT INTO v(id, r, c) VALUES (?, ?, ?)", [int64(number), value, value]
                )
                for number in (4000, 4001)
            ],
            [
                (
                    "SELECT count(DISTINCT r), count(DISTINCT c), min(length(r)), "
                    "max(length(c)) FROM v WHERE id IN (4000, 4001)",
                    [[int64(2), int64(2), *[int64(26 + 5 + 13 + 16)] * 2]],
                ),
                (
                    "SELECT substr(r, 1, 14), substr(c, 1, 14) FROM v WHERE id = 4000",
                    [
                        [
                            octets("504c4e4701" + "0000000000000001" + "01"),
                            octets("504c4e4701" + "0000000000000002" + "02"),
                        ]
                    ],
                ),
            ],
        ),
    ]


def conversions():
    """Money and time as an application uses them, without a detour through float."""
    price, cheap = decimal(1999, 2), decimal(10, 2)
    at = moment("2026-03-29T01:30:00.000001Z")
    return [
        case(
            "decimals with the same value and another scale are different",
            [
                changes("INSERT INTO v(id, d) VALUES (5000, ?)", [decimal(10, 1)]),
                changes("INSERT INTO v(id, d) VALUES (5001, ?)", [decimal(100, 2)]),
                returns(
                    "SELECT id FROM v WHERE d = ? AND id BETWEEN 5000 AND 5009",
                    ["id"],
                    [[int64(5001)]],
                    [decimal(100, 2)],
                ),
                returns(
                    "SELECT d FROM v WHERE id BETWEEN 5000 AND 5009 ORDER BY id",
                    ["d"],
                    [[decimal(10, 1)], [decimal(100, 2)]],
                ),
            ],
        ),
        case(
            "money and time together",
            [
                changes(
                    "INSERT INTO v(id, d, r, c) VALUES (5100, ?, ?, ?)", [at, price, cheap]
                ),
                returns(
                    "SELECT d, r, c FROM v WHERE id = 5100",
                    ["d", "r", "c"],
                    [[at, price, cheap]],
                ),
            ],
            [("SELECT d FROM v WHERE id = 5100", [[blob("v.d", at)]])],
        ),
    ]


def errors():
    """Each error that one statement can cause. The connection stays usable."""
    one = returns("SELECT 1 AS a", ["a"], [[int64(1)]])
    key = string("x")
    join = "SELECT v.r, w.r FROM v JOIN w ON v.id = w.id WHERE v.id = 6000"
    return [
        case(name, [*steps, one])
        for name, steps in [
            ("search in a random column", [fails(9, "SELECT id FROM v WHERE r = ?", [key])]),
            ("order of a protected column", [fails(9, "SELECT id FROM v WHERE d > ?", [key])]),
            ("literal for a protected column", [fails(7, "INSERT INTO v(d) VALUES ('x')")]),
            (
                "join without and with a map",
                [
                    changes("INSERT INTO v(id, r) VALUES (6000, ?)", [string("left")]),
                    changes("INSERT INTO w(id, r) VALUES (6000, ?)", [string("right")]),
                    fails(7, join),
                    fails(7, join, column_map=["w.r", "v.r"]),
                    returns(
                        join,
                        ["r", "r"],
                        [[string("left"), string("right")]],
                        column_map=["v.r", "w.r"],
                    ),
                ],
            ),
            ("incomplete statement", [fails(10, "SELECT FROM")]),
            ("two statements", [fails(10, "SELECT 1; SELECT 2")]),
            ("plung's own tables", [fails(10, "SELECT * FROM plunged_policy")]),
            (
                "duplicate key",
                [
                    changes("INSERT INTO v(id) VALUES (6100)"),
                    fails(11, "INSERT INTO v(id) VALUES (6100)"),
                ],
            ),
        ]
    ]


def document():
    groups = {
        "chunking": chunking(),
        "frame_limit": frame_limit(),
        "types": types(),
        "deterministic": deterministic_mode(),
        "random": random_mode(),
        "conversions": conversions(),
        "errors": errors(),
    }
    names = [entry["name"] for group in groups.values() for entry in group]
    assert len(set(names)) == len(names)
    return groups


def frames_of(step):
    """The frames with which the daemon answers EXEC."""
    outcome, given, sent = step["outcome"], step["outcome"]["rows"], []
    at = 0
    for count in outcome["chunks"]:
        sent.append(rows(given[at : at + count]))
        at += count
    return [*sent, done_frame(int(outcome["row_count"]))]


def write(groups):
    """JSON with one case per line, so that a change is easy to read."""
    parts = [
        f" {json.dumps(key)}: [\n"
        + ",\n".join("  " + json.dumps(entry, ensure_ascii=True) for entry in listed)
        + "\n ]"
        for key, listed in groups.items()
    ]
    return "{\n" + ",\n".join(parts) + "\n}\n"


def main():
    path, text = HERE / "daemon.json", write(document())
    if sys.argv[1:] == ["--check"]:
        if path.read_text(encoding="ascii") != text:
            raise SystemExit(f"{path.name} does not match this script")
    else:
        path.write_text(text, encoding="ascii", newline="\n")


if __name__ == "__main__":
    main()
