"""The demo of the roadmap: store, search and read a person whose email is encrypted
at random, whose ssn deterministically and whose city not at all, and then look into
the database file."""

import re

import pytest

import plung
from conftest import ROOT, run_example

PEOPLE = [
    (1, "ada@example.org", "078-05-1120", "Turin"),
    (2, "ada@example.org", "078-05-1120", "Turin"),
    (3, "bob@example.org", "219-09-9999", "Oslo"),
    (4, None, None, None),
]


@pytest.fixture
def demo(server):
    server.sql("CREATE TABLE people(id INTEGER PRIMARY KEY, email TEXT, ssn TEXT, city TEXT)")
    server.protect_all({"people.email": "random", "people.ssn": "deterministic"})
    server.start()
    with server.connect() as connection:
        connection.cursor().executemany("INSERT INTO people VALUES (?, ?, ?, ?)", PEOPLE)
    return server


def stored(server):
    """The rows as they are in the file."""
    return server.sql("SELECT email, ssn, city FROM people ORDER BY id")[0]


def test_what_was_stored_comes_back(demo):
    with demo.connect() as connection:
        rows = connection.cursor().execute("SELECT * FROM people ORDER BY id").fetchall()
    assert rows == PEOPLE


def test_what_is_in_the_file(demo):
    first, second, third, nothing = stored(demo)
    for row in (first, second, third):
        assert isinstance(row[0], bytes) and isinstance(row[1], bytes)
    assert first[0] != second[0]  # the same address, encrypted at random
    assert first[1] == second[1] != third[1]  # the same number, deterministic
    assert [row[2] for row in (first, second, third)] == ["Turin", "Turin", "Oslo"]
    assert nothing == (None, None, None)  # NULL is not encrypted
    demo.stop()
    files = [
        path
        for path in demo.database.parent.iterdir()
        if path.name.startswith(demo.database.name)
    ]
    content = b"".join(path.read_bytes() for path in files)
    assert b"Turin" in content and b"Oslo" in content
    for secret in (b"ada@example", b"bob@example", b"078-05", b"219-09"):
        assert secret not in content


def test_searching(demo):
    with demo.connect() as connection:
        cursor = connection.cursor()
        found = cursor.execute("SELECT id, email FROM people WHERE ssn = ?", ("078-05-1120",))
        assert found.fetchall() == [(1, "ada@example.org"), (2, "ada@example.org")]
        with pytest.raises(plung.ProgrammingError) as caught:
            cursor.execute("SELECT id FROM people WHERE email = ?", ("ada@example.org",))
        assert caught.value.code is plung.ErrorCode.NOT_SEARCHABLE
        # The connection is still usable, and NULL can be found in any mode.
        cursor.execute("SELECT id FROM people WHERE email IS NULL AND ssn IS NULL")
        assert cursor.fetchall() == [(4,)]


@pytest.mark.parametrize(
    "change",
    [
        "UPDATE people SET email = zeroblob(length(email)) WHERE id = 1",
        "UPDATE people SET email = substr(email, 1, length(email) - 1) WHERE id = 1",
        "UPDATE people SET email = 'ada@example.org' WHERE id = 1",
        "UPDATE people SET email = (SELECT ssn FROM people WHERE id = 1) WHERE id = 1",
    ],
)
def test_a_manipulated_value_is_an_error(demo, change):
    demo.stop()
    demo.sql(change)
    demo.start()
    with demo.connect() as connection:
        cursor = connection.cursor()
        with pytest.raises(plung.InternalError) as caught:
            cursor.execute("SELECT email FROM people WHERE id = 1")
        assert caught.value.code is plung.ErrorCode.DECRYPT_FAILED
        assert "ada@" not in str(caught.value)
        with pytest.raises(plung.InternalError):
            cursor.execute("SELECT id, email FROM people ORDER BY id DESC").fetchall()
        # Other values are not affected.
        assert (
            cursor.execute("SELECT email FROM people WHERE id = 3").fetchone()
            == PEOPLE[2][1:2]
        )


def test_every_flipped_bit_is_noticed(demo):
    demo.stop()
    blob = stored(demo)[0][0]
    changed = []
    for position in range(len(blob)):
        copy = bytearray(blob)
        copy[position] ^= 1 << (position % 8)
        changed.append(bytes(copy))
    demo.sql(
        *(
            f"INSERT INTO people(id, email) VALUES ({100 + number}, x'{value.hex()}')"
            for number, value in enumerate(changed)
        )
    )
    demo.start()
    with demo.connect() as connection:
        cursor = connection.cursor()
        for number in range(len(changed)):
            with pytest.raises(plung.InternalError) as caught:
                cursor.execute("SELECT email FROM people WHERE id = ?", (100 + number,))
            assert caught.value.code is plung.ErrorCode.DECRYPT_FAILED


def test_the_quickstart_program(demo):
    assert run_example(demo, "quickstart.py").splitlines() == [
        "ada@example.org Turin",
        "ada@example.org Turin",
        "ada@example.org Turin",
        "NOT_SEARCHABLE",
    ]


def test_the_guide(server, tmp_path):
    """The first example of docs/python.md, as it is there, before and after the
    columns are protected."""
    guide = (ROOT / "docs/python.md").read_text(encoding="utf-8")
    text = re.search(r"### 3\. .*?```python\n(.*?)```", guide, re.DOTALL)[1]
    program = tmp_path / "guide.py"

    def run(text):
        for shown, real in (
            ("7000", str(server.port)),
            ("plung.token", str(server.token_file)),
        ):
            assert text.count(shown) == 1
            text = text.replace(shown, real.replace("\\", "/"))
        program.write_text(text, encoding="utf-8")
        return run_example(server, program).splitlines()

    one = ("ada@example.org", "Turin")
    server.start()
    assert run(text) == [str([one])]
    server.stop()
    server.protect_all({"people.email": "random", "people.ssn": "deterministic"})
    server.start()
    without_table, count = re.subn(r"cursor\.execute\(\s*\"CREATE.*?\)\"\)", "", text)
    assert count == 1
    assert run(without_table) == [str([one, one])]
    assert all(isinstance(value, bytes) for row in stored(server) for value in row[:2])
