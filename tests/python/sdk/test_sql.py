"""The tokenizer: what it reads, what it refuses, and SQLite as the judge."""

import random
import sqlite3

import pytest

import plung
from plung._sql import Kind, classify, number_parameters, tokenize


def rewrite(sql):
    return number_parameters(sql, tokenize(sql))


@pytest.mark.parametrize(
    ("sql", "rewritten", "names"),
    [
        ("SELECT :a", "SELECT ?", ["a"]),
        ("SELECT :a, :b, :a", "SELECT ?, ?, ?", ["a", "b", "a"]),
        ("SELECT ':a', :b", "SELECT ':a', ?", ["b"]),
        ("SELECT 'it''s :a', :b", "SELECT 'it''s :a', ?", ["b"]),
        ("SELECT '', :b, ''':c'", "SELECT '', ?, ''':c'", ["b"]),
        ('SELECT ":a""", `:b```, [:c], :d', 'SELECT ":a""", `:b```, [:c], ?', ["d"]),
        ("SELECT -- :a\n :b", "SELECT -- :a\n ?", ["b"]),
        ("SELECT /* :a ' */ :b /**/", "SELECT /* :a ' */ ? /**/", ["b"]),
        ("SELECT /* -- */ :a -- */ :b", "SELECT /* -- */ ? -- */ :b", ["a"]),
        ("SELECT '/*', :a, '*/'", "SELECT '/*', ?, '*/'", ["a"]),
        ("SELECT '--', :a", "SELECT '--', ?", ["a"]),
        ("SELECT x'3a61', X'', :a", "SELECT x'3a61', X'', ?", ["a"]),
        ("SELECT [a''b], :a", "SELECT [a''b], ?", ["a"]),
        ("SELECT '?', \"?\", :a", "SELECT '?', \"?\", ?", ["a"]),
        ("SELECT :\u00e9t\u00e9, :_1$", "SELECT ?, ?", ["\u00e9t\u00e9", "_1$"]),
        ("SELECT 1-:a", "SELECT 1-?", ["a"]),
        ("SELECT '\\', :a", "SELECT '\\', ?", ["a"]),
        ("SELECT 1 ;", "SELECT 1 ;", []),
    ],
)
def test_named_parameters(sql, rewritten, names):
    assert rewrite(sql) == (rewritten, tuple(names))


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT 'open",
        'SELECT "open',
        "SELECT `open",
        "SELECT [open",
        "SELECT /* open",
        "SELECT 'a' ':b",
        "SELECT x'0",
        "SELECT x'0'",
        "SELECT x'zz'",
        "SELECT X'abc'",
        "SELECT \0 :a",
        "SELECT ':a\0'",
        "\ufeffSELECT :a",
        "SELECT #",
        "SELECT \\",
        "SELECT { :a }",
        "SELECT 1a",
        "SELECT 0x",
        "SELECT 1e",
        "SELECT !",
        "SELECT :",
        "SELECT : a",
        "SELECT ::",
        "SELECT a::text",
        "SELECT :a::text",
        "SELECT :a::b",
        "SELECT :a(1)",
        "SELECT 1_000",
        "SELECT $",
        "SELECT @",
    ],
)
def test_refused_text(sql):
    with pytest.raises(plung.ProgrammingError) as caught:
        tokens = tokenize(sql)
        # "::" is a token, so that it can be recognised, but no SQL.
        if any(token.text == "::" for token in tokens):
            raise plung.ProgrammingError
    assert "SELECT" not in str(caught.value)


@pytest.mark.parametrize(
    "sql",
    ["SELECT ?", "SELECT ?1", "SELECT :a, ?", "SELECT @a", "SELECT $a, :b", "SELECT '??', ??"],
)
def test_other_placeholders_are_refused_with_a_mapping(sql):
    with pytest.raises(plung.ProgrammingError):
        rewrite(sql)


@pytest.mark.parametrize(
    ("sql", "kind"),
    [
        ("SELECT 1", Kind.READ),
        (" /* x */ -- y\n select 1", Kind.READ),
        ("VALUES (1)", Kind.READ),
        ("PRAGMA table_info(t)", Kind.READ),
        ("EXPLAIN DELETE FROM t", Kind.READ),
        ("WITH a AS (SELECT 1) SELECT * FROM a", Kind.READ),
        ("WITH a AS (SELECT 'DELETE') SELECT \"INSERT\" FROM a", Kind.READ),
        ("WITH a AS (SELECT 1) DELETE FROM t", Kind.WRITE),
        ("WITH a AS (SELECT 1), b(x) AS (SELECT 2) INSERT INTO t SELECT * FROM a", Kind.WRITE),
        ("WITH a AS (SELECT 1) UPDATE t SET x = 1", Kind.WRITE),
        ("INSERT INTO t VALUES (1)", Kind.WRITE),
        ("REPLACE INTO t VALUES (1)", Kind.WRITE),
        ("CREATE TABLE t(a)", Kind.WRITE),
        ("something new", Kind.WRITE),
        ("BEGIN IMMEDIATE", Kind.BEGIN),
        ("COMMIT", Kind.COMMIT),
        ("end transaction", Kind.COMMIT),
        ("ROLLBACK", Kind.ROLLBACK),
        ("ROLLBACK TO a", Kind.SAVEPOINT),
        ("rollback transaction to savepoint a", Kind.SAVEPOINT),
        ("SAVEPOINT a", Kind.SAVEPOINT),
        ("RELEASE a", Kind.SAVEPOINT),
    ],
)
def test_kind_of_a_statement(sql, kind):
    assert classify(tokenize(sql)) is kind


@pytest.mark.parametrize("sql", ["", " \n", "-- only a comment", "/* */"])
def test_an_empty_statement_is_refused(sql):
    with pytest.raises(plung.ProgrammingError):
        classify(tokenize(sql))


PIECES = [
    ":a",
    ":b",
    ":c1",
    "'",
    "''",
    '"',
    '""',
    "`",
    "[",
    "]",
    "--",
    "\n",
    "/*",
    "*/",
    "/",
    "*",
    "x'",
    "X'",
    "00",
    "ab",
    "1",
    ".5",
    "1e3",
    " ",
    ",",
    "?",
    "::",
    ":",
    "-",
    "||",
    "->>",
    "(",
    ")",
    "$",
    "@",
    "\u00e9",
    "\\",
    "#",
    "a",
    "'x'",
    '"y"',
    "AS",
    ";",
]


def test_against_sqlite_with_random_statements():
    """Whatever SQLite accepts and the tokenizer does not refuse must find the same
    parameters and give the same result after the rewriting."""
    database = sqlite3.connect(":memory:")
    values = {"a": "\x01first", "b": "\x01second", "c1": "\x01third"}
    seeded = random.Random(5)  # noqa: S311
    compared = with_parameters = 0
    for _ in range(150_000):
        pieces = [seeded.choice(PIECES) for _ in range(seeded.randrange(1, 9))]
        sql = "SELECT " + seeded.choice(("", "1,", ":a,")) + "".join(pieces)
        try:
            row = database.execute(sql, values).fetchone()
        except (sqlite3.Error, sqlite3.Warning):
            continue
        try:
            text, names = rewrite(sql)
        except plung.ProgrammingError:
            continue
        compared += 1
        with_parameters += bool(names)
        assert database.execute(text, [values[name] for name in names]).fetchone() == row, sql
    database.close()
    assert compared > 2000 and with_parameters > 1000
