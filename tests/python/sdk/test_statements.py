"""Statements on a real daemon: types, names, large rows, errors, transactions."""

import datetime as dt
import threading
from decimal import Decimal

import pytest

import plung
from vectors import VALUES, exact, to_python

LIMIT = 60

# Every value of the vectors that Python can hold.
ALL_VALUES = [
    (entry["name"], to_python(entry))
    for entry in VALUES["valid"]
    if entry["type"] == "null" or to_python(entry) is not None
]


@pytest.fixture
def typed(server):
    server.sql("CREATE TABLE v(id INTEGER PRIMARY KEY, r, d, p)")
    server.protect_all({"v.r": "random", "v.d": "deterministic"})
    return server.start()


def test_every_value_comes_back_exactly_from_protected_columns(typed):
    with typed.connect() as connection:
        cursor = connection.cursor()
        for number, (_, value) in enumerate(ALL_VALUES):
            cursor.execute("INSERT INTO v(id, r, d) VALUES (?, ?, ?)", (number, value, value))
        connection.commit()
        stored = cursor.execute("SELECT r, d FROM v ORDER BY id").fetchall()
        for (name, value), row in zip(ALL_VALUES, stored, strict=True):
            assert [exact(found) for found in row] == [exact(value)] * 2, name
        # The same value is found again in a deterministic column.
        for number, (name, value) in enumerate(ALL_VALUES):
            if value is not None:
                found = cursor.execute("SELECT id FROM v WHERE d = ?", (value,)).fetchall()
                assert found == [(number,)], name
    assert all(
        blob is None or isinstance(blob, bytes)
        for row in typed.sql("SELECT r, d FROM v")[0]
        for blob in row
    )


UTC = dt.UTC


@pytest.mark.parametrize(
    ("declared", "value", "stored"),
    [
        ("", 5, 5),
        ("", 2.5, 2.5),
        ("", "x", "x"),
        ("", b"x", b"x"),
        ("", None, None),
        ("", True, 1),
        ("", False, 0),
        ("", dt.datetime(2024, 2, 29, 12, 34, 56, 789012, UTC), "2024-02-29 12:34:56.789012"),
        ("", dt.date(2024, 2, 29), "2024-02-29"),
        ("", Decimal("10.50"), "10.50"),
        ("NUMERIC", Decimal("10.50"), 10.5),
        ("TEXT", 5, "5"),
    ],
)
def test_an_unprotected_column_returns_what_sqlite_has(server, declared, value, stored):
    """As docs/python.md says."""
    server.sql(f"CREATE TABLE u(a {declared})")
    server.start()
    with server.connect() as connection:
        cursor = connection.cursor()
        cursor.execute("INSERT INTO u VALUES (?)", (value,))
        found = cursor.execute("SELECT a FROM u").fetchone()[0]
        assert exact(found) == exact(stored)
        assert cursor.execute("SELECT count(*) FROM u WHERE a IS ?", (value,)).fetchone() == (
            1,
        )


@pytest.fixture
def users(server):
    server.sql(
        "CREATE TABLE users(id INTEGER PRIMARY KEY, email TEXT UNIQUE, ssn TEXT, "
        "name TEXT NOT NULL, age INTEGER CHECK (age >= 0))",
        "CREATE TABLE orders(id INTEGER PRIMARY KEY, item TEXT, user INTEGER NOT NULL "
        "REFERENCES users(id) DEFERRABLE INITIALLY DEFERRED)",
    )
    server.protect_all({"users.ssn": "deterministic", "orders.item": "random"})
    server.start()
    with server.connect() as connection:
        connection.cursor().executemany(
            "INSERT INTO users VALUES (?, ?, ?, ?, ?)",
            [(1, "a@x", "111", "Ada", 36), (2, "b@x", "222", "Bob", None)],
        )
        connection.cursor().execute("INSERT INTO orders VALUES (1, ?, 1)", ("tea",))
    return server


# ---- Columns ----


def names(cursor):
    return [column[0] for column in cursor.description]


def test_column_names(users):
    with users.connect() as connection:
        cursor = connection.cursor()
        cursor.execute("SELECT * FROM users WHERE id = -1")
        assert names(cursor) == ["id", "email", "ssn", "name", "age"] and not cursor.fetchall()
        cursor.execute('SELECT id, id, name AS "the name", ssn FROM users')
        assert names(cursor) == ["id", "id", "the name", "ssn"]
        assert [column[1] for column in cursor.description] == [int, int, str, str]
        cursor.execute("INSERT INTO users(name) VALUES ('C') RETURNING id AS new, ssn")
        assert names(cursor) == ["new", "ssn"] and cursor.fetchall() == [(3, None)]
        cursor.execute("DELETE FROM users WHERE id = 3")
        assert cursor.description is None and cursor.rowcount == 1


def test_joins_need_a_map(users):
    sql = (
        "SELECT u.ssn, o.item, u.name FROM users u JOIN orders o ON o.user = u.id "
        "WHERE u.id = :id"
    )
    with users.connect() as connection:
        cursor = connection.cursor()
        with pytest.raises(plung.ProgrammingError) as caught:
            cursor.execute(sql, {"id": 1})
        assert caught.value.code is plung.ErrorCode.POLICY_MAP_UNAVAILABLE
        for colmap in (
            ["users.ssn", "orders.item", None],
            ("users.ssn", "orders.item", "users.name"),
        ):
            assert cursor.execute(sql, {"id": 1}, colmap=colmap).fetchall() == [
                ("111", "tea", "Ada")
            ]
        for wrong in (["orders.item", "users.ssn", None], [None, None, None], ["users.ssn"]):
            with pytest.raises(plung.ProgrammingError):
                cursor.execute(sql, {"id": 1}, colmap=wrong)


def test_a_changed_schema_is_noticed_and_the_statement_prepared_again(users):
    sql = "SELECT * FROM orders"
    with users.connect() as reading, users.connect(autocommit=True) as changing:
        cursor = reading.cursor()
        assert cursor.execute(sql).fetchall() == [(1, "tea", 1)]
        changing.cursor().execute("ALTER TABLE orders ADD COLUMN note TEXT DEFAULT 'n'")
        with pytest.raises(plung.InternalError) as caught:
            cursor.execute(sql)
        assert caught.value.code is plung.ErrorCode.INTERNAL
        assert cursor.execute(sql).fetchall() == [(1, "tea", 1, "n")]
        assert names(cursor) == ["id", "item", "user", "note"]


def test_a_write_whose_columns_changed_is_not_executed(users):
    sql = "INSERT INTO orders(item, user) VALUES (?, 1) RETURNING *"
    with users.connect(autocommit=True) as first, users.connect(autocommit=True) as second:
        cursor = first.cursor()
        cursor.execute(sql, ("milk",))
        second.cursor().execute("ALTER TABLE orders ADD COLUMN note")
        with pytest.raises(plung.InternalError):
            cursor.execute(sql, ("sugar",))
        assert cursor.execute("SELECT count(*) FROM orders").fetchone() == (2,)
        assert cursor.execute(sql, ("sugar",)).fetchall() == [(3, "sugar", 1, None)]


# ---- Large results ----


def test_large_rows(typed):
    """A row above 64 KiB is allowed up to the size of a frame."""
    sizes = [10, 64 * 1024, 70_000, 20, 1_000_000, 30, 2**20 - 200]
    with typed.connect() as connection:
        cursor = connection.cursor()
        for number, size in enumerate(sizes):
            cursor.execute(
                "INSERT INTO v(id, r) VALUES (?, ?)", (number, bytes([size % 251]) * size)
            )
        cursor.execute("SELECT id, r FROM v ORDER BY id")
        assert cursor.fetchall() == [
            (number, bytes([size % 251]) * size) for number, size in enumerate(sizes)
        ]


def test_a_row_above_one_frame(typed):
    half = "h" * 600_000
    with typed.connect() as connection:
        cursor = connection.cursor()
        cursor.execute("INSERT INTO v(id, r) VALUES (1, ?)", (half,))
        cursor.execute("UPDATE v SET p = ? WHERE id = 1", (half,))
        with pytest.raises(plung.InternalError) as caught:
            cursor.execute("SELECT r, p FROM v")
        assert caught.value.code is plung.ErrorCode.INTERNAL and not connection.closed
        assert cursor.execute("SELECT r FROM v").fetchone() == (half,)
        assert cursor.execute("SELECT p FROM v").fetchone() == (half,)


def test_many_rows(typed):
    values = [(number, f"value {number}") for number in range(1000)]
    with typed.connect() as connection:
        cursor = connection.cursor()
        cursor.executemany("INSERT INTO v(id, d) VALUES (?, ?)", values)
        assert cursor.execute("SELECT id, d FROM v ORDER BY id").fetchall() == values


# ---- Errors ----


@pytest.mark.parametrize(
    "sql",
    [
        "INSERT INTO users(email, name) VALUES ('a@x', 'D')",
        "INSERT INTO users(id, name) VALUES (1, 'D')",
        "INSERT INTO users(email) VALUES ('d@x')",
        "UPDATE users SET age = -1",
    ],
)
def test_constraints(users, sql):
    with users.connect() as connection:
        cursor = connection.cursor()
        cursor.execute("INSERT INTO users(name) VALUES ('kept')")
        with pytest.raises(plung.IntegrityError) as caught:
            cursor.execute(sql)
        assert caught.value.code is plung.ErrorCode.CONSTRAINT_FAILED
        assert connection.in_transaction
        connection.commit()
        assert cursor.execute("SELECT count(*) FROM users").fetchone() == (3,)


def test_a_constraint_that_refuses_the_commit(users):
    with users.connect() as connection:
        cursor = connection.cursor()
        cursor.execute("INSERT INTO orders(user) VALUES (99)")
        with pytest.raises(plung.IntegrityError) as caught:
            connection.commit()
        assert not caught.value.outcome_unknown and not connection.in_transaction
        assert cursor.execute("SELECT count(*) FROM orders").fetchone() == (1,)
        cursor.execute("INSERT INTO orders(user) VALUES (2)")  # the connection is usable


@pytest.mark.parametrize(
    ("sql", "kind"),
    [
        ("SELECT nonsense FROM", plung.InternalError),
        ("SELECT * FROM missing", plung.InternalError),
        ("VACUUM", plung.InternalError),
        ("ATTACH 'x' AS y", plung.InternalError),
        ("SELECT 1; SELECT 2", plung.InternalError),
        ("SELECT name FROM users WHERE ssn > '1'", plung.ProgrammingError),
        ("SELECT name FROM users WHERE ssn LIKE ?", plung.ProgrammingError),
        ("SELECT id FROM orders WHERE item = ?", plung.ProgrammingError),
        ("INSERT INTO orders(item, user) VALUES ('literal', 1)", plung.ProgrammingError),
    ],
)
def test_refused_statements_leave_the_connection_usable(users, sql, kind):
    with users.connect() as connection:
        cursor = connection.cursor()
        with pytest.raises(plung.DatabaseError) as caught:
            cursor.execute(sql, ("1",) * sql.count("?"))
        assert type(caught.value) is kind and caught.value.diagnostic
        assert caught.value.diagnostic not in str(caught.value)
        assert cursor.execute("SELECT 1").fetchone() == (1,)


def test_a_wrong_token(users):
    with pytest.raises(plung.OperationalError) as caught:
        plung.connect(port=users.port, token=bytes(32))
    assert caught.value.code is plung.ErrorCode.AUTH_FAILED
    assert caught.value.connection_closed


def test_the_daemon_stops(users):
    connection = users.connect()
    connection.cursor().execute("INSERT INTO users(name) VALUES ('lost')")
    users.stop()
    with pytest.raises(plung.OperationalError) as caught:
        connection.commit()
    assert caught.value.connection_closed
    users.start()
    with users.connect() as again:
        assert again.cursor().execute("SELECT count(*) FROM users").fetchone() == (2,)


# ---- Transactions ----


def count(connection, table="users"):
    return connection.cursor().execute(f"SELECT count(*) FROM {table}").fetchone()[0]


def test_commit_and_rollback(users):
    with users.connect() as one, users.connect() as two:
        one.cursor().execute("INSERT INTO users(name) VALUES ('C')")
        assert (count(one), count(two)) == (3, 2)
        one.rollback()
        assert count(one) == 2
        one.cursor().execute("INSERT INTO users(name) VALUES ('C')")
        one.commit()
        assert count(two) == 3


def test_savepoints(users):
    with users.connect() as connection:
        cursor = connection.cursor()
        cursor.execute("SAVEPOINT a")
        cursor.execute("INSERT INTO users(name) VALUES ('C')")
        cursor.execute("ROLLBACK TO a")
        cursor.execute("INSERT INTO users(name) VALUES ('D')")
        cursor.execute("RELEASE a")
        connection.commit()
        assert cursor.execute("SELECT name FROM users WHERE id > 2").fetchall() == [("D",)]


def test_readers_do_not_wait_for_a_writer_and_writers_do(users):
    with users.connect() as writer, users.connect() as other:
        writer.begin()
        writer.cursor().execute("UPDATE users SET age = 1 WHERE id = 1")
        assert count(other) == 2
        finished = threading.Event()

        def write():
            other.cursor().execute("UPDATE users SET age = age + 1 WHERE id = 1")
            other.commit()
            finished.set()

        thread = threading.Thread(target=write)
        thread.start()
        assert not finished.is_set()
        writer.commit()
        thread.join(LIMIT)
        assert finished.is_set()
        assert writer.cursor().execute("SELECT age FROM users WHERE id = 1").fetchone() == (2,)


@pytest.mark.parametrize("how", ["rollback", "commit", "statement"])
def test_a_transaction_that_was_idle_for_too_long(users, how):
    with users.connect() as idle, users.connect() as other:
        idle.cursor().execute("INSERT INTO users(name) VALUES ('lost')")
        # This waits until the daemon has taken the writer away from the idle one.
        other.cursor().execute("INSERT INTO users(name) VALUES ('stored')")
        other.commit()
        for _ in range(2):
            with pytest.raises(plung.TransactionLostError) as caught:
                idle.cursor().execute("SELECT 1")
            assert caught.value.code is plung.ErrorCode.TXN_ROLLED_BACK
        if how == "commit":
            with pytest.raises(plung.TransactionLostError):
                idle.commit()
        elif how == "rollback":
            idle.rollback()
        else:
            idle.cursor().execute("ROLLBACK")
        assert not idle.in_transaction
        names = idle.cursor().execute("SELECT name FROM users WHERE id > 2").fetchall()
        assert names == [("stored",)]
        idle.cursor().execute("INSERT INTO users(name) VALUES ('again')")
        idle.commit()
        assert count(other) == 4


def test_more_statements_than_the_daemon_keeps(users):
    with users.connect() as connection:
        cursor = connection.cursor()
        for _ in range(2):
            for number in range(300):
                assert cursor.execute(f"SELECT {number}").fetchone() == (number,)
