"""Transactions, prepared statements and cursors, seen from the daemon's side."""

import contextlib
import os
import socket
import threading
import traceback

import pytest

import plung
from fake_daemon import EXEC, TOKEN, Database, FakeDaemon, Peer, done, error, frame, text

INSERT = "INSERT INTO t VALUES (?)"
SELECT = "SELECT a FROM t"
DB_ERROR, NOT_SEARCHABLE, INTERNAL, CONSTRAINT, ROLLED_BACK = 6, 9, 10, 11, 12


@contextlib.contextmanager
def connected(database, **options):
    with FakeDaemon(database) as daemon:
        connection = plung.connect(port=daemon.port, token=TOKEN, timeout=20, **options)
        try:
            yield connection
        finally:
            connection.close()


def rows(*values):
    payload = len(values).to_bytes(2, "big") + b"".join(map(text, values))
    return [frame(7, payload), done(len(values))]


def reader(answers=None):
    return Database({SELECT: rows("x", "y", "z"), **(answers or {})}, {SELECT: ("a",)})


# ---- Transactions ----


def test_reading_begins_no_transaction():
    database = reader()
    with connected(database) as connection:
        connection.cursor().execute(SELECT)
        assert not connection.in_transaction
        connection.commit()
        connection.rollback()
    assert database.executed == [SELECT]


def test_the_first_write_begins_a_transaction():
    database = reader()
    with connected(database) as connection:
        cursor = connection.cursor()
        cursor.execute(SELECT)
        cursor.execute(INSERT, (1,))
        cursor.execute(INSERT, (2,))
        assert connection.in_transaction
        connection.commit()
        assert not connection.in_transaction
        cursor.execute(INSERT, (3,))
        connection.rollback()
    assert database.executed == [
        SELECT,
        "BEGIN",
        INSERT,
        INSERT,
        "COMMIT",
        "BEGIN",
        INSERT,
        "ROLLBACK",
    ]


def test_a_bad_value_begins_no_transaction():
    database = reader()
    with connected(database) as connection:
        cursor = connection.cursor()
        for bad in (2**64, object()):
            with pytest.raises(plung.DataError):
                cursor.execute(INSERT, (bad,))
        with pytest.raises(plung.DataError):
            cursor.executemany(INSERT, [(1,), (2,), (2**64,)])
        assert not connection.in_transaction
    assert database.executed == []


def test_autocommit():
    database = reader()
    with connected(database, autocommit=True) as connection:
        connection.cursor().execute(INSERT, (1,))
        connection.autocommit = False
        connection.cursor().execute(INSERT, (1,))
        with pytest.raises(plung.ProgrammingError):
            connection.autocommit = True
        connection.commit()
    assert database.executed == [INSERT, "BEGIN", INSERT, "COMMIT"]


def test_transaction_control_in_sql_is_noticed():
    database = reader()
    with connected(database) as connection:
        cursor = connection.cursor()
        cursor.execute("BEGIN IMMEDIATE")
        cursor.execute(INSERT, (1,))
        with pytest.raises(plung.ProgrammingError):
            connection.begin()
        cursor.execute("end")
        assert not connection.in_transaction
        cursor.execute("SAVEPOINT a")
        cursor.execute("ROLLBACK TO a")
        assert connection.in_transaction
        cursor.execute("ROLLBACK")
        assert not connection.in_transaction
    assert database.executed == [
        "BEGIN IMMEDIATE",
        INSERT,
        "COMMIT",
        "BEGIN",
        "SAVEPOINT a",
        "ROLLBACK TO a",
        "ROLLBACK",
    ]


def test_with_commits_or_rolls_back():
    database = reader()
    with connected(database) as connection:
        with connection:
            connection.cursor().execute(INSERT, (1,))
        with pytest.raises(KeyError), connection:
            connection.cursor().execute(INSERT, (1,))
            raise KeyError
        assert not connection.closed
    assert database.executed == ["BEGIN", INSERT, "COMMIT", "BEGIN", INSERT, "ROLLBACK"]


def test_a_refused_begin_begins_nothing():
    """Otherwise the next write would be stored at once, outside of a transaction."""
    database = reader({"BEGIN": iter([[error(DB_ERROR, 2)], [done()]])})
    with connected(database) as connection:
        cursor = connection.cursor()
        with pytest.raises(plung.OperationalError) as caught:
            cursor.execute(INSERT, (1,))
        assert caught.value.retryable and not connection.in_transaction
        cursor.execute(INSERT, (1,))
        connection.commit()
    assert database.executed == ["BEGIN", "BEGIN", INSERT, "COMMIT"]


@pytest.mark.parametrize(
    ("code", "flags", "kind"),
    [
        (CONSTRAINT, 0, plung.IntegrityError),
        (DB_ERROR, 2, plung.OperationalError),
        (ROLLED_BACK, 0, plung.TransactionLostError),
    ],
)
def test_a_refused_commit_is_rolled_back(code, flags, kind):
    database = reader(
        {"COMMIT": [error(code, flags)], "ROLLBACK": iter([[error(10)], [done()]])}
    )
    with connected(database) as connection:
        connection.cursor().execute(INSERT, (1,))
        with pytest.raises(kind) as caught:
            connection.commit()
        assert not caught.value.outcome_unknown
        assert not connection.in_transaction
        connection.commit()  # there is nothing left that it could report as stored
    assert database.executed == ["BEGIN", INSERT, "COMMIT", "ROLLBACK"]


def test_a_refused_commit_without_a_rollback_closes():
    """Otherwise the transaction would stay open, and the next one join it."""
    database = reader({"COMMIT": [error(11)], "ROLLBACK": [error(6, 2)]})
    with connected(database) as connection:
        connection.cursor().execute(INSERT, (1,))
        with pytest.raises(plung.IntegrityError):
            connection.commit()
        assert connection.closed
        assert not connection.in_transaction
    assert database.executed == ["BEGIN", INSERT, "COMMIT", "ROLLBACK"]


def test_a_transaction_that_the_daemon_ended():
    lost = [error(ROLLED_BACK)]
    database = reader({INSERT: iter([[done(1)], lost, [done(1)]]), SELECT: lost})
    with connected(database) as connection:
        cursor = connection.cursor()
        cursor.execute(INSERT, (1,))
        for _ in range(2):
            with pytest.raises(plung.TransactionLostError):
                cursor.execute(SELECT)
        with pytest.raises(plung.TransactionLostError):
            cursor.execute(INSERT, (2,))
        assert connection.in_transaction  # nothing begins behind the application's back
        connection.rollback()
        cursor.execute(INSERT, (3,))
        connection.commit()
    assert database.executed == [
        "BEGIN",
        INSERT,
        SELECT,
        SELECT,
        INSERT,
        "ROLLBACK",
        "BEGIN",
        INSERT,
        "COMMIT",
    ]


def test_a_failed_rollback_closes_the_connection():
    database = reader({"ROLLBACK": [error(DB_ERROR, 2)]})
    with connected(database) as connection:
        connection.cursor().execute(INSERT, (1,))
        with pytest.raises(plung.OperationalError) as caught:
            connection.rollback()
        assert connection.closed and caught.value.connection_closed


# ---- Lost connections ----


def hang_up(peer):
    peer.socket.shutdown(socket.SHUT_RDWR)


@pytest.mark.parametrize("end", [hang_up, Peer.reset], ids=["closed", "reset"])
def test_connection_lost_during_commit(end):
    with connected(reader({"COMMIT": end})) as connection:
        connection.cursor().execute(INSERT, (1,))
        with pytest.raises(plung.OutcomeUnknownError, match="may or may not") as caught:
            connection.commit()
        assert caught.value.outcome_unknown and connection.closed
        with pytest.raises(plung.InterfaceError):
            connection.commit()


@pytest.mark.parametrize("end", [hang_up, Peer.reset], ids=["closed", "reset"])
def test_connection_lost_during_an_autocommitted_write(end):
    with connected(reader({INSERT: end}), autocommit=True) as connection:
        with pytest.raises(plung.OutcomeUnknownError):
            connection.cursor().execute(INSERT, (1,))
        assert connection.closed


@pytest.mark.parametrize("sql", [INSERT, SELECT])
def test_connection_lost_during_something_that_stores_nothing(sql):
    with connected(reader({sql: hang_up})) as connection:
        with pytest.raises(plung.OperationalError) as caught:
            connection.cursor().execute(sql, (1,) * sql.count("?"))
        assert not caught.value.outcome_unknown and caught.value.connection_closed


def test_connection_lost_before_commit_is_certain():
    """The daemon rolls back when a connection ends, and COMMIT was never sent."""

    def play(peer):
        peer.login()
        for _ in range(2):
            peer.prepare(parameters=0)
            peer.expect(EXEC)
            peer.send(done())
        gone.wait(30)

    gone = threading.Event()
    with FakeDaemon(play) as daemon:
        connection = plung.connect(port=daemon.port, token=TOKEN)
        connection.cursor().execute("BEGIN")
        connection.cursor().execute("DELETE FROM t")
        gone.set()
        connection._channel._socket.settimeout(30)
        assert connection._channel._socket.recv(1, socket.MSG_PEEK) == b""
        with pytest.raises(plung.OperationalError) as caught:
            connection.commit()
        assert not caught.value.outcome_unknown and connection.closed


def test_nothing_is_repeated():
    """Not even what the daemon calls retryable."""
    database = reader({INSERT: [error(DB_ERROR, 2)], SELECT: [error(DB_ERROR, 2)]})
    with connected(database, autocommit=True) as connection:
        for sql in (INSERT, SELECT):
            with pytest.raises(plung.OperationalError) as caught:
                connection.cursor().execute(sql, (1,) * sql.count("?"))
            assert caught.value.retryable and not connection.closed
    assert database.executed == [INSERT, SELECT]


def test_interrupted_while_waiting():
    """After Ctrl+C the answer may still come, so the connection must not be used."""

    class Interrupted:
        """The socket, with a user who presses Ctrl+C as soon as it waits."""

        def __init__(self, real):
            self.real = real

        def __getattr__(self, name):
            return getattr(self.real, name)

        def recv(self, *args):
            if self.real.gettimeout():
                raise KeyboardInterrupt
            return self.real.recv(*args)

    with connected(reader()) as connection:
        channel = connection._channel
        channel._socket = Interrupted(channel._socket)
        with pytest.raises(KeyboardInterrupt):
            connection.cursor().execute(SELECT)
        assert connection.closed


# ---- Prepared statements ----


def test_statements_are_prepared_once():
    database = reader()
    with connected(database, autocommit=True) as connection:
        for i in range(3):
            connection.cursor().execute(INSERT, (i,))
    assert database.log == [f"prepare {INSERT}", INSERT, INSERT, INSERT, "goodbye"]


def test_the_oldest_statement_is_closed_before_the_daemon_drops_one():
    database = Database()
    with connected(database) as connection:
        for i in range(300):
            connection.cursor().execute(f"SELECT {i}")
            connection.cursor().execute("SELECT 'often'")
    known = 0
    for entry in database.log:
        known += entry.startswith("prepare ") - entry.startswith("close ")
        assert known <= 129
    assert database.log.count("prepare SELECT 'often'") == 1
    assert "close SELECT 0" in database.log


def test_a_statement_that_ended_with_internal_is_prepared_again():
    """Its handle may be gone, or the schema changed. It is not repeated."""
    database = reader({INSERT: iter([[error(INTERNAL)], [done(1)]])})
    with connected(database, autocommit=True) as connection:
        with pytest.raises(plung.InternalError):
            connection.cursor().execute(INSERT, (1,))
        connection.cursor().execute(INSERT, (1,))
    assert database.log == [
        f"prepare {INSERT}",
        INSERT,
        f"prepare {INSERT}",
        f"close {INSERT}",
        INSERT,
        "goodbye",
    ] or database.log == [
        f"prepare {INSERT}",
        INSERT,
        f"close {INSERT}",
        f"prepare {INSERT}",
        INSERT,
        "goodbye",
    ]


def test_other_errors_keep_the_statement():
    database = reader({SELECT: iter([[error(NOT_SEARCHABLE)], rows("x")])})
    with connected(database) as connection:
        with pytest.raises(plung.ProgrammingError):
            connection.cursor().execute(SELECT)
        assert connection.cursor().execute(SELECT).fetchall() == [("x",)]
    assert database.log.count(f"prepare {SELECT}") == 1


def test_a_huge_statement_is_not_kept():
    sql = "SELECT '" + "x" * 20_000 + "'"
    database = Database()
    with connected(database) as connection:
        connection.cursor().execute(sql)
        connection.cursor().execute("SELECT 1")
    assert f"close {sql}" in database.log


# ---- Use by several threads and processes ----


def test_two_threads_cannot_mix_their_answers():
    def wait(peer):
        waiting.set()
        assert release.wait(30)
        peer.send(*rows("x"))
        peer.rest()

    waiting, release = threading.Event(), threading.Event()
    found = []
    with connected(reader({SELECT: wait})) as connection:
        thread = threading.Thread(
            target=lambda: found.extend(connection.cursor().execute(SELECT))
        )
        thread.start()
        assert waiting.wait(30)
        with pytest.raises(plung.ProgrammingError, match="two threads"):
            connection.commit()
        release.set()
        thread.join(30)
    assert found == [("x",)]


@pytest.mark.skipif(not hasattr(os, "fork"), reason="there is no fork here")
@pytest.mark.filterwarnings("ignore:.*fork:DeprecationWarning")
def test_a_forked_child_cannot_use_or_end_the_connection():
    database = reader()
    with connected(database) as connection:
        child = os.fork()
        if child == 0:
            code = 1
            try:
                connection.cursor()
            except plung.ProgrammingError:
                connection.close()
                code = 0
            os._exit(code)
        assert os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]) == 0
        assert len(connection.cursor().execute(SELECT).fetchall()) == 3
    assert database.log[-1] == "goodbye"


# ---- Cursors ----


def test_fetching():
    with connected(reader()) as connection:
        cursor = connection.cursor()
        assert cursor.description is None and cursor.rowcount == -1
        with pytest.raises(plung.ProgrammingError):
            cursor.fetchone()
        assert cursor.execute(SELECT) is cursor
        assert cursor.description == [("a", str, None, None, None, None, None)]
        assert cursor.rowcount == 3 and cursor.lastrowid is None
        assert cursor.fetchone() == ("x",)
        assert cursor.fetchmany() == [("y",)]
        assert cursor.fetchmany(5) == [("z",)]
        assert (cursor.fetchone(), cursor.fetchmany(2), cursor.fetchall()) == (None, [], [])
        assert list(cursor.execute(SELECT)) == [("x",), ("y",), ("z",)]
        with pytest.raises(plung.ProgrammingError):
            cursor.execute(SELECT).fetchmany(-1)
        cursor.close()
        for use in (cursor.fetchall, lambda: cursor.execute(SELECT)):
            with pytest.raises(plung.InterfaceError):
                use()


def test_a_write_has_no_result():
    with connected(reader()) as connection:
        cursor = connection.cursor().execute(INSERT, (1,))
        assert cursor.description is None and cursor.rowcount == 1
        with pytest.raises(plung.ProgrammingError):
            cursor.fetchall()


def test_executemany():
    database = reader()
    with connected(database) as connection:
        cursor = connection.cursor()
        cursor.executemany(INSERT, ((i,) for i in range(5)))
        assert cursor.rowcount == 5
        cursor.executemany(INSERT, [])
        assert cursor.rowcount == 0
        with pytest.raises(plung.ProgrammingError):
            cursor.executemany(SELECT, [()])
    assert database.executed == ["BEGIN", *[INSERT] * 5]


def test_named_parameters():
    database = Database()
    with connected(database) as connection:
        cursor = connection.cursor()
        cursor.execute("SELECT :b, ':x', :a, :b", {"a": 1, "b": 2, "unused": 3})
        with pytest.raises(plung.ProgrammingError, match="no value"):
            cursor.execute("SELECT :b", {"a": 1})
    assert database.executed == ["SELECT ?, ':x', ?, ?"]


@pytest.mark.parametrize(
    ("sql", "parameters"),
    [
        (INSERT, ()),
        (INSERT, (1, 2)),
        (INSERT, "x"),
        (INSERT, b"x"),
        (INSERT, 5),
        (INSERT, None),
        (b"SELECT 1", ()),
        (None, ()),
    ],
)
def test_wrong_use(sql, parameters):
    with connected(Database()) as connection, pytest.raises(plung.ProgrammingError):
        connection.cursor().execute(sql, parameters)


@pytest.mark.parametrize("colmap", ["t.a", ["a"], ["T.a"], ["main.t.a"], [5], [b"t.a"]])
def test_wrong_column_maps(colmap):
    with connected(Database()) as connection, pytest.raises(plung.ProgrammingError):
        connection.cursor().execute(SELECT, (), colmap=colmap)


@pytest.mark.parametrize(
    "options",
    [
        {"host": "localhost"},
        {"host": "0.0.0.0"},  # noqa: S104
        {"host": "192.0.2.1"},
        {"host": "::"},
        {"host": "127.0.0.2"},
        {"port": 0},
        {"port": 65536},
        {"port": "7000"},
        {"port": True},
        {"token": None},
        {"token": b"short"},
        {"token": "x" * 32},
        {"token_file": "x"},
        {"timeout": 0},
        {"timeout": float("nan")},
        {"connect_timeout": -1},
    ],
)
def test_wrong_ways_to_connect(options):
    with pytest.raises(plung.InterfaceError):
        plung.connect(**{"port": 7000, "token": TOKEN, **options})


def test_closing_twice_and_using_a_closed_connection():
    with connected(reader()) as connection:
        cursor = connection.cursor()
        connection.close()
        connection.close()
        for use in (
            connection.cursor,
            connection.commit,
            connection.rollback,
            connection.begin,
            lambda: cursor.execute(SELECT),
        ):
            with pytest.raises(plung.InterfaceError) as caught:
                use()
            assert caught.value.connection_closed


# ---- Secrets ----

SECRET = "s3cr3t-4711"


def everything(error):
    """All that a log could show of an exception, with everything it is chained to."""
    seen = []
    while error:
        seen += [
            str(error),
            repr(error),
            repr(error.args),
            repr(getattr(error, "__notes__", "")),
        ]
        error = error.__cause__ or error.__context__
    return " ".join(seen)


@pytest.mark.parametrize(
    "answer",
    [
        *([error(code, 0, "detail")] for code in range(1, 13)),
        [error(99)],
        [b"\xff" * 20],
        hang_up,
        [frame(7, b"\x00\x01" + text(SECRET) + b"\x77"), done(1)],
        [frame(7, b"\x00\x01\x03\x00\x00\x00\x0d\xff" + SECRET.encode() + b"\xff"), done(1)],
    ],
    ids=str,
)
@pytest.mark.parametrize(
    "sql", ["SELECT a, '{}' FROM t WHERE a = ?", "INSERT INTO t VALUES ('{}', ?)"]
)
def test_no_exception_has_values_statements_or_the_token(sql, answer, caplog):
    caplog.set_level(0)
    sql = sql.format(SECRET)
    database = Database({sql: answer}, {sql: ("a",) if sql[0] == "S" else ()})
    with connected(database, autocommit=True) as connection:
        cursor = connection.cursor()
        with pytest.raises(plung.Error) as caught:
            cursor.execute(sql, (SECRET,))
        shown = everything(caught.value) + repr(connection) + repr(cursor) + caplog.text
        shown += "".join(traceback.format_exception(caught.value))
    for hidden in (SECRET, repr(TOKEN), TOKEN.hex(), "INSERT INTO", "detail"):
        assert hidden not in shown.replace(
            "INSERT INTO t VALUES ('{}', ?)", ""
        )  # the source line of this test


@pytest.mark.parametrize(
    "sql", [f"SELECT '{SECRET}", f"SELECT '{SECRET}\ud800'", f"SELECT :a '{SECRET}' @x"]
)
def test_statements_that_are_refused_are_not_shown(sql):
    with connected(Database()) as connection:
        with pytest.raises(plung.ProgrammingError) as caught:
            connection.cursor().execute(sql, {"a": 1} if ":a" in sql else ())
        assert SECRET not in everything(caught.value)


def test_a_refused_token_is_not_shown():
    with pytest.raises(plung.InterfaceError) as caught:
        plung.connect(port=1, token=SECRET.encode())
    assert SECRET not in everything(caught.value)
