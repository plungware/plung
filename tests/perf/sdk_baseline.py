"""Measures the Python SDK with a real daemon.

    PLUNG_DAEMON_BIN=... PLUNG_POLICY_BIN=... python tests/perf/sdk_baseline.py [ROWS]

Use a release build with OpenSSL. README.md explains the numbers.
"""

import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).parents[2]
sys.path[:0] = [str(ROOT / "sdk/python/src"), str(ROOT / "tests/python")]

import plung
from plung_daemon import Daemon, Setup


def measure(name, count, work):
    began = time.perf_counter()
    work()
    seconds = time.perf_counter() - began
    print(f"| {name} | {count / seconds:,.0f} |", flush=True)


def connect(port, token):
    connection = plung.connect(port=port, token=token)
    connection.close()


def run(connection, rows):
    cursor = connection.cursor()
    insert = "INSERT INTO people(ssn, note) VALUES (?, ?)"
    people = [(f"ssn-{i}", f"a note about number {i}") for i in range(rows)]

    def one_by_one(count):
        for i in range(count):
            cursor.execute(insert, (f"more-{i}", "a note"))
            connection.commit()

    def search():
        for ssn, note in people:
            assert cursor.execute(
                "SELECT note FROM people WHERE ssn = ?", (ssn,)
            ).fetchone() == (note,)

    def read_all():
        cursor.execute("SELECT ssn, note FROM people")
        assert len(cursor.fetchall()) == rows

    def write_all():
        cursor.executemany(insert, people)
        connection.commit()

    measure("executemany, two encrypted values, one transaction", rows, write_all)
    measure("read all rows, two decrypted values", rows, read_all)
    measure("search for one value, one row", rows, search)
    measure(
        "execute and commit, two encrypted values", rows // 10, lambda: one_by_one(rows // 10)
    )


def main(rows):
    with tempfile.TemporaryDirectory() as directory:
        setup = Setup(Path(directory))
        assert setup.init().returncode == 0
        setup.sql(
            "CREATE TABLE people(id INTEGER PRIMARY KEY, ssn, note)",
            "CREATE INDEX people_ssn ON people(ssn)",
        )
        setup.protect("people.ssn", "deterministic")
        setup.protect("people.note", "random")
        print("| | per second |\n| --- | ---: |")
        with Daemon(setup) as daemon:
            connection = plung.connect(port=daemon.port, token=setup.token)
            run(connection, rows)
            connection.close()
            logins = rows // 20
            measure(
                "connect and log in",
                logins,
                lambda: [connect(daemon.port, setup.token) for _ in range(logins)],
            )


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 20000)
