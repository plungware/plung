"""The steps of the setup in compose.yaml that plung cannot do: make the two
secrets, and the table of the example."""

import base64
import os
import secrets
import sqlite3
import sys

USER = 65532  # of the image of plung


def make_secrets() -> None:
    for path in ("/run/plung/master-key/master_key", "/run/plung/token/token"):
        try:
            file = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            print(f"{path} exists and is kept")
            continue
        os.write(file, base64.b64encode(secrets.token_bytes(32)))
        os.fchown(file, USER, USER)
        os.close(file)
        print(f"{path} is new")


def make_table() -> None:
    connection = sqlite3.connect("/var/lib/plung/plung.db")
    connection.execute(
        "CREATE TABLE people(id INTEGER PRIMARY KEY, email TEXT, ssn TEXT, city TEXT)"
    )
    connection.close()


if __name__ == "__main__":
    {"secrets": make_secrets, "table": make_table}[sys.argv[1]]()
