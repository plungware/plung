"""Store, search and read protected values with the plain driver.

docs/python.md shows how to get a daemon with the table that this needs:

    CREATE TABLE people(id INTEGER PRIMARY KEY, email TEXT, ssn TEXT, city TEXT)

    PLUNG_PORT=7000 PLUNG_TOKEN_FILE=plung.token python quickstart.py

PLUNG_ADDRESS can name another address than a port, as for plung.connect().
"""

import os

import plung


def main() -> None:
    address = os.environ.get("PLUNG_ADDRESS") or "tcp://127.0.0.1:" + os.environ["PLUNG_PORT"]
    connection = plung.connect(address, token_file=os.environ["PLUNG_TOKEN_FILE"])
    cursor = connection.cursor()

    with connection:  # commits, or rolls back after an exception
        cursor.execute(
            "INSERT INTO people(email, ssn, city) VALUES (:email, :ssn, :city)",
            {"email": "ada@example.org", "ssn": "078-05-1120", "city": "Turin"},
        )

    cursor.execute("SELECT email, city FROM people WHERE ssn = ?", ("078-05-1120",))
    for email, city in cursor:
        print(email, city)

    try:
        cursor.execute("SELECT city FROM people WHERE email = ?", ("ada@example.org",))
    except plung.ProgrammingError as error:
        # If the policy encrypts email at random, nobody can search for it.
        print(error.code.name if error.code else error)

    connection.close()


if __name__ == "__main__":
    main()
