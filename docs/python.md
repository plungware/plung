# Python SDK

`plung` is a [PEP 249](https://peps.python.org/pep-0249/) driver for the plung
daemon, with a dialect for SQLAlchemy and a backend for Django. It replaces
`sqlite3`: the application sends the same statements, and the daemon encrypts
and decrypts the columns that its policy protects. The package contains no
cryptography for your data and never sees a key of it.

It runs on Linux and Windows with Python 3.11 or newer and needs nothing but
the standard library. The SDK is MIT licensed, the daemon Apache-2.0.

## Quickstart

### 1. Start a daemon

Follow the [installation guide](installation.md) until the daemon runs on port
7000. You then have a directory with a token file, `plung.token`, and a database that
`plung --init` has set up. The SDK never does that step for you.

### 2. Install the package

The package is a file of the release, `plung-1.2.0-py3-none-any.whl`. Download and check
it with the commands for the programs: [Use a release](installation.md#use-a-release)
has them, only the name of the file is another one. Then install it in a virtual
environment:

```sh
python -m venv .venv
. .venv/bin/activate            # Windows: .venv\Scripts\Activate.ps1
pip install ./plung-1.2.0-py3-none-any.whl
```

For a framework, add its name in brackets: `sqlalchemy`, `django` or `fastapi`, as in
`pip install "./plung-1.2.0-py3-none-any.whl[sqlalchemy]"`.

The project does not publish on PyPI. Do not install a package named `plung` from there:
it does not come from this project.

In a clone of the repository, `pip install ./sdk/python` installs the package from
source.

### 3. Store and read

Run this in the directory with the token file, while the daemon runs:

```python
import plung

connection = plung.connect(port=7000, token_file="plung.token")
cursor = connection.cursor()

cursor.execute(
    "CREATE TABLE people(id INTEGER PRIMARY KEY, email TEXT, ssn TEXT, city TEXT)")
connection.commit()

with connection:  # commits, or rolls back after an exception
    cursor.execute(
        "INSERT INTO people(email, ssn, city) VALUES (:email, :ssn, :city)",
        {"email": "ada@example.org", "ssn": "078-05-1120", "city": "Turin"})

cursor.execute("SELECT email, city FROM people WHERE ssn = ?", ("078-05-1120",))
print(cursor.fetchall())
connection.close()
```

### 4. Protect columns

Until a column has a rule, its values are stored in plaintext. Stop the daemon and
set the rules with `plungctl`, which comes with it, as described under
[Select the protected columns](installation.md#select-the-protected-columns):

```sh
plungctl policy set people.email random --database data.db --master-key-file plung.key
plungctl policy set people.ssn deterministic --database data.db --master-key-file plung.key
```

It encrypts the values that are there, too. Start the daemon again. The program
above works as before, without its `CREATE TABLE`, and the file holds ciphertext.
Searching for `ssn` still works, because equal values have equal ciphertext in
the deterministic mode, which is experimental. Searching for `email` raises
`ProgrammingError` with the code `NOT_SEARCHABLE`.

[sdk/python/examples](../sdk/python/examples) has this as a program, and the
same table with FastAPI and with Django. The examples are in the repository, not in the
package.

## Connecting

```python
plung.connect(address=None, *, port=None, host=None, token_file=None, token=None,
              autocommit=False, connect_timeout=10.0, timeout=90.0, server_user=None,
              ca_file=None, cert_file=None, key_file=None, server_name=None)
```

- Give either an address, such as `unix:///run/plung/plung.sock`, `pipe://plung`,
  `tls://127.0.0.1:7443` or `tcp://127.0.0.1:7000`, or only the port. All of them are on
  this machine. [Connections](transports.md) says how they differ, and what the last five
  options are for.
- Without an address, the host is `127.0.0.1`, which is the default, or `::1`. This
  connection is not encrypted, so the SDK refuses every other host, as the daemon does.
- Give the token as a file or as 32 bytes, for example from a secret store.
  There is no way to put it into a URL, because URLs end up in logs.
- The token file has to belong to the user that runs the application, or to
  root, with mode `0600` and not as a symbolic link. On Windows, only the user,
  the system and the administrators may have access. The daemon checks the same.
  If the application runs as another user than the daemon, give it a copy of
  its own.
- `timeout` is the limit for each part of an answer. A statement may wait 30 s for
  its turn and run for 30 s, so a lower limit can give up on one that is still
  running.

The daemon closes a connection that sends no request for 30 s. With a pool of
SQLAlchemy, `create_engine(..., pool_recycle=25)` replaces connections before that.

The token proves to the daemon who the client is. Over a port, nothing proves to the client
that it talks to the daemon: while the daemon is stopped, another local program could open
its port and receive the token and the data. Over a [socket, a pipe or
TLS](transports.md), the SDK checks that first and sends nothing to anybody else.

A connection belongs to one thread at a time. Using it from two threads at once
or in a forked process is an error. Open one connection for each thread, or use
the pool of a framework.

## Values

| Python | Protocol |
| --- | --- |
| `None` | `NULL`, never encrypted |
| `int` | 64 bit, signed |
| `float` | binary64, all bits |
| `str` | UTF-8 |
| `bytes`, `bytearray`, `memoryview` | bytes, returned as `bytes` |
| `bool` | bool |
| `datetime.datetime` | point in time in microseconds, returned in UTC |
| `datetime.date` | date |
| `decimal.Decimal` | up to 19 digits, at most 18 after the point; `10.50` stays `10.50` |

A value that does not fit exactly raises `DataError` before anything is sent: a
larger integer, a decimal with more digits, `NaN` as a decimal, a `datetime`
without a time zone, or any other type. `Decimal("-0")` is stored as `0`.

**A protected column returns exactly what you stored. An unprotected one returns
what SQLite makes of it,** because SQLite has no types for the last four:

| Stored in an unprotected column | Returned |
| --- | --- |
| `True` | `1` |
| `datetime` | text in UTC, `2024-02-29 12:34:56.789012` |
| `date` | text, `2024-02-29` |
| `Decimal` | text; a number if the column is declared `NUMERIC` or `DECIMAL`, with about 15 exact digits |
| `float("nan")` | `None` |

The SQLAlchemy dialect and the Django backend know the type of a column and
return the same Python type in both cases.

In a deterministic column, `10.5` and `10.50` are different values, and so are
`5` and `"5"`. The frameworks always write as many decimals as the column
declares.

## Statements

Parameters are `?` with a sequence or `:name` with a mapping. The SDK replaces
names itself and refuses a statement that it cannot read for certain, for
example one with an open string. Use one form at a time; `??`, `@name` and
`$name` are not supported with a mapping.

The daemon decides which statements it accepts;
[Supported statements and limits](statements.md) specifies the rules. In
summary: a value for a protected column must be a parameter, and a protected
column can be searched for equal values if it is deterministic, and for `NULL`.

### Column maps

Statements on one table need nothing else. **A query on several tables that
returns protected columns needs a map:** the source of each result column, in
order, as `"table.column"` in lower case, and `None` for everything else.

```python
cursor.execute(
    "SELECT p.email, o.total FROM people p JOIN orders o ON o.person = p.id",
    colmap=["people.email", None])
```

Without the map, or with a wrong one, the daemon refuses the query. A map can
never make it return ciphertext. It works for a single `SELECT` without
`DISTINCT`, `GROUP BY`, `WITH` or `UNION`, and protected columns may appear only
among the results, not in the condition. SQLAlchemy and Django make the map
themselves.

### Results

`cursor.description` has the name of each column and the Python type of its
first value that is not `None`. `rowcount` is the number of rows returned or
changed. `lastrowid` is always `None`; write `INSERT ... RETURNING id` instead.

A result is complete in memory when `execute()` returns. Use `LIMIT` for
queries that can return very many rows. A single row can have up to 1 MiB; read
larger ones column by column.

## Transactions

Without autocommit, **the first statement that writes begins a transaction**,
and `commit()` or `rollback()` ends it. Reading begins none, because the daemon
has one writer for all clients and every transaction takes it. So two `SELECT`s
can see different states, and a value that you read may have changed before you
write. If the new value depends on the old one, take the writer first:

```python
connection.begin()
cursor.execute("SELECT amount FROM stock WHERE id = ?", (1,))
amount = cursor.fetchone()[0]
cursor.execute("UPDATE stock SET amount = ? WHERE id = ?", (amount - 1, 1))
connection.commit()
```

**Keep transactions short.** The daemon rolls one back after 5 s without a
statement or 30 s in total. Every statement then raises `TransactionLostError`
until you call `rollback()`, and so does `commit()`, which ends the
transaction as well. Nothing of it was stored, and you can run all of it again.

With `autocommit=True` every write is stored on its own. `executemany()` is then
not one unit: if a row fails, those before it are stored.

`with connection:` commits or rolls back; it does not close the connection.

### Commit guarantees

- If `commit()` returns, the data is stored.
- If it raises, nothing is stored, except after `OutcomeUnknownError`. That one
  means that the connection broke after the commit was sent and before the answer
  came. The client cannot determine whether the data is stored. Check the stored data
  before you repeat the write.
- The same is true for each write with autocommit.

The SDK never repeats anything on its own.

## Errors

The exceptions are those of PEP 249, with these attributes:

| Attribute | Meaning |
| --- | --- |
| `code` | the error code of the daemon as `plung.ErrorCode`, or `None` |
| `retryable` | the same request may succeed later |
| `connection_closed` | connect again |
| `outcome_unknown` | the write may or may not be stored |
| `diagnostic` | what the daemon said, for the log of an operator; do not show it to users |

| Exception | Codes and causes |
| --- | --- |
| `ProgrammingError` | `NOT_SEARCHABLE`, `POLICY_MAP_UNAVAILABLE`, wrong parameters |
| `IntegrityError` | `CONSTRAINT_FAILED` |
| `OperationalError` | `AUTH_FAILED`, `RATE_LIMITED`, `DB_ERROR`, `POLICY_TAMPERED`, token file, lost connection, time limit |
| `TransactionLostError` | `TXN_ROLLED_BACK`; an `OperationalError` |
| `OutcomeUnknownError` | see above; an `OperationalError` |
| `InternalError` | `INTERNAL`, which includes mistakes in the SQL, and `DECRYPT_FAILED` |
| `DataError` | a value that does not fit, `FRAME_TOO_LARGE` |
| `NotSupportedError` | `VERSION_MISMATCH` |
| `InterfaceError` | wrong use, closed connection, broken protocol |

No message contains a value, a statement or the token, and the SDK writes no
log. The application is responsible for its own log: a traceback that shows local
variables also shows the values.

After the schema of a table changed, a statement that was used before can fail
once with `INTERNAL`, without having run. The next call works.

## SQLAlchemy

Versions 2.0 and 2.1. Install the package with the extra `sqlalchemy`.

```python
from sqlalchemy import create_engine

engine = create_engine("plung://127.0.0.1:7000/?token_file=/run/secrets/plung.token")
# or with the token itself:
engine = create_engine("plung://127.0.0.1:7000/", connect_args={"token": token})
```

The URL also takes `connect_timeout` and `timeout`. Everything that works with
SQLAlchemy's SQLite dialect and that the daemon accepts works here, including
`create_all()` and reflection. Differences:

- `DateTime` columns take and return points in time with a time zone.
- Parameters never appear in exceptions or in the log. `echo="debug"` logs the
  rows of results; do not use it with real data.
- Queries on several tables get their column map from the statement. For text
  SQL, add it: `text("...").execution_options(plung_colmap=["people.email", None])`.
- What the daemon refuses when SQLAlchemy looks at the schema, for example
  temporary tables of another connection, is an exception, never an empty answer.

## Django

Versions 5.2 and 6.1. Install the package with the extra `django`.

```python
USE_TZ = True
DATABASES = {
    "default": {
        "ENGINE": "plung.django",
        "HOST": "127.0.0.1",
        "PORT": 7000,
        "OPTIONS": {"token_file": "/run/secrets/plung.token"},
    }
}
```

`OPTIONS` also takes `token`, `connect_timeout` and `timeout`. `NAME`, `USER` and
`PASSWORD` stay empty. Queries on several tables get their column map by
themselves. Parameters do not appear in `connection.queries` or in the log.
`transaction.atomic()` takes the writer with its first write, or at once if it
is inside another `atomic()`. Avoid slow operations in it, and assess the effect on
other clients before you set `ATOMIC_REQUESTS`.

These raise `NotSupportedError`, because Django implements them with Python
functions inside SQLite or because the daemon has one fixed database:

- lookups on parts of dates (`__year` works, `__month` and `__date` do not),
  `Trunc...`, and calculations with dates in queries,
- `__regex` and `__iregex`,
- test databases: start a daemon with an empty database for tests,
- `dbshell`.

**Migrations.** Creating and dropping tables and adding columns that may be
`NULL` works through the daemon. Most other changes make Django copy the table,
which the backend refuses. Some migrations of Django's own applications do
that, so create the tables of a new project on the file, before any column has
a rule and while the daemon is stopped: add a second entry to `DATABASES` with
`"ENGINE": "django.db.backends.sqlite3"` and the path of the database as
`"NAME"`, and run `manage.py migrate --database` with its name. Never change
a table with protected columns in this way.

A `JSONField` that will be protected needs a table that was created through the
daemon, because Django's own SQLite backend adds a check that only JSON passes.

## FastAPI

FastAPI requires no integration of its own. Use the SQLAlchemy dialect as in
[fastapi_app.py](../sdk/python/examples/fastapi_app.py). Write endpoints that
use the database as `def`, not `async def`, so that FastAPI runs them in threads.
