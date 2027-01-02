# plung for Python

A [PEP 249](https://peps.python.org/pep-0249/) driver for
[plung](https://github.com/plungware/plung), the daemon that encrypts selected
columns of an SQLite database, with a dialect for SQLAlchemy and a backend for
Django. The package speaks the daemon's protocol on the same machine and encrypts no data
itself. It needs a running daemon.

The package is a file of every [release](https://github.com/plungware/plung/releases);
the project does not publish on PyPI:

```sh
pip install ./plung-1.2.0-py3-none-any.whl
```

```python
import plung

connection = plung.connect(port=7000, token_file="plung.token")
with connection, connection.cursor() as cursor:
    cursor.execute("INSERT INTO people(email) VALUES (?)", ("ada@example.org",))
```

- Python 3.11 or newer on Linux or Windows, no dependencies.
- Optional: SQLAlchemy 2.0 and 2.1, Django 5.2 and 6.1, FastAPI through
  SQLAlchemy.
- The [guide](https://github.com/plungware/plung/blob/main/docs/python.md)
  covers installation, types, transactions, errors and the frameworks. The
  [examples](https://github.com/plungware/plung/tree/main/sdk/python/examples) are
  three small programs.

## Work on the SDK

| Path | Contents |
| --- | --- |
| `src/plung/_wire.py`, `_types.py` | frames and values, written from the [wire specification](https://github.com/plungware/plung/blob/main/docs/v1/wire-spec.md) |
| `src/plung/_connection.py` | connections, cursors, transactions |
| `src/plung/_address.py`, `_links.py`, `_pipe_windows.py`, `_tls.py` | addresses and the connections to them |
| `src/plung/_sql.py` | finds named parameters and statements that write |
| `src/plung/_token.py`, `_token_windows.py`, `_windows.py` | reads and checks the token file and the files of TLS |
| `src/plung/sqlalchemy.py`, `src/plung/django/` | the frameworks |
| `requirements/` | pinned tools for tests, checks and the build; the `.in` files are the input, the first lines of the `.txt` files the command |

The tests are in `tests/python/sdk` and the vectors for every SDK in
`tests/conformance` of the repository. The
[development guide](https://github.com/plungware/plung/blob/main/docs/development.md#python-sdk)
says how to run them.

## License

MIT, see [LICENSE](LICENSE). The daemon is Apache-2.0.
