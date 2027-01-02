"""The package itself: what it imports, its metadata and the form of PEP 249."""

import ast
import datetime as dt
import inspect
import os
import re
import subprocess
import sys
import tarfile
import tomllib
import zipfile
from pathlib import Path

import pytest

import plung

ROOT = Path(__file__).parents[3]
SDK = ROOT / "sdk/python"
SOURCE = SDK / "src/plung"
CRYPTO = {
    "hashlib",
    "hmac",
    "secrets",
    "ssl",
    "crypt",
    "_hashlib",
    "_ssl",
    "_crypt",
    "_hmac",
    "_blake2",
    "_md5",
    "_sha1",
    "_sha2",
    "_sha3",
    "cryptography",
    "OpenSSL",
    "Crypto",
    "Cryptodome",
    "nacl",
    "gnupg",
    "jwt",
    "passlib",
    "bcrypt",
    "argon2",
}
# Everything else has to be added here, which is the moment to think about it.
ALLOWED = {
    "__future__",
    "base64",
    "binascii",
    "collections",
    "contextlib",
    "ctypes",
    "dataclasses",
    "datetime",
    "decimal",
    "enum",
    "math",
    "os",
    "pwd",
    "re",
    "socket",
    "stat",
    "struct",
    "sys",
    "threading",
    "time",
    "types",
    "typing",
}
EXTRA = {
    # For the connection to the daemon, and for nothing that is stored.
    "_tls.py": {"ssl"},
    "sqlalchemy.py": {"sqlalchemy", "plung", "weakref"},
    "django": {"django", "plung"},
}


def imports(tree):
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            yield from (alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and not node.level:
            yield node.module.split(".")[0]


def files():
    found = sorted(SOURCE.rglob("*.py"))
    assert len(found) > 10
    return [pytest.param(path, id=path.relative_to(SOURCE).as_posix()) for path in found]


@pytest.mark.parametrize("path", files())
def test_no_cryptography_and_no_surprises_are_imported(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    allowed = ALLOWED | EXTRA.get(path.relative_to(SOURCE).parts[0], set())
    assert set(imports(tree)) <= allowed
    assert allowed & CRYPTO <= ({"ssl"} if path.name == "_tls.py" else set())
    called = {
        node.func.id
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }
    assert not called & {"__import__", "eval", "exec", "compile", "print", "open"}


@pytest.mark.parametrize(
    "statement",
    [
        "import hashlib",
        "from hashlib import sha256",
        "import os, ssl",
        "import cryptography.fernet",
        "def f():\n  from Crypto.Cipher import AES",
    ],
)
def test_the_check_finds_cryptography(statement):
    assert set(imports(ast.parse(statement))) & CRYPTO


def test_no_cryptography_is_loaded_at_run_time():
    program = (
        "import sys; before = set(sys.modules); import plung; "
        "print(*(set(sys.modules) - before))"
    )
    loaded = subprocess.run(
        [sys.executable, "-c", program],
        capture_output=True,
        text=True,
        check=True,
        env=with_path(),
    ).stdout.split()
    assert "plung._wire" in loaded
    assert not {name.split(".")[0] for name in loaded} & CRYPTO


def with_path():
    return {**os.environ, "PYTHONPATH": str(Path(plung.__file__).parents[1])}


def test_windows_functions_come_from_two_libraries():
    found = {
        (path.name, library)
        for path in SOURCE.rglob("*.py")
        for library in re.findall(r"(?:Win|O|C)DLL\(([^,)]*)", path.read_text("utf-8"))
    }
    assert found == {("_windows.py", '"advapi32"'), ("_windows.py", '"kernel32"')}


def test_sockets_are_made_in_one_place_and_for_loopback_only():
    from plung import _links

    made = [
        path.name
        for path in SOURCE.rglob("*.py")
        if re.search(r"socket\.(socket|create_connection)\(", path.read_text("utf-8"))
    ]
    assert made == ["_links.py"]
    assert set(_links.LOOPBACK) == {"127.0.0.1", "::1"}


# ---- Metadata ----


def test_version_is_the_one_of_the_daemon():
    header = (ROOT / "include/plung/plung_version.h").read_text(encoding="utf-8")
    version = re.search(r'#define PLUNG_VERSION_STRING "(.*)"', header)[1]
    assert plung.__version__ == re.sub(r"-dev$", ".dev0", version)


def test_license_and_dependencies():
    project = tomllib.loads((SDK / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    assert project["license"] == "MIT"
    assert (SDK / "LICENSE").read_text(encoding="utf-8").startswith("MIT License")
    assert project["dependencies"] == []


@pytest.mark.skipif(not os.environ.get("PLUNG_SDK_DIST"), reason="no package was built")
def test_built_package():
    """Of a build with PLUNG_BUILD_SDK_PYTHON."""
    dist = Path(os.environ["PLUNG_SDK_DIST"])
    version = plung.__version__
    with zipfile.ZipFile(dist / f"plung-{version}-py3-none-any.whl") as wheel:
        contents = {name: wheel.read(name) for name in wheel.namelist()}
    for path in [*SOURCE.rglob("*.py"), SOURCE / "py.typed"]:
        assert contents.pop(path.relative_to(SOURCE.parent).as_posix()) == path.read_bytes()
    information = f"plung-{version}.dist-info/"
    assert set(contents) == {
        information + name
        for name in ("METADATA", "WHEEL", "RECORD", "entry_points.txt", "licenses/LICENSE")
    }
    metadata = contents[information + "METADATA"].decode().split("\n\n")[0].splitlines()
    assert "License-Expression: MIT" in metadata
    needs = [line for line in metadata if line.startswith("Requires-Dist")]
    assert needs
    assert all("extra ==" in line for line in needs)
    with tarfile.open(dist / f"plung-{version}.tar.gz") as archive:
        names = archive.getnames()
    assert f"plung-{version}/LICENSE" in names
    assert not any("__pycache__" in name for name in names)


# ---- PEP 249 ----


def test_module_interface():
    assert (plung.apilevel, plung.threadsafety, plung.paramstyle) == ("2.0", 1, "qmark")
    assert set(plung.__all__) == {name for name in vars(plung) if not name.startswith("_")} - {
        "annotations",
        "sqlalchemy",
        "django",
    }


def test_exceptions():
    tree = {
        plung.Warning: Exception,
        plung.Error: Exception,
        plung.InterfaceError: plung.Error,
        plung.DatabaseError: plung.Error,
        plung.DataError: plung.DatabaseError,
        plung.OperationalError: plung.DatabaseError,
        plung.IntegrityError: plung.DatabaseError,
        plung.InternalError: plung.DatabaseError,
        plung.ProgrammingError: plung.DatabaseError,
        plung.NotSupportedError: plung.DatabaseError,
        plung.TransactionLostError: plung.OperationalError,
        plung.OutcomeUnknownError: plung.OperationalError,
    }
    for kind, base in tree.items():
        assert kind.__bases__ == (base,)
        if base in (Exception, plung.Error, plung.DatabaseError):
            assert getattr(plung.Connection, kind.__name__) is kind


def test_methods():
    for name in ("close", "commit", "rollback", "cursor"):
        assert callable(getattr(plung.Connection, name))
    for name in (
        "close",
        "execute",
        "executemany",
        "fetchone",
        "fetchmany",
        "fetchall",
        "setinputsizes",
        "setoutputsize",
        "__iter__",
        "__next__",
    ):
        assert callable(getattr(plung.Cursor, name))
    for name in ("description", "rowcount", "lastrowid", "connection"):
        assert isinstance(getattr(plung.Cursor, name), property)


def test_everything_public_is_documented():
    for name in plung.__all__:
        item = getattr(plung, name)
        if inspect.isclass(item) or inspect.isfunction(item):
            assert inspect.getdoc(item), name
    for kind in (plung.Connection, plung.Cursor):
        for name, member in vars(kind).items():
            if not name.startswith("_") and (callable(member) or isinstance(member, property)):
                assert inspect.getdoc(member), name


def test_type_objects_and_constructors():
    moment = dt.datetime(2024, 2, 29, 1, 2, 3, tzinfo=dt.UTC)
    assert plung.Timestamp(2024, 2, 29, 1, 2, 3) == moment
    assert plung.TimestampFromTicks(moment.timestamp()) == moment
    assert plung.Date(2024, 2, 29) == plung.DateFromTicks(moment.timestamp())
    assert plung.Binary(b"x") == b"x"
    for function, arguments in ((plung.Time, (1, 2, 3)), (plung.TimeFromTicks, (0,))):
        with pytest.raises(plung.NotSupportedError):
            function(*arguments)
    for kind, same, other in [
        (plung.STRING, str, bytes),
        (plung.BINARY, bytes, str),
        (plung.DATETIME, dt.date, int),
        (plung.NUMBER, int, str),
    ]:
        assert kind == same
        assert kind != other
        assert kind != plung.ROWID
        assert kind in {kind}
