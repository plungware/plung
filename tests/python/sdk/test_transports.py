"""Sockets, pipes and TLS: what the SDK refuses, and what the real daemon refuses
(the release gates in docs/v1.2.0/README.md).

The suites for statements, golden vectors and keys run over every transport as
well, see ../transports.py. This file is about the connections themselves. Two
kinds of tests need help from outside and are skipped without it:

- Linux: root, to become another user
- Windows: a second account, in PLUNG_TEST_OTHER_ACCOUNT, and its password in
  PLUNG_TEST_OTHER_PASSWORD. CI creates one.
"""

import contextlib
import functools
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import pytest
import transports
from transports import client_files, local_address, server_files

import plung
from conftest import missing
from fake_daemon import TOKEN, Database, FakeDaemon
from plung import _address, _links
from plung_daemon import AVAILABLE, LIMIT, WINDOWS, Daemon, restrict, run

needs_tls = pytest.mark.skipif(
    not transports.HAS_CERTIFICATES, reason="a build without OpenSSL has no TLS"
)
TRANSPORTS = ["tcp", "local", pytest.param("tls", marks=needs_tls)]
OTHER = 4242  # a user and a group on Linux that need no entry anywhere


def refused(action, *words, kind=plung.OperationalError):
    """Run what must fail, and look for words in the message."""
    with pytest.raises(kind) as caught:
        action()
    assert type(caught.value) is kind
    for word in words:
        assert word in str(caught.value)
    return caught.value


# ---- Addresses ----


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("tcp:127.0.0.1:7000", ("tcp", "127.0.0.1", 7000, "")),
        ("tcp://[::1]:65535", ("tcp", "::1", 65535, "")),
        ("tls://127.0.0.1:7443", ("tls", "127.0.0.1", 7443, "")),
        ("unix:/run/plung/plung.sock", ("unix", "", 0, "/run/plung/plung.sock")),
        ("unix:///run/with space", ("unix", "", 0, "/run/with space")),
        ("unix:/" + "a" * 106, ("unix", "", 0, "/" + "a" * 106)),
        ("pipe:plung", ("pipe", "", 0, "plung")),
        ("pipe://My-App_2.test", ("pipe", "", 0, "My-App_2.test")),
    ],
)
def test_good_addresses(text, expected):
    """The same as in tests/unit/test_address.c."""
    address = _address.parse_address(text)
    assert (address.kind.value, address.host, address.port, address.name) == expected


@pytest.mark.parametrize(
    "text",
    [
        *("", "tcp", "tcp:", "TCP:127.0.0.1:1", " tcp:127.0.0.1:1", "127.0.0.1:1"),
        *("/run/plung.sock", "http://127.0.0.1:1", "tcp:0.0.0.0:1", "tcp:127.0.0.2:1"),
        *("tcp:localhost:1", "tcp:::1:1", "tcp:[::]:1", "tls:192.168.0.1:1", "tcp:127.0.0.1"),
        *("tcp:127.0.0.1:", "tcp:127.0.0.1:0", "tcp:127.0.0.1:65536", "tcp:127.0.0.1:-1"),
        *("tcp:127.0.0.1:+1", "tcp:127.0.0.1: 1", "tcp:127.0.0.1:1 ", "tcp:127.0.0.1:1/"),
        *("tcp:127.0.0.1:1\n", "tcp:127.0.0.1:\u0661", "unix:", "unix:run/plung.sock"),
        *("unix://run/plung.sock", "unix:@plung", "unix:/run/plung/", "unix:/run/a\nb"),
        *("unix:/run/a\x7f", "unix:/" + "a" * 107, "unix:/" + "\u00e4" * 54, "pipe:"),
        *("pipe:a\\b", "pipe:\\\\other\\pipe\\plung", "pipe:a/b", "pipe:a b"),
        *("pipe:pl\u00fcng", "pipe:plung\n", "pipe:" + "a" * 108, None, 7000, b"pipe:plung"),
    ],
)
def test_bad_addresses(text):
    with pytest.raises(plung.InterfaceError):
        _address.parse_address(text)


TLS = "tls://127.0.0.1:1"
FILES = {"ca_file": "a", "cert_file": "b", "key_file": "c"}


@pytest.mark.parametrize(
    ("address", "options"),
    [
        (None, {}),
        (None, {"port": 1, "server_user": "x"}),
        (None, {"port": 1, **FILES}),
        ("tcp://127.0.0.1:1", {"port": 1}),
        ("tcp://127.0.0.1:1", {"host": "127.0.0.1"}),
        ("tcp://127.0.0.1:1", {"ca_file": "a"}),
        ("tcp://127.0.0.1:1", {"server_user": "x"}),
        (TLS, {}),
        (TLS, {"ca_file": "a", "cert_file": "b"}),
        (TLS, {"ca_file": "a", "key_file": "c"}),
        (TLS, {"cert_file": "b", "key_file": "c"}),
        (TLS, {**FILES, "server_user": "x"}),
        (TLS, {**FILES, "server_name": ""}),
        ("unix:/a", FILES),
        ("unix:/a", {"server_name": "x"}),
        ("unix:/a", {"server_user": ""}),
        ("pipe:a", {"key_file": "c"}),
    ],
)
def test_options_that_do_not_fit(address, options):
    """An option without an effect would only look like protection."""
    refused(lambda: plung.connect(address, token=TOKEN, **options), kind=plung.InterfaceError)


def test_the_address_of_another_system():
    other = "unix:/run/plung.sock" if WINDOWS else "pipe:plung"
    refused(lambda: plung.connect(other, token=TOKEN), kind=plung.NotSupportedError)


@pytest.mark.parametrize("kind", ["local", pytest.param("tls", marks=needs_tls)])
def test_nobody_listens(kind):
    with socket.create_server(("127.0.0.1", 0)) as taken:
        port = taken.getsockname()[1]
    address = local_address() if kind == "local" else f"tls:127.0.0.1:{port}"
    options = client_files() if kind == "tls" else {}
    error = refused(
        lambda: plung.connect(address, token=TOKEN, **options), "nothing accepts connections"
    )
    assert error.connection_closed


# ---- The daemon ----


class Running:
    """One daemon that listens in some ways, and how to reach it."""

    def __init__(self, setup, *listening):
        self.setup = setup
        setup.args = lambda: [*setup.store, "--token-file", setup.token_file, *listening]
        self.daemon = Daemon(setup)
        places = [self.daemon.banner]
        places += [self.daemon.process.stdout.readline() for _ in range(self._more(listening))]
        self.addresses = [line.strip().split(" listening on ")[1] for line in places]

    @staticmethod
    def _more(listening):
        return max(0, sum(option in ("--listen", "--port") for option in listening) - 1)

    def address(self, index=0):
        return re.sub(r"^([0-9.]+) port ", r"tcp:\1:", self.addresses[index])

    def open_link(self, index=0):
        """A connection without the protocol."""
        address = _address.parse_address(self.address(index))
        files = client_files() if address.kind is _address.Kind.TLS else {}
        return _links.open_link(_links.Target(address, **files), LIMIT)

    def connect(self, index=0, **options):
        address = self.address(index)
        if address.startswith("tls:"):
            options = {**client_files(), **options}
        return plung.connect(address, **{"token": self.setup.token, **options})

    def still_works(self, **options):
        with contextlib.closing(self.connect(**options)) as connection:
            assert connection.cursor().execute("SELECT 7").fetchone() == (7,)

    def log(self):
        """Stop it, and return what it wrote to its log."""
        code, _, log = self.daemon.stop()
        assert code == 0
        return log


@pytest.fixture
def start(server):
    """Starts daemons on the database of the test."""
    running = []

    def start_one(*listening):
        running.append(Running(server, *map(str, listening)))
        return running[-1]

    yield start_one
    for one in running:
        one.daemon.__exit__()


def listening(kind):
    if kind == "tcp":
        return ["--listen", "tcp:127.0.0.1:0"]
    return transports.listen_options(kind)


def refuses_to_start(setup, *options):
    """The daemon ends by itself. Returns what it says."""
    done = run(*setup.store, "--token-file", setup.token_file, *options)
    assert (done.returncode, done.stdout) != (0, "")
    assert "listening" not in done.stdout
    return done.stderr


@pytest.mark.parametrize("kind", TRANSPORTS)
def test_a_connection(start, kind):
    daemon = start(*listening(kind))
    with contextlib.closing(daemon.connect(autocommit=True)) as connection:
        cursor = connection.cursor()
        cursor.execute("CREATE TABLE big(a)")
        for size in (1, 65_536, 1_000_000):
            value = os.urandom(size)
            cursor.execute("INSERT INTO big VALUES (?)", (value,))
            assert cursor.execute(
                "SELECT a FROM big WHERE length(a) = ?", (size,)
            ).fetchone() == (value,)
    refused(lambda: daemon.connect(token=bytes(32)), "token")
    daemon.still_works()


def every_kind():
    options = ["--port", "0", *listening("local")]
    return options + (listening("tls") if transports.HAS_CERTIFICATES else [])


def test_time_limits(start):
    """Of connections before the login, whose next frame nobody sends. All at once,
    because the daemon waits for half a minute."""
    daemon = start(*every_kind())
    links = [daemon.open_link(index) for index in range(len(daemon.addresses))]
    for link in links:
        link.settimeout(0)
        with pytest.raises(BlockingIOError):
            link.recv(1)
        link.settimeout(0.25)
        began = time.monotonic()
        with pytest.raises(TimeoutError):
            link.recv(1)
        assert time.monotonic() - began >= 0.2
    for link in links:
        link.settimeout(LIMIT)
        assert link.recv(1) == b""  # the daemon gives up first
        link.settimeout(0)
        assert link.recv(1) == b""
        link.close()
    daemon.still_works()


@pytest.mark.parametrize("kind", TRANSPORTS)
def test_the_daemon_stops_while_a_connection_is_open(start, kind):
    daemon = start(*listening(kind))
    connection = daemon.connect()
    connection.cursor().execute("SELECT 1")
    daemon.log()
    with pytest.raises(plung.OperationalError) as caught:
        connection.cursor().execute("SELECT 1")
    assert caught.value.connection_closed and connection.closed


@pytest.mark.skipif(not WINDOWS, reason="a pipe is not a socket")
def test_closing_a_pipe_that_another_thread_waits_for(start):
    daemon = start(*listening("local"))
    link = daemon.open_link()
    link.settimeout(LIMIT)
    seen = []

    def wait():
        try:
            seen.append(link.recv(1))
        except OSError as error:
            seen.append(type(error))

    waiting = threading.Thread(target=wait)
    waiting.start()
    link.close()
    waiting.join(LIMIT)
    assert seen == [ConnectionAbortedError]
    with pytest.raises(ConnectionAbortedError):
        link.sendall(b"x")
    link.close()


def test_all_kinds_at_once(start):
    daemon = start(*every_kind())
    with contextlib.closing(daemon.connect(0, autocommit=True)) as connection:
        connection.cursor().execute("CREATE TABLE t(a)")
        connection.cursor().execute("INSERT INTO t VALUES ('seen by all')")
    for index in range(len(daemon.addresses)):
        with contextlib.closing(daemon.connect(index)) as connection:
            rows = connection.cursor().execute("SELECT a FROM t").fetchall()
            assert rows == [("seen by all",)]
    assert len({address.split(":")[0] for address in daemon.addresses}) == len(
        daemon.addresses
    )


def test_all_listeners_or_none(server):
    """The first address is good, the second is taken."""
    first = local_address()
    with socket.create_server(("127.0.0.1", 0)) as taken:
        second = f"tcp:127.0.0.1:{taken.getsockname()[1]}"
        said = refuses_to_start(server, "--listen", first, "--listen", second)
    assert f"refusing to start: cannot listen on {second}: " in said
    refused(lambda: plung.connect(first, token=TOKEN), "nothing accepts connections")


@pytest.mark.parametrize(
    "options",
    [
        ["--listen", "plung.sock"],
        ["--listen", "tcp:0.0.0.0:7000"],
        ["--listen", "tls:127.0.0.1:0"],
        ["--listen", "tcp:127.0.0.1:0", "--tls-cert", "x"],
        ["--listen", "tcp:127.0.0.1:0", "--allow", "x"],
        ["--listen", "tcp:127.0.0.1:0", "--bind", "127.0.0.1"],
        [],
        ["--listen"],
    ],
)
def test_bad_options_of_the_daemon(server, options):
    assert refuses_to_start(server, *options).startswith("plung: ")


# ---- Local sockets ----


def test_an_address_that_another_daemon_uses(start, server):
    options = listening("local")
    daemon = start(*options)
    said = refuses_to_start(server, *options)
    assert "the address is in use or not available" in said
    daemon.still_works()


def test_an_account_that_does_not_exist(server):
    said = refuses_to_start(server, *listening("local"), "--allow", "no-such-account")
    assert "there is no such user or group" in said


@pytest.mark.skipif(WINDOWS, reason="a pipe is not in a directory")
def test_a_path_that_others_can_change(server):
    directory = Path(tempfile.mkdtemp(prefix="plung-"))
    path = directory / "plung.sock"
    try:
        directory.chmod(0o777)
        said = refuses_to_start(server, "--listen", f"unix:{path}")
        assert "other users can change it" in said
        directory.chmod(0o755)
        path.write_text("not a socket")
        said = refuses_to_start(server, "--listen", f"unix:{path}")
        assert "something else" in said
        assert path.read_text() == "not a socket"
    finally:
        shutil.rmtree(directory)


def test_the_user_of_the_server(start):
    """The SDK connects, sees that it is somebody else, and says nothing."""
    daemon = start(*listening("local"))
    if WINDOWS:
        own = subprocess.run(["whoami"], capture_output=True, text=True, check=True)
        right = [own.stdout.strip()]
        wrong = ["S-1-5-19", "S-1-1-0"]  # local service, everyone
    else:
        right = [os.geteuid(), str(os.geteuid())]
        wrong = [os.geteuid() + 1, str(os.geteuid() + 1)]
    for user in right:
        daemon.still_works(server_user=user)
    for user in wrong:
        refused(
            lambda user=user: daemon.connect(server_user=user),
            "belongs to another user",
            "not sent",
        )
    refused(lambda: daemon.connect(server_user="no-such-user"), "knows no user")


@pytest.mark.skipif(WINDOWS, reason="plays the server with a Unix domain socket")
def test_a_wrong_server_gets_not_one_byte(tmp_path):
    received = []
    path = Path(local_address().removeprefix("unix:"))
    with FakeDaemon(lambda peer: received.append(peer.rest()), unix=path):
        refused(
            lambda: plung.connect(f"unix:{path}", token=TOKEN, server_user=OTHER),
            "belongs to another user",
        )
    assert received == [b""]
    with FakeDaemon(Database(), unix=path):
        plung.connect(f"unix:{path}", token=TOKEN).close()


# ---- Another user ----


if WINDOWS:
    import ctypes
    from ctypes import wintypes

    ACCOUNT = os.environ.get("PLUNG_TEST_OTHER_ACCOUNT")

    def need_other_user():
        if not ACCOUNT:
            pytest.skip("needs a second account")

    def as_other_user(action):
        """Run it in a thread that acts as the other account."""
        security = ctypes.WinDLL("advapi32", use_last_error=True)
        token = wintypes.HANDLE()
        password = os.environ["PLUNG_TEST_OTHER_PASSWORD"]
        assert security.LogonUserW(ACCOUNT, ".", password, 2, 0, ctypes.byref(token))
        result = []

        def act():
            assert security.ImpersonateLoggedOnUser(token)
            try:
                result.append(action())
            finally:
                security.RevertToSelf()

        thread = threading.Thread(target=act)
        thread.start()
        thread.join(LIMIT)
        ctypes.WinDLL("kernel32").CloseHandle(token)
        return result[0]

    from plung._windows import current_user

    OTHER_ACCOUNT = ACCOUNT
    # The other user cannot ask who runs this process.
    SERVER = {"server_user": current_user()}
else:

    def need_other_user():
        if os.geteuid() != 0:
            pytest.skip("only root can become another user")

    def as_other_user(action):
        """Run it in a child process that gives its rights up."""
        reading, writing = os.pipe()
        child = os.fork()
        if child == 0:
            text = "nothing"
            try:
                os.setgroups([])
                os.setgid(OTHER)
                os.setuid(OTHER)
                text = action()
            except BaseException as error:
                text = repr(error)
            finally:
                os.write(writing, text.encode())
                os._exit(0)
        os.close(writing)
        with os.fdopen(reading) as pipe:
            text = pipe.read()
        os.waitpid(child, 0)
        return text

    OTHER_ACCOUNT = str(OTHER)
    SERVER = {}  # root, which every user expects


@pytest.fixture
def public_address():
    """A local address whose directory everybody may enter."""
    if WINDOWS:
        yield local_address()
        return
    directory = Path(tempfile.mkdtemp(prefix="plung-"))
    directory.chmod(0o755)
    yield f"unix:{directory}/plung.sock"
    shutil.rmtree(directory)


def attempt(address, token, **options):
    """Log in, and return the code of the error, its text or "welcome"."""
    try:
        plung.connect(address, token=token, **options).close()
    except plung.Error as error:
        return error.code.name if error.code else str(error)
    return "welcome"


def test_another_user_cannot_connect(start, public_address):
    """Not even with the right token (gate 1)."""
    need_other_user()
    daemon = start("--listen", public_address)
    said = as_other_user(
        functools.partial(attempt, public_address, daemon.setup.token, **SERVER)
    )
    assert "nothing accepts connections" in said
    daemon.still_works()


def test_failed_logins_of_one_user_do_not_delay_another(start, public_address):
    """Gate 5."""
    need_other_user()
    daemon = start("--listen", public_address, "--allow", OTHER_ACCOUNT)
    right, wrong = daemon.setup.token, bytes(32)

    def fail_often():
        answers = [attempt(public_address, right, **SERVER)]
        answers += [attempt(public_address, wrong, **SERVER) for _ in range(6)]
        return " ".join(answers)

    assert as_other_user(fail_often) == "welcome " + "AUTH_FAILED " * 5 + "RATE_LIMITED"
    daemon.still_works()


@pytest.mark.skipif(WINDOWS, reason="nobody can take the identity of another account")
def test_the_daemon_runs_as_another_user(public_address):
    """The normal case: the service has a user of its own. Here the test is root and
    the server is not."""
    need_other_user()
    path = Path(public_address.removeprefix("unix:"))
    path.parent.chmod(0o777)
    ready, gone = os.pipe(), os.pipe()
    child = os.fork()
    if child == 0:
        os.setgid(OTHER)
        os.setuid(OTHER)
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(str(path))
            listener.listen()
            os.write(ready[1], b"x")
            os.close(gone[1])
            os.read(gone[0], 1)
        os._exit(0)
    os.read(ready[0], 1)
    try:
        refused(lambda: plung.connect(public_address, token=TOKEN), "belongs to another user")
        # The right one: nobody answers, but that is not a question of the user.
        refused(
            lambda: plung.connect(
                public_address, token=TOKEN, server_user=OTHER, connect_timeout=0.2
            ),
            "did not answer in time",
        )
    finally:
        for end in (*ready, *gone):
            os.close(end)
        os.waitpid(child, 0)


# ---- TLS: what the daemon refuses ----


def context(certificate=None, authority="ca"):
    """Of a client that does as it likes."""
    made = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    made.check_hostname = False
    made.load_verify_locations(transports.certificates() / f"{authority}.pem")
    if certificate:
        files = client_files(certificate)
        made.load_cert_chain(files["cert_file"], files["key_file"])
    return made


def port_of(daemon):
    return int(daemon.addresses[0].rsplit(":", 1)[1])


def first_answer(daemon, made):
    """What a client reads that sends HELLO after the handshake. In TLS 1.3, it is
    done before the daemon has looked at its certificate."""
    with socket.create_connection(("127.0.0.1", port_of(daemon)), timeout=LIMIT) as raw:
        try:
            with made.wrap_socket(raw) as secured:
                secured.sendall(bytes.fromhex("00000006010101000100"))
                return secured.recv(1)
        except (ssl.SSLError, ConnectionError) as error:
            return error


@needs_tls
@pytest.mark.parametrize("name", ["old-client", "future-client", "other-client"])
def test_client_certificates_that_are_refused(start, name):
    """Expired, not valid yet, from another authority (gate 4). The token is right."""
    daemon = start(*listening("tls"))
    assert isinstance(first_answer(daemon, context(name)), OSError)
    refused(lambda: daemon.connect(**client_files(name)), "")
    daemon.still_works()


@needs_tls
def test_no_client_certificate(start):
    daemon = start(*listening("tls"))
    assert isinstance(first_answer(daemon, context()), OSError)
    assert first_answer(daemon, context("client")) == b"\0"  # a good one gets HELLO
    daemon.still_works()


@needs_tls
def test_an_old_version_of_tls(start):
    daemon = start(*listening("tls"))
    made = context("client")
    made.minimum_version = made.maximum_version = ssl.TLSVersion.TLSv1_2
    assert isinstance(first_answer(daemon, made), OSError)
    daemon.still_works()


@needs_tls
@pytest.mark.parametrize(
    "sent",
    [bytes.fromhex("00000006010101000100"), b"GET / HTTP/1.1\r\n\r\n", bytes(64)],
    ids=["hello", "http", "zeros"],
)
def test_plaintext_on_the_port_of_tls(start, sent):
    """It is closed, and nothing that comes back is a frame of the protocol."""
    daemon = start(*listening("tls"))
    with socket.create_connection(("127.0.0.1", port_of(daemon)), timeout=LIMIT) as raw:
        raw.sendall(sent)
        answer = b""
        with contextlib.suppress(ConnectionError):
            while piece := raw.recv(4096):
                answer += piece
    assert answer[:1] in (b"", b"\x15")  # nothing or an alert of TLS
    assert len(answer) <= 7
    refused(
        lambda: plung.connect(port=port_of(daemon), token=TOKEN, connect_timeout=LIMIT), ""
    )
    daemon.still_works()


@needs_tls
def test_no_fallback_to_tls_or_from_it(start):
    """A daemon that speaks plaintext, and a client that wants TLS."""
    daemon = start("--port", "0")
    port = int(daemon.addresses[0].split()[-1])
    refused(
        lambda: plung.connect(
            f"tls://127.0.0.1:{port}", token=daemon.setup.token, **client_files()
        ),
        "no TLS connection",
    )
    daemon.still_works()


@needs_tls
def test_the_log_names_no_secret(start):
    daemon = start(*listening("tls"))
    first_answer(daemon, context("other-client"))
    daemon.still_works()
    log = daemon.log()
    assert "PRIVATE" not in log and str(transports.certificates()) not in log


@needs_tls
@pytest.mark.parametrize(
    ("name", "said"),
    [
        ("old-server", "the TLS certificate has expired or is not valid yet"),
        ("absent", "the TLS key file is missing"),
    ],
)
def test_certificates_that_the_daemon_refuses_to_use(server, name, said):
    options = ["--listen", "tls:127.0.0.1:0", *server_files(name)]
    assert said in refuses_to_start(server, *options)


@needs_tls
def test_a_key_that_others_can_read(server, tmp_path):
    files = server_files()
    key = tmp_path / "server.key"
    shutil.copyfile(files[3], key)
    restrict(key, everyone=True)
    files[3] = key
    said = refuses_to_start(server, "--listen", "tls:127.0.0.1:0", *files)
    assert "readable by other users" in said


@needs_tls
def test_a_certificate_that_expires_soon(start):
    daemon = start("--listen", "tls:127.0.0.1:0", *server_files("soon-server"))
    daemon.still_works()
    assert re.search(
        r"warning: the TLS certificate expires in (9|10) days", daemon.daemon.stop()[2]
    )


@needs_tls
def test_slow_handshakes_do_not_delay_others(start):
    """Gate 6: clients that stop halfway, and one that is connected already."""
    daemon = start(*listening("tls"))
    with contextlib.closing(daemon.connect()) as connection:
        cursor = connection.cursor()
        cursor.execute("SELECT 1")
        idle = []
        try:
            for _ in range(40):
                raw = socket.create_connection(("127.0.0.1", port_of(daemon)), LIMIT)
                raw.sendall(b"\x16\x03\x01\x02\x00\x01")
                idle.append(raw)
            began = time.monotonic()
            for number in range(50):
                assert cursor.execute("SELECT ?", (number,)).fetchone() == (number,)
            assert time.monotonic() - began < 5  # far less than the limit for a login
        finally:
            for raw in idle:
                raw.close()
    daemon.still_works()


@needs_tls
@pytest.mark.skipif(
    WINDOWS or not shutil.which("openssl"), reason="needs the program openssl and a shell"
)
def test_the_certificates_of_the_guide(start, tmp_path):
    """docs/transports.md: made with its commands, used by the daemon and the SDK."""
    page = transports.ROOT / "docs/transports.md"
    extract = [sys.executable, transports.ROOT / ".github/scripts/doc_commands.py", page]
    commands = subprocess.run(
        [*extract, "Make the certificates", "sh"], capture_output=True, text=True, check=True
    ).stdout
    subprocess.run(
        ["bash", "-euc", commands], cwd=tmp_path, check=True, capture_output=True, text=True
    )
    for file in tmp_path.glob("*.pem"):
        file.chmod(0o644)
    daemon = start(
        *("--listen", "tls:127.0.0.1:0", "--tls-client-ca", tmp_path / "ca.pem"),
        *("--tls-cert", tmp_path / "server.pem", "--tls-key", tmp_path / "server.key"),
    )

    def files(name):
        return {
            "ca_file": tmp_path / "ca.pem",
            "cert_file": tmp_path / f"{name}.pem",
            "key_file": tmp_path / f"{name}.key",
        }

    daemon.still_works(**files("client"))
    refused(lambda: daemon.connect(**files("server")), "")  # not for a client
    refused(lambda: daemon.connect(), "certificate of the server is not accepted")


# ---- TLS: what the SDK refuses ----


@contextlib.contextmanager
def false_server(name, play=None, version=None):
    """A server with any certificate, which keeps what it receives."""
    made = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    files = client_files(name)
    made.load_cert_chain(files["cert_file"], files["key_file"])
    if version:
        made.maximum_version = version
    received = []

    def listen(peer):
        received.append(peer.rest())

    with FakeDaemon(play or listen, tls=made) as fake:
        yield f"tls://127.0.0.1:{fake.port}", received


@needs_tls
@pytest.mark.parametrize(
    ("server", "options", "said"),
    [
        ("other-server", {}, "self-signed certificate|unable to get local issuer"),
        ("old-server", {}, "expired"),
        ("wrong-server", {}, "mismatch"),
        ("server", {"server_name": "elsewhere.example"}, "mismatch"),
        ("server", {"server_name": "plung"}, "mismatch"),  # only the common name
    ],
)
def test_wrong_servers(server, options, said):
    """Gate 3: none of them gets the token."""
    with false_server(server) as (address, received):
        error = refused(
            lambda: plung.connect(address, token=TOKEN, **client_files(), **options),
            "the certificate of the server is not accepted",
            "not sent",
        )
    assert re.search(said, str(error))
    assert received in ([], [b""])


@needs_tls
def test_a_server_with_an_old_version():
    with false_server("server", version=ssl.TLSVersion.TLSv1_2) as (address, received):
        refused(
            lambda: plung.connect(address, token=TOKEN, **client_files()), "no TLS connection"
        )
    assert received in ([], [b""])


@needs_tls
@pytest.mark.parametrize(
    ("server", "name"),
    [("server", None), ("server", "localhost"), ("wrong-server", "elsewhere.example")],
)
def test_right_servers(server, name):
    with false_server(server, play=Database()) as (address, _):
        plung.connect(address, token=TOKEN, **client_files(), server_name=name).close()


@needs_tls
def test_an_answer_before_the_request_over_tls():
    """What `check_silent` looks for is hidden in a record of TLS here."""

    def play(peer):
        peer.login()
        peer.send(b"\0")
        peer.rest()

    with false_server("server", play=play) as (address, _):
        connection = plung.connect(address, token=TOKEN, **client_files())
        deadline = time.monotonic() + LIMIT
        while not connection.closed and time.monotonic() < deadline:
            with pytest.raises(plung.Error):
                connection._channel.check_silent()
                raise plung.InterfaceError("nothing yet")
        assert connection.closed


@needs_tls
@pytest.mark.parametrize("option", ["ca_file", "cert_file", "key_file"])
def test_files_that_the_sdk_refuses(tmp_path, option):
    def connect(path):
        files = {**client_files(), option: path}
        return lambda: plung.connect("tls://127.0.0.1:1", token=TOKEN, **files)

    path = tmp_path / "file"
    refused(connect(path), "cannot be opened")
    path.write_bytes(client_files()[option].read_bytes())
    if WINDOWS:
        grant = ["/inheritance:r", "/grant:r", "*S-1-3-4:F", "*S-1-1-0:M"]
        subprocess.run(["icacls", str(path), *grant], check=True, capture_output=True)
    else:
        path.chmod(0o666)
    refused(connect(path), "must be a regular file")
    path.unlink()  # and its access list with it
    path.write_text("nothing")
    restrict(path)
    refused(connect(path), "PEM")
    refused(connect(tmp_path), *([] if WINDOWS else ["must be a regular file"]))


@needs_tls
def test_reading_a_certificate_is_no_harm(tmp_path):
    """Certificates are public, a key is not."""
    files = client_files()
    restrict(files["cert_file"], everyone=True)
    with false_server("server", play=Database()) as (address, _):
        plung.connect(address, token=TOKEN, **files).close()
    key = tmp_path / "client.key"
    shutil.copyfile(files["key_file"], key)
    restrict(key, everyone=True)
    files["key_file"] = key
    refused(lambda: plung.connect("tls://127.0.0.1:1", token=TOKEN, **files), "TLS key")


@needs_tls
def test_the_key_of_another_certificate():
    files = {**client_files(), "key_file": client_files("other-client")["key_file"]}
    refused(
        lambda: plung.connect("tls://127.0.0.1:1", token=TOKEN, **files),
        "not the one of the certificate",
    )


# ---- plungctl ----


def doctor(daemon, address, *options):
    setup = daemon.setup
    done = run(
        *("doctor", *setup.store, "--token-file", setup.token_file, "--connect", address),
        *options,
        program="PLUNG_CTL_BIN",
    )
    return done.returncode, done.stdout + done.stderr


@pytest.mark.skipif("PLUNG_CTL_BIN" not in os.environ, reason="no plungctl")
def test_plungctl_over_a_local_socket(start):
    daemon = start(*listening("local"))
    address = daemon.addresses[0]
    good, said = doctor(daemon, address)
    assert good in (0, 3), said
    bad, said = doctor(daemon, address, "--server-user", "S-1-5-19" if WINDOWS else OTHER)
    assert bad not in (0, 3), said
    assert "another user" in said


@needs_tls
@pytest.mark.skipif("PLUNG_CTL_BIN" not in os.environ, reason="no plungctl")
def test_plungctl_over_tls(start):
    daemon = start(*listening("tls"))

    def files(name="client", authority="ca"):
        given = client_files(name, authority)
        return [
            *("--tls-cert", given["cert_file"], "--tls-key", given["key_file"]),
            *("--tls-ca", given["ca_file"]),
        ]

    good, said = doctor(daemon, daemon.addresses[0], *files())
    assert good in (0, 3), said
    for wrong in (
        files("old-client"),
        files(authority="other-ca"),
        [*files(), "--server-name", "elsewhere.example"],
    ):
        bad, said = doctor(daemon, daemon.addresses[0], *wrong)
        assert bad not in (0, 3), said
    daemon.still_works()


# ---- Frameworks ----


def test_the_address_in_a_url(start):
    sqlalchemy = pytest.importorskip("sqlalchemy")
    daemon = start(*listening("local"))
    url = f"plung:///?address={daemon.addresses[0]}&token_file={daemon.setup.token_file}"
    engine = sqlalchemy.create_engine(url)
    with engine.connect() as connection:
        assert connection.exec_driver_sql("SELECT 7").scalar_one() == 7
    engine.dispose()
    for bad in (
        "plung:///",
        "plung://127.0.0.1/?address=pipe:a",
        "plung://127.0.0.1:1/?address=pipe:a",
        "plung:///?address=pipe:a&address=pipe:b",
    ):
        with pytest.raises(sqlalchemy.exc.ArgumentError):
            sqlalchemy.create_engine(bad).connect()


def test_every_daemon_test_can_run():
    """So that CI notices when the programs are not given."""
    if not AVAILABLE:
        missing("PLUNG_DAEMON_BIN")
