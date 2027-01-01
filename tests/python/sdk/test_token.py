"""The token file: its format, and the same permissions that the daemon wants."""

import base64
import os
import subprocess
import sys

import pytest

import plung
from plung._token import read_token
from plung_daemon import WINDOWS, restrict, write_secret

TOKEN = bytes(range(7, 39))


@pytest.fixture
def path(tmp_path):
    file = tmp_path / "client_secret"
    write_secret(file, TOKEN)
    return file


def refused(path):
    with pytest.raises(plung.OperationalError) as caught:
        read_token(path)
    return str(caught.value)


def rewrite(path, text):
    path.write_bytes(text)
    restrict(path)


def test_a_good_file(path):
    assert read_token(path) == read_token(str(path)) == TOKEN


GOOD = base64.b64encode(TOKEN)


@pytest.mark.parametrize(
    "text",
    [
        b"",
        GOOD + b"\n",
        b" " + GOOD,
        GOOD[:-1],
        GOOD + b"=",
        GOOD + GOOD,
        b"\xef\xbb\xbf" + GOOD,
        base64.b64encode(TOKEN[:31]),
        base64.b64encode(TOKEN + b"x"),
        TOKEN,
        b"*" * 44,
        GOOD[:20] + b"\n" + GOOD[21:],
        base64.b64encode(b"\xff" * 32).replace(b"/", b"_"),
        GOOD[:42] + bytes([GOOD[42] + 1]) + b"=",  # other bits in the unused part
    ],
    ids=range(14),
)
def test_another_format(path, text):
    rewrite(path, text)
    message = refused(path)
    assert "base64" in message
    assert GOOD.decode()[:20] not in message


def test_a_missing_file(tmp_path):
    assert "cannot be opened" in refused(tmp_path / "nothing")


def test_a_directory(tmp_path):
    refused(tmp_path)


def test_readable_for_others(path):
    restrict(path, everyone=True)
    assert "only this user" in refused(path)


def test_connect_reads_the_file_before_it_connects(path):
    restrict(path, everyone=True)
    with pytest.raises(plung.OperationalError, match="only this user"):
        plung.connect(port=1, token_file=path)


@pytest.mark.skipif(WINDOWS, reason="modes and links of Linux")
class TestLinux:
    @pytest.mark.parametrize("mode", [0o400, 0o640, 0o604, 0o660, 0o700, 0o4600, 0o000])
    def test_mode(self, path, mode):
        path.chmod(mode)
        refused(path)

    def test_symbolic_link(self, path, tmp_path):
        link = tmp_path / "link"
        link.symlink_to(path)
        refused(link)

    def test_fifo_does_not_block(self, tmp_path):
        fifo = tmp_path / "fifo"
        os.mkfifo(fifo, 0o600)
        refused(fifo)

    def test_device(self):
        refused("/dev/null")

    def test_owner(self, path, monkeypatch):
        owner = path.stat().st_uid
        if owner == 0:
            # Root may own the file, whoever reads it; somebody else may not.
            monkeypatch.setattr(os, "geteuid", lambda: 12345)
            assert read_token(path) == TOKEN
            monkeypatch.undo()
            os.chown(path, 12345, 12345)
        else:
            monkeypatch.setattr(os, "geteuid", lambda: owner + 1)
        refused(path)


@pytest.mark.skipif(not WINDOWS, reason="access lists of Windows")
class TestWindows:
    def grant(self, path, *entries):
        subprocess.run(
            ["icacls", str(path), "/inheritance:r", "/grant:r", *entries],
            check=True,
            capture_output=True,
        )

    @pytest.mark.parametrize(
        "entry", ["*S-1-1-0:R", "*S-1-5-32-545:R", "*S-1-5-11:(WD)", "*S-1-1-0:(WO)"]
    )
    def test_others_have_any_right(self, path, entry):
        self.grant(path, "*S-1-3-4:F", entry)
        assert "only this user" in refused(path)

    def test_system_and_administrators_may_have_access(self, path):
        self.grant(path, "*S-1-3-4:F", "*S-1-5-18:F", "*S-1-5-32-544:F")
        assert read_token(path) == TOKEN

    def test_inherited_rights(self, tmp_path):
        file = tmp_path / "inherits"
        file.write_bytes(GOOD)
        subprocess.run(
            ["icacls", str(tmp_path), "/grant", "*S-1-1-0:(OI)R"],
            check=True,
            capture_output=True,
        )
        refused(file)


def test_this_module_runs_on_a_known_system():
    assert sys.platform in ("win32", "linux")
