"""Stands between the SDK and the daemon and keeps every frame."""

import contextlib
import hashlib
import socket
import threading
import time

import transports

LIMIT = 120  # seconds until a hanging test fails
LONG = 256  # bytes of a payload that are kept as they are


def open_link(place):
    """A connection to the daemon of the kind that the SDK uses."""
    from plung import _address, _links

    target = _links.Target(_address.parse_address(place.address), **place.options)
    return _links.open_link(target, LIMIT)


class Recorder:
    """Passes the bytes of one connection on, unchanged.

        with Recorder(daemon_port) as recorder:
            plung.connect(port=recorder.port, ...)
        recorder.frames  # [("client", type, payload), ("daemon", type, payload), ...]

    A frame is kept before its last byte is passed on, so a request is always in
    the list before its answer.
    """

    def __init__(self, port):
        self.frames = []
        self.rest = {"client": b"", "daemon": b""}  # not a complete frame
        self._daemon_port = port
        self._ends = ()
        self._listener = socket.create_server(("127.0.0.1", 0))
        self._listener.settimeout(LIMIT)
        self.port = self._listener.getsockname()[1]
        self._thread = threading.Thread(target=self._serve)
        self._thread.start()

    def _serve(self):
        try:
            client, _ = self._listener.accept()
        except OSError:
            return
        if self._daemon_port in transports.LISTENING:
            self._serve_other(client)
            return
        with client, socket.create_connection(("127.0.0.1", self._daemon_port)) as daemon:
            self._ends = (client, daemon)
            for end in self._ends:
                end.settimeout(LIMIT)
                end.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            back = threading.Thread(target=self._pass, args=("daemon", daemon, client))
            back.start()
            self._pass("client", client, daemon)
            back.join()

    def _pass(self, side, source, target):
        data = b""
        try:
            while piece := source.recv(1 << 20):
                data = self._keep(side, data + piece)
                with contextlib.suppress(OSError):  # the other direction goes on
                    target.sendall(piece)
        except OSError:
            pass
        self.rest[side] = data
        with contextlib.suppress(OSError):
            target.shutdown(socket.SHUT_WR)

    def _serve_other(self, client):
        """The same for another transport. Only one thread, because a pipe and a TLS
        connection of the SDK are not for two at a time."""
        daemon = open_link(transports.LISTENING[self._daemon_port])
        self._ends = (client,)
        ends = {"client": client, "daemon": daemon}
        data = {"client": b"", "daemon": b""}
        with client, contextlib.closing(daemon):
            while "client" in ends:
                moved = False
                for side, end in list(ends.items()):
                    end.settimeout(0)
                    try:
                        piece = end.recv(1 << 16)
                    except BlockingIOError:
                        continue
                    except OSError:
                        piece = b""
                    moved = True
                    data[side] = self._keep(side, data[side] + piece)
                    target = daemon if side == "client" else client
                    target.settimeout(LIMIT)
                    with contextlib.suppress(OSError):
                        if piece:
                            target.sendall(piece)
                        elif side == "daemon":
                            client.shutdown(socket.SHUT_WR)
                    if not piece:
                        del ends[side]
                if not moved:
                    time.sleep(0.0005)
        self.rest = data

    def _keep(self, side, data):
        """Take the complete frames away."""
        at = 0
        while len(data) >= at + 6:
            end = at + 4 + int.from_bytes(data[at : at + 4], "big")
            if len(data) < end:
                break
            assert data[at + 4] == 1
            self.frames.append((side, data[at + 5], data[at + 6 : end]))
            at = end
        return data[at:]

    def sent_by(self, side):
        return [(kind, payload) for who, kind, payload in self.frames if who == side]

    def summary(self):
        """The frames as text, with a hash in place of a long payload."""
        return [summarize(*frame) for frame in self.frames]

    def __enter__(self):
        return self

    def __exit__(self, kind, *_):
        self._listener.close()
        if kind is not None:  # the test has failed and may have left the connection open
            for end in self._ends:
                with contextlib.suppress(OSError):
                    end.shutdown(socket.SHUT_RDWR)
        self._thread.join(LIMIT)
        assert not self._thread.is_alive()


def summarize(side, kind, payload):
    shown = payload.hex()
    if len(payload) > LONG:
        shown = "sha256:" + hashlib.sha256(payload).hexdigest()
    return f"{side} {kind} {len(payload)} {shown}"
