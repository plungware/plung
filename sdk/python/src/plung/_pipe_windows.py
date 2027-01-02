"""Named pipes of Windows, used like a socket.

Python can open a pipe as a file, but then nothing has a time limit. So every
operation is an overlapped one: started, and then waited for.
"""

from __future__ import annotations

import sys

if sys.platform == "win32":
    import contextlib
    import ctypes
    import math
    import threading
    import time
    from collections.abc import Callable, Iterator
    from ctypes import wintypes

    from ._links import refuse_account, refuse_server
    from ._windows import (
        ADMINISTRATORS,
        GENERIC_READ,
        IDENTIFICATION_ONLY,
        INVALID_HANDLE,
        OPEN_EXISTING,
        POINTER,
        SYSTEM,
        Security,
        check,
        current_user,
        declare,
        find_account,
        kernel32,
        last_error,
    )

    # Not GENERIC_WRITE, which would include the right to add a server end. The
    # daemon gives that to nobody.
    _ACCESS = GENERIC_READ | 0x2
    _FILE_FLAG_OVERLAPPED = 0x40000000
    _SE_KERNEL_OBJECT = 6
    _WAIT_TIMEOUT = 258
    _ERROR_BROKEN_PIPE = 109
    _ERROR_PIPE_BUSY = 231
    _ERROR_PIPE_NOT_CONNECTED = 233
    _ERROR_IO_PENDING = 997
    _PIECE = 64 * 1024
    # Ctrl+C, and close() by another thread, are noticed after this time.
    _STEP = 0.2

    class _Overlapped(ctypes.Structure):
        _fields_ = (
            ("state", ctypes.c_size_t),
            ("transferred", ctypes.c_size_t),
            ("offset", ctypes.c_uint64),
            ("event", wintypes.HANDLE),
        )

    declare(
        kernel32.WriteFile,
        wintypes.BOOL,
        wintypes.HANDLE,
        POINTER,
        wintypes.DWORD,
        wintypes.LPDWORD,
        POINTER,
    )
    declare(
        kernel32.GetOverlappedResult,
        wintypes.BOOL,
        wintypes.HANDLE,
        POINTER,
        wintypes.LPDWORD,
        wintypes.BOOL,
    )
    declare(kernel32.CancelIoEx, wintypes.BOOL, wintypes.HANDLE, POINTER)
    declare(
        kernel32.CreateEventW,
        wintypes.HANDLE,
        POINTER,
        wintypes.BOOL,
        wintypes.BOOL,
        wintypes.LPCWSTR,
    )
    declare(kernel32.WaitForSingleObject, wintypes.DWORD, wintypes.HANDLE, wintypes.DWORD)
    declare(kernel32.WaitNamedPipeW, wintypes.BOOL, wintypes.LPCWSTR, wintypes.DWORD)
    declare(
        kernel32.PeekNamedPipe,
        wintypes.BOOL,
        wintypes.HANDLE,
        POINTER,
        wintypes.DWORD,
        wintypes.LPDWORD,
        wintypes.LPDWORD,
        wintypes.LPDWORD,
    )

    def _milliseconds(deadline: float) -> int:
        """For the next step of a wait that ends at the deadline."""
        return math.ceil(max(0.0, min(_STEP, deadline - time.monotonic())) * 1000)

    class Pipe:
        """The client end of a pipe."""

        def __init__(self, handle: int) -> None:
            self._lock = threading.Lock()  # held while an operation runs
            self._ending = False
            self._timeout = 0.0
            self._handle: int | None = None
            self._event: int | None = None
            self._buffer = ctypes.create_string_buffer(_PIECE)
            self._event = kernel32.CreateEventW(None, True, False, None)
            check(self._event or 0)
            self._handle = handle  # the last step: from here on, it is ours to close

        def settimeout(self, value: float, /) -> None:
            """Limit for each of the next calls."""
            self._timeout = value

        def _wait(self, deadline: float) -> None:
            while True:
                result = kernel32.WaitForSingleObject(self._event, _milliseconds(deadline))
                if result == 0:
                    return
                if result != _WAIT_TIMEOUT:
                    raise last_error()
                if self._ending:
                    raise ConnectionAbortedError
                if time.monotonic() >= deadline:
                    raise TimeoutError

        @contextlib.contextmanager
        def _using(self) -> Iterator[int]:
            """The handle, which nobody closes meanwhile."""
            try:
                with self._lock:
                    if self._ending or self._handle is None:
                        raise ConnectionAbortedError
                    yield self._handle
            finally:
                self._close_if_ending()

        def _run(self, start: Callable[[int, object], int]) -> int:
            """Run one operation and return the number of bytes."""
            operation = _Overlapped(event=self._event)
            where = ctypes.byref(operation)
            count = wintypes.DWORD()
            with self._using() as handle:
                finished = False
                try:
                    if not start(handle, where):
                        if ctypes.get_last_error() != _ERROR_IO_PENDING:
                            raise last_error()
                        self._wait(time.monotonic() + self._timeout)
                    finished = True
                finally:
                    # Whatever happened: Windows must be done with the memory. If
                    # there is nothing to cancel, it is.
                    if not finished and kernel32.CancelIoEx(handle, where):
                        kernel32.GetOverlappedResult(handle, where, ctypes.byref(count), True)
                check(kernel32.GetOverlappedResult(handle, where, ctypes.byref(count), True))
            return count.value

        def _is_empty(self) -> bool:
            waiting = wintypes.DWORD()
            with self._using() as handle:
                check(
                    kernel32.PeekNamedPipe(handle, None, 0, None, ctypes.byref(waiting), None)
                )
            return waiting.value == 0

        def recv(self, size: int, /) -> bytes:
            """Some bytes, or none if the server has closed the pipe."""
            length = min(size, _PIECE)
            try:
                if self._timeout <= 0 and self._is_empty():
                    raise BlockingIOError
                count = self._run(
                    lambda pipe, operation: kernel32.ReadFile(
                        pipe, self._buffer, length, None, operation
                    )
                )
            except OSError as error:
                if error.winerror in (_ERROR_BROKEN_PIPE, _ERROR_PIPE_NOT_CONNECTED):
                    return b""
                raise
            return ctypes.string_at(self._buffer, count)

        def sendall(self, data: bytes, /) -> None:
            """Send everything; the limit is for all of it."""
            sent = self._run(
                lambda pipe, operation: kernel32.WriteFile(
                    pipe, data, len(data), None, operation
                )
            )
            if sent != len(data):
                raise ConnectionResetError

        def _close_if_ending(self) -> None:
            if self._ending and self._lock.acquire(blocking=False):
                try:
                    for handle in (self._handle, self._event):
                        if handle:
                            kernel32.CloseHandle(handle)
                    self._handle = self._event = None
                finally:
                    self._lock.release()

        def close(self) -> None:
            """Close the pipe. If another thread waits for it, that one does."""
            self._ending = True
            self._close_if_ending()

        def __del__(self) -> None:
            self.close()

    def _open_handle(path: str, deadline: float) -> int:
        while True:
            handle: int | None = kernel32.CreateFileW(
                path,
                _ACCESS,
                0,
                None,
                OPEN_EXISTING,
                _FILE_FLAG_OVERLAPPED | IDENTIFICATION_ONLY,
                None,
            )
            if handle is not None and handle != INVALID_HANDLE:
                return handle
            error = last_error()
            if error.winerror != _ERROR_PIPE_BUSY:
                raise error
            if time.monotonic() >= deadline:
                raise TimeoutError
            # Another client was faster, and the daemon makes the next end.
            kernel32.WaitNamedPipeW(path, max(1, _milliseconds(deadline)))

    def open_pipe(name: str, server_user: str | int | None, timeout: float) -> Pipe:
        """Connect to a pipe of this machine and check who owns it."""
        if server_user is None:
            expected = {current_user(), SYSTEM, ADMINISTRATORS}
        else:
            expected = {find_account(str(server_user))}
            if "" in expected:
                raise refuse_account()
        path = "\\\\.\\pipe\\" + name
        handle = _open_handle(path, time.monotonic() + timeout)
        try:
            pipe = Pipe(handle)
        except BaseException:
            kernel32.CloseHandle(handle)
            raise
        try:
            with Security(handle, _SE_KERNEL_OBJECT) as security:
                if security.owner() not in expected:
                    raise refuse_server()
        except BaseException:
            pipe.close()
            raise
        return pipe
