"""What the SDK needs of Windows itself: accounts, and who owns a handle."""

from __future__ import annotations

import sys

if sys.platform == "win32":
    import ctypes
    import re
    from ctypes import wintypes
    from typing import Any

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

    SYSTEM = "S-1-5-18"
    ADMINISTRATORS = "S-1-5-32-544"
    OWNER_RIGHTS = "S-1-3-4"

    GENERIC_READ = 0x80000000
    OPEN_EXISTING = 3
    # The server end of a pipe may learn who this is, but not act as this user.
    IDENTIFICATION_ONLY = 0x00100000 | 0x00010000
    INVALID_HANDLE = ctypes.c_void_p(-1).value

    _TOKEN_QUERY = 0x8
    _TOKEN_USER = 1
    _OWNER_AND_DACL = 0x1 | 0x4
    _ACCOUNT_KINDS = (1, 2, 4, 5)  # user, group, alias, well-known group

    POINTER = ctypes.c_void_p
    OUT = ctypes.POINTER(ctypes.c_void_p)

    def declare(function: Any, result: Any, *arguments: Any) -> None:
        """Say what a function takes and returns."""
        function.restype = result
        function.argtypes = arguments

    declare(
        kernel32.CreateFileW,
        wintypes.HANDLE,
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        POINTER,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    )
    declare(
        kernel32.ReadFile,
        wintypes.BOOL,
        wintypes.HANDLE,
        POINTER,
        wintypes.DWORD,
        wintypes.LPDWORD,
        POINTER,
    )
    declare(kernel32.CloseHandle, wintypes.BOOL, wintypes.HANDLE)
    declare(kernel32.GetCurrentProcess, wintypes.HANDLE)
    declare(kernel32.LocalFree, POINTER, POINTER)
    declare(
        advapi32.GetSecurityInfo,
        wintypes.DWORD,
        wintypes.HANDLE,
        ctypes.c_int,
        wintypes.DWORD,
        OUT,
        POINTER,
        OUT,
        POINTER,
        OUT,
    )
    declare(
        advapi32.OpenProcessToken,
        wintypes.BOOL,
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.PHANDLE,
    )
    declare(
        advapi32.GetTokenInformation,
        wintypes.BOOL,
        wintypes.HANDLE,
        ctypes.c_int,
        POINTER,
        wintypes.DWORD,
        wintypes.LPDWORD,
    )
    declare(advapi32.IsValidSid, wintypes.BOOL, POINTER)
    declare(advapi32.ConvertSidToStringSidW, wintypes.BOOL, POINTER, OUT)
    declare(
        advapi32.LookupAccountNameW,
        wintypes.BOOL,
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        POINTER,
        wintypes.LPDWORD,
        wintypes.LPWSTR,
        wintypes.LPDWORD,
        wintypes.LPDWORD,
    )

    def last_error() -> OSError:
        """The exception for the last call that failed."""
        return ctypes.WinError(ctypes.get_last_error())

    def check(succeeded: int) -> None:
        """Raise OSError if a call has failed."""
        if not succeeded:
            raise last_error()

    def account_text(sid: int | None) -> str:
        """The text form of an account, or "" for one that is not valid."""
        if not sid or not advapi32.IsValidSid(sid):
            return ""
        text = ctypes.c_void_p()
        check(advapi32.ConvertSidToStringSidW(sid, ctypes.byref(text)))
        try:
            return ctypes.wstring_at(text.value or 0)
        finally:
            kernel32.LocalFree(text)

    def current_user() -> str:
        """The account of this process."""
        token = wintypes.HANDLE()
        check(
            advapi32.OpenProcessToken(
                kernel32.GetCurrentProcess(), _TOKEN_QUERY, ctypes.byref(token)
            )
        )
        try:
            # A pointer to the account, its attributes and the account itself.
            data = (ctypes.c_void_p * 32)()
            used = wintypes.DWORD()
            check(
                advapi32.GetTokenInformation(
                    token, _TOKEN_USER, data, ctypes.sizeof(data), ctypes.byref(used)
                )
            )
            return account_text(data[0])
        finally:
            kernel32.CloseHandle(token)

    def find_account(name: str) -> str:
        """The text form of an account given by name or in that form already, or ""
        if there is none."""
        if re.fullmatch(r"S-1(-[0-9]+)+", name):
            return name
        sid = ctypes.create_string_buffer(68)
        domain = ctypes.create_unicode_buffer(256)
        sid_size, domain_size = wintypes.DWORD(len(sid)), wintypes.DWORD(len(domain))
        kind = wintypes.DWORD()
        found = advapi32.LookupAccountNameW(
            None,
            name,
            sid,
            ctypes.byref(sid_size),
            domain,
            ctypes.byref(domain_size),
            ctypes.byref(kind),
        )
        # Names of computers and domains are found as well.
        if not found or kind.value not in _ACCOUNT_KINDS:
            return ""
        return account_text(ctypes.addressof(sid))

    class Security:
        """Owner and access list of an open handle, while the block runs."""

        def __init__(self, handle: int, object_type: int) -> None:
            owner, dacl = ctypes.c_void_p(), ctypes.c_void_p()
            self._descriptor = ctypes.c_void_p()
            failed = advapi32.GetSecurityInfo(
                handle,
                object_type,
                _OWNER_AND_DACL,
                ctypes.byref(owner),
                None,
                ctypes.byref(dacl),
                None,
                ctypes.byref(self._descriptor),
            )
            if failed:
                raise ctypes.WinError(failed)
            self._owner = owner.value
            self.dacl = dacl.value

        def __enter__(self) -> Security:
            return self

        def __exit__(self, *_: object) -> None:
            kernel32.LocalFree(self._descriptor)

        def owner(self) -> str:
            """The text form of the owner."""
            return account_text(self._owner)
