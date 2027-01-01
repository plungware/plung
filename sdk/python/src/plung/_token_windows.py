"""Windows half of the token file check, with the rules of the daemon.

The access list may name only the current user, the system, administrators and
"owner rights". Everything else, also what cannot be read or understood, is a
refusal.
"""

from __future__ import annotations

import sys

if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

    _GENERIC_READ = 0x80000000
    _FILE_SHARE_READ = 0x1
    _OPEN_EXISTING = 3
    _FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
    _SECURITY_SQOS_PRESENT = 0x00100000
    _SECURITY_IDENTIFICATION = 0x00010000
    _INVALID_HANDLE = ctypes.c_void_p(-1).value
    _FILE_TYPE_DISK = 1
    _DIRECTORY_OR_LINK = 0x10 | 0x400
    _SE_FILE_OBJECT = 1
    _OWNER_AND_DACL = 0x1 | 0x4
    _TOKEN_QUERY = 0x8
    _TOKEN_USER = 1
    _ACL_SIZE_INFORMATION = 2
    _ACCESS_ALLOWED = 0
    _ACCESS_DENIED = 1
    _SID_IN_ENTRY = 8  # behind the header and the access mask

    _SYSTEM = "S-1-5-18"
    _ADMINISTRATORS = "S-1-5-32-544"
    _OWNER_RIGHTS = "S-1-3-4"

    class _FileInformation(ctypes.Structure):
        _fields_ = (
            ("attributes", wintypes.DWORD),
            ("times", wintypes.FILETIME * 3),
            ("volume", wintypes.DWORD),
            ("size", wintypes.DWORD * 2),
            ("links", wintypes.DWORD),
            ("index", wintypes.DWORD * 2),
        )

    class _AclSize(ctypes.Structure):
        _fields_ = (
            ("count", wintypes.DWORD),
            ("used", wintypes.DWORD),
            ("free", wintypes.DWORD),
        )

    _POINTER = ctypes.c_void_p
    _OUT = ctypes.POINTER(ctypes.c_void_p)
    _SIGNATURES = (
        (
            _kernel32.CreateFileW,
            wintypes.HANDLE,
            (
                wintypes.LPCWSTR,
                wintypes.DWORD,
                wintypes.DWORD,
                _POINTER,
                wintypes.DWORD,
                wintypes.DWORD,
                wintypes.HANDLE,
            ),
        ),
        (_kernel32.CloseHandle, wintypes.BOOL, (wintypes.HANDLE,)),
        (_kernel32.GetFileType, wintypes.DWORD, (wintypes.HANDLE,)),
        (
            _kernel32.GetFileInformationByHandle,
            wintypes.BOOL,
            (wintypes.HANDLE, ctypes.POINTER(_FileInformation)),
        ),
        (
            _kernel32.ReadFile,
            wintypes.BOOL,
            (wintypes.HANDLE, _POINTER, wintypes.DWORD, wintypes.LPDWORD, _POINTER),
        ),
        (_kernel32.GetCurrentProcess, wintypes.HANDLE, ()),
        (_kernel32.LocalFree, _POINTER, (_POINTER,)),
        (
            _advapi32.GetSecurityInfo,
            wintypes.DWORD,
            (
                wintypes.HANDLE,
                ctypes.c_int,
                wintypes.DWORD,
                _OUT,
                _POINTER,
                _OUT,
                _POINTER,
                _OUT,
            ),
        ),
        (
            _advapi32.OpenProcessToken,
            wintypes.BOOL,
            (wintypes.HANDLE, wintypes.DWORD, wintypes.PHANDLE),
        ),
        (
            _advapi32.GetTokenInformation,
            wintypes.BOOL,
            (wintypes.HANDLE, ctypes.c_int, _POINTER, wintypes.DWORD, wintypes.LPDWORD),
        ),
        (_advapi32.IsValidSid, wintypes.BOOL, (_POINTER,)),
        (_advapi32.ConvertSidToStringSidW, wintypes.BOOL, (_POINTER, _OUT)),
        (
            _advapi32.GetAclInformation,
            wintypes.BOOL,
            (_POINTER, _POINTER, wintypes.DWORD, ctypes.c_int),
        ),
        (_advapi32.GetAce, wintypes.BOOL, (_POINTER, wintypes.DWORD, _OUT)),
    )
    for _function, _result, _arguments in _SIGNATURES:
        _function.restype = _result
        _function.argtypes = _arguments

    def _check(succeeded: int) -> None:
        if not succeeded:
            raise ctypes.WinError(ctypes.get_last_error())

    def _account(sid: int | None) -> str:
        """The text form of an account, or "" for one that is not valid."""
        if not sid or not _advapi32.IsValidSid(sid):
            return ""
        text = ctypes.c_void_p()
        _check(_advapi32.ConvertSidToStringSidW(sid, ctypes.byref(text)))
        try:
            return ctypes.wstring_at(text.value or 0)
        finally:
            _kernel32.LocalFree(text)

    def _current_user() -> str:
        token = wintypes.HANDLE()
        _check(
            _advapi32.OpenProcessToken(
                _kernel32.GetCurrentProcess(), _TOKEN_QUERY, ctypes.byref(token)
            )
        )
        try:
            # A pointer to the account, its attributes and the account itself.
            data = (ctypes.c_void_p * 32)()
            used = wintypes.DWORD()
            _check(
                _advapi32.GetTokenInformation(
                    token, _TOKEN_USER, data, ctypes.sizeof(data), ctypes.byref(used)
                )
            )
            return _account(data[0])
        finally:
            _kernel32.CloseHandle(token)

    def _is_private_list(dacl: int | None, trusted: set[str]) -> bool:
        size = _AclSize()
        if not dacl:  # without a list, everybody has full access
            return False
        _check(
            _advapi32.GetAclInformation(
                dacl, ctypes.byref(size), ctypes.sizeof(size), _ACL_SIZE_INFORMATION
            )
        )
        for i in range(size.count):
            entry = ctypes.c_void_p()
            _check(_advapi32.GetAce(dacl, i, ctypes.byref(entry)))
            address = entry.value or 0
            kind = ctypes.c_ubyte.from_address(address).value
            if kind == _ACCESS_DENIED:
                continue  # can only take access away
            if kind != _ACCESS_ALLOWED or _account(address + _SID_IN_ENTRY) not in trusted:
                return False
        return True

    def _is_private(file: int) -> bool:
        information = _FileInformation()
        if _kernel32.GetFileType(file) != _FILE_TYPE_DISK:
            return False
        _check(_kernel32.GetFileInformationByHandle(file, ctypes.byref(information)))
        if information.attributes & _DIRECTORY_OR_LINK:
            return False
        owner, dacl, descriptor = ctypes.c_void_p(), ctypes.c_void_p(), ctypes.c_void_p()
        failed = _advapi32.GetSecurityInfo(
            file,
            _SE_FILE_OBJECT,
            _OWNER_AND_DACL,
            ctypes.byref(owner),
            None,
            ctypes.byref(dacl),
            None,
            ctypes.byref(descriptor),
        )
        if failed:
            return False
        try:
            owners = {_current_user(), _SYSTEM, _ADMINISTRATORS}
            return _account(owner.value) in owners and _is_private_list(
                dacl.value, owners | {_OWNER_RIGHTS}
            )
        finally:
            _kernel32.LocalFree(descriptor)

    def read_private_file(path: str) -> bytes:
        """The start of the file, after a check of its owner and access list."""
        from ._token import READ_LENGTH, refuse_permissions

        # Opens a link itself instead of its target, and does not let the server
        # end act as this user in case the path names a pipe.
        flags = (
            _FILE_FLAG_OPEN_REPARSE_POINT | _SECURITY_SQOS_PRESENT | _SECURITY_IDENTIFICATION
        )
        file = _kernel32.CreateFileW(
            path, _GENERIC_READ, _FILE_SHARE_READ, None, _OPEN_EXISTING, flags, None
        )
        if file in (None, _INVALID_HANDLE):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            if not _is_private(file):
                raise refuse_permissions()
            text = ctypes.create_string_buffer(READ_LENGTH)
            count = wintypes.DWORD()
            _check(_kernel32.ReadFile(file, text, READ_LENGTH, ctypes.byref(count), None))
            return text.raw[: count.value]
        finally:
            _kernel32.CloseHandle(file)
