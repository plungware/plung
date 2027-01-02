"""Windows half of the file checks, with the rules of the daemon.

The access list may name only the current user, the system, administrators and
"owner rights". Everything else, also what cannot be read or understood, is a
refusal. In a file that is no secret, others may have the right to read.
"""

from __future__ import annotations

import sys

if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    from ._windows import (
        ADMINISTRATORS,
        GENERIC_READ,
        IDENTIFICATION_ONLY,
        INVALID_HANDLE,
        OPEN_EXISTING,
        OUT,
        OWNER_RIGHTS,
        POINTER,
        SYSTEM,
        Security,
        account_text,
        advapi32,
        check,
        current_user,
        declare,
        kernel32,
        last_error,
    )

    _FILE_SHARE_READ = 0x1
    _FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
    _FILE_TYPE_DISK = 1
    _DIRECTORY_OR_LINK = 0x10 | 0x400
    _SE_FILE_OBJECT = 1
    _ACL_SIZE_INFORMATION = 2
    _ACCESS_ALLOWED = 0
    _ACCESS_DENIED = 1
    _MASK_IN_ENTRY = 4  # behind the header
    _SID_IN_ENTRY = 8  # behind the mask

    _ANY_ACCESS = 0xFFFFFFFF
    # Write or append data, extended attributes and attributes; delete, change the
    # access list or the owner; and the generic rights that contain these.
    _CHANGE_ACCESS = 0x2 | 0x4 | 0x10 | 0x100 | 0xD0000 | 0x52000000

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

    declare(kernel32.GetFileType, wintypes.DWORD, wintypes.HANDLE)
    declare(
        kernel32.GetFileInformationByHandle,
        wintypes.BOOL,
        wintypes.HANDLE,
        ctypes.POINTER(_FileInformation),
    )
    declare(
        advapi32.GetAclInformation,
        wintypes.BOOL,
        POINTER,
        POINTER,
        wintypes.DWORD,
        ctypes.c_int,
    )
    declare(advapi32.GetAce, wintypes.BOOL, POINTER, wintypes.DWORD, OUT)

    def _is_private_list(dacl: int | None, trusted: set[str], rights: int) -> bool:
        """Whether only trusted accounts have any of these rights."""
        size = _AclSize()
        if not dacl:  # without a list, everybody has full access
            return False
        check(
            advapi32.GetAclInformation(
                dacl, ctypes.byref(size), ctypes.sizeof(size), _ACL_SIZE_INFORMATION
            )
        )
        for i in range(size.count):
            entry = ctypes.c_void_p()
            check(advapi32.GetAce(dacl, i, ctypes.byref(entry)))
            address = entry.value or 0
            kind = ctypes.c_ubyte.from_address(address).value
            if kind == _ACCESS_DENIED:
                continue  # can only take access away
            if kind != _ACCESS_ALLOWED:
                return False
            mask = wintypes.DWORD.from_address(address + _MASK_IN_ENTRY).value
            if mask & rights and account_text(address + _SID_IN_ENTRY) not in trusted:
                return False
        return True

    def _is_private(file: int, rights: int) -> bool:
        information = _FileInformation()
        if kernel32.GetFileType(file) != _FILE_TYPE_DISK:
            return False
        check(kernel32.GetFileInformationByHandle(file, ctypes.byref(information)))
        if information.attributes & _DIRECTORY_OR_LINK:
            return False
        owners = {current_user(), SYSTEM, ADMINISTRATORS}
        with Security(file, _SE_FILE_OBJECT) as security:
            return security.owner() in owners and _is_private_list(
                security.dacl, owners | {OWNER_RIGHTS}, rights
            )

    def read_checked_file(path: str, size: int, *, secret: bool) -> bytes | None:
        """The start of the file, or None if others may read it (if it is a secret)
        or change it."""
        # Opens a link itself instead of its target. The path might name a pipe.
        flags = _FILE_FLAG_OPEN_REPARSE_POINT | IDENTIFICATION_ONLY
        file = kernel32.CreateFileW(
            path, GENERIC_READ, _FILE_SHARE_READ, None, OPEN_EXISTING, flags, None
        )
        if file in (None, INVALID_HANDLE):
            raise last_error()
        try:
            if not _is_private(file, _ANY_ACCESS if secret else _CHANGE_ACCESS):
                return None
            text = ctypes.create_string_buffer(size)
            count = wintypes.DWORD()
            check(kernel32.ReadFile(file, text, size, ctypes.byref(count), None))
            return text.raw[: count.value]
        finally:
            kernel32.CloseHandle(file)
