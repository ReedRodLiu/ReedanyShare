"""Windows Credential Manager access for the user's own AnyShare password."""

from __future__ import annotations

import ctypes
import hashlib
import os
from ctypes import wintypes


_CRED_TYPE_GENERIC = 1
_CRED_PERSIST_LOCAL_MACHINE = 2
_ERROR_NOT_FOUND = 1168


class _CREDENTIALW(ctypes.Structure):
    _fields_ = [
        ("Flags", wintypes.DWORD),
        ("Type", wintypes.DWORD),
        ("TargetName", wintypes.LPWSTR),
        ("Comment", wintypes.LPWSTR),
        ("LastWritten", wintypes.FILETIME),
        ("CredentialBlobSize", wintypes.DWORD),
        ("CredentialBlob", ctypes.POINTER(ctypes.c_ubyte)),
        ("Persist", wintypes.DWORD),
        ("AttributeCount", wintypes.DWORD),
        ("Attributes", ctypes.c_void_p),
        ("TargetAlias", wintypes.LPWSTR),
        ("UserName", wintypes.LPWSTR),
    ]


def _target_name(server_url: str, username: str) -> str:
    identity = f"{server_url}\0{username}".encode("utf-8")
    return "AnyShareBidirSync:v1:" + hashlib.sha256(identity).hexdigest()


class WindowsCredentialStore:
    """Store credentials under the current Windows user's Credential Manager."""

    def __init__(self, server_url: str, username: str) -> None:
        if os.name != "nt":
            raise OSError("Windows Credential Manager is available only on Windows")
        self.server_url = server_url
        self.username = username
        self.target = _target_name(server_url, username)
        self._advapi = ctypes.WinDLL("Advapi32.dll", use_last_error=True)
        self._advapi.CredWriteW.argtypes = (ctypes.POINTER(_CREDENTIALW), wintypes.DWORD)
        self._advapi.CredWriteW.restype = wintypes.BOOL
        self._advapi.CredReadW.argtypes = (
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.POINTER(ctypes.POINTER(_CREDENTIALW)),
        )
        self._advapi.CredReadW.restype = wintypes.BOOL
        self._advapi.CredDeleteW.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD)
        self._advapi.CredDeleteW.restype = wintypes.BOOL
        self._advapi.CredFree.argtypes = (ctypes.c_void_p,)
        self._advapi.CredFree.restype = None

    def store_password(self, password: str) -> None:
        if not isinstance(password, str) or not password:
            raise ValueError("password must not be empty")
        blob = bytearray(password.encode("utf-8"))
        buffer = (ctypes.c_ubyte * len(blob)).from_buffer(blob)
        credential = _CREDENTIALW()
        credential.Type = _CRED_TYPE_GENERIC
        credential.TargetName = self.target
        credential.Comment = "AnyShare Bidir Sync user credential"
        credential.CredentialBlobSize = len(blob)
        credential.CredentialBlob = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_ubyte))
        credential.Persist = _CRED_PERSIST_LOCAL_MACHINE
        credential.UserName = self.username
        try:
            if not self._advapi.CredWriteW(ctypes.byref(credential), 0):
                raise OSError(ctypes.get_last_error(), "Credential Manager write failed")
        finally:
            for index in range(len(blob)):
                blob[index] = 0

    def read_password(self) -> str | None:
        pointer = ctypes.POINTER(_CREDENTIALW)()
        if not self._advapi.CredReadW(self.target, _CRED_TYPE_GENERIC, 0, ctypes.byref(pointer)):
            error = ctypes.get_last_error()
            if error == _ERROR_NOT_FOUND:
                return None
            raise OSError(error, "Credential Manager read failed")
        try:
            credential = pointer.contents
            raw = ctypes.string_at(credential.CredentialBlob, credential.CredentialBlobSize)
            return raw.decode("utf-8")
        finally:
            self._advapi.CredFree(pointer)

    def delete(self) -> bool:
        if self._advapi.CredDeleteW(self.target, _CRED_TYPE_GENERIC, 0):
            return True
        error = ctypes.get_last_error()
        if error == _ERROR_NOT_FOUND:
            return False
        raise OSError(error, "Credential Manager delete failed")
