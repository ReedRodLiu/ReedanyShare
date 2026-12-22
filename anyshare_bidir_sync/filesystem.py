"""Local filesystem endpoint with conservative symlink/reparse handling."""

from __future__ import annotations

import errno
import os
import re
import stat
import uuid
from pathlib import Path
from .endpoint import (
    ConcurrentModificationError,
    EndpointVerificationError,
    SyncError,
    UnsafePathError,
    is_conflict_path,
    sha256_bytes,
    validate_relative_path,
    validate_sha256,
)


_FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
_CONFLICT_DIR = ".anyshare-sync-conflicts"
_TEMP_NAME = re.compile(r"^\.anyshare-sync-[0-9a-f]{32}\.tmp$")


def _is_reparse(stat_result: os.stat_result) -> bool:
    return stat.S_ISLNK(stat_result.st_mode) or bool(
        getattr(stat_result, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT
    )


def _same_file_identity(left: os.stat_result, right: os.stat_result) -> bool:
    return (
        left.st_dev == right.st_dev
        and left.st_ino == right.st_ino
        and stat.S_IFMT(left.st_mode) == stat.S_IFMT(right.st_mode)
    )


def _open_readonly_without_following_reparse(path: Path) -> int:
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    if os.name != "nt" or getattr(os, "O_NOFOLLOW", 0):
        flags |= getattr(os, "O_NOFOLLOW", 0)
        return os.open(path, flags)

    # O_NOFOLLOW is not exposed by the Windows CRT. Open the directory entry
    # itself with FILE_FLAG_OPEN_REPARSE_POINT, inspect its attributes, then
    # transfer the verified handle into a Python file descriptor.
    import ctypes
    import msvcrt
    from ctypes import wintypes

    class _FileAttributeTagInfo(ctypes.Structure):
        _fields_ = (("FileAttributes", wintypes.DWORD), ("ReparseTag", wintypes.DWORD))

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    create_file = kernel32.CreateFileW
    create_file.argtypes = (
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    )
    create_file.restype = wintypes.HANDLE
    get_info = kernel32.GetFileInformationByHandleEx
    get_info.argtypes = (
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
    )
    get_info.restype = wintypes.BOOL
    close_handle = kernel32.CloseHandle
    close_handle.argtypes = (wintypes.HANDLE,)
    close_handle.restype = wintypes.BOOL

    handle = create_file(
        os.fspath(path),
        0x80000000,  # GENERIC_READ
        0x00000001 | 0x00000002 | 0x00000004,  # SHARE_READ | SHARE_WRITE | SHARE_DELETE
        None,
        3,  # OPEN_EXISTING
        0x00200000 | 0x08000000,  # OPEN_REPARSE_POINT | SEQUENTIAL_SCAN
        None,
    )
    invalid_handle = wintypes.HANDLE(-1).value
    if handle == invalid_handle:
        error = ctypes.get_last_error()
        if error in (2, 3):
            raise FileNotFoundError(error, "file disappeared before it could be opened", os.fspath(path))
        raise ctypes.WinError(error)

    tag_info = _FileAttributeTagInfo()
    try:
        if not get_info(handle, 9, ctypes.byref(tag_info), ctypes.sizeof(tag_info)):
            raise ctypes.WinError(ctypes.get_last_error())
        if tag_info.FileAttributes & _FILE_ATTRIBUTE_REPARSE_POINT:
            raise UnsafePathError("refusing to open a symlink or reparse point")
        descriptor = msvcrt.open_osfhandle(int(handle), flags)
        # open_osfhandle transfers ownership to the CRT descriptor.
        return descriptor
    except BaseException:
        close_handle(handle)
        raise


class FilesystemEndpoint:
    """A local root that skips reparse entries and refuses unsafe traversals.

    The reserved ``.anyshare-sync-conflicts`` tree is excluded from ordinary
    file listing. The sync engine can still write and verify files there by
    using the normal safe relative-path methods.
    """

    conflict_directory = _CONFLICT_DIR

    def __init__(
        self,
        root: str | os.PathLike[str],
        *,
        max_file_bytes: int | None = None,
    ) -> None:
        candidate = Path(root).expanduser()
        if not candidate.is_absolute():
            candidate = Path.cwd() / candidate
        # abspath normalizes lexical ``.``/``..`` without resolving links.
        self.root = Path(os.path.abspath(os.fspath(candidate)))
        self._identity = "filesystem:" + os.path.normcase(os.fspath(self.root))
        if max_file_bytes is not None and (
            isinstance(max_file_bytes, bool)
            or not isinstance(max_file_bytes, int)
            or max_file_bytes <= 0
        ):
            raise ValueError("max_file_bytes must be a positive integer")
        self.max_file_bytes = max_file_bytes

    @property
    def identity(self) -> str:
        return self._identity

    def list_files(self) -> list[str]:
        if not self._prepare_root(create=False):
            return []
        result: list[str] = []

        def visit(directory: Path, prefix: str) -> None:
            self._assert_directory(directory)
            try:
                with os.scandir(directory) as entries:
                    names = sorted(entries, key=lambda item: item.name.casefold())
                    for entry in names:
                        try:
                            item_stat = entry.stat(follow_symlinks=False)
                        except FileNotFoundError as exc:
                            raise ConcurrentModificationError(
                                "a directory entry changed during enumeration"
                            ) from exc
                        if _is_reparse(item_stat):
                            continue
                        if _TEMP_NAME.fullmatch(entry.name):
                            # A crash can leave an unpublished same-directory
                            # staging file. Never treat it as user content.
                            continue
                        relative = f"{prefix}/{entry.name}" if prefix else entry.name
                        safe = validate_relative_path(relative)
                        if is_conflict_path(safe):
                            continue
                        if stat.S_ISDIR(item_stat.st_mode):
                            visit(Path(entry.path), safe)
                        elif stat.S_ISREG(item_stat.st_mode):
                            if self.max_file_bytes is not None and item_stat.st_size > self.max_file_bytes:
                                raise SyncError("local file exceeds the configured per-file limit")
                            result.append(safe)
            except OSError as exc:
                raise SyncError("could not enumerate the local endpoint") from exc

        visit(self.root, "")
        return sorted(result)

    def read_bytes(self, relative_path: str) -> bytes:
        safe = validate_relative_path(relative_path)
        target = self._target(safe)
        self._assert_parent_chain(safe, create=False)
        try:
            before = target.lstat()
        except FileNotFoundError:
            raise FileNotFoundError(safe) from None
        self._assert_regular_file(before, safe)
        try:
            descriptor = _open_readonly_without_following_reparse(target)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.EMLINK):
                raise UnsafePathError("refusing to open a symlink or reparse point") from exc
            raise
        try:
            opened = os.fstat(descriptor)
            self._assert_regular_file(opened, safe)
            if not _same_file_identity(before, opened):
                raise ConcurrentModificationError("file changed before it could be read")
            if self.max_file_bytes is not None and opened.st_size > self.max_file_bytes:
                raise SyncError("local file exceeds the configured per-file limit")
            with os.fdopen(descriptor, "rb", closefd=False) as stream:
                data = stream.read()
            if self.max_file_bytes is not None and len(data) > self.max_file_bytes:
                raise SyncError("local file exceeds the configured per-file limit")
            after_open = os.fstat(descriptor)
            if not _same_file_identity(opened, after_open) or (
                opened.st_size != after_open.st_size
                or getattr(opened, "st_mtime_ns", None)
                != getattr(after_open, "st_mtime_ns", None)
            ):
                raise ConcurrentModificationError("file changed while it was being read")
            self._assert_parent_chain(safe, create=False)
            after_path = target.lstat()
            self._assert_regular_file(after_path, safe)
            if not _same_file_identity(opened, after_path):
                raise ConcurrentModificationError("file path changed while it was being read")
            return data
        finally:
            os.close(descriptor)

    def write_bytes(
        self,
        relative_path: str,
        data: bytes,
        *,
        expected_sha256: str | None,
    ) -> None:
        safe = validate_relative_path(relative_path)
        if not isinstance(data, bytes):
            raise TypeError("data must be bytes")
        if self.max_file_bytes is not None and len(data) > self.max_file_bytes:
            raise SyncError("file exceeds the configured per-file limit")
        expected = validate_sha256(expected_sha256)
        self._prepare_root(create=True)
        self._assert_parent_chain(safe, create=True)
        target = self._target(safe)
        actual = self._hash_if_present(safe)
        if actual != expected:
            raise ConcurrentModificationError(
                "destination changed since it was observed"
            )

        parent = target.parent
        temporary = parent / f".anyshare-sync-{uuid.uuid4().hex}.tmp"
        descriptor = os.open(
            temporary,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0),
            0o600,
        )
        try:
            with os.fdopen(descriptor, "wb", closefd=False) as stream:
                stream.write(data)
                stream.flush()
                os.fsync(descriptor)
        except BaseException:
            os.close(descriptor)
            self._cleanup_temporary(temporary, safe)
            raise
        else:
            os.close(descriptor)

        try:
            # Recheck both the parents and leaf immediately before publication.
            self._assert_parent_chain(safe, create=False)
            if self._hash_if_present(safe) != expected:
                raise ConcurrentModificationError(
                    "destination changed while a copy was staged"
                )
            if expected is None:
                # Windows rename fails when the target exists; on POSIX a
                # same-directory hard link gives the equivalent atomic
                # no-replace publication semantics.
                try:
                    if os.name == "nt":
                        os.rename(temporary, target)
                    else:
                        os.link(temporary, target)
                except FileExistsError as exc:
                    raise ConcurrentModificationError(
                        "destination appeared before an add could be published"
                    ) from exc
                except OSError as exc:
                    raise SyncError(
                        "filesystem does not support safe no-replace publication"
                    ) from exc
                self._cleanup_temporary(temporary, safe)
            else:
                # The destination leaf is replaced as a directory entry; its
                # contents are never opened through a symlink/reparse point.
                os.replace(temporary, target)
            self._assert_parent_chain(safe, create=False)
            written_hash = self._hash_if_present(safe)
            if written_hash != sha256_bytes(data):
                raise EndpointVerificationError("published file hash did not match")
        finally:
            self._cleanup_temporary(temporary, safe)

    def _hash_if_present(self, relative_path: str) -> str | None:
        try:
            payload = self.read_bytes(relative_path)
        except FileNotFoundError:
            return None
        return sha256_bytes(payload)

    def _target(self, relative_path: str) -> Path:
        safe = validate_relative_path(relative_path)
        return self.root.joinpath(*safe.split("/"))

    def _prepare_root(self, *, create: bool) -> bool:
        chain = list(reversed((self.root, *self.root.parents)))
        for directory in chain:
            try:
                info = directory.lstat()
            except FileNotFoundError:
                if not create:
                    return False
                try:
                    directory.mkdir()
                except FileExistsError:
                    pass
                info = directory.lstat()
            if _is_reparse(info):
                raise UnsafePathError("endpoint root or an ancestor is a reparse point")
            if not stat.S_ISDIR(info.st_mode):
                raise UnsafePathError("endpoint root path contains a non-directory")
        return True

    def _assert_parent_chain(self, relative_path: str, *, create: bool) -> None:
        safe = validate_relative_path(relative_path)
        self._prepare_root(create=create)
        parent_parts = safe.split("/")[:-1]
        current = self.root
        for part in parent_parts:
            current = current / part
            try:
                info = current.lstat()
            except FileNotFoundError:
                if not create:
                    raise FileNotFoundError(safe) from None
                try:
                    current.mkdir()
                except FileExistsError:
                    pass
                info = current.lstat()
            if _is_reparse(info):
                raise UnsafePathError("refusing to traverse a symlink or reparse point")
            if not stat.S_ISDIR(info.st_mode):
                raise UnsafePathError("a parent path component is not a directory")

    def _assert_directory(self, directory: Path) -> None:
        info = directory.lstat()
        if _is_reparse(info) or not stat.S_ISDIR(info.st_mode):
            raise UnsafePathError("refusing to enumerate a symlink or reparse directory")

    @staticmethod
    def _assert_regular_file(info: os.stat_result, relative_path: str) -> None:
        if _is_reparse(info) or not stat.S_ISREG(info.st_mode):
            raise UnsafePathError(f"refusing to read a non-regular or reparse file: {relative_path}")

    def _cleanup_temporary(self, temporary: Path, relative_path: str) -> None:
        try:
            self._assert_parent_chain(relative_path, create=False)
            temporary.unlink()
        except FileNotFoundError:
            return
        except (OSError, UnsafePathError):
            # If a parent changed into an unsafe path, leaving the random temp
            # file is safer than traversing a reparse point to remove it.
            return
