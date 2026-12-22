"""Transport-neutral endpoint contract for bidirectional file synchronization.

An endpoint exposes relative file names, byte reads, and a conditional write.
There is deliberately no delete operation. A transport implementation must
honour ``expected_sha256`` atomically where possible and raise
``ConcurrentModificationError`` if the destination no longer matches the
observed state.
"""

from __future__ import annotations

import hashlib
import re
from typing import Protocol, Sequence, runtime_checkable


class SyncError(RuntimeError):
    """Base error for a synchronization cycle."""


class UnsafePathError(SyncError, ValueError):
    """A relative path is not safe or portable for synchronization."""


class ConcurrentModificationError(SyncError):
    """An endpoint changed between observation and a conditional write."""


class EndpointVerificationError(SyncError):
    """A completed copy did not match the expected content hash."""


_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_WINDOWS_RESERVED = {
    "CON",
    "PRN",
    "AUX",
    "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}


def validate_relative_path(value: str) -> str:
    """Validate a portable slash-separated relative path and return it.

    Backslashes, drive/alternate-stream syntax, empty components, dot
    components, Windows device names, and path traversal are rejected so a
    path has the same interpretation at every endpoint.
    """

    if not isinstance(value, str) or not value:
        raise UnsafePathError("relative path must be a non-empty string")
    if value.startswith("/") or "\\" in value or "\x00" in value:
        raise UnsafePathError("relative path must use safe slash-separated components")
    parts = value.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise UnsafePathError("relative path contains an empty or traversal component")
    for part in parts:
        if any(character in part for character in '<>:"|?*'):
            raise UnsafePathError("relative path contains a Windows-invalid character")
        if part.endswith((" ", ".")):
            raise UnsafePathError("relative path components may not end in a dot or space")
        device_base = part.split(".", 1)[0].upper()
        if device_base in _WINDOWS_RESERVED:
            raise UnsafePathError("relative path contains a reserved Windows device name")
    return "/".join(parts)


def validate_sha256(value: str | None) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not _SHA256_RE.fullmatch(value):
        raise ValueError("SHA-256 must be 64 lowercase hexadecimal characters")
    return value


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def is_conflict_path(relative_path: str) -> bool:
    """Return whether a path is inside the reserved local conflict directory."""

    safe = validate_relative_path(relative_path)
    first = safe.split("/", 1)[0]
    return first.casefold() == ".anyshare-sync-conflicts".casefold()


@runtime_checkable
class SyncEndpoint(Protocol):
    """A stable endpoint with list/read/conditional-write operations only."""

    @property
    def identity(self) -> str:
        """Stable, non-secret identity used to bind a state database."""

    def list_files(self) -> Sequence[str]:
        """Return file paths relative to this endpoint's configured root."""

    def read_bytes(self, relative_path: str) -> bytes:
        """Read one regular file without following symlinks/reparse points."""

    def write_bytes(
        self,
        relative_path: str,
        data: bytes,
        *,
        expected_sha256: str | None,
    ) -> None:
        """Write bytes only if the current destination hash equals the expected hash.

        ``expected_sha256=None`` means the destination must still be absent.
        Implementations must not silently overwrite a concurrent change.
        """


def validate_endpoint_identity(value: object) -> str:
    if not isinstance(value, str) or not value.strip() or "\x00" in value:
        raise ValueError("endpoint identity must be a non-empty string")
    return value
