"""Verify a published local-filesystem pilot evidence directory.

The verifier is deliberately separate from the collector.  It consumes only
the six already-published evidence artifacts and metadata for the explicitly
provided source root; it never opens, enumerates, or hashes source files.
Every check fails closed and the public result contains only fixed artifact
names, counts, and SHA-256 values.
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from collections.abc import Mapping
from datetime import datetime
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import unicodedata
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from .localfs_collector import (
    _ensure_destination_parent_outside_root,
    _local_config_fingerprint,
    _local_item_type,
    _local_mtime_projection,
    _local_safe_summary,
    _open_directory_path_no_follow,
    _size_bucket,
    _source_identity,
    _stat_key,
    _special_kind,
)
from .pilot_collector import (
    PilotEvidenceError,
    _canonical_json,
    _extension,
    _is_special_name,
    _mark_deterministic_samples,
    _validate_safe_identifier,
)


EXPECTED_ARTIFACTS = (
    "snapshot-1.jsonl",
    "snapshot-2.jsonl",
    "stability.json",
    "api-audit.jsonl",
    "summary.json",
    "manifest.json",
)
_EVIDENCE_HASH_NAMES = EXPECTED_ARTIFACTS[:4]
_MANIFEST_HASH_NAMES = EXPECTED_ARTIFACTS[:5]
_SHA256_RE = r"^[0-9a-f]{64}$"
_COLLECTION_ID_RE = r"^[0-9a-f]{32}$"
_SAFE_TEXT_RE = r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$"
_AUDIT_METHODS = frozenset({"LSTAT", "SCANDIR", "READ", "FSTAT", "SKIP"})
_AUDIT_RESULTS = frozenset({"ok", "error", "blocked"})
_SAFE_INTEGER_MIN = -(1 << 63)
_SAFE_INTEGER_MAX = (1 << 63) - 1

_SNAPSHOT_HEADER_KEYS = frozenset(
    {
        "record_type",
        "schema_version",
        "source",
        "collection_role",
        "approved_baseline",
        "collection_id",
        "scan_index",
        "started_at",
        "finished_at",
        "run_id",
        "data_view",
        "root_alias",
        "scan_started_at",
        "scan_finished_at",
        "limits",
        "unreadable_directory_count",
        "end_tree_unreadable_directory_count",
        "tree_presence_change_count",
        "tree_type_change_count",
        "tree_ambiguous_group_count",
        "root_changed_during_scan",
        "root_key",
        "end_root_key",
        "bytes_read",
        "path_collision_stats",
        "end_path_collision_stats",
    }
)

_ITEM_KEYS = frozenset(
    {
        "record_type",
        "run_id",
        "data_view",
        "root_alias",
        "collection_id",
        "scan_index",
        "scan_started_at",
        "scan_finished_at",
        "item_type",
        "name",
        "relative_path",
        "normalized_path",
        "casefold_path",
        "depth",
        "parent_path",
        "source_identity",
        "lstat_identity",
        "mtime_ns",
        "modification_time_raw",
        "modification_time_utc",
        "modification_time_precision",
        "mtime_precision",
        "size",
        "size_bucket",
        "extension",
        "hidden",
        "special_name",
        "special_kind",
        "symlink",
        "symlink_followed",
        "metadata",
        "read_error",
        "download_duration_ms",
        "read_duration_ms",
        "read_bytes",
        "sha256",
        "hash_status",
        "sampled_for_timing",
        "retry_count",
        "unstable_during_scan",
        "ambiguous_during_scan",
        "nfc_path_collision",
        "casefold_path_collision",
        "path_ambiguous",
        "path_collision",
    }
)
_FILE_ITEM_EXTRA_KEYS = frozenset(
    {
        "initial_read_status",
        "metadata_after_read",
        "metadata_before_read",
        "mtime_ns_after_read",
        "source_identity_after_read",
        "source_identity_before_read",
        "stat_identity_after_read",
        "stat_identity_before_read",
        "stat_mtime_ns_after_read",
        "stat_mtime_ns_before_read",
    }
)

_SUMMARY_KEYS = frozenset(
    {
        "schema_version",
        "source",
        "collection_role",
        "audit_kind",
        "approved_baseline",
        "scan_count",
        "run_id",
        "data_view",
        "root_alias",
        "collection_id",
        "config_fingerprint",
        "audit_record_count",
        "scan_summaries",
        "stability",
        "complete",
        "evidence_files",
    }
)
_SCAN_SUMMARY_KEYS = frozenset(
    {
        "directory_count",
        "file_count",
        "symlink_count",
        "special_node_count",
        "unreadable_node_count",
        "max_depth",
        "extension_distribution",
        "item_type_distribution",
        "size_bucket_distribution",
        "hidden_item_count",
        "special_name_count",
        "unreadable_item_count",
        "end_tree_unreadable_directory_count",
        "tree_presence_change_count",
        "tree_type_change_count",
        "tree_ambiguous_group_count",
        "root_changed_during_scan",
        "unstable_during_scan_count",
        "ambiguous_during_scan_count",
        "size_mismatch_count",
        "all_files_hashed",
        "all_ordinary_files_hashed",
        "nfc_collision_group_count",
        "casefold_collision_group_count",
        "end_nfc_collision_group_count",
        "end_casefold_collision_group_count",
        "source_identity_fields",
        "mtime_precision_distribution",
        "metadata_field_types",
        "integer_time_representations",
        "timing_sample_by_size_bucket",
        "bytes_read",
        "complete",
        "path_collisions_clear",
    }
)
_SUMMARY_STABILITY_KEYS = frozenset(
    {
        "compared_item_count",
        "presence_change_count",
        "ambiguous_group_count",
        "item_type_change_count",
        "source_identity_change_count",
        "source_id_change_count",
        "size_change_count",
        "mtime_change_count",
        "root_change_count",
        "sha256_change_count",
        "sha256_unavailable_count",
        "all_stable",
    }
)
_MANIFEST_KEYS = frozenset(
    {
        "schema_version",
        "source",
        "run_id",
        "data_view",
        "root_alias",
        "collection_id",
        "config_fingerprint",
        "artifact_hashes",
        "limits",
        "audit_record_count",
        "audit_kind",
        "approved_baseline",
    }
)
_STABILITY_KEYS = frozenset(
    {
        "schema_version",
        "source",
        "root_stable",
        "first_root_key",
        "second_root_key",
        "first_end_root_key",
        "second_end_root_key",
        "records",
    }
)
_STABILITY_RECORD_KEYS = frozenset(
    {
        "relative_path",
        "normalized_path",
        "present_both",
        "ambiguous",
        "item_type_stable",
        "item_type",
        "source_identity_stable",
        "size_stable",
        "mtime_stable",
        "sha256_stable",
        "first_relative_path",
        "second_relative_path",
        "first_source_identity",
        "second_source_identity",
        "first_size",
        "second_size",
        "first_mtime_ns",
        "second_mtime_ns",
        "first_sha256",
        "second_sha256",
    }
)
_AMBIGUOUS_STABILITY_KEYS = frozenset(
    {
        "normalized_path",
        "present_both",
        "ambiguous",
        "collision",
        "first_item_count",
        "second_item_count",
        "first_relative_paths",
        "second_relative_paths",
    }
)
_ABSENT_STABILITY_KEYS = frozenset(
    {"relative_path", "normalized_path", "present_both", "ambiguous"}
)
_AUDIT_KEYS = frozenset(
    {"operation", "method", "result", "status_code", "duration_ms"}
)
_LIMIT_KEYS = frozenset(
    {"max_depth", "max_items", "max_read_bytes", "samples_per_size_bucket"}
)
_METADATA_KEYS = frozenset(
    {
        "node_type",
        "mode",
        "st_dev",
        "st_ino",
        "st_nlink",
        "st_size",
        "st_mtime_ns",
        "mtime_precision",
    }
)
_IDENTITY_KEYS = frozenset({"st_dev", "st_ino"})
_SHARED_ITEM_FIELDS = (
    "run_id",
    "data_view",
    "root_alias",
    "collection_id",
    "scan_index",
    "scan_started_at",
    "scan_finished_at",
    "item_type",
    "name",
    "relative_path",
    "normalized_path",
    "casefold_path",
    "depth",
    "parent_path",
    "source_identity",
    "lstat_identity",
    "mtime_ns",
    "modification_time_raw",
    "modification_time_utc",
    "modification_time_precision",
    "mtime_precision",
    "size",
    "size_bucket",
    "extension",
    "hidden",
    "special_name",
    "special_kind",
    "symlink",
    "symlink_followed",
    "metadata",
    "read_error",
    "unstable_during_scan",
    "ambiguous_during_scan",
    "nfc_path_collision",
    "casefold_path_collision",
    "path_ambiguous",
    "path_collision",
)


class LocalEvidenceVerificationError(PilotEvidenceError):
    """A sanitized fail-closed verifier error."""


def _fail(code: str = "invalid_evidence") -> None:
    # Keep exception text safe for a caller that prints it.  In particular do
    # not include any caller-supplied path, run id, or source identity.
    raise LocalEvidenceVerificationError(code)


def _assert(condition: bool, code: str = "invalid_evidence") -> None:
    if not condition:
        _fail(code)


def _assert_keys(value: object, expected: Iterable[str]) -> Dict[str, object]:
    _assert(isinstance(value, dict))
    result = value
    _assert(set(result) == set(expected))
    return result


def _string(value: object, *, safe: bool = False, allow_empty: bool = False) -> str:
    _assert(isinstance(value, str) and (allow_empty or bool(value)))
    if safe:
        _assert(re.fullmatch(_SAFE_TEXT_RE, value) is not None)
    return value


def _integer(value: object, *, minimum: Optional[int] = None) -> int:
    _assert(isinstance(value, int) and not isinstance(value, bool))
    result = int(value)
    _assert(_SAFE_INTEGER_MIN <= result <= _SAFE_INTEGER_MAX, "integer_range")
    if minimum is not None:
        _assert(result >= minimum)
    return result


def _boolean(value: object) -> bool:
    _assert(isinstance(value, bool))
    return bool(value)


def _finite_number(value: object, *, minimum: float = 0.0) -> float:
    _assert(isinstance(value, (int, float)) and not isinstance(value, bool))
    try:
        result = float(value)
    except (OverflowError, TypeError, ValueError):
        _fail("number_range")
    _assert(math.isfinite(result) and result >= minimum, "number_range")
    return result


def _timestamp(value: object) -> str:
    text = _string(value)
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        _fail()
    _assert(parsed.tzinfo is not None)
    return text


def _identity(value: object, *, nullable: bool = False) -> Optional[Dict[str, int]]:
    if value is None and nullable:
        return None
    result = _assert_keys(value, _IDENTITY_KEYS)
    return {
        "st_dev": _integer(result["st_dev"], minimum=0),
        "st_ino": _integer(result["st_ino"], minimum=0),
    }


def _stat_key_value(value: object) -> Tuple[int, int, int, int, int]:
    _assert(isinstance(value, list) and len(value) == 5)
    return (
        _integer(value[0], minimum=0),
        _integer(value[1], minimum=0),
        _integer(value[2], minimum=0),
        _integer(value[3], minimum=0),
        _integer(value[4]),
    )


def _is_reparse_stat(metadata: os.stat_result) -> bool:
    if stat.S_ISLNK(metadata.st_mode):
        return True
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(int(getattr(metadata, "st_file_attributes", 0)) & reparse_flag)


def _posix_owner_only(metadata: os.stat_result, *, directory: bool, artifact: bool) -> bool:
    nlink = getattr(metadata, "st_nlink", None)
    if not isinstance(nlink, int) or isinstance(nlink, bool) or nlink < 1:
        return False
    uid = getattr(os, "geteuid", lambda: -1)()
    owner = getattr(metadata, "st_uid", None)
    if uid >= 0 and owner != uid:
        return False
    mode = stat.S_IMODE(metadata.st_mode)
    if mode & 0o077:
        return False
    if directory:
        return bool(mode & 0o700 == 0o700)
    if artifact:
        return bool(mode & 0o600 == 0o600)
    return bool(mode & 0o400)


def _windows_owner_only_acl(path: Path) -> bool:
    """Check a controlled path's DACL without shelling out to an OS tool.

    The ctypes path is intentionally conservative: if any Windows security
    API is unavailable, or the DACL is not exactly one explicit allow ACE for
    the current owner SID with full control, it returns ``False``.
    """

    if os.name != "nt":
        return False
    try:
        import ctypes
        from ctypes import wintypes

        advapi = ctypes.WinDLL("Advapi32", use_last_error=True)
        kernel = ctypes.WinDLL("Kernel32", use_last_error=True)

        GetNamedSecurityInfoW = advapi.GetNamedSecurityInfoW
        GetNamedSecurityInfoW.argtypes = [
            wintypes.LPWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
        ]
        GetNamedSecurityInfoW.restype = wintypes.DWORD
        GetSecurityDescriptorDacl = advapi.GetSecurityDescriptorDacl
        GetSecurityDescriptorDacl.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(wintypes.BOOL),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(wintypes.BOOL),
        ]
        GetSecurityDescriptorDacl.restype = wintypes.BOOL
        GetAce = advapi.GetAce
        GetAce.argtypes = [
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        GetAce.restype = wintypes.BOOL
        EqualSid = advapi.EqualSid
        EqualSid.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        EqualSid.restype = wintypes.BOOL
        LocalFree = kernel.LocalFree
        LocalFree.argtypes = [ctypes.c_void_p]
        LocalFree.restype = ctypes.c_void_p

        class _AceHeader(ctypes.Structure):
            _fields_ = [
                ("AceType", ctypes.c_ubyte),
                ("AceFlags", ctypes.c_ubyte),
                ("AceSize", ctypes.c_ushort),
            ]

        owner = ctypes.c_void_p()
        dacl = ctypes.c_void_p()
        descriptor = ctypes.c_void_p()
        security_info = 0x00000001 | 0x00000004  # OWNER_SECURITY_INFORMATION | DACL
        result = GetNamedSecurityInfoW(
            str(path),
            1,  # SE_FILE_OBJECT
            security_info,
            ctypes.byref(owner),
            None,
            ctypes.byref(dacl),
            None,
            ctypes.byref(descriptor),
        )
        if result != 0 or not owner.value or not descriptor.value:
            return False
        try:
            dacl_present = wintypes.BOOL()
            dacl_defaulted = wintypes.BOOL()
            if not GetSecurityDescriptorDacl(
                descriptor,
                ctypes.byref(dacl_present),
                ctypes.byref(dacl),
                ctypes.byref(dacl_defaulted),
            ) or not dacl_present.value or not dacl.value:
                return False
            # ACL_REVISION's first fields are AceCount at offset 4.
            ace_count = ctypes.c_ushort.from_address(int(dacl.value) + 4).value
            if ace_count != 1:
                return False
            ace_pointer = ctypes.c_void_p()
            if not GetAce(dacl, 0, ctypes.byref(ace_pointer)) or not ace_pointer.value:
                return False
            header = _AceHeader.from_address(int(ace_pointer.value))
            if header.AceType != 0 or header.AceFlags & 0x10:
                return False
            mask = ctypes.c_uint32.from_address(int(ace_pointer.value) + 4).value
            # FILE_ALL_ACCESS, excluding the generic mapping bits which are
            # not stored in a canonical ACE mask, is 0x001F01FF.
            if (mask & 0x001F01FF) != 0x001F01FF:
                return False
            sid_pointer = ctypes.c_void_p(int(ace_pointer.value) + 8)
            return bool(EqualSid(owner, sid_pointer))
        finally:
            LocalFree(descriptor)
    except Exception:
        return False


def _owner_only(path: Path, metadata: os.stat_result, *, directory: bool, artifact: bool) -> None:
    _assert(not _is_reparse_stat(metadata), "reparse_path")
    nlink = getattr(metadata, "st_nlink", None)
    _assert(isinstance(nlink, int) and not isinstance(nlink, bool) and nlink >= 1)
    if directory:
        _assert(stat.S_ISDIR(metadata.st_mode))
    else:
        _assert(stat.S_ISREG(metadata.st_mode))
    if os.name == "nt":
        _assert(_windows_owner_only_acl(path), "windows_acl_unavailable")
    else:
        _assert(_posix_owner_only(metadata, directory=directory, artifact=artifact))


def _absolute_verifier_path(path: Path) -> Path:
    _assert(isinstance(path, Path) and path.is_absolute())
    raw = os.fspath(path)
    _assert(isinstance(raw, str) and "\x00" not in raw)
    _assert(".." not in path.parts, "path_traversal")
    return Path(os.path.abspath(raw))


def _open_verified_directory(path: Path, *, role: str) -> Tuple[Path, int, os.stat_result]:
    """Open a directory capability and bind its name before parsing.

    POSIX uses the collector's component-wise ``O_NOFOLLOW`` descriptor walk.
    Windows has no equivalent descriptor/dir_fd path in this verifier yet, so
    it fails closed instead of silently falling back to a path race.
    """

    del role  # role names are not emitted; all failures use the same contract.
    lexical = _absolute_verifier_path(path)
    if os.name == "nt":
        _fail("windows_safe_directory_unavailable")
    try:
        descriptor = _open_directory_path_no_follow(lexical)
    except (OSError, PilotEvidenceError):
        _fail("directory_open")
    try:
        metadata = os.fstat(descriptor)
        _owner_only(lexical, metadata, directory=True, artifact=False)
        named = os.lstat(lexical)
        _assert(
            stat.S_ISDIR(named.st_mode)
            and not _is_reparse_stat(named)
            and _source_identity(named) == _source_identity(metadata),
            "directory_changed",
        )
        return lexical, descriptor, metadata
    except Exception:
        try:
            os.close(descriptor)
        except OSError:
            pass
        raise


def _verify_held_directory(
    path: Path,
    descriptor: int,
    expected_identity: Mapping[str, int],
    *,
    directory: bool,
) -> os.stat_result:
    """Recheck held and named directory identity without following names."""

    try:
        held = os.fstat(descriptor)
        _owner_only(path, held, directory=directory, artifact=False)
        _assert(_source_identity(held) == dict(expected_identity), "directory_changed")
        named = os.lstat(path)
        _owner_only(path, named, directory=directory, artifact=False)
        _assert(_source_identity(named) == dict(expected_identity), "directory_changed")
        _assert(
            stat.S_ISDIR(named.st_mode) and not _is_reparse_stat(named),
            "directory_changed",
        )
        # Opening the current name again catches a real directory clone or a
        # reparse swap even though the original descriptor remains held.
        current_fd = _open_directory_path_no_follow(path)
        try:
            current = os.fstat(current_fd)
            _owner_only(path, current, directory=directory, artifact=False)
            _assert(_source_identity(current) == dict(expected_identity), "directory_changed")
        finally:
            try:
                os.close(current_fd)
            except OSError:
                pass
        return held
    except (OSError, PilotEvidenceError):
        _fail("directory_changed")


def _assert_outside_root(
    root: Path, evidence: Path, root_descriptor: int, evidence_descriptor: int
) -> None:
    """Reject both lexical and descriptor-ancestry descendants of the root."""

    try:
        common = os.path.commonpath([os.fspath(root), os.fspath(evidence)])
    except (OSError, ValueError, TypeError):
        _fail("path_boundary")
    if os.path.normcase(common) == os.path.normcase(os.fspath(root)):
        _fail("path_boundary")
    try:
        root_metadata = os.fstat(root_descriptor)
        _ensure_destination_parent_outside_root(
            evidence_descriptor,
            _source_identity(root_metadata),
        )
    except (OSError, PilotEvidenceError, TypeError):
        _fail("path_boundary")


def _regular_artifact(
    path: Path, *, directory_fd: Optional[int] = None, name: Optional[str] = None
) -> os.stat_result:
    try:
        if directory_fd is None:
            metadata = os.lstat(path)
        else:
            _assert(name is not None and "/" not in name and name not in {"", ".", ".."})
            metadata = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
    except (OSError, TypeError):
        _fail("missing_artifact")
    _owner_only(path, metadata, directory=False, artifact=True)
    _assert(int(getattr(metadata, "st_nlink", 0)) == 1, "hardlink_count")
    return metadata


def _read_artifact(
    path: Path, *, directory_fd: Optional[int] = None, name: Optional[str] = None
) -> Tuple[bytes, str]:
    before = _regular_artifact(path, directory_fd=directory_fd, name=name)
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    nofollow = getattr(os, "O_NOFOLLOW", None)
    nonblock = getattr(os, "O_NONBLOCK", None)
    if nofollow is None or nonblock is None:
        _fail("nofollow_unavailable")
    flags |= nofollow | nonblock
    try:
        if directory_fd is None:
            descriptor = os.open(path, flags)
        else:
            descriptor = os.open(name, flags, dir_fd=directory_fd)
    except (OSError, TypeError):
        _fail("artifact_open")
    try:
        opened = os.fstat(descriptor)
        _owner_only(path, opened, directory=False, artifact=True)
        _assert(
            stat.S_ISREG(opened.st_mode)
            and not _is_reparse_stat(opened)
            and int(getattr(opened, "st_nlink", 0)) == 1
            and _source_identity(opened) == _source_identity(before)
            and int(opened.st_size) == int(before.st_size),
            "artifact_changed",
        )
        expected_size = int(opened.st_size)
        digest = hashlib.sha256()
        chunks: List[bytes] = []
        consumed = 0
        while consumed <= expected_size:
            try:
                chunk = os.read(descriptor, min(1024 * 1024, expected_size + 1 - consumed))
            except OSError:
                _fail("artifact_read")
            if not isinstance(chunk, (bytes, bytearray)):
                _fail("artifact_read")
            if not chunk:
                break
            consumed += len(chunk)
            if consumed > expected_size:
                _fail("artifact_changed")
            chunk_bytes = bytes(chunk)
            digest.update(chunk_bytes)
            chunks.append(chunk_bytes)
        after = os.fstat(descriptor)
        _owner_only(path, after, directory=False, artifact=True)
        _assert(
            stat.S_ISREG(after.st_mode)
            and not _is_reparse_stat(after)
            and int(getattr(after, "st_nlink", 0)) == 1
            and _source_identity(after) == _source_identity(before)
            and int(after.st_size) == expected_size
            and consumed == expected_size,
            "artifact_changed",
        )
        try:
            if directory_fd is None:
                named = os.lstat(path)
            else:
                named = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
        except (OSError, TypeError):
            _fail("artifact_changed")
        _assert(
            stat.S_ISREG(named.st_mode)
            and not _is_reparse_stat(named)
            and int(getattr(named, "st_nlink", 0)) == 1
            and _source_identity(named) == _source_identity(before)
            and int(named.st_size) == expected_size,
            "artifact_changed",
        )
        _owner_only(path, named, directory=False, artifact=True)
        return b"".join(chunks), digest.hexdigest()
    finally:
        try:
            os.close(descriptor)
        except OSError:
            pass


def _parse_json_object(payload: bytes) -> Dict[str, object]:
    _assert(payload.endswith(b"\n"))
    try:
        text = payload.decode("utf-8")
        value = json.loads(text, parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
    except (UnicodeDecodeError, ValueError, json.JSONDecodeError):
        _fail("invalid_json")
    _assert(isinstance(value, dict))
    _assert(_canonical_json(value) == payload, "noncanonical_json")
    return value


def _parse_json_lines(payload: bytes) -> List[Dict[str, object]]:
    _assert(payload.endswith(b"\n") and payload)
    lines = payload.split(b"\n")
    _assert(lines[-1] == b"")
    records: List[Dict[str, object]] = []
    for line in lines[:-1]:
        _assert(bool(line))
        try:
            value = json.loads(
                line.decode("utf-8"),
                parse_constant=lambda _: (_ for _ in ()).throw(ValueError()),
            )
        except (UnicodeDecodeError, ValueError, json.JSONDecodeError):
            _fail("invalid_json")
        _assert(isinstance(value, dict))
        _assert(_canonical_json(value).rstrip(b"\n") == line, "noncanonical_json")
        records.append(value)
    _assert(bool(records))
    return records


def _validate_limits(value: object) -> Dict[str, int]:
    result = _assert_keys(value, _LIMIT_KEYS)
    limits = {key: _integer(result[key], minimum=0) for key in _LIMIT_KEYS}
    _assert(limits["max_items"] > 0 and limits["max_read_bytes"] > 0)
    return limits


def _validate_tree_closure(
    items: Sequence[Mapping[str, object]],
) -> Dict[str, Mapping[str, object]]:
    """Require every recorded child to have a recorded directory parent.

    The collector deliberately omits a synthetic row for the source root, so
    an empty ``parent_path`` is the only valid parent for a depth-one item.
    Any deeper item must close against a directory row from the same tree;
    this prevents a forged snapshot from reporting a ghost subtree whose
    parent was never observed.
    """

    by_path: Dict[str, Mapping[str, object]] = {}
    for item in items:
        path = _string(item["relative_path"])
        _assert(path not in by_path, "duplicate_path")
        by_path[path] = item
    for item in items:
        path = _string(item["relative_path"])
        parent_path = _string(item["parent_path"], allow_empty=True)
        depth = _integer(item["depth"], minimum=1)
        if depth == 1:
            _assert(parent_path == "", "tree_parent")
            continue
        _assert(parent_path in by_path, "tree_parent")
        parent = by_path[parent_path]
        _assert(parent["item_type"] == "directory", "tree_parent")
        _assert(_integer(parent["depth"], minimum=1) == depth - 1, "tree_parent")
        parent_parts = parent_path.split("/")
        _assert(
            parent_parts
            and all(part not in {"", ".", ".."} for part in parent_parts),
            "tree_parent",
        )
        _assert("/".join(path.split("/")[:-1]) == parent_path, "tree_parent")
        normalized_parent = unicodedata.normalize("NFC", parent_path)
        _assert(parent["normalized_path"] == normalized_parent, "tree_parent")
        _assert(parent["casefold_path"] == normalized_parent.casefold(), "tree_parent")
    return by_path


def _validate_deterministic_samples(
    items: Sequence[Mapping[str, object]], samples_per_size_bucket: int
) -> None:
    """Recompute timing samples with the collector's canonical pure helper."""

    # The helper only turns selected flags on.  Start from false copies so a
    # forged true flag can never survive merely because it was already set.
    expected_items: List[Dict[str, object]] = [dict(item) for item in items]
    for item in expected_items:
        item["sampled_for_timing"] = False
    _mark_deterministic_samples(expected_items, samples_per_size_bucket)
    expected_by_path = {
        _string(item["relative_path"]): item for item in expected_items
    }
    sampled_counts: Counter[str] = Counter()
    for item in items:
        path = _string(item["relative_path"])
        expected = expected_by_path[path]["sampled_for_timing"]
        _assert(item["sampled_for_timing"] is expected, "sampling_mismatch")
        if item["item_type"] == "file" and item["sampled_for_timing"]:
            sampled_counts[_string(item["size_bucket"])] += 1
    _assert(
        all(count <= samples_per_size_bucket for count in sampled_counts.values()),
        "sampling_limit",
    )


def _validate_collection_context(
    value: Mapping[str, object], expected_run_id: str, expected_index: int
) -> Tuple[str, str, str, str]:
    run_id = _string(value["run_id"], safe=True)
    _assert(run_id == expected_run_id, "run_id_mismatch")
    data_view = _string(value["data_view"], safe=True)
    root_alias = _string(value["root_alias"], safe=True)
    collection_id = _string(value["collection_id"])
    _assert(re.fullmatch(_COLLECTION_ID_RE, collection_id) is not None)
    _assert(_integer(value["scan_index"], minimum=1) == expected_index)
    _timestamp(value["scan_started_at"])
    _timestamp(value["scan_finished_at"])
    return run_id, data_view, root_alias, collection_id


def _validate_metadata_value(
    value: object,
    item_type: str,
    *,
    expected_identity: Optional[Dict[str, int]] = None,
    expected_mtime_ns: Optional[int] = None,
    expected_mtime_precision: Optional[str] = None,
) -> Dict[str, object]:
    metadata = _assert_keys(value, _METADATA_KEYS)
    _assert(_string(metadata["node_type"]) == item_type)
    mode = _integer(metadata["mode"], minimum=0)
    _assert(_local_item_type(mode) == item_type)
    identity = {
        "st_dev": _integer(metadata["st_dev"], minimum=0),
        "st_ino": _integer(metadata["st_ino"], minimum=0),
    }
    if expected_identity is not None:
        _assert(identity == expected_identity, "metadata_identity_mismatch")
    _assert(_integer(metadata["st_nlink"], minimum=1) >= 1)
    _assert(_integer(metadata["st_size"], minimum=0) >= 0)
    mtime_ns = _integer(metadata["st_mtime_ns"])
    precision = _string(metadata["mtime_precision"])
    _assert(
        precision == _local_mtime_projection(mtime_ns)[1],
        "metadata_mtime_mismatch",
    )
    if expected_mtime_ns is not None:
        _assert(mtime_ns == expected_mtime_ns, "metadata_mtime_mismatch")
    if expected_mtime_precision is not None:
        _assert(precision == expected_mtime_precision, "metadata_mtime_mismatch")
    return metadata


def _validate_metadata(
    item: Mapping[str, object], item_type: str, identity: Optional[Dict[str, int]]
) -> None:
    metadata_value = item["metadata"]
    if item_type == "unreadable":
        _assert(metadata_value == {})
        return
    _assert(identity is not None)
    metadata = _validate_metadata_value(
        metadata_value,
        item_type,
        expected_identity=identity,
        expected_mtime_ns=_integer(item["mtime_ns"]),
        expected_mtime_precision=_string(item["mtime_precision"]),
    )
    if item_type in {"file", "directory"}:
        _assert(_integer(metadata["st_size"], minimum=0) == _integer(item["size"], minimum=0))


def _validate_item(
    item: object,
    *,
    expected_run_id: str,
    expected_index: int,
    header_context: Tuple[str, str, str],
    header_scan_times: Tuple[str, str],
    record_type: str,
    reread: bool,
) -> Dict[str, object]:
    _assert(isinstance(item, dict))
    item_type = item.get("item_type")
    _assert(isinstance(item_type, str))
    expected_keys = _ITEM_KEYS | (_FILE_ITEM_EXTRA_KEYS if item_type == "file" and not reread else frozenset())
    row = _assert_keys(item, expected_keys)
    _assert(_string(row["record_type"]) == record_type)
    run_id, data_view, root_alias, collection_id = _validate_collection_context(
        row, expected_run_id, expected_index
    )
    _assert((data_view, root_alias, collection_id) == header_context)
    scan_started_at = _timestamp(row["scan_started_at"])
    scan_finished_at = _timestamp(row["scan_finished_at"])
    _assert(
        (scan_started_at, scan_finished_at) == header_scan_times,
        "scan_context_mismatch",
    )

    name = _string(row["name"])
    _assert(name not in {".", ".."} and "/" not in name and "\\" not in name)
    _assert(not any(ord(character) < 0x20 or ord(character) == 0x7F for character in name))
    relative_path = _string(row["relative_path"])
    raw_parts = relative_path.split("/")
    _assert(
        raw_parts
        and all(part not in {"", ".", ".."} for part in raw_parts)
        and "\\" not in relative_path
        and not relative_path.startswith("/")
        and relative_path == "/".join(raw_parts),
        "relative_path",
    )
    _assert(
        not any(ord(character) < 0x20 or ord(character) == 0x7F for character in relative_path),
        "relative_path",
    )
    parts = tuple(raw_parts)
    _assert(parts[-1] == name)
    expected_parent = "/".join(parts[:-1])
    _assert(_string(row["parent_path"], allow_empty=True) == expected_parent)
    _assert(_integer(row["depth"], minimum=1) == len(parts))
    normalized_path = _string(row["normalized_path"])
    _assert(normalized_path == unicodedata.normalize("NFC", relative_path))
    casefold_path = _string(row["casefold_path"])
    _assert(casefold_path == normalized_path.casefold())

    hidden = _boolean(row["hidden"])
    _assert(hidden == name.startswith("."))
    special_name = _boolean(row["special_name"])
    _assert(special_name == _is_special_name(name))
    symlink = _boolean(row["symlink"])
    _assert(symlink == (item_type == "symlink"))
    _assert(_boolean(row["symlink_followed"]) is False)
    for field in (
        "sampled_for_timing",
        "unstable_during_scan",
        "ambiguous_during_scan",
        "nfc_path_collision",
        "casefold_path_collision",
        "path_ambiguous",
    ):
        _boolean(row[field])
    collision = row["path_collision"]
    _assert(collision is None or collision in {"nfc", "casefold", "nfc_and_casefold"})

    identity = _identity(row["source_identity"], nullable=item_type == "unreadable")
    lstat_identity = _identity(row["lstat_identity"], nullable=item_type == "unreadable")
    _assert(identity == lstat_identity)
    if item_type == "unreadable":
        _assert(row["mtime_ns"] is None)
        _assert(row["modification_time_raw"] is None)
        _assert(row["modification_time_utc"] is None)
        _assert(_string(row["modification_time_precision"]) == "unknown")
        _assert(_string(row["mtime_precision"]) == "unknown")
        _assert(row["size"] is None and row["size_bucket"] == "unknown")
        _assert(row["extension"] is None)
        _assert(row["special_kind"] is None)
        error = _assert_keys(row["read_error"], {"type", "status"})
        _assert(_string(error["status"]) == "unreadable")
    else:
        _assert(identity is not None)
        mtime_ns = _integer(row["mtime_ns"])
        _assert(_integer(row["modification_time_raw"]) == mtime_ns)
        _assert(_string(row["modification_time_precision"]) == _string(row["mtime_precision"]))
        modification_time_utc = _timestamp(row["modification_time_utc"])
        expected_utc, expected_precision = _local_mtime_projection(mtime_ns)
        _assert(modification_time_utc == expected_utc, "metadata_mtime_mismatch")
        _assert(_string(row["mtime_precision"]) == expected_precision, "metadata_mtime_mismatch")
        _validate_metadata(row, item_type, identity)
        expected_special_kind = _special_kind(
            _integer(row["metadata"]["mode"], minimum=0)
        )
        _assert(row["special_kind"] == expected_special_kind)
        if item_type in {"file", "directory"}:
            size = _integer(row["size"], minimum=0)
            _assert(row["size_bucket"] == (_size_bucket(size) if item_type == "file" else "not_applicable"))
            _assert(row["extension"] == (_extension(name) if item_type == "file" else None))
        else:
            _assert(row["size"] is None and row["size_bucket"] == "not_applicable")
            _assert(row["extension"] is None)
        if row["read_error"] is not None:
            error = _assert_keys(row["read_error"], {"type", "status"})
            _string(error["type"])
            _string(error["status"])

    _assert(row["download_duration_ms"] is None or _finite_number(row["download_duration_ms"]) >= 0)
    _assert(row["read_duration_ms"] is None or _finite_number(row["read_duration_ms"]) >= 0)
    _assert(row["read_bytes"] is None or _integer(row["read_bytes"], minimum=0) >= 0)
    retry_count = _integer(row["retry_count"], minimum=0)

    if item_type == "file":
        if reread:
            _assert(row["download_duration_ms"] is None)
            _assert(row["read_duration_ms"] is None)
            _assert(row["read_bytes"] is None)
            _assert(row["sampled_for_timing"] is False)
            _assert(retry_count == 0)
            _assert(row["sha256"] is None and row["hash_status"] == "not_computable")
            _assert(row["read_error"] is None)
        else:
            _assert(row["initial_read_status"] in {"ok", "changed", "error", "size_limit", "not_regular"})
            before_metadata = _validate_metadata_value(
                row["metadata_before_read"], "file"
            )
            after_metadata = _validate_metadata_value(
                row["metadata_after_read"],
                "file",
                expected_identity=identity,
                expected_mtime_ns=_integer(row["mtime_ns"]),
                expected_mtime_precision=_string(row["mtime_precision"]),
            )
            # The end-of-tree reread is the authoritative final metadata.  A
            # changed first read is retained as raw evidence and may differ.
            _assert(after_metadata == row["metadata"], "metadata_after_read_mismatch")
            for field in (
                "source_identity_before_read",
                "source_identity_after_read",
                "stat_identity_before_read",
                "stat_identity_after_read",
            ):
                _assert(_identity(row[field]) == identity)
            _assert(_integer(row["stat_mtime_ns_before_read"]) == _integer(row["mtime_ns"]))
            _assert(_integer(row["stat_mtime_ns_after_read"]) == _integer(row["mtime_ns"]))
            _assert(_integer(row["mtime_ns_after_read"]) == _integer(row["mtime_ns"]))
            read_bytes = _integer(row["read_bytes"], minimum=0)
            size = _integer(row["size"], minimum=0)
            _assert(read_bytes >= size)
            duration = _finite_number(row["read_duration_ms"])
            _assert(_finite_number(row["download_duration_ms"]) == duration)
            digest = row["sha256"]
            _assert(isinstance(digest, str) and re.fullmatch(_SHA256_RE, digest) is not None)
            _assert(row["hash_status"] == "ok" and row["read_error"] is None)
            _assert(_integer(before_metadata["st_size"], minimum=0) >= 0)
            # ``metadata_before_read`` is the initial lstat observation.  A
            # retry may change the collector's stability key (identity, size,
            # or mtime), but mode/link-count are outside that key and must be
            # bound to the final record instead of accepting arbitrary forged
            # values.
            _assert(before_metadata["node_type"] == "file")
            _assert(
                before_metadata["mode"] == after_metadata["mode"],
                "metadata_before_read_mismatch",
            )
            _assert(
                before_metadata["st_nlink"] == after_metadata["st_nlink"],
                "metadata_before_read_mismatch",
            )
    else:
        _assert(row["download_duration_ms"] is None)
        _assert(row["read_duration_ms"] is None)
        _assert(row["read_bytes"] is None)
        _assert(row["sampled_for_timing"] is False)
        _assert(retry_count == 0)
        _assert(row["sha256"] is None)
        _assert(row["hash_status"] == "not_applicable")
        if item_type == "directory":
            _assert(row["read_error"] is None)

    return row


def _metadata_stability_key(value: Mapping[str, object]) -> Tuple[object, ...]:
    identity = {
        "st_dev": _integer(value["st_dev"], minimum=0),
        "st_ino": _integer(value["st_ino"], minimum=0),
    }
    return (
        _string(value["node_type"]),
        (identity["st_dev"], identity["st_ino"]),
        _integer(value["st_size"], minimum=0),
        _integer(value["st_mtime_ns"]),
    )


def _validate_retry_contract(
    item: Mapping[str, object], reread_item: Mapping[str, object]
) -> None:
    """Validate the collector's one-retry and final-authority contract."""

    _assert(item["item_type"] == "file" and reread_item["item_type"] == "file")
    retry_count = _integer(item["retry_count"], minimum=0)
    _assert(retry_count in {0, 1}, "retry_count")
    initial_status = _string(item["initial_read_status"])
    before_metadata = _assert_keys(item["metadata_before_read"], _METADATA_KEYS)
    after_metadata = _assert_keys(item["metadata_after_read"], _METADATA_KEYS)
    authoritative = _assert_keys(reread_item["metadata"], _METADATA_KEYS)
    _assert(after_metadata == authoritative, "metadata_after_read_mismatch")
    _assert(item["metadata"] == authoritative, "authoritative_metadata_mismatch")

    first_key = _metadata_stability_key(before_metadata)
    final_key = _metadata_stability_key(authoritative)
    first_read_changed = initial_status == "changed" or first_key != final_key
    if retry_count == 0:
        _assert(initial_status == "ok", "retry_contract")
        _assert(first_key == final_key, "retry_contract")
        # Without a retry there is no second source observation to justify a
        # difference: the initial metadata must exactly be the authoritative
        # metadata and the descriptor facts recorded for that read.
        _assert(before_metadata == authoritative, "metadata_before_read_mismatch")
        before_identity = {
            "st_dev": _integer(before_metadata["st_dev"], minimum=0),
            "st_ino": _integer(before_metadata["st_ino"], minimum=0),
        }
        _assert(
            before_identity == _identity(item["source_identity_before_read"])
            == _identity(item["stat_identity_before_read"]),
            "metadata_before_read_mismatch",
        )
        _assert(
            _integer(before_metadata["st_mtime_ns"])
            == _integer(item["stat_mtime_ns_before_read"]),
            "metadata_before_read_mismatch",
        )
    else:
        _assert(first_read_changed, "retry_contract")

    # The descriptor observations are from the last (authoritative) read
    # attempt.  A retry may therefore legitimately have different raw
    # metadata_before_read, but its before/after descriptor identities and
    # timestamps must be stable and bound to the reread record.
    final_identity = _identity(item["source_identity"])
    authoritative_identity = {
        "st_dev": _integer(authoritative["st_dev"], minimum=0),
        "st_ino": _integer(authoritative["st_ino"], minimum=0),
    }
    _assert(final_identity == authoritative_identity, "authoritative_metadata_mismatch")


def _derive_collisions(items: Sequence[Mapping[str, object]]) -> Tuple[Dict[str, bool], Dict[str, int]]:
    nfc_groups: Dict[str, set[str]] = defaultdict(set)
    case_groups: Dict[str, set[str]] = defaultdict(set)
    for item in items:
        nfc_groups[str(item["normalized_path"])].add(str(item["relative_path"]))
        case_groups[str(item["casefold_path"])].add(str(item["normalized_path"]))
    nfc_collisions = {key for key, values in nfc_groups.items() if len(values) > 1}
    case_collisions = {key for key, values in case_groups.items() if len(values) > 1}
    flags: Dict[str, bool] = {}
    for item in items:
        path = str(item["relative_path"])
        normalized = str(item["normalized_path"])
        casefold = str(item["casefold_path"])
        nfc = normalized in nfc_collisions
        case = casefold in case_collisions
        expected = "nfc_and_casefold" if nfc and case else "nfc" if nfc else "casefold" if case else None
        _assert(item["nfc_path_collision"] is nfc)
        _assert(item["casefold_path_collision"] is case)
        _assert(item["path_ambiguous"] is (nfc or case))
        _assert(item["path_collision"] == expected)
        flags[path] = nfc or case
    stats = {
        "nfc_collision_group_count": len(nfc_collisions),
        "casefold_collision_group_count": len(case_collisions),
    }
    return flags, stats


def _validate_snapshot(
    records: Sequence[Mapping[str, object]],
    *,
    expected_index: int,
    expected_run_id: str,
    expected_root_key: Tuple[int, int, int, int, int],
) -> Dict[str, object]:
    _assert(records and records[0].get("record_type") == "scan")
    header = _assert_keys(records[0], _SNAPSHOT_HEADER_KEYS)
    _assert(all(record.get("record_type") != "scan" for record in records[1:]))
    _assert(_integer(header["schema_version"], minimum=0) == 1)
    _assert(_string(header["source"]) == "local_filesystem")
    _assert(_string(header["collection_role"]) == "pilot_stability_observation")
    _assert(_boolean(header["approved_baseline"]) is False)
    _assert(_integer(header["scan_index"], minimum=1) == expected_index)
    _assert(_string(header["run_id"], safe=True) == expected_run_id)
    _validate_collection_context(header, expected_run_id, expected_index)
    _timestamp(header["started_at"])
    _timestamp(header["finished_at"])
    _assert(header["started_at"] == header["scan_started_at"])
    _assert(header["finished_at"] == header["scan_finished_at"])
    header_scan_times = (
        _timestamp(header["scan_started_at"]),
        _timestamp(header["scan_finished_at"]),
    )
    limits = _validate_limits(header["limits"])
    root_key = _stat_key_value(header["root_key"])
    end_root_key = _stat_key_value(header["end_root_key"])
    _assert(root_key == expected_root_key and end_root_key == expected_root_key)
    _assert(_boolean(header["root_changed_during_scan"]) is False)
    _assert(header["bytes_read"] == _integer(header["bytes_read"], minimum=0))
    path_stats = _assert_keys(header["path_collision_stats"], {"nfc_collision_group_count", "casefold_collision_group_count"})
    end_path_stats = _assert_keys(header["end_path_collision_stats"], {"nfc_collision_group_count", "casefold_collision_group_count"})
    for stats in (path_stats, end_path_stats):
        _integer(stats["nfc_collision_group_count"], minimum=0)
        _integer(stats["casefold_collision_group_count"], minimum=0)
    for field in (
        "unreadable_directory_count",
        "end_tree_unreadable_directory_count",
        "tree_presence_change_count",
        "tree_type_change_count",
        "tree_ambiguous_group_count",
    ):
        _integer(header[field], minimum=0)

    item_records = [record for record in records[1:] if record.get("record_type") == "item"]
    reread_records = [record for record in records[1:] if record.get("record_type") == "tree_reread_item"]
    _assert(len(item_records) + len(reread_records) == len(records) - 1)
    _assert(len(item_records) == len(reread_records))
    # The published snapshot has one raw tree and one tree-reread section;
    # ``max_items`` limits each tree, not their concatenated JSONL length.
    _assert(len(item_records) <= limits["max_items"], "item_limit")
    _assert(len(reread_records) <= limits["max_items"], "item_limit")
    context = (
        _string(header["data_view"], safe=True),
        _string(header["root_alias"], safe=True),
        _string(header["collection_id"]),
    )
    items = [
        _validate_item(
            record,
            expected_run_id=expected_run_id,
            expected_index=expected_index,
            header_context=context,
            header_scan_times=header_scan_times,
            record_type="item",
            reread=False,
        )
        for record in item_records
    ]
    reread = [
        _validate_item(
            record,
            expected_run_id=expected_run_id,
            expected_index=expected_index,
            header_context=context,
            header_scan_times=header_scan_times,
            record_type="tree_reread_item",
            reread=True,
        )
        for record in reread_records
    ]
    item_map = _validate_tree_closure(items)
    reread_map = _validate_tree_closure(reread)
    _assert(set(item_map) == set(reread_map), "reread_path_set")
    for path, item in item_map.items():
        reread_item = reread_map[path]
        for field in _SHARED_ITEM_FIELDS:
            _assert(item[field] == reread_item[field], "reread_mismatch")
        if item["item_type"] == "file":
            _validate_retry_contract(item, reread_item)
            _assert(reread_item["sha256"] is None)
            _assert(reread_item["hash_status"] == "not_computable")
            _assert(reread_item["read_error"] is None)

    _, derived_path_stats = _derive_collisions(items)
    _, derived_end_path_stats = _derive_collisions(reread)
    _validate_deterministic_samples(items, limits["samples_per_size_bucket"])
    _assert(path_stats == derived_path_stats, "derived_count_mismatch")
    _assert(end_path_stats == derived_end_path_stats, "derived_count_mismatch")
    by_path = {str(item["relative_path"]): item for item in items}
    end_by_path = {str(item["relative_path"]): item for item in reread}
    presence_change = len(set(by_path) ^ set(end_by_path))
    ambiguous_count = sum(
        len(group) > 1
        for source in (items, reread)
        for group in _groups_by_normalized(source).values()
    )
    type_change = sum(
        by_path[path]["item_type"] != end_by_path[path]["item_type"]
        for path in set(by_path) & set(end_by_path)
    )
    unreadable_dirs = sum(
        item["item_type"] == "directory" and item["read_error"] is not None for item in items
    )
    end_unreadable_dirs = sum(
        item["item_type"] == "directory" and item["read_error"] is not None for item in reread
    )
    bytes_read = _integer(header["bytes_read"], minimum=0)
    _assert(bytes_read <= limits["max_read_bytes"], "byte_limit")
    _assert(
        bytes_read
        == sum(
            _integer(item["read_bytes"], minimum=0)
            for item in items
            if item["item_type"] == "file"
        )
    )
    actual_max_depth = max(
        (
            _integer(item["depth"], minimum=1)
            for tree in (items, reread)
            for item in tree
        ),
        default=0,
    )
    _assert(actual_max_depth <= limits["max_depth"], "depth_limit")
    _assert(_integer(header["unreadable_directory_count"], minimum=0) == unreadable_dirs)
    _assert(_integer(header["end_tree_unreadable_directory_count"], minimum=0) == end_unreadable_dirs)
    _assert(_integer(header["tree_presence_change_count"], minimum=0) == presence_change)
    _assert(_integer(header["tree_type_change_count"], minimum=0) == type_change)
    _assert(_integer(header["tree_ambiguous_group_count"], minimum=0) == ambiguous_count)
    return {
        **header,
        "items": items,
        "tree_reread_items": reread,
        "path_collision_stats": derived_path_stats,
        "end_path_collision_stats": derived_end_path_stats,
        # Keep the JSON array shape used by the published artifact when
        # feeding the collector's pure comparison helper.
        "root_key": list(root_key),
        "end_root_key": list(end_root_key),
        "limits": limits,
    }


def _groups_by_normalized(items: Sequence[Mapping[str, object]]) -> Dict[str, List[Mapping[str, object]]]:
    groups: Dict[str, List[Mapping[str, object]]] = defaultdict(list)
    for item in items:
        groups[str(item["normalized_path"])].append(item)
    return groups


def _validate_scan_summary(value: object, computed: Mapping[str, object]) -> None:
    summary = _assert_keys(value, _SCAN_SUMMARY_KEYS)
    _assert(summary == dict(computed), "summary_mismatch")


def _validate_stability_shape(stability: Mapping[str, object]) -> None:
    records = stability["records"]
    _assert(isinstance(records, list))
    for record in records:
        _assert(isinstance(record, dict))
        if record.get("ambiguous") is True:
            _assert_keys(record, _AMBIGUOUS_STABILITY_KEYS)
        elif record.get("present_both") is False:
            _assert_keys(record, _ABSENT_STABILITY_KEYS)
        else:
            _assert_keys(record, _STABILITY_RECORD_KEYS)


def _validate_audit_records(value: Sequence[Mapping[str, object]]) -> List[Dict[str, object]]:
    result: List[Dict[str, object]] = []
    _assert(isinstance(value, list) and bool(value))
    for record in value:
        item = _assert_keys(record, _AUDIT_KEYS)
        _assert(item["operation"] == "local_read")
        _assert(item["method"] in _AUDIT_METHODS)
        _assert(item["result"] in _AUDIT_RESULTS)
        _assert(item["status_code"] is None)
        duration = _finite_number(item["duration_ms"])
        _assert(float(item["duration_ms"]) == duration)
        result.append(dict(item))
    return result


def _validate_audit_contract(
    records: Sequence[Mapping[str, object]], scans: Sequence[Mapping[str, object]]
) -> None:
    """Bind physical method and terminal-result counts to both raw scans.

    The local audit is intentionally deidentified and has no path field, so
    the strongest available binding is the aggregate operation/result shape
    implied by the raw scan records.  In particular, a retry contributes one
    additional READ and its first status must be represented by the matching
    terminal result; accepting merely ``enough`` successful READ records would
    let a forged audit hide a failed first attempt.
    """

    expected: Counter[str] = Counter()
    expected_results: Counter[str] = Counter()
    transient_skips = 0
    read_result_by_status = {
        "ok": "ok",
        "changed": "blocked",
        "not_regular": "blocked",
        "size_limit": "blocked",
        "error": "error",
    }
    for scan in scans:
        items = list(scan["items"])
        directories = sum(item["item_type"] == "directory" for item in items)
        expected["LSTAT"] += 2 * (1 + len(items))
        expected["SCANDIR"] += 2 * (1 + directories)
        expected["FSTAT"] += 2 * (1 + directories)
        for item in items:
            if item["item_type"] == "file":
                retries = _integer(item["retry_count"], minimum=0)
                _assert(retries in {0, 1}, "retry_count")
                expected["READ"] += 1 + retries
                expected["FSTAT"] += 2 * (1 + retries)
                initial_status = _string(item["initial_read_status"])
                expected_results[read_result_by_status[initial_status]] += 1
                if retries:
                    # A complete record's retry is the final authoritative
                    # read, and _validate_item has already required its hash.
                    expected_results["ok"] += 1
                if initial_status == "not_regular":
                    transient_skips += 1
            expected_results["blocked"] += 2 * sum(
                item["item_type"]
                in {"symlink", "fifo", "socket", "block_device", "char_device", "special"}
                for item in items
            )
        expected["SKIP"] += 2 * sum(
            item["item_type"]
            in {"symlink", "fifo", "socket", "block_device", "char_device", "special"}
            for item in items
        )
    expected["SKIP"] += transient_skips
    expected_results["blocked"] += transient_skips
    # The collector performs one final lexical-root identity check after the
    # two scans, which is an additional LSTAT audit record.
    expected["LSTAT"] += 1
    expected_results["ok"] += sum(
        expected[method] for method in ("LSTAT", "SCANDIR", "FSTAT")
    )
    for result in tuple(expected_results):
        if expected_results[result] == 0:
            del expected_results[result]
    if expected["SKIP"] == 0:
        del expected["SKIP"]
    actual = Counter(str(record["method"]) for record in records)
    _assert(actual == expected, "audit_count_mismatch")
    actual_results = Counter(str(record["result"]) for record in records)
    _assert(actual_results == expected_results, "audit_status_mismatch")
    _assert(
        all(
            record["result"] == "ok"
            for record in records
            if record["method"] in {"LSTAT", "SCANDIR", "FSTAT"}
        ),
        "audit_status_mismatch",
    )
    _assert(
        all(record["result"] == "blocked" for record in records if record["method"] == "SKIP"),
        "audit_status_mismatch",
    )


def _validate_summary_and_manifest(
    summary: Mapping[str, object],
    manifest: Mapping[str, object],
    scans: Sequence[Mapping[str, object]],
    stability: Mapping[str, object],
    expected_run_id: str,
    audit_count: int,
    expected_root_path: Path,
    expected_root_identity: Mapping[str, int],
) -> Tuple[bool, bool, str, str, str]:
    summary_obj = _assert_keys(summary, _SUMMARY_KEYS)
    _assert(_integer(summary_obj["schema_version"], minimum=0) == 1)
    _assert(summary_obj["source"] == "local_filesystem")
    _assert(summary_obj["collection_role"] == "two_scan_pilot_stability_collection")
    _assert(summary_obj["audit_kind"] == "local_read")
    _assert(summary_obj["approved_baseline"] is False)
    _assert(_integer(summary_obj["scan_count"], minimum=0) == 2)
    _assert(summary_obj["run_id"] == expected_run_id)
    data_view = _string(summary_obj["data_view"], safe=True)
    root_alias = _string(summary_obj["root_alias"], safe=True)
    collection_id = _string(summary_obj["collection_id"])
    _assert(re.fullmatch(_COLLECTION_ID_RE, collection_id) is not None)
    _assert(
        (data_view, root_alias, collection_id)
        == (
            scans[0]["data_view"],
            scans[0]["root_alias"],
            scans[0]["collection_id"],
        ),
        "context_mismatch",
    )
    config_fingerprint = _string(summary_obj["config_fingerprint"])
    _assert(re.fullmatch(_SHA256_RE, config_fingerprint) is not None)
    limits = scans[0]["limits"]
    _assert(isinstance(limits, Mapping))
    expected_config_fingerprint = _local_config_fingerprint(
        expected_root_path,
        run_id=expected_run_id,
        data_view=data_view,
        root_alias=root_alias,
        max_depth=_integer(limits["max_depth"], minimum=0),
        max_items=_integer(limits["max_items"], minimum=0),
        max_read_bytes=_integer(limits["max_read_bytes"], minimum=0),
        samples_per_size_bucket=_integer(limits["samples_per_size_bucket"], minimum=0),
        root_identity=expected_root_identity,
    )
    _assert(config_fingerprint == expected_config_fingerprint, "config_mismatch")
    _assert(_integer(summary_obj["audit_record_count"], minimum=0) == audit_count)
    scan_summaries = summary_obj["scan_summaries"]
    _assert(isinstance(scan_summaries, list) and len(scan_summaries) == 2)
    for scan, scan_summary in zip(scans, scan_summaries):
        computed = _computed_scan_summary(scan)
        _validate_scan_summary(scan_summary, computed)

    stability_obj = _assert_keys(stability, _STABILITY_KEYS)
    _assert(_integer(stability_obj["schema_version"], minimum=0) == 1)
    _assert(stability_obj["source"] == "local_filesystem")
    _validate_stability_shape(stability_obj)
    _assert(stability_obj == _computed_stability(scans[0], scans[1]))

    derived_safe = _local_safe_summary(
        scans,
        stability_obj,
        run_id=expected_run_id,
        data_view=data_view,
        root_alias=root_alias,
        collection_id=collection_id,
        config_fingerprint=config_fingerprint,
        audit_record_count=audit_count,
    )
    _assert_keys(summary_obj["stability"], _SUMMARY_STABILITY_KEYS)
    _assert(summary_obj["stability"] == derived_safe["stability"], "summary_mismatch")
    _assert(
        _boolean(summary_obj["complete"]) is derived_safe["complete"],
        "summary_mismatch",
    )

    manifest_obj = _assert_keys(manifest, _MANIFEST_KEYS)
    _assert(_integer(manifest_obj["schema_version"], minimum=0) == 1)
    _assert(manifest_obj["source"] == "local_filesystem")
    _assert(manifest_obj["audit_kind"] == "local_read")
    _assert(manifest_obj["approved_baseline"] is False)
    for field, expected in (
        ("run_id", expected_run_id),
        ("data_view", data_view),
        ("root_alias", root_alias),
        ("collection_id", collection_id),
        ("config_fingerprint", config_fingerprint),
    ):
        _assert(manifest_obj[field] == expected)
    manifest_limits = _validate_limits(manifest_obj["limits"])
    _assert(manifest_limits == scans[0]["limits"] == scans[1]["limits"])
    _assert(_integer(manifest_obj["audit_record_count"], minimum=0) == audit_count)
    _assert(_boolean(summary_obj["stability"]["all_stable"]))
    return True, True, data_view, root_alias, collection_id


def _computed_scan_summary(scan: Mapping[str, object]) -> Dict[str, object]:
    # The collector's summary routine is a pure projection from snapshot
    # facts.  It is reused only after all item fields and derived path stats
    # have been checked above.
    from .localfs_collector import _summarize_local_scan

    return _summarize_local_scan(scan)


def _computed_stability(first: Mapping[str, object], second: Mapping[str, object]) -> Dict[str, object]:
    from .localfs_collector import _compare_local_scans

    return _compare_local_scans(first, second)


def verify_local_evidence(
    evidence_dir: Path,
    expected_root_dir: Path,
    expected_run_id: str,
) -> Dict[str, object]:
    """Verify local evidence using only evidence bytes and source metadata."""

    _validate_safe_identifier(expected_run_id, "expected_run_id")
    root_path = _absolute_verifier_path(expected_root_dir)
    evidence_path = _absolute_verifier_path(evidence_dir)
    root_descriptor: Optional[int] = None
    evidence_descriptor: Optional[int] = None
    try:
        root_path, root_descriptor, root_metadata = _open_verified_directory(
            root_path, role="root"
        )
        root_identity = _source_identity(root_metadata)
        expected_root_key = tuple(_stat_key(root_metadata))
        evidence_path, evidence_descriptor, evidence_metadata = _open_verified_directory(
            evidence_path, role="evidence"
        )
        evidence_identity = _source_identity(evidence_metadata)
        _assert_outside_root(
            root_path, evidence_path, root_descriptor, evidence_descriptor
        )
        _verify_held_directory(
            root_path, root_descriptor, root_identity, directory=True
        )
        _verify_held_directory(
            evidence_path, evidence_descriptor, evidence_identity, directory=True
        )

        try:
            with os.scandir(evidence_descriptor) as iterator:
                entries = []
                for entry in iterator:
                    entries.append(entry)
                    # The contract is exactly six artifacts.  Stop at the
                    # first extra entry instead of materializing an
                    # attacker-controlled directory listing.
                    if len(entries) > len(EXPECTED_ARTIFACTS):
                        _fail("artifact_set")
        except OSError:
            _fail("evidence_directory")
        names = [entry.name for entry in entries]
        _assert(
            len(names) == len(EXPECTED_ARTIFACTS)
            and set(names) == set(EXPECTED_ARTIFACTS),
            "artifact_set",
        )
        for entry in entries:
            _regular_artifact(
                evidence_path, directory_fd=evidence_descriptor, name=entry.name
            )

        payloads: Dict[str, bytes] = {}
        hashes: Dict[str, str] = {}
        for name in EXPECTED_ARTIFACTS:
            payload, digest = _read_artifact(
                evidence_path, directory_fd=evidence_descriptor, name=name
            )
            payloads[name] = payload
            hashes[name] = digest

        snapshots = [
            _parse_json_lines(payloads["snapshot-1.jsonl"]),
            _parse_json_lines(payloads["snapshot-2.jsonl"]),
        ]
        scans = [
            _validate_snapshot(
                snapshots[index - 1],
                expected_index=index,
                expected_run_id=expected_run_id,
                expected_root_key=expected_root_key,
            )
            for index in (1, 2)
        ]
        _assert(scans[0]["collection_id"] == scans[1]["collection_id"], "context_mismatch")
        _assert(scans[0]["data_view"] == scans[1]["data_view"], "context_mismatch")
        _assert(scans[0]["root_alias"] == scans[1]["root_alias"], "context_mismatch")
        _assert(scans[0]["limits"] == scans[1]["limits"], "context_mismatch")

        stability = _parse_json_object(payloads["stability.json"])
        summary = _parse_json_object(payloads["summary.json"])
        manifest = _parse_json_object(payloads["manifest.json"])
        audit_records = _validate_audit_records(_parse_json_lines(payloads["api-audit.jsonl"]))
        complete, all_stable, data_view, root_alias, collection_id = _validate_summary_and_manifest(
            summary,
            manifest,
            scans,
            stability,
            expected_run_id,
            len(audit_records),
            expected_root_path=root_path,
            expected_root_identity=root_identity,
        )
        _validate_audit_contract(audit_records, scans)

        summary_hashes = _assert_keys(summary["evidence_files"], _EVIDENCE_HASH_NAMES)
        manifest_hashes = _assert_keys(manifest["artifact_hashes"], _MANIFEST_HASH_NAMES)
        for name in _EVIDENCE_HASH_NAMES:
            _assert(summary_hashes[name] == hashes[name], "artifact_hash_mismatch")
        for name in _MANIFEST_HASH_NAMES:
            _assert(manifest_hashes[name] == hashes[name], "artifact_hash_mismatch")
        _assert(complete and all_stable, "evidence_incomplete")

        # Recheck both held directory capabilities and their names after all
        # parsing.  A symlink-to-clone or regular-directory replacement is
        # therefore detected even though all artifact reads used the original
        # descriptor.
        final_root_metadata = _verify_held_directory(
            root_path, root_descriptor, root_identity, directory=True
        )
        _assert(tuple(_stat_key(final_root_metadata)) == expected_root_key, "root_changed")
        _verify_held_directory(
            evidence_path, evidence_descriptor, evidence_identity, directory=True
        )
        _assert_outside_root(
            root_path, evidence_path, root_descriptor, evidence_descriptor
        )
        final_hashes: Dict[str, str] = {}
        for name in EXPECTED_ARTIFACTS:
            _, final_hashes[name] = _read_artifact(
                evidence_path, directory_fd=evidence_descriptor, name=name
            )
        _assert(final_hashes == hashes, "artifact_changed")
        try:
            with os.scandir(evidence_descriptor) as iterator:
                final_names = []
                for entry in iterator:
                    final_names.append(entry.name)
                    if len(final_names) > len(EXPECTED_ARTIFACTS):
                        _fail("artifact_set")
        except OSError:
            _fail("artifact_set")
        _assert(
            len(final_names) == len(EXPECTED_ARTIFACTS)
            and set(final_names) == set(EXPECTED_ARTIFACTS),
            "artifact_set",
        )

        # Keep the final return path bound to the held capabilities as well.
        # This is only a last-observation check: a same-privilege caller can
        # still move the parent immediately after it, which remains an
        # external runtime precondition documented by the handoff.
        final_root_metadata = _verify_held_directory(
            root_path, root_descriptor, root_identity, directory=True
        )
        _assert(tuple(_stat_key(final_root_metadata)) == expected_root_key, "root_changed")
        _verify_held_directory(
            evidence_path, evidence_descriptor, evidence_identity, directory=True
        )
        _assert_outside_root(
            root_path, evidence_path, root_descriptor, evidence_descriptor
        )

        files = sum(
            1 for scan in scans for item in scan["items"] if item["item_type"] == "file"
        )
        directories = sum(
            1
            for scan in scans
            for item in scan["items"]
            if item["item_type"] == "directory"
        )
        item_count = sum(len(scan["items"]) for scan in scans)
        return {
            "verification": "PASS",
            "evidence_artifact_count": len(EXPECTED_ARTIFACTS),
            "artifact_sha256": {name: hashes[name] for name in EXPECTED_ARTIFACTS},
            "scan_count": 2,
            "summary_complete": True,
            "all_stable": True,
            "approved_baseline": False,
            "audit_record_count": len(audit_records),
            "audit_methods": sorted({str(record["method"]) for record in audit_records}),
            "item_count": item_count,
            "file_count": files,
            "directory_count": directories,
            "bytes_read": sum(int(scan["bytes_read"]) for scan in scans),
        }
    finally:
        for descriptor in (evidence_descriptor, root_descriptor):
            if descriptor is not None:
                try:
                    os.close(descriptor)
                except OSError:
                    pass


class _SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        del message
        raise LocalEvidenceVerificationError("verification_arguments")


def _cli_parser() -> argparse.ArgumentParser:
    parser = _SafeArgumentParser(description="Verify local pilot evidence")
    parser.add_argument("evidence_dir")
    parser.add_argument("expected_root_dir")
    parser.add_argument("expected_run_id")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _cli_parser()
    try:
        args = parser.parse_args(argv)
        result = verify_local_evidence(
            Path(args.evidence_dir), Path(args.expected_root_dir), args.expected_run_id
        )
    except Exception:
        # Do not expose paths, identifiers, or exception text in command
        # output.  The caller only needs a machine-readable fail-closed bit.
        print(json.dumps({"verification": "FAIL", "error_code": "verification_failed"}, separators=(",", ":")))
        return 2
    print(json.dumps(result, ensure_ascii=False, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = ["EXPECTED_ARTIFACTS", "LocalEvidenceVerificationError", "verify_local_evidence", "main"]
