"""Bounded, read-only local file-system pilot evidence collection.

This module intentionally keeps the local source separate from the AnyShare
adapter.  It writes the same private snapshot/stability/summary/manifest
artifact set as :mod:`pilot_collector`, while the audit records identify local
operations (``LSTAT``, ``SCANDIR``, ``READ`` and ``FSTAT``) rather than HTTP.
No symlink is followed and no artifact is written until the two scans have
completed.
"""

from __future__ import annotations

from collections import Counter, defaultdict, deque
from collections.abc import Mapping
from datetime import datetime, timezone
import ctypes
import errno
import hashlib
import math
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
from time import monotonic
from typing import Dict, List, Optional, Sequence, Tuple
import unicodedata
import uuid

from .pilot_collector import (
    PilotEvidenceError,
    _annotate_path_collisions,
    _canonical_json,
    _extension,
    _group_by_normalized_path,
    _integer_time_unit,
    _is_special_name,
    _json_type,
    _mark_deterministic_samples,
    _path_collision_stats,
    _size_bucket,
    _snapshot_jsonl,
    _utc_now,
    _validate_audit_records,
    _validate_limits,
    _validate_safe_identifier,
)


_LOCAL_ERROR_STATUSES = frozenset(
    {
        "unreadable",
        "changed",
        "not_followed",
        "special",
        "not_regular",
        "size_limit",
        "ambiguous",
        "unstable",
    }
)
_LOCAL_AUDIT_METHODS = frozenset({"LSTAT", "SCANDIR", "READ", "FSTAT", "SKIP"})
_CHUNK_SIZE = 1024 * 1024
_NOFOLLOW_REQUIRED = frozenset({"O_NOFOLLOW", "O_DIRECTORY", "O_NONBLOCK"})
_RENAME_EXCL = 0x00000004
_RENAME_NOREPLACE = 0x00000001
_PRIVATE_ARTIFACT_NAMES = frozenset(
    {
        "snapshot-1.jsonl",
        "snapshot-2.jsonl",
        "stability.json",
        "api-audit.jsonl",
        "summary.json",
        "manifest.json",
    }
)


class _PrivateDestination:
    """A not-yet-published artifact directory and its controlled parent."""

    def __init__(
        self,
        parent_fd: int,
        directory_fd: int,
        temporary_name: str,
        final_name: str,
        *,
        temporary_identity: Tuple[int, int],
        root_identity: Optional[Mapping[str, int]],
        root_path: Optional[Path] = None,
        root_audits: Optional[List[Dict[str, object]]] = None,
    ):
        self.parent_fd = parent_fd
        self.directory_fd = directory_fd
        self.temporary_name = temporary_name
        self.final_name = final_name
        self.temporary_identity = temporary_identity
        self.root_identity = dict(root_identity) if root_identity is not None else None
        self.root_path = root_path
        self.root_audits = root_audits
        # Filled immediately after each exclusive artifact open.  Cleanup is
        # allowed to unlink only these fixed names when their held identity
        # still matches; an injected/replaced entry is left alone.
        self.artifact_identities: Dict[str, Tuple[int, int]] = {}
        self.published = False


def collect_local_pilot_evidence(
    root_path: Path,
    output_dir: Path,
    *,
    run_id: str,
    data_view: str,
    root_alias: str,
    max_depth: int,
    max_items: int,
    max_read_bytes: int,
    samples_per_size_bucket: int = 3,
) -> Dict[str, object]:
    """Collect two bounded, read-only scans of an explicitly supplied root.

    ``root_path`` is never inferred from configuration.  The root itself must
    be a real directory, and the output directory must not already exist or be
    inside the root.  All regular files in each scan are read completely and
    hashed when possible; one retry is allowed for a changed file.  Raw
    snapshots remain private artifacts, while the returned summary is safe to
    place in the Git control plane.
    """

    _validate_limits(max_depth, max_items, max_read_bytes, samples_per_size_bucket)
    _validate_safe_identifier(run_id, "run_id")
    _validate_safe_identifier(data_view, "data_view")
    _validate_safe_identifier(root_alias, "root_alias")

    _require_safe_localfs_capabilities()
    root, destination, root_stat = _validate_local_boundary(root_path, output_dir)
    expected_root_identity = _source_identity(root_stat)
    collection_id = uuid.uuid4().hex
    audits: List[Dict[str, object]] = []
    scans = [
        _local_scan_once(
            root,
            collection_id=collection_id,
            scan_index=scan_index,
            run_id=run_id,
            data_view=data_view,
            root_alias=root_alias,
            max_depth=max_depth,
            max_items=max_items,
            max_read_bytes=max_read_bytes,
            samples_per_size_bucket=samples_per_size_bucket,
            audits=audits,
            expected_root_identity=expected_root_identity,
        )
    for scan_index in (1, 2)
    ]
    # A path replacement after the second descriptor-backed scan must not be
    # hidden by the same sentinel on both scans.  Verify the lexical root
    # again before publishing any evidence.
    _verify_root_path_identity(root, expected_root_identity, audits)
    stability = _compare_local_scans(scans[0], scans[1])
    config_fingerprint = _local_config_fingerprint(
        root,
        run_id=run_id,
        data_view=data_view,
        root_alias=root_alias,
        max_depth=max_depth,
        max_items=max_items,
        max_read_bytes=max_read_bytes,
        samples_per_size_bucket=samples_per_size_bucket,
        root_identity=expected_root_identity,
    )
    validated_audits = _validate_local_audits(audits)
    safe_summary = _local_safe_summary(
        scans,
        stability,
        run_id=run_id,
        data_view=data_view,
        root_alias=root_alias,
        collection_id=collection_id,
        config_fingerprint=config_fingerprint,
        audit_record_count=len(validated_audits),
    )

    # Serialize every payload before creating any private output state.  A
    # serializer/type failure therefore cannot strand a temporary directory.
    evidence_payloads = {
        "snapshot-1.jsonl": _snapshot_jsonl(scans[0]),
        "snapshot-2.jsonl": _snapshot_jsonl(scans[1]),
        "stability.json": _canonical_json(stability),
        "api-audit.jsonl": _audit_jsonl(validated_audits),
    }
    evidence_hashes: Dict[str, str] = {}
    for filename, encoded in evidence_payloads.items():
        evidence_hashes[filename] = hashlib.sha256(encoded).hexdigest()

    safe_summary["evidence_files"] = evidence_hashes
    summary_bytes = _canonical_json(safe_summary)
    artifact_hashes = {
        **evidence_hashes,
        "summary.json": hashlib.sha256(summary_bytes).hexdigest(),
    }
    manifest = {
        "schema_version": 1,
        "source": "local_filesystem",
        "run_id": run_id,
        "data_view": data_view,
        "root_alias": root_alias,
        "collection_id": collection_id,
        "config_fingerprint": config_fingerprint,
        "artifact_hashes": artifact_hashes,
        "limits": {
            "max_depth": max_depth,
            "max_items": max_items,
            "max_read_bytes": max_read_bytes,
            "samples_per_size_bucket": samples_per_size_bucket,
        },
        "audit_record_count": len(validated_audits),
        "audit_kind": "local_read",
        "approved_baseline": False,
    }
    manifest_bytes = _canonical_json(manifest)

    # Do not create the destination until all reads and serialization have
    # completed.  Once it exists, every operation is covered by one cleanup
    # boundary so an injected write/fsync/validation error cannot strand state.
    private_destination: Optional[_PrivateDestination] = None
    try:
        private_destination = _create_private_destination(
            destination,
            root_stat,
            root_path=root,
            # Root checks after payload serialization are not part of the
            # already serialized source-read audit artifact.
            root_audits=[],
        )
        destination_fd = private_destination.directory_fd
        private_payloads = {
            **evidence_payloads,
            "summary.json": summary_bytes,
            "manifest.json": manifest_bytes,
        }
        for filename, encoded in private_payloads.items():
            _ensure_destination_parent_outside_root(
                private_destination.parent_fd, private_destination.root_identity
            )
            _write_new_private_at(
                destination_fd,
                filename,
                encoded,
                identity_sink=private_destination.artifact_identities,
                parent_fd=private_destination.parent_fd,
                root_identity=private_destination.root_identity,
            )
        _publish_private_destination(private_destination, private_payloads)
    except OSError as exc:
        raise PilotEvidenceError("evidence artifacts could not be published safely") from exc
    finally:
        if private_destination is not None:
            _cleanup_private_destination(private_destination)
            _close_private_destination_fds(private_destination)
    return {
        "summary": safe_summary,
        "summary_sha256": hashlib.sha256(summary_bytes).hexdigest(),
        "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
    }


def collect_local_filesystem_pilot_evidence(
    root_path: Path,
    output_dir: Path,
    **kwargs: object,
) -> Dict[str, object]:
    """Descriptive alias for :func:`collect_local_pilot_evidence`."""

    return collect_local_pilot_evidence(root_path, output_dir, **kwargs)


def collect_localfs_pilot_evidence(
    root_path: Path,
    output_dir: Path,
    **kwargs: object,
) -> Dict[str, object]:
    """Short alias retained for callers that name the source ``localfs``."""

    return collect_local_pilot_evidence(root_path, output_dir, **kwargs)


def _validate_local_boundary(
    root_path: Path, output_dir: Path
) -> Tuple[Path, Path, os.stat_result]:
    if not isinstance(root_path, Path):
        raise ValueError("root_path must be an explicit pathlib.Path")
    if not isinstance(output_dir, Path):
        raise ValueError("output_dir must be a pathlib.Path")
    root = root_path
    destination = output_dir
    try:
        os.lstat(destination)
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise PilotEvidenceError("evidence output directory could not be inspected") from exc
    else:
        # lstat deliberately rejects a dangling symlink too; resolving it
        # would turn the output path into an attacker-controlled target.
        raise PilotEvidenceError("evidence output directory already exists")
    try:
        root_stat = os.lstat(root)
    except OSError as exc:
        raise PilotEvidenceError("local root could not be inspected") from exc
    if stat.S_ISLNK(root_stat.st_mode):
        raise PilotEvidenceError("local root must not be a symlink")
    if not stat.S_ISDIR(root_stat.st_mode):
        raise PilotEvidenceError("local root must be a directory")
    return root, destination, root_stat


def _require_safe_localfs_capabilities() -> None:
    """Require the descriptor primitives used by the collector.

    A path-only implementation is not a safe fallback here: a component can
    be replaced by a symlink or reparse point between inspection and opening.
    Windows support is therefore intentionally blocked until an equivalent
    no-reparse traversal and owner-only ACL implementation is available.
    """

    if os.name == "nt":
        raise PilotEvidenceError(
            "local filesystem collection requires a verified no-reparse Windows implementation"
        )
    missing = [name for name in _NOFOLLOW_REQUIRED if not getattr(os, name, 0)]
    if missing or os.open not in getattr(os, "supports_dir_fd", ()):
        raise PilotEvidenceError("local filesystem safe traversal is unavailable")
    if os.stat not in getattr(os, "supports_dir_fd", ()):
        raise PilotEvidenceError("local filesystem descriptor stat is unavailable")
    if (
        not callable(getattr(os, "scandir", None))
        or os.scandir not in getattr(os, "supports_fd", ())
        or not callable(getattr(os, "fstat", None))
    ):
        raise PilotEvidenceError("local filesystem descriptor enumeration is unavailable")


def _directory_open_flags() -> int:
    return (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY")
        | getattr(os, "O_NOFOLLOW")
        | getattr(os, "O_CLOEXEC", 0)
    )


def _absolute_path_parts(path: Path) -> Tuple[str, ...]:
    """Return raw lexical absolute components without resolving symlinks.

    ``Path.resolve`` is deliberately not used here: it would follow a static
    ancestor symlink before the no-follow descriptor walk got a chance to
    reject it.  Parent traversals are rejected instead of being normalized
    away, so every component passed to ``openat`` is an explicit component of
    the caller-supplied path.
    """

    raw = os.fspath(path)
    if not isinstance(raw, str):
        raise PilotEvidenceError("local path is not text")
    if not os.path.isabs(raw):
        raw = os.path.join(os.getcwd(), raw)
    parts = PurePosixPath(raw).parts
    if not parts or parts[0] != "/":
        raise PilotEvidenceError("local path could not be made absolute")
    components = []
    for part in parts[1:]:
        if part in {"", "."}:
            continue
        if part == "..":
            raise PilotEvidenceError("local path contains a parent traversal")
        components.append(part)
    return tuple(components)


def _open_directory_path_no_follow(path: Path) -> int:
    """Open an absolute directory path without following any component.

    The returned descriptor is owned by the caller.  The descriptor for the
    synthetic ``/`` starting point is closed as soon as the first component
    has been opened; otherwise every non-root call would leak one descriptor.
    """

    _require_safe_localfs_capabilities()
    try:
        current_fd = os.open("/", _directory_open_flags())
    except OSError as exc:
        raise PilotEvidenceError("local filesystem root capability could not be opened") from exc
    try:
        for component in _absolute_path_parts(path):
            next_fd = os.open(component, _directory_open_flags(), dir_fd=current_fd)
            try:
                os.close(current_fd)
            except OSError:
                try:
                    os.close(next_fd)
                except OSError:
                    pass
                raise
            current_fd = next_fd
        return current_fd
    except Exception:
        try:
            os.close(current_fd)
        except OSError:
            pass
        raise


def _open_local_root(root: Path, expected_identity: Mapping[str, int]) -> int:
    """Open and hold the approved root directory capability."""

    descriptor: Optional[int] = None
    try:
        descriptor = _open_directory_path_no_follow(root)
        metadata = os.fstat(descriptor)
    except OSError as exc:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                pass
        raise PilotEvidenceError("local root could not be opened safely") from exc
    if not stat.S_ISDIR(metadata.st_mode):
        os.close(descriptor)
        raise PilotEvidenceError("local root is not a directory")
    actual = _source_identity(metadata)
    if actual != dict(expected_identity):
        os.close(descriptor)
        raise PilotEvidenceError("local root identity changed before collection")
    return descriptor


def _create_private_destination(
    destination: Path,
    root_stat: Optional[os.stat_result],
    *,
    root_path: Optional[Path] = None,
    root_audits: Optional[List[Dict[str, object]]] = None,
) -> _PrivateDestination:
    """Create a private temporary output directory through no-follow FDs.

    The final name is not created until every artifact has been written and
    fsynced.  Publication uses a platform no-replace rename, so a concurrent
    old target can never be overwritten.
    """

    destination_parent = destination.parent
    leaf = destination.name
    if not leaf or leaf in {".", ".."} or "/" in leaf:
        raise PilotEvidenceError("evidence output directory is invalid")
    root_identity = _source_identity(root_stat) if root_stat is not None else None
    components = _absolute_path_parts(destination_parent)
    try:
        parent_fd = os.open("/", _directory_open_flags())
    except OSError as exc:
        raise PilotEvidenceError("evidence output parent could not be opened safely") from exc
    current_fd = parent_fd
    bootstrap_fd: Optional[int] = parent_fd
    destination_fd: Optional[int] = None
    temporary_name: Optional[str] = None
    temporary_created = False
    success = False
    temporary_identity: Optional[Tuple[int, int]] = None
    try:
        for component in components:
            try:
                next_fd = os.open(component, _directory_open_flags(), dir_fd=current_fd)
            except FileNotFoundError:
                os.mkdir(component, 0o700, dir_fd=current_fd)
                next_fd = os.open(component, _directory_open_flags(), dir_fd=current_fd)
            old_fd = current_fd
            try:
                os.close(old_fd)
            except OSError:
                try:
                    os.close(next_fd)
                except OSError:
                    pass
                raise
            if old_fd == bootstrap_fd:
                # The synthetic "/" descriptor is only a bootstrap for the
                # first component.  Once that component is held, it must not
                # remain open in addition to the actual destination parent.
                bootstrap_fd = None
            current_fd = next_fd
            _ensure_destination_parent_outside_root(current_fd, root_identity)

        # The FD walk, not case-sensitive/case-preserving path text, is the
        # boundary authority.  This catches root aliases on macOS and every
        # actual descendant by walking the held directory's ``..`` chain.
        _ensure_destination_parent_outside_root(current_fd, root_identity)
        try:
            os.stat(leaf, dir_fd=current_fd, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise PilotEvidenceError("evidence output directory already exists")

        # A random temporary name is still created under the same held parent
        # descriptor.  mkdir is exclusive for directories and the final name
        # remains absent until atomic publication.  Verify the lexical source
        # root immediately before creating that temporary state.
        if root_path is not None:
            _verify_root_path_identity(
                root_path,
                root_identity,
                root_audits if root_audits is not None else [],
            )
        _ensure_destination_parent_outside_root(current_fd, root_identity)
        for _ in range(10):
            candidate = ".phase2-tmp-" + uuid.uuid4().hex
            try:
                os.mkdir(candidate, 0o700, dir_fd=current_fd)
            except FileExistsError:
                continue
            temporary_name = candidate
            temporary_created = True
            # Bind the just-created directory to a held descriptor immediately.
            # The name-only fact is retained as a second check, while the held
            # FD becomes the cleanup and publication authority.
            temporary_metadata = os.stat(
                temporary_name, dir_fd=current_fd, follow_symlinks=False
            )
            if not stat.S_ISDIR(temporary_metadata.st_mode):
                raise PilotEvidenceError("evidence temporary object is not a directory")
            created_identity = _source_identity(temporary_metadata)
            destination_fd = os.open(temporary_name, _directory_open_flags(), dir_fd=current_fd)
            opened_metadata = os.fstat(destination_fd)
            opened_identity = _source_identity(opened_metadata)
            if (
                not stat.S_ISDIR(opened_metadata.st_mode)
                or stat.S_IMODE(opened_metadata.st_mode) != 0o700
                or opened_identity != created_identity
            ):
                raise PilotEvidenceError("evidence temporary directory identity changed")
            temporary_identity = (int(opened_identity["st_dev"]), int(opened_identity["st_ino"]))
            break
        if temporary_name is None:
            raise PilotEvidenceError("evidence temporary directory could not be reserved")
        assert temporary_identity is not None
        _ensure_destination_parent_outside_root(current_fd, root_identity)
        if not _directory_name_identity_matches(
            current_fd, temporary_name, temporary_identity
        ):
            raise PilotEvidenceError("evidence temporary directory identity changed")
        state = _PrivateDestination(
            current_fd,
            destination_fd,
            temporary_name,
            leaf,
            temporary_identity=temporary_identity,
            root_identity=root_identity,
            root_path=root_path,
            root_audits=root_audits,
        )
        success = True
        return state
    except PilotEvidenceError:
        raise
    except OSError as exc:
        raise PilotEvidenceError("evidence output directory could not be created safely") from exc
    finally:
        if not success:
            if destination_fd is not None:
                try:
                    os.close(destination_fd)
                except OSError:
                    pass
            if temporary_name is not None and temporary_created:
                # No artifact has been registered before the state object is
                # returned.  Only remove the temporary directory if its name
                # still names the directory identity we opened; never sweep
                # arbitrary entries after a replacement race.
                removable = (
                    _directory_name_identity_matches(
                        current_fd, temporary_name, temporary_identity
                    )
                    if temporary_identity is not None
                    else True
                )
                if removable:
                    try:
                        os.rmdir(temporary_name, dir_fd=current_fd)
                    except OSError:
                        pass
            if current_fd >= 0:
                try:
                    os.close(current_fd)
                except OSError:
                    pass
            if bootstrap_fd is not None and bootstrap_fd != current_fd:
                try:
                    os.close(bootstrap_fd)
                except OSError:
                    pass


def _ensure_destination_parent_outside_root(
    parent_fd: int, root_identity: Optional[Mapping[str, int]]
) -> None:
    """Reject a destination parent that is the root or any root descendant."""

    expected_root = (
        (int(root_identity["st_dev"]), int(root_identity["st_ino"]))
        if root_identity is not None
        else None
    )
    current_fd = parent_fd
    owned_current = False
    seen: set[Tuple[int, int]] = set()
    try:
        while True:
            metadata = os.fstat(current_fd)
            if not stat.S_ISDIR(metadata.st_mode):
                raise PilotEvidenceError("evidence output parent is not a directory")
            current_identity = (int(metadata.st_dev), int(metadata.st_ino))
            if expected_root is not None and current_identity == expected_root:
                raise PilotEvidenceError("evidence output directory must be outside local root")
            if current_identity in seen:
                raise PilotEvidenceError("evidence output parent ancestry could not be verified")
            seen.add(current_identity)
            ancestor_fd: Optional[int] = None
            try:
                ancestor_fd = os.open("..", _directory_open_flags(), dir_fd=current_fd)
                ancestor_metadata = os.fstat(ancestor_fd)
                if not stat.S_ISDIR(ancestor_metadata.st_mode):
                    raise PilotEvidenceError("evidence output ancestor is not a directory")
                ancestor_identity = (
                    int(ancestor_metadata.st_dev),
                    int(ancestor_metadata.st_ino),
                )
                if expected_root is not None and ancestor_identity == expected_root:
                    raise PilotEvidenceError("evidence output directory must be outside local root")
                if ancestor_identity == current_identity:
                    os.close(ancestor_fd)
                    ancestor_fd = None
                    return
            except BaseException:
                if ancestor_fd is not None:
                    try:
                        os.close(ancestor_fd)
                    except OSError:
                        pass
                raise
            assert ancestor_fd is not None
            if owned_current:
                os.close(current_fd)
            current_fd = ancestor_fd
            owned_current = True
    except PilotEvidenceError:
        raise
    except OSError as exc:
        raise PilotEvidenceError("evidence output parent ancestry could not be verified") from exc
    finally:
        if owned_current:
            try:
                os.close(current_fd)
            except OSError:
                pass


def _directory_name_identity_matches(
    parent_fd: int, name: str, expected_identity: object
) -> bool:
    """Check a directory name with both lstat and a no-follow held FD."""

    if isinstance(expected_identity, Mapping):
        expected = (
            int(expected_identity["st_dev"]),
            int(expected_identity["st_ino"]),
        )
    else:
        expected = (int(expected_identity[0]), int(expected_identity[1]))
    descriptor: Optional[int] = None
    try:
        named = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        named_identity = (int(named.st_dev), int(named.st_ino))
        if not stat.S_ISDIR(named.st_mode) or named_identity != expected:
            return False
        descriptor = os.open(name, _directory_open_flags(), dir_fd=parent_fd)
        opened = os.fstat(descriptor)
        opened_identity = (int(opened.st_dev), int(opened.st_ino))
        return stat.S_ISDIR(opened.st_mode) and opened_identity == expected
    except OSError:
        return False
    finally:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                pass


def _remove_directory_contents(
    directory_fd: int,
    artifact_identities: Optional[Mapping[str, Tuple[int, int]]] = None,
) -> None:
    """Remove only fixed, identity-bound artifacts created by this process."""

    if artifact_identities is None:
        return
    for name, expected in artifact_identities.items():
        if name not in _PRIVATE_ARTIFACT_NAMES:
            continue
        try:
            metadata = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
        except FileNotFoundError:
            continue
        if not stat.S_ISREG(metadata.st_mode):
            continue
        actual = (int(metadata.st_dev), int(metadata.st_ino))
        if actual != (int(expected[0]), int(expected[1])):
            continue
        try:
            os.unlink(name, dir_fd=directory_fd)
        except FileNotFoundError:
            continue


def _cleanup_private_destination(destination: _PrivateDestination) -> None:
    """Best-effort cleanup before publication; leave old targets untouched."""

    if destination.published:
        return
    try:
        _remove_directory_contents(
            destination.directory_fd, destination.artifact_identities
        )
    except OSError:
        pass
    if _directory_name_identity_matches(
        destination.parent_fd,
        destination.temporary_name,
        destination.temporary_identity,
    ):
        try:
            os.rmdir(destination.temporary_name, dir_fd=destination.parent_fd)
        except OSError:
            pass


def _close_private_destination_fds(destination: _PrivateDestination) -> None:
    for descriptor in (destination.directory_fd, destination.parent_fd):
        try:
            os.close(descriptor)
        except OSError:
            pass


def _validate_private_directory(
    directory_fd: int,
    payloads: Mapping[str, bytes],
    expected_identities: Optional[Mapping[str, Tuple[int, int]]] = None,
) -> None:
    try:
        with os.scandir(directory_fd) as iterator:
            entries = {entry.name: entry for entry in iterator}
    except OSError as exc:
        raise PilotEvidenceError("evidence temporary directory could not be checked") from exc
    if set(entries) != set(payloads):
        raise PilotEvidenceError("evidence temporary directory contents are incomplete")
    for filename, payload in payloads.items():
        descriptor: Optional[int] = None
        try:
            flags = (
                os.O_RDONLY
                | getattr(os, "O_CLOEXEC", 0)
                | getattr(os, "O_NOFOLLOW")
                | getattr(os, "O_NONBLOCK")
            )
            descriptor = os.open(filename, flags, dir_fd=directory_fd)
            metadata = os.fstat(descriptor)
            expected_size = len(payload)
            expected_hash = hashlib.sha256(payload).hexdigest()
            if (
                not stat.S_ISREG(metadata.st_mode)
                or int(metadata.st_nlink) != 1
                or stat.S_IMODE(metadata.st_mode) != 0o600
                or int(metadata.st_size) != expected_size
            ):
                raise PilotEvidenceError("evidence artifact validation failed")
            expected_identity = (
                int(metadata.st_dev),
                int(metadata.st_ino)
            )
            if expected_identities is not None:
                expected = expected_identities.get(filename)
                if expected is None or expected_identity != (
                    int(expected[0]), int(expected[1])
                ):
                    raise PilotEvidenceError("evidence artifact identity changed")
            digest = hashlib.sha256()
            consumed = 0
            # The expected size is already known from the serialized payload.
            # Read at most one extra byte to detect a growth race without ever
            # accumulating attacker-controlled content in memory.
            read_limit = expected_size + 1
            while consumed < read_limit:
                chunk = os.read(descriptor, min(_CHUNK_SIZE, read_limit - consumed))
                if not chunk:
                    break
                if not isinstance(chunk, (bytes, bytearray)):
                    raise PilotEvidenceError("evidence artifact content changed")
                remaining = read_limit - consumed
                if len(chunk) > remaining:
                    raise PilotEvidenceError("evidence artifact content changed")
                digest.update(bytes(chunk))
                consumed += len(chunk)
            if consumed != expected_size or digest.hexdigest() != expected_hash:
                raise PilotEvidenceError("evidence artifact content changed")
            after_read = os.fstat(descriptor)
            if (
                not stat.S_ISREG(after_read.st_mode)
                or int(after_read.st_nlink) != 1
                or stat.S_IMODE(after_read.st_mode) != 0o600
                or int(after_read.st_size) != expected_size
                or (int(after_read.st_dev), int(after_read.st_ino)) != expected_identity
            ):
                raise PilotEvidenceError("evidence artifact changed during validation")
            named = os.stat(filename, dir_fd=directory_fd, follow_symlinks=False)
            named_identity = (int(named.st_dev), int(named.st_ino))
            if (
                not stat.S_ISREG(named.st_mode)
                or int(named.st_nlink) != 1
                or stat.S_IMODE(named.st_mode) != 0o600
                or int(named.st_size) != expected_size
                or named_identity != expected_identity
            ):
                raise PilotEvidenceError("evidence artifact name changed during validation")
        except OSError as exc:
            raise PilotEvidenceError("evidence artifact could not be checked") from exc
        finally:
            if descriptor is not None:
                try:
                    os.close(descriptor)
                except OSError:
                    pass


def _verify_published_private_destination(
    destination: _PrivateDestination, payloads: Mapping[str, bytes]
) -> None:
    """Verify the directory and fixed artifacts through the published name."""

    final_fd: Optional[int] = None
    try:
        final_fd = os.open(
            destination.final_name,
            _directory_open_flags(),
            dir_fd=destination.parent_fd,
        )
        final_metadata = os.fstat(final_fd)
        final_identity = (int(final_metadata.st_dev), int(final_metadata.st_ino))
        if (
            not stat.S_ISDIR(final_metadata.st_mode)
            or stat.S_IMODE(final_metadata.st_mode) != 0o700
            or final_identity != destination.temporary_identity
        ):
            raise PilotEvidenceError("published evidence directory identity changed")
        _validate_private_directory(
            final_fd, payloads, destination.artifact_identities
        )
    except PilotEvidenceError:
        raise
    except OSError as exc:
        raise PilotEvidenceError("published evidence could not be verified safely") from exc
    finally:
        if final_fd is not None:
            try:
                os.close(final_fd)
            except OSError:
                pass


def _publish_private_destination(
    destination: _PrivateDestination, payloads: Mapping[str, bytes]
) -> None:
    # Validate once before the directory fsync and once again immediately
    # before rename.  The second pass catches a replacement made after the
    # first check and binds every published name to its held content.
    _ensure_destination_parent_outside_root(
        destination.parent_fd, destination.root_identity
    )
    if not _directory_name_identity_matches(
        destination.parent_fd,
        destination.temporary_name,
        destination.temporary_identity,
    ):
        raise PilotEvidenceError("evidence temporary directory identity changed")
    _validate_private_directory(
        destination.directory_fd, payloads, destination.artifact_identities
    )
    try:
        os.fsync(destination.directory_fd)
    except OSError as exc:
        raise PilotEvidenceError("evidence temporary directory could not be fsynced") from exc
    _ensure_destination_parent_outside_root(
        destination.parent_fd, destination.root_identity
    )
    if not _directory_name_identity_matches(
        destination.parent_fd,
        destination.temporary_name,
        destination.temporary_identity,
    ):
        raise PilotEvidenceError("evidence temporary directory identity changed")
    _validate_private_directory(
        destination.directory_fd, payloads, destination.artifact_identities
    )
    # This is deliberately the last source-root check before the no-replace
    # rename.  It narrows the checked interval without claiming that a
    # same-privilege process cannot move the parent immediately afterwards.
    if destination.root_path is not None:
        _verify_root_path_identity(
            destination.root_path,
            destination.root_identity,
            destination.root_audits if destination.root_audits is not None else [],
        )
    _rename_directory_noreplace(
        destination.parent_fd,
        destination.temporary_name,
        destination.final_name,
    )
    destination.published = True
    try:
        os.fsync(destination.parent_fd)
    except OSError as exc:
        raise PilotEvidenceError(
            "evidence directory was published but parent directory fsync failed; "
            "published artifacts were retained"
        ) from exc
    _verify_published_private_destination(destination, payloads)
    _ensure_destination_parent_outside_root(
        destination.parent_fd, destination.root_identity
    )
    if destination.root_path is not None:
        _verify_root_path_identity(
            destination.root_path,
            destination.root_identity,
            destination.root_audits if destination.root_audits is not None else [],
        )


def _rename_directory_noreplace(parent_fd: int, source: str, target: str) -> None:
    """Atomically rename a directory without replacing an existing target."""

    function = None
    flags = 0
    if sys.platform == "darwin":
        function = getattr(ctypes.CDLL(None, use_errno=True), "renameatx_np", None)
        flags = _RENAME_EXCL
    elif sys.platform.startswith("linux"):
        function = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
        flags = _RENAME_NOREPLACE
    if function is None:
        raise PilotEvidenceError("atomic no-replace directory publication is unavailable")
    function.argtypes = [
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_uint,
    ]
    function.restype = ctypes.c_int
    result = function(
        parent_fd,
        os.fsencode(source),
        parent_fd,
        os.fsencode(target),
        flags,
    )
    if result != 0:
        error_number = ctypes.get_errno() or errno.EIO
        raise OSError(error_number, os.strerror(error_number), target)


def _write_new_private_at(
    directory_fd: int,
    filename: str,
    payload: bytes,
    *,
    identity_sink: Optional[Dict[str, Tuple[int, int]]] = None,
    parent_fd: Optional[int] = None,
    root_identity: Optional[Mapping[str, int]] = None,
) -> Tuple[int, int]:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", filename):
        raise PilotEvidenceError("evidence filename is invalid")
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW")
    )
    if parent_fd is not None and root_identity is not None:
        _ensure_destination_parent_outside_root(parent_fd, root_identity)
    descriptor = os.open(filename, flags, 0o600, dir_fd=directory_fd)
    try:
        try:
            metadata = os.fstat(descriptor)
        except OSError:
            # A transient fstat failure should not discard the only safe
            # cleanup fact.  A retry can bind the held descriptor's identity;
            # if it cannot, cleanup deliberately leaves the name untouched.
            try:
                metadata = os.fstat(descriptor)
            except OSError:
                raise
        identity = (int(metadata.st_dev), int(metadata.st_ino))
        if identity_sink is not None and filename in _PRIVATE_ARTIFACT_NAMES:
            # Register immediately after the held-FD identity is known, before
            # any write can fail.  Cleanup is restricted to this fixed name and
            # exact inode; a name replacement is never unlinked.
            if stat.S_ISREG(metadata.st_mode) and int(metadata.st_nlink) == 1:
                identity_sink[filename] = identity
        if not stat.S_ISREG(metadata.st_mode) or int(metadata.st_nlink) != 1:
            raise PilotEvidenceError("evidence artifact is not a private regular file")
        offset = 0
        while offset < len(payload):
            if parent_fd is not None and root_identity is not None:
                _ensure_destination_parent_outside_root(parent_fd, root_identity)
            written = os.write(descriptor, payload[offset:])
            if written <= 0:
                raise OSError("short private artifact write")
            offset += written
        os.fsync(descriptor)
        os.fchmod(descriptor, 0o600)
    finally:
        try:
            os.close(descriptor)
        except OSError:
            pass
    return identity


def _local_scan_once(
    root: Path,
    *,
    collection_id: str,
    scan_index: int,
    run_id: str,
    data_view: str,
    root_alias: str,
    max_depth: int,
    max_items: int,
    max_read_bytes: int,
    samples_per_size_bucket: int,
    audits: List[Dict[str, object]],
    expected_root_identity: Mapping[str, int],
) -> Dict[str, object]:
    started_at = _utc_now()
    root_fd = _open_local_root(root, expected_root_identity)
    try:
        items, unreadable_directories, initial_root_key = _walk_local_tree(
            root,
            max_depth=max_depth,
            max_items=max_items,
            run_id=run_id,
            data_view=data_view,
            root_alias=root_alias,
            collection_id=collection_id,
            scan_index=scan_index,
            audits=audits,
            root_fd=root_fd,
        )
        files = [item for item in items if item["item_type"] == "file"]
        declared_bytes = sum(int(item["size"]) for item in files)
        # A second read may be needed for every file whose stat identity changes.
        # Reserve that possible read before opening any regular file.
        if declared_bytes * 2 > max_read_bytes:
            raise PilotEvidenceError("local read byte limit exceeded before file reads")

        bytes_read = 0
        directory_identities = {
            str(item["relative_path"]): item["source_identity"]
            for item in items
            if item["item_type"] == "directory"
            and isinstance(item.get("source_identity"), Mapping)
        }
        for item in files:
            item["metadata_before_read"] = dict(item["metadata"])
            read_result, consumed = _read_local_file(
                root,
                item,
                expected_key=_local_stability_key(item),
                byte_budget=max_read_bytes - bytes_read,
                audits=audits,
                root_fd=root_fd,
                directory_identities=directory_identities,
            )
            bytes_read += consumed
            item["initial_read_status"] = read_result

        end_items, end_unreadable_directories, end_root_key = _walk_local_tree(
            root,
            max_depth=max_depth,
            max_items=max_items,
            run_id=run_id,
            data_view=data_view,
            root_alias=root_alias,
            collection_id=collection_id,
            scan_index=scan_index,
            audits=audits,
            root_fd=root_fd,
        )
        end_by_path = _group_by_normalized_path(end_items)
        initial_by_path = _group_by_normalized_path(items)
        tree_presence_changes = len(set(initial_by_path) ^ set(end_by_path))
        tree_ambiguous_groups = sum(
            len(group) > 1
            for groups in (initial_by_path, end_by_path)
            for group in groups.values()
        )
        tree_type_changes = 0
        for path in set(initial_by_path) & set(end_by_path):
            left_group = initial_by_path[path]
            right_group = end_by_path[path]
            if len(left_group) == 1 and len(right_group) == 1:
                if left_group[0]["item_type"] != right_group[0]["item_type"]:
                    tree_type_changes += 1

        for item in files:
            initial_group = initial_by_path.get(item["normalized_path"], [])
            end_group = end_by_path.get(item["normalized_path"], [])
            path_ambiguous = len(initial_group) != 1 or len(end_group) != 1
            after = end_group[0] if not path_ambiguous else None
            item["metadata_after_read"] = after["metadata"] if after is not None else None
            item.setdefault("retry_count", 0)
            item["unstable_during_scan"] = False
            item["ambiguous_during_scan"] = path_ambiguous
            if path_ambiguous or after is None or after["item_type"] != "file":
                item["sha256"] = None
                item["hash_status"] = "not_computable"
                item["read_error"] = _local_error(
                    "ambiguous_path" if path_ambiguous else "unstable_during_scan",
                    "ambiguous" if path_ambiguous else "unstable",
                )
                item["unstable_during_scan"] = True
                continue

            changed = (
                _local_stability_key(item) != _local_stability_key(after)
                or item.get("initial_read_status") == "changed"
            )
            if changed and item["retry_count"] == 0:
                item["retry_count"] = 1
                read_result, consumed = _read_local_file(
                    root,
                    item,
                    expected_key=_local_stability_key(after),
                    byte_budget=max_read_bytes - bytes_read,
                    audits=audits,
                    root_fd=root_fd,
                    directory_identities=directory_identities,
                )
                bytes_read += consumed
                if read_result == "ok" and _local_stability_key(item) == _local_stability_key(after):
                    _adopt_local_item(item, after)
                    changed = False
                else:
                    changed = True
            if changed:
                item["sha256"] = None
                item["hash_status"] = "not_computable"
                item["read_error"] = _local_error("unstable_during_scan", "unstable")
                item["unstable_during_scan"] = True
            else:
                _adopt_local_item(item, after)

        # A directory may have changed without changing its path.  The second
        # full traversal is the single permitted reread; record the result
        # rather than attempting an unbounded third traversal.
        root_changed = initial_root_key != end_root_key
        for item in items:
            end_group = end_by_path.get(item["normalized_path"], [])
            if len(end_group) == 1 and _local_stability_key(item) != _local_stability_key(end_group[0]):
                if item["item_type"] == "directory":
                    item["unstable_during_scan"] = True
                    item["read_error"] = _local_error("unstable_during_scan", "unstable")

        items.sort(key=lambda item: (item["normalized_path"], item["relative_path"], item["item_type"]))
        end_items.sort(
            key=lambda item: (item["normalized_path"], item["relative_path"], item["item_type"])
        )
        _mark_deterministic_samples(items, samples_per_size_bucket)
        path_stats = _path_collision_stats(items)
        end_path_stats = _path_collision_stats(end_items)
        finished_at = _utc_now()
        _attach_local_scan_context(
            items,
            run_id=run_id,
            data_view=data_view,
            root_alias=root_alias,
            collection_id=collection_id,
            scan_index=scan_index,
            scan_started_at=started_at,
            scan_finished_at=finished_at,
        )
        _attach_local_scan_context(
            end_items,
            run_id=run_id,
            data_view=data_view,
            root_alias=root_alias,
            collection_id=collection_id,
            scan_index=scan_index,
            scan_started_at=started_at,
            scan_finished_at=finished_at,
        )
        return {
            "schema_version": 1,
            "source": "local_filesystem",
            "collection_role": "pilot_stability_observation",
            "approved_baseline": False,
            "collection_id": collection_id,
            "scan_index": scan_index,
            "started_at": started_at,
            "finished_at": finished_at,
            "run_id": run_id,
            "data_view": data_view,
            "root_alias": root_alias,
            "scan_started_at": started_at,
            "scan_finished_at": finished_at,
            "limits": {
                "max_depth": max_depth,
                "max_items": max_items,
                "max_read_bytes": max_read_bytes,
                "samples_per_size_bucket": samples_per_size_bucket,
            },
            "unreadable_directory_count": unreadable_directories,
            "end_tree_unreadable_directory_count": end_unreadable_directories,
            "tree_presence_change_count": tree_presence_changes,
            "tree_type_change_count": tree_type_changes,
            "tree_ambiguous_group_count": tree_ambiguous_groups,
            "root_changed_during_scan": root_changed,
            "root_key": initial_root_key,
            "end_root_key": end_root_key,
            "bytes_read": bytes_read,
            "path_collision_stats": path_stats,
            "end_path_collision_stats": end_path_stats,
            "items": items,
            "tree_reread_items": end_items,
        }
    finally:
        os.close(root_fd)


def _walk_local_tree(
    root: Path,
    *,
    max_depth: int,
    max_items: int,
    run_id: str,
    data_view: str,
    root_alias: str,
    collection_id: str,
    scan_index: int,
    audits: List[Dict[str, object]],
    root_fd: Optional[int] = None,
) -> Tuple[List[Dict[str, object]], int, Tuple[object, ...]]:
    _require_safe_localfs_capabilities()
    owns_root_fd = root_fd is None
    if owns_root_fd:
        try:
            root_fd = _open_directory_path_no_follow(root)
        except OSError as exc:
            raise PilotEvidenceError("local root could not be opened safely") from exc
    assert root_fd is not None
    queue = deque()
    # Track every non-root directory descriptor that is still owned by this
    # traversal.  Descriptors are removed from the set immediately before
    # closing them; retaining a closed integer here could close an unrelated
    # descriptor after the OS reuses that number.
    queued_fds: set[int] = set()
    items: List[Dict[str, object]] = []
    unreadable_directories = 0
    try:
        try:
            root_metadata = os.fstat(root_fd)
            _record_local_audit(audits, "FSTAT", "ok", 0.0)
        except OSError as exc:
            _record_local_audit(audits, "FSTAT", "error", 0.0)
            raise PilotEvidenceError("local root could not be inspected safely") from exc
        if not stat.S_ISDIR(root_metadata.st_mode):
            raise PilotEvidenceError("local root changed type during collection")
        root_key = _stat_key(root_metadata)

        # Enumeration is from the held root descriptor, but the lexical path
        # must still name that same real directory.  Treat a symlink, a type
        # change, a missing path, or an identity mismatch as an immediate
        # fail-closed condition; two identical sentinels must never make a
        # replaced root look stable.
        path_root_key = _verify_root_path_identity(
            root, _source_identity(root_metadata), audits
        )
        queue.append((root_fd, "", 0, None))
        while queue:
            directory_fd, parent_relative, parent_depth, directory_item = queue.popleft()
            if directory_fd != root_fd:
                queued_fds.add(directory_fd)
            entries: List[os.DirEntry[str]] = []
            started = monotonic()
            try:
                with os.scandir(directory_fd) as iterator:
                    for directory_entry in iterator:
                        entries.append(directory_entry)
                        # Do not materialize an unbounded directory.  One
                        # extra entry is enough to prove the global limit.
                        if len(items) + len(entries) > max_items:
                            raise PilotEvidenceError("local pilot item limit exceeded")
                _record_local_audit(audits, "SCANDIR", "ok", (monotonic() - started) * 1000)
            except PilotEvidenceError:
                _record_local_audit(audits, "SCANDIR", "blocked", (monotonic() - started) * 1000)
                raise
            except (OSError, TypeError) as exc:
                _record_local_audit(audits, "SCANDIR", "error", (monotonic() - started) * 1000)
                if parent_depth == 0:
                    raise PilotEvidenceError("local root could not be traversed safely") from exc
                unreadable_directories += 1
                if directory_item is not None:
                    directory_item["read_error"] = _local_error(type(exc).__name__, "unreadable")
                    directory_item["unstable_during_scan"] = True
                if directory_fd != root_fd:
                    queued_fds.discard(directory_fd)
                    try:
                        os.close(directory_fd)
                    except OSError:
                        pass
                continue
            entries.sort(key=lambda entry: (unicodedata.normalize("NFC", entry.name), entry.name))
            for directory_entry in entries:
                name = directory_entry.name
                relative_path = str(PurePosixPath(parent_relative, name)) if parent_relative else name
                depth = parent_depth + 1
                if depth > max_depth:
                    raise PilotEvidenceError("local pilot depth limit exceeded")
                if len(items) >= max_items:
                    raise PilotEvidenceError("local pilot item limit exceeded")
                item = _local_item_from_direntry(
                    directory_entry,
                    name=name,
                    relative_path=relative_path,
                    depth=depth,
                    parent_relative=parent_relative,
                    run_id=run_id,
                    data_view=data_view,
                    root_alias=root_alias,
                    collection_id=collection_id,
                    scan_index=scan_index,
                    audits=audits,
                )
                items.append(item)
                if item["item_type"] != "directory" or item["read_error"] is not None:
                    if item["item_type"] == "directory":
                        unreadable_directories += 1
                    continue
                try:
                    child_fd = _open_child_directory(
                        directory_fd,
                        name,
                        item.get("source_identity"),
                        audits,
                    )
                except OSError as exc:
                    item["read_error"] = _local_error(type(exc).__name__, "changed")
                    item["unstable_during_scan"] = True
                    unreadable_directories += 1
                    continue
                queue.append((child_fd, relative_path, depth, item))
                queued_fds.add(child_fd)
            if directory_fd != root_fd:
                queued_fds.discard(directory_fd)
                try:
                    os.close(directory_fd)
                except OSError:
                    pass
        _annotate_path_collisions(items)
        return items, unreadable_directories, path_root_key
    finally:
        while queued_fds:
            descriptor = queued_fds.pop()
            try:
                os.close(descriptor)
            except OSError:
                pass
        if owns_root_fd:
            os.close(root_fd)


def _open_child_directory(
    parent_fd: int,
    name: str,
    expected_identity: object,
    audits: List[Dict[str, object]],
) -> int:
    if not name or name in {".", ".."} or "/" in name:
        raise OSError(errno.EINVAL, "invalid directory component")
    started = monotonic()
    try:
        descriptor = os.open(name, _directory_open_flags(), dir_fd=parent_fd)
    except OSError:
        _record_local_audit(audits, "LSTAT", "error", (monotonic() - started) * 1000)
        raise
    try:
        metadata = os.fstat(descriptor)
        _record_local_audit(audits, "FSTAT", "ok", (monotonic() - started) * 1000)
    except OSError:
        _record_local_audit(audits, "FSTAT", "error", (monotonic() - started) * 1000)
        os.close(descriptor)
        raise
    actual = _source_identity(metadata)
    if not stat.S_ISDIR(metadata.st_mode) or not isinstance(expected_identity, Mapping):
        os.close(descriptor)
        raise OSError(errno.ESTALE, "directory identity is unavailable")
    if actual != dict(expected_identity):
        os.close(descriptor)
        raise OSError(errno.ESTALE, "directory identity changed")
    return descriptor


def _local_item_from_direntry(
    directory_entry: os.DirEntry[str],
    *,
    name: str,
    relative_path: str,
    depth: int,
    parent_relative: str,
    run_id: str,
    data_view: str,
    root_alias: str,
    collection_id: str,
    scan_index: int,
    audits: List[Dict[str, object]],
) -> Dict[str, object]:
    normalized_path = unicodedata.normalize("NFC", relative_path)
    try:
        started = monotonic()
        metadata = directory_entry.stat(follow_symlinks=False)
        _record_local_audit(audits, "LSTAT", "ok", (monotonic() - started) * 1000)
    except OSError as exc:
        _record_local_audit(audits, "LSTAT", "error", (monotonic() - started) * 1000)
        return _local_unreadable_item(
            name=name,
            relative_path=relative_path,
            normalized_path=normalized_path,
            depth=depth,
            parent_relative=parent_relative,
            error_type=type(exc).__name__,
            run_id=run_id,
            data_view=data_view,
            root_alias=root_alias,
            collection_id=collection_id,
            scan_index=scan_index,
        )
    mode = metadata.st_mode
    kind = _local_item_type(mode)
    source_identity = _source_identity(metadata)
    mtime_ns = int(getattr(metadata, "st_mtime_ns", int(metadata.st_mtime * 1_000_000_000)))
    mtime_utc, mtime_precision = _local_mtime_projection(mtime_ns)
    item = {
        "run_id": run_id,
        "data_view": data_view,
        "root_alias": root_alias,
        "collection_id": collection_id,
        "scan_index": scan_index,
        "scan_started_at": None,
        "scan_finished_at": None,
        "item_type": kind,
        "name": name,
        "relative_path": relative_path,
        "normalized_path": normalized_path,
        "casefold_path": normalized_path.casefold(),
        "depth": depth,
        "parent_path": parent_relative,
        "source_identity": source_identity,
        "lstat_identity": source_identity,
        "mtime_ns": mtime_ns,
        "modification_time_raw": mtime_ns,
        "modification_time_utc": mtime_utc,
        "modification_time_precision": mtime_precision,
        "mtime_precision": mtime_precision,
        "size": int(metadata.st_size) if kind in {"file", "directory"} else None,
        "size_bucket": _size_bucket(int(metadata.st_size)) if kind == "file" else "not_applicable",
        "extension": _extension(name) if kind == "file" else None,
        "hidden": name.startswith("."),
        "special_name": _is_special_name(name),
        "special_kind": _special_kind(mode),
        "symlink": kind == "symlink",
        "symlink_followed": False,
        "metadata": _local_metadata(metadata, kind, source_identity, mtime_ns, mtime_precision),
        "read_error": None,
        "download_duration_ms": None,
        "read_duration_ms": None,
        "read_bytes": None,
        "sha256": None,
        "hash_status": "not_applicable" if kind != "file" else "not_computable",
        "sampled_for_timing": False,
        "retry_count": 0,
        "unstable_during_scan": False,
        "ambiguous_during_scan": False,
        "nfc_path_collision": False,
        "casefold_path_collision": False,
        "path_ambiguous": False,
        "path_collision": None,
    }
    if kind == "symlink":
        item["read_error"] = _local_error("symlink", "not_followed")
        _record_local_audit(audits, "SKIP", "blocked", 0.0)
    elif kind != "file" and kind != "directory":
        item["read_error"] = _local_error("special_node", "special")
        _record_local_audit(audits, "SKIP", "blocked", 0.0)
    return item


def _local_unreadable_item(
    *,
    name: str,
    relative_path: str,
    normalized_path: str,
    depth: int,
    parent_relative: str,
    error_type: str,
    run_id: str,
    data_view: str,
    root_alias: str,
    collection_id: str,
    scan_index: int,
) -> Dict[str, object]:
    return {
        "run_id": run_id,
        "data_view": data_view,
        "root_alias": root_alias,
        "collection_id": collection_id,
        "scan_index": scan_index,
        "scan_started_at": None,
        "scan_finished_at": None,
        "item_type": "unreadable",
        "name": name,
        "relative_path": relative_path,
        "normalized_path": normalized_path,
        "casefold_path": normalized_path.casefold(),
        "depth": depth,
        "parent_path": parent_relative,
        "source_identity": None,
        "lstat_identity": None,
        "mtime_ns": None,
        "modification_time_raw": None,
        "modification_time_utc": None,
        "modification_time_precision": "unknown",
        "mtime_precision": "unknown",
        "size": None,
        "size_bucket": "unknown",
        "extension": None,
        "hidden": name.startswith("."),
        "special_name": _is_special_name(name),
        "special_kind": None,
        "symlink": False,
        "symlink_followed": False,
        "metadata": {},
        "read_error": _local_error(error_type, "unreadable"),
        "download_duration_ms": None,
        "read_duration_ms": None,
        "read_bytes": None,
        "sha256": None,
        "hash_status": "not_computable",
        "sampled_for_timing": False,
        "retry_count": 0,
        "unstable_during_scan": False,
        "ambiguous_during_scan": False,
        "nfc_path_collision": False,
        "casefold_path_collision": False,
        "path_ambiguous": False,
        "path_collision": None,
    }


def _read_local_file(
    root: Path,
    item: Dict[str, object],
    *,
    expected_key: Tuple[object, ...],
    byte_budget: int,
    audits: List[Dict[str, object]],
    root_fd: Optional[int] = None,
    directory_identities: Optional[Mapping[str, object]] = None,
) -> Tuple[str, int]:
    if byte_budget < 0:
        raise PilotEvidenceError("local read byte budget is negative")
    owns_root_fd = root_fd is None
    if owns_root_fd:
        try:
            root_fd = _open_directory_path_no_follow(root)
        except OSError as exc:
            item["read_error"] = _local_error(type(exc).__name__, "unreadable")
            item["hash_status"] = "not_computable"
            return "error", 0
    assert root_fd is not None
    started = monotonic()
    descriptor: Optional[int] = None
    consumed = 0
    before_stat: Optional[os.stat_result] = None
    after_stat: Optional[os.stat_result] = None
    before_key: Optional[Tuple[object, ...]] = None
    after_key: Optional[Tuple[object, ...]] = None
    digest = hashlib.sha256()
    terminal_recorded = False
    prior_read_bytes = int(item.get("read_bytes") or 0)

    def finish_read(audit_result: str) -> None:
        """Write exactly one terminal READ audit for this descriptor attempt."""

        nonlocal terminal_recorded
        if terminal_recorded:
            return
        elapsed_ms = round((monotonic() - started) * 1000, 3)
        item["read_duration_ms"] = round(
            float(item.get("read_duration_ms") or 0.0) + elapsed_ms, 3
        )
        item["download_duration_ms"] = item["read_duration_ms"]
        # ``read_bytes`` is the cumulative per-file count.  A retry is still
        # one bounded read attempt, but the scan header and item record must
        # describe the same total rather than silently dropping the first
        # attempt when the second one succeeds.
        item["read_bytes"] = prior_read_bytes + consumed
        _record_local_audit(audits, "READ", audit_result, elapsed_ms)
        terminal_recorded = True

    def capture_after_stat() -> bool:
        """Capture the post-read identity before the READ audit is finalized."""

        nonlocal after_stat, after_key
        if descriptor is None:
            return False
        try:
            after_stat = os.fstat(descriptor)
            after_key = _local_stat_stability_key(after_stat)
            _record_local_audit(audits, "FSTAT", "ok", 0.0)
            return True
        except OSError:
            _record_local_audit(audits, "FSTAT", "error", 0.0)
            return False

    try:
        try:
            descriptor = _open_local_file_no_follow(
                root,
                str(item["relative_path"]),
                os.O_RDONLY | getattr(os, "O_CLOEXEC", 0),
                getattr(os, "O_NOFOLLOW"),
                root_fd=root_fd,
                directory_identities=directory_identities,
            )
        except OSError as exc:
            blocked = getattr(exc, "errno", None) in {errno.ELOOP, errno.ESTALE}
            item["read_error"] = _local_error(
                type(exc).__name__, "not_followed" if blocked else "unreadable"
            )
            item["hash_status"] = "not_computable"
            finish_read("blocked" if blocked else "error")
            return ("changed" if blocked else "error"), 0

        try:
            before_stat = os.fstat(descriptor)
            before_key = _local_stat_stability_key(before_stat)
            item["stat_identity_before_read"] = _source_identity(before_stat)
            item["source_identity_before_read"] = _source_identity(before_stat)
            item["stat_mtime_ns_before_read"] = int(before_stat.st_mtime_ns)
            _record_local_audit(audits, "FSTAT", "ok", 0.0)
        except OSError as exc:
            item["read_error"] = _local_error(type(exc).__name__, "unreadable")
            item["hash_status"] = "not_computable"
            finish_read("error")
            return "error", consumed

        # Always compare the opened descriptor with the observed item.  The
        # descriptor identity is part of the evidence boundary, not merely a
        # hint for the eventual hash.
        if not stat.S_ISREG(before_stat.st_mode):
            capture_ok = capture_after_stat()
            if capture_ok and after_stat is not None:
                item["stat_identity_after_read"] = _source_identity(after_stat)
                item["source_identity_after_read"] = _source_identity(after_stat)
                item["stat_mtime_ns_after_read"] = int(after_stat.st_mtime_ns)
            item["read_error"] = _local_error("not_regular", "not_regular")
            item["hash_status"] = "not_computable"
            _record_local_audit(audits, "SKIP", "blocked", 0.0)
            finish_read("blocked" if capture_ok else "error")
            return "not_regular", consumed

        if before_key != expected_key:
            capture_ok = capture_after_stat()
            if capture_ok and after_stat is not None:
                item["stat_identity_after_read"] = _source_identity(after_stat)
                item["source_identity_after_read"] = _source_identity(after_stat)
                item["stat_mtime_ns_after_read"] = int(after_stat.st_mtime_ns)
            item["read_error"] = _local_error("changed", "changed")
            item["hash_status"] = "not_computable"
            finish_read("blocked" if capture_ok else "error")
            return "changed", consumed

        if int(before_stat.st_size) > byte_budget:
            capture_ok = capture_after_stat()
            if capture_ok and after_stat is not None:
                item["stat_identity_after_read"] = _source_identity(after_stat)
                item["source_identity_after_read"] = _source_identity(after_stat)
                item["stat_mtime_ns_after_read"] = int(after_stat.st_mtime_ns)
            item["read_error"] = _local_error("byte_limit", "size_limit")
            item["hash_status"] = "not_computable"
            finish_read("blocked" if capture_ok else "error")
            return "size_limit", consumed

        read_error: Optional[BaseException] = None
        over_limit = False
        while consumed < byte_budget:
            try:
                chunk = os.read(descriptor, min(_CHUNK_SIZE, byte_budget - consumed))
            except OSError as exc:
                read_error = exc
                break
            if not isinstance(chunk, (bytes, bytearray)):
                read_error = TypeError("local read did not return bytes")
                break
            if not chunk:
                break
            remaining = byte_budget - consumed
            if len(chunk) > remaining:
                digest.update(bytes(chunk[:remaining]))
                consumed = byte_budget
                over_limit = True
                break
            digest.update(bytes(chunk))
            consumed += len(chunk)

        capture_ok = capture_after_stat()
        if capture_ok and after_stat is not None:
            item["stat_identity_after_read"] = _source_identity(after_stat)
            item["source_identity_after_read"] = _source_identity(after_stat)
            item["stat_mtime_ns_after_read"] = int(after_stat.st_mtime_ns)
            item["mtime_ns_after_read"] = int(after_stat.st_mtime_ns)
            _adopt_local_stat_observation(item, after_stat)

        if not capture_ok:
            item["read_error"] = _local_error(
                type(read_error).__name__ if read_error is not None else "error",
                "unreadable",
            )
            item["hash_status"] = "not_computable"
            finish_read("error")
            return "error", consumed
        if read_error is not None:
            item["read_error"] = _local_error(type(read_error).__name__, "unreadable")
            item["hash_status"] = "not_computable"
            finish_read("error")
            return "error", consumed
        assert after_stat is not None and after_key is not None

        if over_limit or int(after_stat.st_size) > byte_budget:
            item["read_error"] = _local_error("byte_limit", "size_limit")
            item["hash_status"] = "not_computable"
            finish_read("blocked")
            return "size_limit", consumed

        item["sha256"] = digest.hexdigest()
        if consumed != int(after_stat.st_size):
            item["hash_status"] = "size_mismatch"
            item["read_error"] = _local_error("size_mismatch", "changed")
            finish_read("blocked")
            return "changed", consumed
        if before_key != after_key or before_key != expected_key:
            item["hash_status"] = "not_computable"
            item["read_error"] = _local_error("changed", "changed")
            finish_read("blocked")
            return "changed", consumed

        item["hash_status"] = "ok"
        item["read_error"] = None
        finish_read("ok")
        return "ok", consumed
    finally:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                pass
        if owns_root_fd:
            try:
                os.close(root_fd)
            except OSError:
                pass


def _open_local_file_no_follow(
    root: Path,
    relative_path: str,
    flags: int,
    nofollow: int,
    *,
    root_fd: Optional[int] = None,
    directory_identities: Optional[Mapping[str, object]] = None,
) -> int:
    """Open a file through a held root descriptor and no-follow openat chain."""

    _require_safe_localfs_capabilities()
    parts = PurePosixPath(relative_path).parts
    if not parts or any(part in {"", ".", ".."} or "/" in part for part in parts):
        raise OSError("empty local relative path")
    owns_root_fd = root_fd is None
    if owns_root_fd:
        root_fd = _open_directory_path_no_follow(root)
    assert root_fd is not None
    current_fd = root_fd
    try:
        for index, component in enumerate(parts[:-1]):
            next_fd: Optional[int] = None
            try:
                next_fd = os.open(
                    component,
                    os.O_RDONLY
                    | getattr(os, "O_DIRECTORY")
                    | nofollow
                    | getattr(os, "O_CLOEXEC", 0),
                    dir_fd=current_fd,
                )
                prefix = "/".join(parts[: index + 1])
                expected = (directory_identities or {}).get(prefix)
                metadata = os.fstat(next_fd)
                if (
                    not stat.S_ISDIR(metadata.st_mode)
                    or not isinstance(expected, Mapping)
                    or _source_identity(metadata) != dict(expected)
                ):
                    raise OSError(errno.ESTALE, "directory identity changed")
                if current_fd != root_fd:
                    os.close(current_fd)
                current_fd = next_fd
                next_fd = None
            finally:
                if next_fd is not None:
                    try:
                        os.close(next_fd)
                    except OSError:
                        pass
        file_fd = os.open(
            parts[-1],
            flags | nofollow | getattr(os, "O_NONBLOCK") | getattr(os, "O_CLOEXEC", 0),
            dir_fd=current_fd,
        )
        # Ownership of the final descriptor is transferred to the caller;
        # only the directory capability remains owned by this function.
        return file_fd
    finally:
        if current_fd != root_fd:
            try:
                os.close(current_fd)
            except OSError:
                pass
        if owns_root_fd:
            os.close(root_fd)


def _compare_local_scans(first: Mapping[str, object], second: Mapping[str, object]) -> Dict[str, object]:
    first_items = _group_by_normalized_path(first["items"])
    second_items = _group_by_normalized_path(second["items"])
    records: List[Dict[str, object]] = []
    for normalized_path in sorted(set(first_items) | set(second_items)):
        left_group = first_items.get(normalized_path, [])
        right_group = second_items.get(normalized_path, [])
        ambiguous = len(left_group) != 1 or len(right_group) != 1
        if ambiguous:
            records.append(
                {
                    "normalized_path": normalized_path,
                    "present_both": bool(left_group and right_group),
                    "ambiguous": True,
                    "collision": "nfc_or_casefold",
                    "first_item_count": len(left_group),
                    "second_item_count": len(right_group),
                    "first_relative_paths": [item["relative_path"] for item in left_group],
                    "second_relative_paths": [item["relative_path"] for item in right_group],
                }
            )
            continue
        left = left_group[0] if left_group else None
        right = right_group[0] if right_group else None
        if left is None or right is None:
            present = left if left is not None else right
            records.append(
                {
                    "relative_path": present["relative_path"],
                    "normalized_path": normalized_path,
                    "present_both": False,
                    "ambiguous": False,
                }
            )
            continue
        same_type = left["item_type"] == right["item_type"]
        same_identity = left.get("source_identity") == right.get("source_identity")
        same_mtime = left.get("mtime_ns") == right.get("mtime_ns")
        same_size = left.get("size") == right.get("size")
        sha_stable = (
            left.get("sha256") is not None
            and right.get("sha256") is not None
            and left.get("sha256") == right.get("sha256")
            if same_type and left["item_type"] == "file"
            else None
        )
        records.append(
            {
                "relative_path": left["relative_path"],
                "normalized_path": normalized_path,
                "present_both": True,
                "ambiguous": False,
                "item_type_stable": same_type,
                "item_type": left["item_type"] if same_type else None,
                "source_identity_stable": same_identity,
                "size_stable": same_size,
                "mtime_stable": same_mtime,
                "sha256_stable": sha_stable,
                "first_relative_path": left["relative_path"],
                "second_relative_path": right["relative_path"],
                "first_source_identity": left.get("source_identity"),
                "second_source_identity": right.get("source_identity"),
                "first_size": left.get("size"),
                "second_size": right.get("size"),
                "first_mtime_ns": left.get("mtime_ns"),
                "second_mtime_ns": right.get("mtime_ns"),
                "first_sha256": left.get("sha256"),
                "second_sha256": right.get("sha256"),
            }
        )
    root_stable = (
        first.get("root_key") == second.get("root_key")
        and first.get("end_root_key") == second.get("end_root_key")
    )
    return {
        "schema_version": 1,
        "source": "local_filesystem",
        "root_stable": root_stable,
        "first_root_key": first.get("root_key"),
        "second_root_key": second.get("root_key"),
        "first_end_root_key": first.get("end_root_key"),
        "second_end_root_key": second.get("end_root_key"),
        "records": records,
    }


def _local_safe_summary(
    scans: Sequence[Mapping[str, object]],
    stability: Mapping[str, object],
    *,
    run_id: str,
    data_view: str,
    root_alias: str,
    collection_id: str,
    config_fingerprint: str,
    audit_record_count: int,
) -> Dict[str, object]:
    scan_summaries = [_summarize_local_scan(scan) for scan in scans]
    records = stability["records"]
    common = [record for record in records if record.get("present_both") and not record.get("ambiguous")]
    absent = [record for record in records if not record.get("present_both")]
    stability_summary = {
        "compared_item_count": len(common),
        "presence_change_count": len(absent),
        "ambiguous_group_count": sum(bool(record.get("ambiguous")) for record in records),
        "item_type_change_count": sum(record.get("item_type_stable") is not True for record in common),
        "source_identity_change_count": sum(
            record.get("source_identity_stable") is not True for record in common
        ),
        "source_id_change_count": sum(
            record.get("source_identity_stable") is not True for record in common
        ),
        "size_change_count": sum(record.get("size_stable") is not True for record in common),
        "mtime_change_count": sum(record.get("mtime_stable") is not True for record in common),
        "root_change_count": 0 if stability.get("root_stable") else 1,
    }
    file_records = [record for record in common if record.get("item_type") == "file"]
    stability_summary["sha256_change_count"] = sum(
        record.get("sha256_stable") is False
        and record.get("first_sha256") is not None
        and record.get("second_sha256") is not None
        for record in file_records
    )
    stability_summary["sha256_unavailable_count"] = sum(
        record.get("sha256_stable") is not True
        and (record.get("first_sha256") is None or record.get("second_sha256") is None)
        for record in file_records
    )
    stability_summary["all_stable"] = (
        not absent
        and stability_summary["ambiguous_group_count"] == 0
        and stability_summary["root_change_count"] == 0
        and all(summary["path_collisions_clear"] for summary in scan_summaries)
        and all(
            stability_summary[name] == 0
            for name in (
                "item_type_change_count",
                "source_identity_change_count",
                "size_change_count",
                "mtime_change_count",
                "sha256_change_count",
            )
        )
        and stability_summary["sha256_unavailable_count"] == 0
    )
    return {
        "schema_version": 1,
        "source": "local_filesystem",
        "collection_role": "two_scan_pilot_stability_collection",
        "audit_kind": "local_read",
        "approved_baseline": False,
        "scan_count": 2,
        "run_id": run_id,
        "data_view": data_view,
        "root_alias": root_alias,
        "collection_id": collection_id,
        "config_fingerprint": config_fingerprint,
        "audit_record_count": audit_record_count,
        "scan_summaries": scan_summaries,
        "stability": stability_summary,
        "complete": all(summary["complete"] for summary in scan_summaries)
        and stability_summary["all_stable"],
    }


def _summarize_local_scan(scan: Mapping[str, object]) -> Dict[str, object]:
    items = scan["items"]
    files = [item for item in items if item["item_type"] == "file"]
    directories = [item for item in items if item["item_type"] == "directory"]
    symlinks = [item for item in items if item["item_type"] == "symlink"]
    specials = [
        item
        for item in items
        if item["item_type"] in {"fifo", "socket", "block_device", "char_device", "special"}
    ]
    unreadable = [item for item in items if item["item_type"] == "unreadable"]
    field_types: Dict[str, Counter] = defaultdict(Counter)
    mtime_precision: Counter = Counter()
    integer_times: Dict[str, Counter] = defaultdict(Counter)
    for item in items:
        for field, value in item["metadata"].items():
            field_types[field][_json_type(value)] += 1
        precision = item.get("modification_time_precision")
        if isinstance(precision, str):
            mtime_precision[precision] += 1
        raw_mtime = item.get("mtime_ns")
        if isinstance(raw_mtime, int) and not isinstance(raw_mtime, bool):
            integer_times["mtime_ns"][_integer_time_unit(raw_mtime)] += 1
    sampled = [item for item in files if item["sampled_for_timing"]]
    duration_by_bucket: Dict[str, List[float]] = defaultdict(list)
    for item in sampled:
        duration = item.get("read_duration_ms")
        if isinstance(duration, (int, float)) and math.isfinite(float(duration)):
            duration_by_bucket[item["size_bucket"]].append(float(duration))
    timing = {}
    for bucket in sorted({item["size_bucket"] for item in sampled}):
        values = duration_by_bucket.get(bucket, [])
        timing[bucket] = {
            "selected_count": sum(item["size_bucket"] == bucket for item in sampled),
            "measured_count": len(values),
            "min_ms": round(min(values), 3) if values else None,
            "max_ms": round(max(values), 3) if values else None,
            "mean_ms": round(sum(values) / len(values), 3) if values else None,
        }
    path_stats = scan["path_collision_stats"]
    end_path_stats = scan["end_path_collision_stats"]
    unreadable_count = len(unreadable) + int(scan["unreadable_directory_count"])
    unstable_count = sum(bool(item["unstable_during_scan"]) for item in items)
    ordinary_unhashed = sum(item["hash_status"] != "ok" for item in files)
    complete = (
        unreadable_count == 0
        and int(scan["end_tree_unreadable_directory_count"]) == 0
        and int(scan["tree_presence_change_count"]) == 0
        and int(scan["tree_type_change_count"]) == 0
        and int(scan["tree_ambiguous_group_count"]) == 0
        and not bool(scan["root_changed_during_scan"])
        and unstable_count == 0
        and ordinary_unhashed == 0
        and not symlinks
        and not specials
        and path_stats["nfc_collision_group_count"] == 0
        and path_stats["casefold_collision_group_count"] == 0
        and end_path_stats["nfc_collision_group_count"] == 0
        and end_path_stats["casefold_collision_group_count"] == 0
    )
    return {
        "directory_count": len(directories),
        "file_count": len(files),
        "symlink_count": len(symlinks),
        "special_node_count": len(specials),
        "unreadable_node_count": len(unreadable),
        "max_depth": max((item["depth"] for item in items), default=0),
        "extension_distribution": dict(sorted(Counter(item["extension"] for item in files).items())),
        "item_type_distribution": dict(sorted(Counter(item["item_type"] for item in items).items())),
        "size_bucket_distribution": dict(sorted(Counter(item["size_bucket"] for item in files).items())),
        "hidden_item_count": sum(bool(item["hidden"]) for item in items),
        "special_name_count": sum(bool(item["special_name"]) for item in items),
        "unreadable_item_count": unreadable_count + sum(item["hash_status"] == "not_computable" for item in files),
        "end_tree_unreadable_directory_count": int(scan["end_tree_unreadable_directory_count"]),
        "tree_presence_change_count": int(scan["tree_presence_change_count"]),
        "tree_type_change_count": int(scan["tree_type_change_count"]),
        "tree_ambiguous_group_count": int(scan["tree_ambiguous_group_count"]),
        "root_changed_during_scan": bool(scan["root_changed_during_scan"]),
        "unstable_during_scan_count": unstable_count,
        "ambiguous_during_scan_count": sum(bool(item["ambiguous_during_scan"]) for item in items),
        "size_mismatch_count": sum(item["hash_status"] == "size_mismatch" for item in files),
        "all_files_hashed": all(item["sha256"] is not None for item in files),
        "all_ordinary_files_hashed": ordinary_unhashed == 0,
        "nfc_collision_group_count": path_stats["nfc_collision_group_count"],
        "casefold_collision_group_count": path_stats["casefold_collision_group_count"],
        "end_nfc_collision_group_count": end_path_stats["nfc_collision_group_count"],
        "end_casefold_collision_group_count": end_path_stats["casefold_collision_group_count"],
        "source_identity_fields": ["st_dev", "st_ino"],
        "mtime_precision_distribution": dict(sorted(mtime_precision.items())),
        "metadata_field_types": {
            field: dict(sorted(counts.items())) for field, counts in sorted(field_types.items())
        },
        "integer_time_representations": {
            field: dict(sorted(counts.items())) for field, counts in sorted(integer_times.items())
        },
        "timing_sample_by_size_bucket": timing,
        "bytes_read": int(scan["bytes_read"]),
        "complete": complete,
        "path_collisions_clear": (
            path_stats["nfc_collision_group_count"] == 0
            and path_stats["casefold_collision_group_count"] == 0
            and end_path_stats["nfc_collision_group_count"] == 0
            and end_path_stats["casefold_collision_group_count"] == 0
        ),
    }


def _adopt_local_item(item: Dict[str, object], source: Mapping[str, object]) -> None:
    for field in (
        "source_identity",
        "lstat_identity",
        "mtime_ns",
        "modification_time_raw",
        "modification_time_utc",
        "modification_time_precision",
        "mtime_precision",
        "size",
        "size_bucket",
        "metadata",
    ):
        item[field] = source[field]


def _adopt_local_stat_observation(item: Dict[str, object], result: os.stat_result) -> None:
    """Keep the private item record aligned with the descriptor's final stat."""

    kind = _local_item_type(result.st_mode)
    identity = _source_identity(result)
    mtime_ns = int(result.st_mtime_ns)
    mtime_utc, precision = _local_mtime_projection(mtime_ns)
    item["source_identity"] = identity
    item["mtime_ns"] = mtime_ns
    item["modification_time_raw"] = mtime_ns
    item["modification_time_utc"] = mtime_utc
    item["modification_time_precision"] = precision
    item["mtime_precision"] = precision
    item["size"] = int(result.st_size)
    item["size_bucket"] = _size_bucket(int(result.st_size)) if kind == "file" else "not_applicable"
    item["metadata"] = _local_metadata(result, kind, identity, mtime_ns, precision)


def _attach_local_scan_context(
    items: Sequence[Dict[str, object]],
    *,
    run_id: str,
    data_view: str,
    root_alias: str,
    collection_id: str,
    scan_index: int,
    scan_started_at: str,
    scan_finished_at: str,
) -> None:
    for item in items:
        item.update(
            {
                "run_id": run_id,
                "data_view": data_view,
                "root_alias": root_alias,
                "collection_id": collection_id,
                "scan_index": scan_index,
                "scan_started_at": scan_started_at,
                "scan_finished_at": scan_finished_at,
            }
        )


def _local_stability_key(item: Mapping[str, object]) -> Tuple[object, ...]:
    identity = item.get("source_identity")
    if isinstance(identity, Mapping):
        identity_key = (identity.get("st_dev"), identity.get("st_ino"))
    else:
        identity_key = (None, None)
    return (
        item.get("item_type"),
        identity_key,
        item.get("size"),
        item.get("mtime_ns"),
    )


def _lstat_with_audit(path: Path, audits: List[Dict[str, object]]) -> Tuple[Tuple[object, ...], os.stat_result]:
    started = monotonic()
    try:
        result = os.lstat(path)
    except OSError:
        _record_local_audit(audits, "LSTAT", "error", (monotonic() - started) * 1000)
        raise
    _record_local_audit(audits, "LSTAT", "ok", (monotonic() - started) * 1000)
    return _stat_key(result), result


def _verify_root_path_identity(
    root: Path,
    expected_identity: Mapping[str, int],
    audits: List[Dict[str, object]],
) -> Tuple[object, ...]:
    """Require the lexical root path to name the held directory identity."""

    try:
        path_key, path_stat = _lstat_with_audit(root, audits)
    except OSError as exc:
        raise PilotEvidenceError("local root path could not be verified safely") from exc
    if (
        stat.S_ISLNK(path_stat.st_mode)
        or not stat.S_ISDIR(path_stat.st_mode)
        or _source_identity(path_stat) != dict(expected_identity)
    ):
        raise PilotEvidenceError("local root path identity changed during collection")
    return path_key


def _stat_key(result: os.stat_result) -> Tuple[object, ...]:
    return (
        stat.S_IFMT(result.st_mode),
        int(result.st_dev),
        int(result.st_ino),
        int(result.st_size),
        int(result.st_mtime_ns),
    )


def _local_stat_stability_key(result: os.stat_result) -> Tuple[object, ...]:
    """Return the same shape as ``_local_stability_key`` for an os.stat result."""

    return (
        _local_item_type(result.st_mode),
        (int(result.st_dev), int(result.st_ino)),
        int(result.st_size),
        int(result.st_mtime_ns),
    )


def _source_identity(result: os.stat_result) -> Dict[str, int]:
    return {"st_dev": int(result.st_dev), "st_ino": int(result.st_ino)}


def _local_metadata(
    result: os.stat_result,
    kind: str,
    source_identity: Mapping[str, int],
    mtime_ns: int,
    mtime_precision: str,
) -> Dict[str, object]:
    return {
        "node_type": kind,
        "mode": int(result.st_mode),
        "st_dev": source_identity["st_dev"],
        "st_ino": source_identity["st_ino"],
        "st_nlink": int(result.st_nlink),
        "st_size": int(result.st_size),
        "st_mtime_ns": mtime_ns,
        "mtime_precision": mtime_precision,
    }


def _local_item_type(mode: int) -> str:
    if stat.S_ISREG(mode):
        return "file"
    if stat.S_ISDIR(mode):
        return "directory"
    if stat.S_ISLNK(mode):
        return "symlink"
    if stat.S_ISFIFO(mode):
        return "fifo"
    if stat.S_ISSOCK(mode):
        return "socket"
    if stat.S_ISBLK(mode):
        return "block_device"
    if stat.S_ISCHR(mode):
        return "char_device"
    return "special"


def _special_kind(mode: int) -> Optional[str]:
    return None if stat.S_ISREG(mode) or stat.S_ISDIR(mode) else _local_item_type(mode)


def _local_mtime_projection(mtime_ns: int) -> Tuple[str, str]:
    try:
        timestamp = datetime.fromtimestamp(mtime_ns / 1_000_000_000, tz=timezone.utc)
        utc = timestamp.isoformat().replace("+00:00", "Z")
    except (OverflowError, OSError, ValueError):
        utc = ""
    if mtime_ns % 1_000_000_000 == 0:
        precision = "seconds"
    elif mtime_ns % 1_000_000 == 0:
        precision = "milliseconds"
    elif mtime_ns % 1_000 == 0:
        precision = "microseconds"
    else:
        precision = "nanoseconds"
    return utc, precision


def _local_error(error_type: object, status: str) -> Dict[str, str]:
    text = error_type if isinstance(error_type, str) else "error"
    if re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,63}", text or "") is None:
        text = "error"
    if status not in _LOCAL_ERROR_STATUSES:
        status = "unreadable"
    return {"type": text, "status": status}


def _record_local_audit(
    audits: List[Dict[str, object]], method: str, result: str, duration_ms: float
) -> None:
    audits.append(
        {
            "operation": "local_read",
            "method": method,
            "result": result,
            "status_code": None,
            "duration_ms": round(max(0.0, float(duration_ms)), 3),
        }
    )


def _validate_local_audits(records: Sequence[Mapping[str, object]]) -> List[Dict[str, object]]:
    validated = _validate_audit_records(records)
    for record in validated:
        if record["operation"] != "local_read" or record["method"] not in _LOCAL_AUDIT_METHODS:
            raise PilotEvidenceError("local audit record is not a local-read record")
        if record["status_code"] is not None:
            raise PilotEvidenceError("local audit record must not contain an HTTP status")
    return validated


def _audit_jsonl(records: Sequence[Mapping[str, object]]) -> bytes:
    if not records:
        return b""
    return b"".join(_canonical_json(record) for record in records)


def _local_config_fingerprint(
    root: Path,
    *,
    run_id: str,
    data_view: str,
    root_alias: str,
    max_depth: int,
    max_items: int,
    max_read_bytes: int,
    samples_per_size_bucket: int,
    root_identity: Mapping[str, int],
) -> str:
    config = {
        "schema_version": 1,
        "source": "local_filesystem",
        # Keep the identity in the private fingerprint without resolving a
        # potentially replaced path after collection.
        "root_identity": dict(root_identity),
        "root_path": os.path.abspath(os.fspath(root)),
        "run_id": run_id,
        "data_view": data_view,
        "root_alias": root_alias,
        "limits": {
            "max_depth": max_depth,
            "max_items": max_items,
            "max_read_bytes": max_read_bytes,
            "samples_per_size_bucket": samples_per_size_bucket,
        },
    }
    return hashlib.sha256(_canonical_json(config)).hexdigest()


__all__ = [
    "collect_local_pilot_evidence",
    "collect_local_filesystem_pilot_evidence",
    "collect_localfs_pilot_evidence",
]
