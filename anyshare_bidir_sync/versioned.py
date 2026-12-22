"""Immutable version records over the transport-neutral endpoint interface."""

from __future__ import annotations

import json
import os
import re
import tempfile
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from .endpoint import (
    ConcurrentModificationError,
    EndpointVerificationError,
    SyncEndpoint,
    SyncError,
    UnsafePathError,
    is_conflict_path,
    sha256_bytes,
    validate_relative_path,
    validate_sha256,
)
from .state import SyncState


_VERSION_FILE_NAME = re.compile(r"^([0-9a-f]{64})\.(json|data)$")
VERSION_CATALOG_SCHEMA = "anyshare-version-catalog-v1"


class VersionLayoutError(SyncError):
    """A dedicated root does not contain one isolated protocol layout."""


def _validate_logical_path(relative_path: str) -> str:
    path = validate_relative_path(relative_path)
    if is_conflict_path(path):
        raise UnsafePathError(
            "versioned sync refuses the reserved conflict namespace"
        )
    return path


@dataclass(frozen=True)
class VersionRecord:
    record_id: str
    relative_path: str
    parent_record_id: str | None
    sha256: str
    size: int

    @property
    def record_name(self) -> str:
        return f"{self.record_id}.json"

    @property
    def content_name(self) -> str:
        return f"{self.record_id}.data"


class VersionStore:
    """Publish immutable records whose content blobs are fetched on demand."""

    def __init__(self, endpoint: SyncEndpoint) -> None:
        self.endpoint = endpoint

    def publish(
        self,
        relative_path: str,
        data: bytes,
        *,
        parent_record_id: str | None = None,
    ) -> VersionRecord:
        path = _validate_logical_path(relative_path)
        if not isinstance(data, bytes):
            raise TypeError("version content must be bytes")
        parent = validate_sha256(parent_record_id)
        record = self._record_for(path, parent, data)

        existing_content = self._read_optional(record.content_name)
        if existing_content is None:
            self.endpoint.write_bytes(
                record.content_name,
                data,
                expected_sha256=None,
            )
            existing_content = self.endpoint.read_bytes(record.content_name)
        if (
            len(existing_content) != record.size
            or sha256_bytes(existing_content) != record.sha256
        ):
            raise EndpointVerificationError(
                "existing version content does not match its record"
            )

        encoded = self._encode_record(record)
        existing_record = self._read_optional(record.record_name)
        if existing_record is None:
            self.endpoint.write_bytes(
                record.record_name,
                encoded,
                expected_sha256=None,
            )
            existing_record = self.endpoint.read_bytes(record.record_name)
        if existing_record != encoded:
            raise EndpointVerificationError(
                "existing version record does not match its identity"
            )
        return record

    def prepare(self) -> tuple[VersionRecord, ...]:
        """Validate records, ignoring content-only files left before publication."""

        names = tuple(self.endpoint.list_files())
        if not names:
            return ()
        if len(set(names)) != len(names):
            raise VersionLayoutError("versioned remote directory contains duplicate entries")

        record_ids: set[str] = set()
        content_ids: set[str] = set()
        record_names: list[str] = []
        for name in names:
            match = _VERSION_FILE_NAME.fullmatch(name)
            if match is None:
                raise VersionLayoutError(
                    "versioned remote directory contains a non-protocol entry"
                )
            record_id, kind = match.groups()
            if kind == "json":
                record_ids.add(record_id)
                record_names.append(name)
            else:
                content_ids.add(record_id)
        if record_ids - content_ids:
            raise VersionLayoutError(
                "versioned remote directory contains a record without content"
            )
        return tuple(
            sorted(
                (self._read_record(name) for name in record_names),
                key=lambda record: record.record_id,
            )
        )

    def list_records(self) -> tuple[VersionRecord, ...]:
        """List version metadata without reading any content object."""

        return self.prepare()

    def assert_direct_mode_compatible(self) -> None:
        """Refuse to import protocol files through the direct same-name mode."""

        for name in self.endpoint.list_files():
            if _VERSION_FILE_NAME.fullmatch(name) is not None:
                raise VersionLayoutError(
                    "direct sync refused a versioned protocol directory"
                )

    def read_version(self, record_id: str) -> tuple[VersionRecord, bytes]:
        digest = validate_sha256(record_id)
        assert digest is not None
        record = self._read_record(f"{digest}.json")
        content = self.endpoint.read_bytes(record.content_name)
        if len(content) != record.size or sha256_bytes(content) != record.sha256:
            raise EndpointVerificationError(
                "version content does not match its published record"
            )
        return record, content

    def _read_record(self, record_name: str) -> VersionRecord:
        record_id = record_name.removesuffix(".json")
        validate_sha256(record_id)
        encoded = self.endpoint.read_bytes(record_name)
        if sha256_bytes(encoded) != record_id:
            raise EndpointVerificationError("version record identity does not match its bytes")
        try:
            payload = json.loads(encoded.decode("utf-8"))
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise EndpointVerificationError("version record is not valid UTF-8 JSON") from exc
        expected_fields = {"path", "parent", "sha256", "size"}
        if not isinstance(payload, dict) or set(payload) != expected_fields:
            raise EndpointVerificationError("version record fields are invalid")
        path = _validate_logical_path(payload["path"])
        parent = validate_sha256(payload["parent"])
        content_hash = validate_sha256(payload["sha256"])
        size = payload["size"]
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            raise EndpointVerificationError("version record size is invalid")
        if content_hash is None:
            raise EndpointVerificationError("version record content hash is missing")
        return VersionRecord(record_id, path, parent, content_hash, size)

    @staticmethod
    def _record_for(
        relative_path: str,
        parent_record_id: str | None,
        data: bytes,
    ) -> VersionRecord:
        payload = {
            "parent": parent_record_id,
            "path": relative_path,
            "sha256": sha256_bytes(data),
            "size": len(data),
        }
        encoded = json.dumps(
            payload,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return VersionRecord(
            record_id=sha256_bytes(encoded),
            relative_path=relative_path,
            parent_record_id=parent_record_id,
            sha256=payload["sha256"],
            size=len(data),
        )

    @staticmethod
    def _encode_record(record: VersionRecord) -> bytes:
        return json.dumps(
            {
                "parent": record.parent_record_id,
                "path": record.relative_path,
                "sha256": record.sha256,
                "size": record.size,
            },
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")

    def _read_optional(self, relative_path: str) -> bytes | None:
        try:
            return self.endpoint.read_bytes(relative_path)
        except FileNotFoundError:
            return None


@dataclass(frozen=True)
class VersionSyncCycleResult:
    published: tuple[str, ...] = ()
    downloaded: tuple[str, ...] = ()
    unchanged: tuple[str, ...] = ()


class VersionSyncEngine:
    """Exchange new logical paths while keeping protocol names remote-only."""

    def __init__(
        self,
        local: SyncEndpoint,
        versions: VersionStore,
        state: SyncState | None = None,
    ) -> None:
        self.local = local
        self.versions = versions
        self.state = state
        self._bases: dict[str, str] = {}

    def _base_for(self, path: str) -> str | None:
        if self.state is not None:
            return self.state.version_base_for(path)
        return self._bases.get(path)

    def _set_base(self, path: str, record_id: str) -> None:
        if self.state is not None:
            self.state.set_version_base(path, record_id)
        else:
            self._bases[path] = record_id

    @staticmethod
    def _ancestors(record: VersionRecord, records: list[VersionRecord]) -> set[str]:
        by_id = {item.record_id: item for item in records}
        result: set[str] = set()
        current = record.parent_record_id
        while current is not None:
            result.add(current)
            parent = by_id.get(current)
            if parent is None:
                break
            current = parent.parent_record_id
        return result

    @staticmethod
    def _heads(records: list[VersionRecord]) -> list[VersionRecord]:
        parents = {record.parent_record_id for record in records if record.parent_record_id}
        # Validate that every non-empty parent refers to an existing record for
        # the same logical path. A missing parent is an incomplete record set.
        ids = {record.record_id for record in records}
        for record in records:
            if record.parent_record_id is not None and record.parent_record_id not in ids:
                raise EndpointVerificationError(
                    "version parent record is missing for " + record.relative_path
                )
        return [record for record in records if record.record_id not in parents]

    def _is_stable_local(
        self,
        path: str,
        content: bytes,
        *,
        stability_delay: float | None = None,
        stability_check: object | None = None,
    ) -> bool:
        root = getattr(self.local, "root", None)
        if root is None:
            if stability_check is not None:
                try:
                    return bool(stability_check(path, content))
                except Exception:
                    return False
            return True
        target = root.joinpath(*path.split("/"))
        try:
            before = target.stat()
            observed = self.local.read_bytes(path)
            after = target.stat()
        except FileNotFoundError:
            return False
        stable = (
            before.st_size == after.st_size == len(observed) == len(content)
            and getattr(before, "st_mtime_ns", None)
            == getattr(after, "st_mtime_ns", None)
            and getattr(before, "st_ino", None)
            == getattr(after, "st_ino", None)
            and observed == content
        )
        if not stable:
            return False
        if stability_check is not None:
            try:
                if not bool(stability_check(path, observed, before, after)):
                    return False
            except Exception:
                return False
        if stability_delay is not None:
            import time

            time.sleep(stability_delay)
            try:
                second = target.stat()
            except FileNotFoundError:
                return False
            if (
                second.st_size != after.st_size
                or getattr(second, "st_mtime_ns", None)
                != getattr(after, "st_mtime_ns", None)
                or getattr(second, "st_ino", None)
                != getattr(after, "st_ino", None)
            ):
                return False
        return True
    def sync_once(
        self,
        *,
        stability_delay: float | None = None,
        stability_check: object | None = None,
    ) -> VersionSyncCycleResult:
        records = self.versions.prepare()
        local_paths = self._validate_paths(
            self.local.list_files(),
            (record.relative_path for record in records),
        )
        local_path_set = set(local_paths)
        by_path: dict[str, list[VersionRecord]] = {}
        for record in records:
            by_path.setdefault(record.relative_path, []).append(record)

        heads_by_path = {
            path: self._heads(candidates) for path, candidates in by_path.items()
        }
        # Concurrent forks are the only case that needs ticket 03 handling.
        for path, heads in heads_by_path.items():
            if len(heads) > 1:
                raise SyncError(
                    "concurrent versions for one path require version selection"
                )

        published: list[str] = []
        unchanged: list[str] = []
        downloaded: list[str] = []
        for path in local_paths:
            content = self.local.read_bytes(path)
            local_hash = sha256_bytes(content)
            candidates = by_path.get(path, [])
            if not candidates:
                if not self._is_stable_local(
                    path,
                    content,
                    stability_delay=stability_delay,
                    stability_check=stability_check,
                ):
                    continue
                record = self.versions.publish(path, content)
                by_path.setdefault(path, []).append(record)
                heads_by_path[path] = [record]
                self._set_base(path, record.record_id)
                published.append(path)
                continue

            heads = heads_by_path.get(path)
            if heads is None:
                heads = self._heads(candidates)
                heads_by_path[path] = heads
            head = heads[0] if heads else candidates[-1]
            base = self._base_for(path)

            if local_hash == head.sha256:
                unchanged.append(path)
                self._set_base(path, head.record_id)
                continue

            if base == head.record_id:
                # Local edit after the synchronized head.
                if not self._is_stable_local(
                    path,
                    content,
                    stability_delay=stability_delay,
                    stability_check=stability_check,
                ):
                    continue
                record = self.versions.publish(
                    path,
                    content,
                    parent_record_id=head.record_id,
                )
                by_path[path] = by_path.get(path, []) + [record]
                self._set_base(path, record.record_id)
                published.append(path)
                continue

            base_record = None
            if base is not None:
                base_record = next(
                    (item for item in candidates if item.record_id == base),
                    None,
                )
            if (
                base_record is not None
                and base in self._ancestors(head, candidates)
                and local_hash == base_record.sha256
            ):
                # Remote advanced; validate and fetch the complete head.
                try:
                    _, remote_content = self.versions.read_version(head.record_id)
                except EndpointVerificationError:
                    # Keep the previous complete local version.
                    continue
                try:
                    self.local.write_bytes(
                        path,
                        remote_content,
                        expected_sha256=base_record.sha256,
                    )
                except ConcurrentModificationError:
                    # Concurrent local change: do not clobber.
                    continue
                self._set_base(path, head.record_id)
                downloaded.append(path)
                continue
            # Both sides changed, or there is no trusted base. Leave this to
            # the conflict handling in ticket 03 instead of overwriting.
            raise SyncError(
                "conflicting updates for " + path + " require version selection"
            )

        for path in sorted(set(by_path) - local_path_set):
            candidates = by_path[path]
            heads = self._heads(candidates)
            if len(heads) > 1:
                raise SyncError(
                    "concurrent versions for one path require version selection"
                )
            head = heads[0] if heads else candidates[-1]
            base = self._base_for(path)
            try:
                _, content = self.versions.read_version(head.record_id)
            except EndpointVerificationError:
                # An incomplete remote version must not replace local state.
                continue
            try:
                self.local.write_bytes(path, content, expected_sha256=None)
            except ConcurrentModificationError:
                continue
            self._set_base(path, head.record_id)
            downloaded.append(path)

        return VersionSyncCycleResult(
            published=tuple(sorted(published)),
            downloaded=tuple(sorted(downloaded)),
            unchanged=tuple(sorted(unchanged)),
        )

    @staticmethod
    def _validate_paths(
        local_paths: Iterable[str],
        remote_paths: Iterable[str],
    ) -> tuple[str, ...]:
        folded_paths: dict[str, str] = {}
        validated_local: list[str] = []
        for path in local_paths:
            safe = _validate_logical_path(path)
            validated_local.append(safe)
            prior = folded_paths.get(safe.casefold())
            if prior is not None and prior != safe:
                raise SyncError(
                    "versioned paths collide case-insensitively across roots"
                )
            folded_paths[safe.casefold()] = safe
        for path in remote_paths:
            safe = _validate_logical_path(path)
            prior = folded_paths.get(safe.casefold())
            if prior is not None and prior != safe:
                raise SyncError(
                    "versioned paths collide case-insensitively across roots"
                )
            folded_paths[safe.casefold()] = safe
        return tuple(sorted(validated_local))


def build_version_catalog(versions: VersionStore) -> dict[str, object]:
    """Return metadata-only latest heads per logical path without reading content objects."""

    records = versions.list_records()
    folded_paths: dict[str, str] = {}
    by_path: dict[str, list[VersionRecord]] = {}
    for record in records:
        safe = _validate_logical_path(record.relative_path)
        prior = folded_paths.get(safe.casefold())
        if prior is not None and prior != safe:
            raise SyncError("versioned paths collide case-insensitively across roots")
        folded_paths[safe.casefold()] = safe
        by_path.setdefault(safe, []).append(record)

    entries: list[dict[str, object]] = []
    conflicts: list[dict[str, object]] = []
    for path in sorted(by_path):
        heads = VersionSyncEngine._heads(by_path[path])
        if len(heads) == 1:
            head = heads[0]
            entries.append(
                {
                    "record_id": head.record_id,
                    "relative_path": head.relative_path,
                    "parent_record_id": head.parent_record_id,
                    "sha256": head.sha256,
                    "size": head.size,
                    "record_name": head.record_name,
                    "content_name": head.content_name,
                }
            )
        elif len(heads) > 1:
            conflicts.append(
                {
                    "relative_path": path,
                    "head_record_ids": sorted(item.record_id for item in heads),
                }
            )
    return {
        "schema": VERSION_CATALOG_SCHEMA,
        "entries": entries,
        "conflicts": conflicts,
    }


def fetch_verified_version(
    versions: VersionStore,
    record_id: str,
    output_path: Path,
) -> VersionRecord:
    """Download, verify size and SHA-256, and atomically write one version record's bytes."""

    record, content = versions.read_version(record_id)
    destination = Path(output_path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".as-fetch-", suffix=".tmp", dir=destination.parent)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(content)
            handle.flush()
        os.replace(tmp_path, destination)
    except BaseException:
        try:
            tmp_path.unlink()
        except OSError:
            pass
        raise
    return record


_TEMP_SEGMENT_NAMES = frozenset({".DS_Store", ".Spotlight-V100", ".fseventsd", ".Trashes", "Thumbs.db", "desktop.ini"})
_TEMP_SUFFIXES = (".tmp", ".temp", ".part", ".partial", ".swp", ".swx", ".swpx", ".bak", ".crdownload")


def is_temp_save_path(relative_path: str) -> bool:
    """Return True for OS metadata or editor temporary/atomic-save staging paths."""

    normalized = relative_path.replace("\\", "/")
    parts = [part for part in normalized.split("/") if part]
    if not parts:
        return True
    for part in parts:
        if part in _TEMP_SEGMENT_NAMES:
            return True
        if part.startswith("._") or part.startswith("~$") or part.startswith(".as-"):
            return True
        if ".sb-" in part:
            return True
    name = parts[-1]
    lowered = name.casefold()
    if name.endswith("~"):
        return True
    if lowered.endswith(_TEMP_SUFFIXES):
        return True
    if lowered.startswith("~wrl") and lowered.endswith(".tmp"):
        return True
    return False


def publish_version_file(
    versions: VersionStore,
    relative_path: str,
    data: bytes,
    *,
    parent_record_id: str | None = None,
) -> VersionRecord:
    """Publish one immutable content+record pair without overwriting prior versions.

    Refuses editor temp-save paths, detects concurrent forks, enforces that
    parent_record_id matches the current head (fail-closed), and is a no-op
    when identical bytes already sit at the head of relative_path.
    """

    safe_path = _validate_logical_path(relative_path)
    if is_temp_save_path(safe_path):
        raise UnsafePathError("refusing to publish temporary save file: " + safe_path)
    expected_parent = validate_sha256(parent_record_id)

    records = versions.list_records()
    folded_target = safe_path.casefold()
    matching: list[VersionRecord] = []
    for existing in records:
        if existing.relative_path.casefold() == folded_target:
            if existing.relative_path != safe_path:
                raise SyncError("versioned paths collide case-insensitively across roots")
            matching.append(existing)

    if matching:
        heads = VersionSyncEngine._heads(matching)
        if len(heads) > 1:
            raise SyncError("concurrent versions for one path require version selection")
        head = heads[0]
        if expected_parent != head.record_id:
            if expected_parent is None and sha256_bytes(data) == head.sha256 and len(data) == head.size:
                return head
            raise SyncError(
                "parent_record_id does not match current head for " + safe_path
            )
        if sha256_bytes(data) == head.sha256 and len(data) == head.size:
            return head
        return versions.publish(safe_path, data, parent_record_id=head.record_id)

    if expected_parent is not None:
        raise SyncError("parent_record_id specified for new logical path " + safe_path)
    return versions.publish(safe_path, data, parent_record_id=None)
