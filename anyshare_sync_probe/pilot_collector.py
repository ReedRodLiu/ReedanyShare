"""Bounded, read-only collection of AnyShare pilot evidence.

Raw names, paths, source identifiers, revisions, and content digests are
written only to the caller-selected evidence directory.  The returned
summary is deliberately safe for a Git control plane: it contains only
counts, distributions, field/type names, timings, booleans, and hashes of
the evidence files themselves.
"""

from __future__ import annotations

from collections import Counter, defaultdict, deque
from collections.abc import Mapping
from datetime import datetime, timezone
import hashlib
import inspect
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
from time import monotonic
from typing import Dict, List, Optional, Protocol, Sequence, Tuple
import unicodedata
import uuid


class PilotEvidenceError(RuntimeError):
    """Raised when collection cannot remain bounded and unambiguous."""


class ReadOnlyPilotAdapter(Protocol):
    """The only remote capabilities accepted by the collector."""

    def list_directory(self, docid: str) -> Dict[str, object]: ...

    def download_content(
        self,
        docid: str,
        item_name: str,
        rev: object = "",
        *,
        max_bytes: int,
    ) -> bytes: ...


_SIZE_BUCKETS = (
    (1024 * 1024, "lt_1_mib"),
    (100 * 1024 * 1024, "1_to_lt_100_mib"),
)


def collect_anyshare_pilot_evidence(
    adapter: ReadOnlyPilotAdapter,
    root_docid: str,
    output_dir: Path,
    *,
    run_id: str,
    data_view: str,
    root_alias: str,
    max_depth: int,
    max_items: int,
    max_download_bytes_per_scan: int,
    samples_per_size_bucket: int = 3,
) -> Dict[str, object]:
    """Collect two complete read-only scans and persist raw evidence locally.

    All limits are mandatory and fail closed.  ``output_dir`` must not exist,
    which prevents an earlier evidence run from being overwritten.
    """
    _validate_limits(max_depth, max_items, max_download_bytes_per_scan, samples_per_size_bucket)
    _validate_docid(root_docid)
    _validate_safe_identifier(run_id, "run_id")
    _validate_safe_identifier(data_view, "data_view")
    _validate_safe_identifier(root_alias, "root_alias")
    destination = Path(output_dir)
    if destination.exists():
        raise PilotEvidenceError("evidence output directory already exists")

    collection_id = uuid.uuid4().hex
    audit_records_before = _audit_records(adapter)
    _validate_audit_records(audit_records_before)
    audit_record_start = len(audit_records_before)
    scans = [
        _scan_once(
            adapter,
            root_docid,
            collection_id=collection_id,
            scan_index=scan_index,
            run_id=run_id,
            data_view=data_view,
            root_alias=root_alias,
            max_depth=max_depth,
            max_items=max_items,
            max_download_bytes=max_download_bytes_per_scan,
            samples_per_size_bucket=samples_per_size_bucket,
        )
        for scan_index in (1, 2)
    ]
    stability = _compare_scans(scans[0], scans[1])
    audit_records_after = _audit_records(adapter)
    if len(audit_records_after) < audit_record_start:
        raise PilotEvidenceError("adapter audit log changed during collection")
    if tuple(audit_records_after[:audit_record_start]) != tuple(audit_records_before):
        raise PilotEvidenceError("adapter audit log prefix changed during collection")
    audit_records = _validate_audit_records(audit_records_after[audit_record_start:])
    if not audit_records:
        raise PilotEvidenceError("adapter audit log has no records for this collection")
    config_fingerprint = _config_fingerprint(
        root_docid,
        run_id=run_id,
        data_view=data_view,
        root_alias=root_alias,
        max_depth=max_depth,
        max_items=max_items,
        max_download_bytes=max_download_bytes_per_scan,
        samples_per_size_bucket=samples_per_size_bucket,
    )
    safe_summary = _safe_summary(
        scans,
        stability,
        run_id=run_id,
        data_view=data_view,
        root_alias=root_alias,
        collection_id=collection_id,
        config_fingerprint=config_fingerprint,
        audit_record_count=len(audit_records),
    )

    evidence_payloads = {
        "snapshot-1.jsonl": _snapshot_jsonl(scans[0]),
        "snapshot-2.jsonl": _snapshot_jsonl(scans[1]),
        "stability.json": _canonical_json(stability),
        "api-audit.jsonl": _audit_jsonl(audit_records),
    }
    evidence_hashes = {
        filename: hashlib.sha256(encoded).hexdigest()
        for filename, encoded in evidence_payloads.items()
    }

    safe_summary["evidence_files"] = evidence_hashes
    summary_bytes = _canonical_json(safe_summary)
    artifact_hashes = {
        **evidence_hashes,
        "summary.json": hashlib.sha256(summary_bytes).hexdigest(),
    }
    manifest = {
        "schema_version": 1,
        "run_id": run_id,
        "data_view": data_view,
        "root_alias": root_alias,
        "collection_id": collection_id,
        "config_fingerprint": config_fingerprint,
        "artifact_hashes": artifact_hashes,
        "limits": {
            "max_depth": max_depth,
            "max_items": max_items,
            "max_download_bytes": max_download_bytes_per_scan,
            "samples_per_size_bucket": samples_per_size_bucket,
        },
        "audit_record_count": len(audit_records),
        "approved_baseline": False,
    }
    manifest_bytes = _canonical_json(manifest)
    _publish_private_evidence(
        destination,
        {
            **evidence_payloads,
            "summary.json": summary_bytes,
            "manifest.json": manifest_bytes,
        },
    )
    return {
        "summary": safe_summary,
        "summary_sha256": hashlib.sha256(summary_bytes).hexdigest(),
        "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
    }


def _scan_once(
    adapter: ReadOnlyPilotAdapter,
    root_docid: str,
    *,
    collection_id: str,
    scan_index: int,
    run_id: str,
    data_view: str,
    root_alias: str,
    max_depth: int,
    max_items: int,
    max_download_bytes: int,
    samples_per_size_bucket: int,
) -> Dict[str, object]:
    started_at = _utc_now()
    items, unreadable_directories = _list_tree(
        adapter,
        root_docid,
        max_depth=max_depth,
        max_items=max_items,
        run_id=run_id,
        data_view=data_view,
        root_alias=root_alias,
        collection_id=collection_id,
        scan_index=scan_index,
    )
    files = [entry for entry in items if entry["item_type"] == "file"]
    if any(entry["size"] is None for entry in files):
        raise PilotEvidenceError("file size is required to enforce the download byte limit")
    declared_bytes = sum(entry["size"] for entry in files)
    # One metadata-triggered retry is part of the contract, so reserve it
    # before issuing any content request rather than exceeding the budget
    # after a changing file has already been read.
    if declared_bytes * 2 > max_download_bytes:
        raise PilotEvidenceError("pilot download byte limit exceeded")

    downloaded_bytes = 0
    for entry in files:
        entry["metadata_before_read"] = dict(entry["metadata"])
        downloaded_bytes += _download_into_entry(
            adapter,
            entry,
            max_bytes=max_download_bytes - downloaded_bytes,
        )
        if downloaded_bytes > max_download_bytes:
            raise PilotEvidenceError("pilot download byte limit exceeded")

    end_items, end_unreadable_directories = _list_tree(
        adapter,
        root_docid,
        max_depth=max_depth,
        max_items=max_items,
        run_id=run_id,
        data_view=data_view,
        root_alias=root_alias,
        collection_id=collection_id,
        scan_index=scan_index,
    )
    if any(entry["size"] is None for entry in end_items if entry["item_type"] == "file"):
        raise PilotEvidenceError("file size is required to enforce the download byte limit")
    initial_by_path = _group_by_normalized_path(items)
    end_by_path = _group_by_normalized_path(end_items)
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
        if len(left_group) != 1 or len(right_group) != 1:
            continue
        if left_group[0]["item_type"] != right_group[0]["item_type"]:
            tree_type_changes += 1

    for entry in files:
        initial_group = initial_by_path.get(entry["normalized_path"], [])
        end_group = end_by_path.get(entry["normalized_path"], [])
        path_ambiguous = len(initial_group) != 1 or len(end_group) != 1
        after = end_group[0] if not path_ambiguous else None
        entry["metadata_after_read"] = after["metadata"] if after is not None else None
        entry["retry_count"] = 0
        entry["unstable_during_scan"] = False
        entry["ambiguous_during_scan"] = path_ambiguous
        if path_ambiguous:
            entry["read_error"] = _safe_read_error("ambiguous_path", "ambiguous")
        if after is None or after["item_type"] != "file":
            entry["sha256"] = None
            entry["hash_status"] = "not_computable"
            if not path_ambiguous:
                entry["read_error"] = _safe_read_error("unstable_during_scan", "unstable")
            entry["unstable_during_scan"] = True
            continue
        if _file_stability_key(entry) == _file_stability_key(after):
            continue

        entry["retry_count"] = 1
        if downloaded_bytes + after["size"] > max_download_bytes:
            raise PilotEvidenceError("pilot download byte limit exceeded")
        downloaded_bytes += _download_into_entry(
            adapter,
            entry,
            source=after,
            max_bytes=max_download_bytes - downloaded_bytes,
        )
        if downloaded_bytes > max_download_bytes:
            raise PilotEvidenceError("pilot download byte limit exceeded")
        try:
            retry_listing = adapter.list_directory(after["parent_docid"])
            retry_metadata = _find_file_metadata(retry_listing, after["name"])
            retry_entry = _make_entry(
                retry_metadata,
                "file",
                after["parent_path"],
                after["depth"],
                after["parent_docid"],
                run_id=run_id,
                data_view=data_view,
                root_alias=root_alias,
                collection_id=collection_id,
                scan_index=scan_index,
            )
        except Exception:
            retry_entry = None
        entry["metadata_after_retry"] = retry_entry["metadata"] if retry_entry is not None else None
        if retry_entry is None or _file_stability_key(after) != _file_stability_key(retry_entry):
            entry["sha256"] = None
            entry["hash_status"] = "not_computable"
            entry["read_error"] = _safe_read_error("unstable_during_scan", "unstable")
            entry["unstable_during_scan"] = True
        else:
            _adopt_file_metadata(entry, after)

    items.sort(key=lambda item: (item["normalized_path"], item["relative_path"], item["item_type"]))
    end_items.sort(
        key=lambda item: (item["normalized_path"], item["relative_path"], item["item_type"])
    )
    _mark_deterministic_samples(items, samples_per_size_bucket)
    path_stats = _path_collision_stats(items)
    end_path_stats = _path_collision_stats(end_items)
    finished_at = _utc_now()
    _attach_scan_context(
        items,
        run_id=run_id,
        data_view=data_view,
        root_alias=root_alias,
        collection_id=collection_id,
        scan_index=scan_index,
        scan_started_at=started_at,
        scan_finished_at=finished_at,
    )
    _attach_scan_context(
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
        "source": "anyshare",
        "collection_role": "pilot_stability_observation",
        "approved_baseline": False,
        "collection_id": collection_id,
        "scan_index": scan_index,
        "root_docid": root_docid,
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
            "max_download_bytes": max_download_bytes,
            "samples_per_size_bucket": samples_per_size_bucket,
        },
        "unreadable_directory_count": unreadable_directories,
        "end_tree_unreadable_directory_count": end_unreadable_directories,
        "tree_presence_change_count": tree_presence_changes,
        "tree_type_change_count": tree_type_changes,
        "tree_ambiguous_group_count": tree_ambiguous_groups,
        "path_collision_stats": path_stats,
        "end_path_collision_stats": end_path_stats,
        "items": items,
        "tree_reread_items": end_items,
    }


def _list_tree(
    adapter: ReadOnlyPilotAdapter,
    root_docid: str,
    *,
    max_depth: int,
    max_items: int,
    run_id: str,
    data_view: str,
    root_alias: str,
    collection_id: str,
    scan_index: int,
) -> Tuple[List[Dict[str, object]], int]:
    queue = deque([(root_docid, "", 0)])
    seen_ids = {root_docid}
    seen_paths = set()
    items: List[Dict[str, object]] = []
    unreadable_directories = 0
    directory_entries: Dict[str, Dict[str, object]] = {}

    while queue:
        directory_id, relative_path, depth = queue.popleft()
        try:
            listing = adapter.list_directory(directory_id)
        except Exception as exc:
            if depth == 0:
                raise PilotEvidenceError("pilot root could not be listed") from exc
            unreadable_directories += 1
            directory_entry = directory_entries.get(directory_id)
            if directory_entry is not None:
                directory_entry["read_error"] = _safe_read_error(
                    type(exc).__name__, "unreadable"
                )
            continue
        if not isinstance(listing, Mapping):
            raise PilotEvidenceError("directory listing is not an object")
        for collection_name, item_type in (("dirs", "directory"), ("files", "file")):
            collection = listing.get(collection_name, [])
            if not isinstance(collection, list):
                raise PilotEvidenceError("directory listing collection is invalid")
            for metadata in collection:
                if not isinstance(metadata, Mapping):
                    raise PilotEvidenceError("directory listing item is invalid")
                entry = _make_entry(
                    metadata,
                    item_type,
                    relative_path,
                    depth + 1,
                    directory_id,
                    run_id=run_id,
                    data_view=data_view,
                    root_alias=root_alias,
                    collection_id=collection_id,
                    scan_index=scan_index,
                )
                if entry["relative_path"] in seen_paths:
                    raise PilotEvidenceError("duplicate AnyShare relative path")
                seen_paths.add(entry["relative_path"])
                items.append(entry)
                if len(items) > max_items:
                    raise PilotEvidenceError("pilot item limit exceeded")
                if entry["depth"] > max_depth:
                    raise PilotEvidenceError("pilot depth limit exceeded")
                source_id = entry["docid"]
                if source_id is not None:
                    if source_id in seen_ids:
                        raise PilotEvidenceError("duplicate or cyclic AnyShare document id")
                    seen_ids.add(source_id)
                if item_type == "directory":
                    if source_id is None:
                        entry["read_error"] = _safe_read_error(
                            "missing_docid", "missing_docid"
                        )
                        unreadable_directories += 1
                    else:
                        directory_entries[source_id] = entry
                        queue.append((source_id, entry["relative_path"], entry["depth"]))
    _annotate_path_collisions(items)
    return items, unreadable_directories


def _download_into_entry(
    adapter: ReadOnlyPilotAdapter,
    entry: Dict[str, object],
    *,
    source: Optional[Mapping[str, object]] = None,
    max_bytes: int,
) -> int:
    observed = source if source is not None else entry
    entry["sha256"] = None
    entry["downloaded_size"] = None
    entry["hash_status"] = "not_computable"
    if observed["docid"] is None:
        entry["read_error"] = "missing_docid"
        entry["hash_status"] = "not_computable"
        return 0
    before = monotonic()
    try:
        content = _download_content_bounded(
            adapter,
            observed["docid"],
            observed["name"],
            observed["rev"],
            max_bytes=max_bytes,
        )
    except PilotEvidenceError:
        raise
    except Exception as exc:
        if getattr(exc, "bounded_limit_exceeded", False):
            raise PilotEvidenceError("bounded content read exceeded the remaining byte limit") from exc
        _add_download_duration(entry, (monotonic() - before) * 1000)
        entry["read_error"] = type(exc).__name__
        entry["hash_status"] = "not_computable"
        return 0
    elapsed_ms = round((monotonic() - before) * 1000, 3)
    _add_download_duration(entry, elapsed_ms)
    if not isinstance(content, bytes):
        entry["read_error"] = "non_bytes_content"
        entry["hash_status"] = "not_computable"
        return 0
    if len(content) > max_bytes:
        raise PilotEvidenceError("bounded content read exceeded the remaining byte limit")
    entry["downloaded_size"] = len(content)
    entry["sha256"] = hashlib.sha256(content).hexdigest()
    entry["hash_status"] = "ok" if observed["size"] == len(content) else "size_mismatch"
    entry["read_error"] = None
    return len(content)


def _download_content_bounded(
    adapter: ReadOnlyPilotAdapter,
    docid: str,
    item_name: str,
    rev: object,
    *,
    max_bytes: int,
) -> bytes:
    """Call only adapters that explicitly expose a bounded read contract."""
    method = getattr(adapter, "download_content", None)
    if not callable(method):
        raise PilotEvidenceError("adapter does not expose bounded content download")
    try:
        signature = inspect.signature(method)
    except (TypeError, ValueError) as exc:
        raise PilotEvidenceError("adapter bounded content contract is not inspectable") from exc
    parameter = signature.parameters.get("max_bytes")
    if parameter is None or parameter.kind not in {
        inspect.Parameter.POSITIONAL_OR_KEYWORD,
        inspect.Parameter.KEYWORD_ONLY,
    }:
        raise PilotEvidenceError("adapter does not expose bounded content download")
    try:
        return method(docid, item_name, rev, max_bytes=max_bytes)
    except TypeError as exc:
        # A method whose advertised bounded call cannot be made is not safe to
        # retry through its legacy unbounded form.
        if "max_bytes" in str(exc):
            raise PilotEvidenceError("adapter bounded content contract failed") from exc
        raise


def _add_download_duration(entry: Dict[str, object], duration_ms: float) -> None:
    previous = entry.get("download_duration_ms")
    accumulated = float(previous) if isinstance(previous, (int, float)) else 0.0
    entry["download_duration_ms"] = round(accumulated + duration_ms, 3)


def _adopt_file_metadata(entry: Dict[str, object], source: Mapping[str, object]) -> None:
    for field in ("docid", "rev", "size", "size_bucket", "metadata"):
        entry[field] = source[field]
    (
        entry["modification_time_raw"],
        entry["modification_time_utc"],
        entry["modification_time_precision"],
    ) = _modification_time(source["metadata"])


def _find_file_metadata(listing: object, name: str) -> Mapping[str, object]:
    if not isinstance(listing, Mapping) or not isinstance(listing.get("files", []), list):
        raise PilotEvidenceError("directory reread is invalid")
    matches = [item for item in listing.get("files", []) if isinstance(item, Mapping) and item.get("name") == name]
    if len(matches) != 1:
        raise PilotEvidenceError("file metadata reread is ambiguous")
    return matches[0]


def _file_stability_key(entry: Mapping[str, object]) -> Tuple[object, ...]:
    metadata = entry["metadata"]
    return (
        entry["docid"],
        entry["rev"],
        entry["size"],
        metadata.get("client_mtime"),
        metadata.get("mtime"),
        metadata.get("modified"),
        metadata.get("modify_time"),
    )


def _make_entry(
    metadata: Mapping[str, object],
    item_type: str,
    parent_path: str,
    depth: int,
    parent_docid: str,
    *,
    run_id: str,
    data_view: str,
    root_alias: str,
    collection_id: str,
    scan_index: int,
) -> Dict[str, object]:
    if any(not isinstance(key, str) for key in metadata):
        raise PilotEvidenceError("metadata field name is not text")
    name = metadata.get("name")
    if (
        not isinstance(name, str)
        or not name
        or name in {".", ".."}
        or "/" in name
        or "\\" in name
        or any(ord(character) < 0x20 or ord(character) == 0x7F for character in name)
    ):
        raise PilotEvidenceError("directory listing item has an invalid name")
    relative_path = str(PurePosixPath(parent_path, name)) if parent_path else name
    normalized_path = unicodedata.normalize("NFC", relative_path)
    source_id = metadata.get("docid", metadata.get("id"))
    if source_id is not None and not _is_docid(source_id):
        raise PilotEvidenceError("directory listing item has an invalid document id")
    raw_size = metadata.get("size")
    size = raw_size if isinstance(raw_size, int) and not isinstance(raw_size, bool) and raw_size >= 0 else None
    modification_raw, modification_utc, modification_precision = _modification_time(metadata)
    return {
        "run_id": run_id,
        "data_view": data_view,
        "root_alias": root_alias,
        "collection_id": collection_id,
        "scan_index": scan_index,
        "scan_started_at": None,
        "scan_finished_at": None,
        "modification_time_raw": modification_raw,
        "modification_time_utc": modification_utc,
        "modification_time_precision": modification_precision,
        "item_type": item_type,
        "name": name,
        "relative_path": relative_path,
        "normalized_path": normalized_path,
        "casefold_path": normalized_path.casefold(),
        "depth": depth,
        "parent_path": parent_path,
        "parent_docid": parent_docid,
        "docid": source_id,
        "rev": metadata.get("rev"),
        "size": size,
        "size_bucket": _size_bucket(size),
        "extension": _extension(name) if item_type == "file" else None,
        "hidden": name.startswith("."),
        "special_name": _is_special_name(name),
        "metadata": dict(metadata),
        "read_error": None,
        "download_duration_ms": None,
        "downloaded_size": None,
        "sha256": None,
        "hash_status": "not_applicable" if item_type == "directory" else "not_computable",
        "sampled_for_timing": False,
        "ambiguous_during_scan": False,
        "nfc_path_collision": False,
        "casefold_path_collision": False,
        "path_ambiguous": False,
        "path_collision": None,
    }


def _compare_scans(first: Mapping[str, object], second: Mapping[str, object]) -> Dict[str, object]:
    first_items = _group_by_normalized_path(first["items"])
    second_items = _group_by_normalized_path(second["items"])
    records = []
    for path in sorted(set(first_items) | set(second_items)):
        left_group = first_items.get(path, [])
        right_group = second_items.get(path, [])
        ambiguous = len(left_group) != 1 or len(right_group) != 1
        if ambiguous:
            records.append(
                {
                    "normalized_path": path,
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
                    "normalized_path": path,
                    "present_both": False,
                    "ambiguous": False,
                }
            )
            continue
        records.append(
            {
                "relative_path": left["relative_path"],
                "normalized_path": path,
                "present_both": True,
                "ambiguous": False,
                "item_type_stable": left["item_type"] == right["item_type"],
                "item_type": left["item_type"] if left["item_type"] == right["item_type"] else None,
                "docid_stable": left["docid"] == right["docid"],
                "rev_stable": left["rev"] == right["rev"],
                "size_stable": left["size"] == right["size"],
                "sha256_stable": (
                    left["sha256"] is not None
                    and right["sha256"] is not None
                    and left["sha256"] == right["sha256"]
                    if left["item_type"] == right["item_type"] == "file"
                    else None
                ),
                "first_relative_path": left["relative_path"],
                "second_relative_path": right["relative_path"],
                "first_docid": left["docid"],
                "second_docid": right["docid"],
                "first_rev": left["rev"],
                "second_rev": right["rev"],
                "first_size": left["size"],
                "second_size": right["size"],
                "first_sha256": left["sha256"],
                "second_sha256": right["sha256"],
            }
        )
    return {"schema_version": 1, "records": records}


def _safe_summary(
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
    scan_summaries = [_summarize_scan(scan) for scan in scans]
    common = [
        record
        for record in stability["records"]
        if record["present_both"] and not record.get("ambiguous", False)
    ]
    absent = [record for record in stability["records"] if not record["present_both"]]
    fields = ("item_type_stable", "docid_stable", "rev_stable", "size_stable")
    stability_summary = {
        "compared_item_count": len(common),
        "presence_change_count": len(absent),
        "ambiguous_group_count": sum(
            bool(record.get("ambiguous", False)) for record in stability["records"]
        ),
    }
    for field in fields:
        stability_summary[field.replace("_stable", "_change_count")] = sum(
            record[field] is not True for record in common
        )
    file_records = [record for record in common if record.get("item_type") == "file"]
    stability_summary["sha256_change_count"] = sum(
        record["sha256_stable"] is False
        and record["first_sha256"] is not None
        and record["second_sha256"] is not None
        for record in file_records
    )
    stability_summary["sha256_unavailable_count"] = sum(
        record["sha256_stable"] is False
        and (record["first_sha256"] is None or record["second_sha256"] is None)
        for record in file_records
    )
    stability_summary["all_stable"] = (
        not absent
        and stability_summary["ambiguous_group_count"] == 0
        and all(summary["path_collisions_clear"] for summary in scan_summaries)
        and all(
            stability_summary[f"{name}_change_count"] == 0
            for name in ("item_type", "docid", "rev", "size", "sha256")
        )
        and stability_summary["sha256_unavailable_count"] == 0
    )
    return {
        "schema_version": 1,
        "source": "anyshare",
        "collection_role": "two_scan_pilot_stability_collection",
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


def _summarize_scan(scan: Mapping[str, object]) -> Dict[str, object]:
    items = scan["items"]
    files = [item for item in items if item["item_type"] == "file"]
    directories = [item for item in items if item["item_type"] == "directory"]
    field_types: Dict[str, Counter] = defaultdict(Counter)
    integer_times: Dict[str, Counter] = defaultdict(Counter)
    for item in items:
        for field, value in item["metadata"].items():
            field_types[field][_json_type(value)] += 1
            if _is_time_field(field) and isinstance(value, int) and not isinstance(value, bool):
                integer_times[field][_integer_time_unit(value)] += 1
    sampled = [item for item in files if item["sampled_for_timing"]]
    duration_by_bucket: Dict[str, List[float]] = defaultdict(list)
    for item in sampled:
        duration = item["download_duration_ms"]
        if isinstance(duration, (int, float)):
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
    unreadable_files = sum(item["hash_status"] == "not_computable" for item in files)
    unreadable_directories = int(scan["unreadable_directory_count"])
    path_stats = scan["path_collision_stats"]
    end_path_stats = scan["end_path_collision_stats"]
    return {
        "directory_count": len(directories),
        "file_count": len(files),
        "max_depth": max((item["depth"] for item in items), default=0),
        "extension_distribution": dict(sorted(Counter(item["extension"] for item in files).items())),
        "item_type_distribution": {"directory": len(directories), "file": len(files)},
        "size_bucket_distribution": dict(sorted(Counter(item["size_bucket"] for item in files).items())),
        "hidden_item_count": sum(item["hidden"] for item in items),
        "special_name_count": sum(item["special_name"] for item in items),
        "unreadable_item_count": unreadable_files + unreadable_directories,
        "end_tree_unreadable_directory_count": int(scan["end_tree_unreadable_directory_count"]),
        "tree_presence_change_count": int(scan["tree_presence_change_count"]),
        "tree_type_change_count": int(scan["tree_type_change_count"]),
        "tree_ambiguous_group_count": int(scan["tree_ambiguous_group_count"]),
        "unstable_during_scan_count": sum(item["unstable_during_scan"] for item in files),
        "ambiguous_during_scan_count": sum(item["ambiguous_during_scan"] for item in files),
        "size_mismatch_count": sum(item["hash_status"] == "size_mismatch" for item in files),
        "all_files_hashed": all(item["sha256"] is not None for item in files),
        "nfc_collision_group_count": path_stats["nfc_collision_group_count"],
        "casefold_collision_group_count": path_stats["casefold_collision_group_count"],
        "end_nfc_collision_group_count": end_path_stats["nfc_collision_group_count"],
        "end_casefold_collision_group_count": end_path_stats["casefold_collision_group_count"],
        "metadata_field_types": {
            field: dict(sorted(counts.items())) for field, counts in sorted(field_types.items())
        },
        "integer_time_representations": {
            field: dict(sorted(counts.items())) for field, counts in sorted(integer_times.items())
        },
        "timing_sample_by_size_bucket": timing,
        "complete": unreadable_files == 0
        and unreadable_directories == 0
        and scan["end_tree_unreadable_directory_count"] == 0
        and scan["tree_presence_change_count"] == 0
        and scan["tree_type_change_count"] == 0
        and scan["tree_ambiguous_group_count"] == 0
        and path_stats["nfc_collision_group_count"] == 0
        and path_stats["casefold_collision_group_count"] == 0
        and end_path_stats["nfc_collision_group_count"] == 0
        and end_path_stats["casefold_collision_group_count"] == 0
        and not any(item["unstable_during_scan"] for item in files)
        and not any(item["ambiguous_during_scan"] for item in files)
        and all(item["sha256"] is not None for item in files)
        and all(item["hash_status"] == "ok" for item in files),
        "path_collisions_clear": (
            path_stats["nfc_collision_group_count"] == 0
            and path_stats["casefold_collision_group_count"] == 0
            and end_path_stats["nfc_collision_group_count"] == 0
            and end_path_stats["casefold_collision_group_count"] == 0
        ),
    }


def _mark_deterministic_samples(items: Sequence[Dict[str, object]], per_bucket: int) -> None:
    groups: Dict[str, List[Dict[str, object]]] = defaultdict(list)
    for item in items:
        if item["item_type"] == "file":
            groups[item["size_bucket"]].append(item)
    for group in groups.values():
        ranked = sorted(
            group,
            key=lambda item: (
                hashlib.sha256(item["normalized_path"].encode("utf-8")).hexdigest(),
                item["normalized_path"],
            ),
        )
        for item in ranked[:per_bucket]:
            item["sampled_for_timing"] = True


def _path_collision_stats(items: Sequence[Mapping[str, object]]) -> Dict[str, int]:
    nfc_groups: Dict[str, set] = defaultdict(set)
    case_groups: Dict[str, set] = defaultdict(set)
    for item in items:
        nfc_groups[item["normalized_path"]].add(item["relative_path"])
        case_groups[item["casefold_path"]].add(item["normalized_path"])
    return {
        "nfc_collision_group_count": sum(len(values) > 1 for values in nfc_groups.values()),
        "casefold_collision_group_count": sum(len(values) > 1 for values in case_groups.values()),
    }


def _group_by_normalized_path(
    items: Sequence[Mapping[str, object]],
) -> Dict[str, List[Mapping[str, object]]]:
    groups: Dict[str, List[Mapping[str, object]]] = defaultdict(list)
    for item in items:
        groups[item["normalized_path"]].append(item)
    return groups


def _annotate_path_collisions(items: Sequence[Dict[str, object]]) -> None:
    nfc_groups = _group_by_normalized_path(items)
    case_groups: Dict[str, List[Dict[str, object]]] = defaultdict(list)
    for item in items:
        case_groups[item["casefold_path"]].append(item)
    for group in nfc_groups.values():
        if len(group) > 1:
            for item in group:
                item["nfc_path_collision"] = True
    for group in case_groups.values():
        if len(group) > 1:
            for item in group:
                item["casefold_path_collision"] = True
    for item in items:
        nfc = bool(item["nfc_path_collision"])
        casefold = bool(item["casefold_path_collision"])
        item["path_ambiguous"] = nfc or casefold
        item["path_collision"] = (
            "nfc_and_casefold" if nfc and casefold else "nfc" if nfc else "casefold" if casefold else None
        )


def _attach_scan_context(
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


_SAFE_IDENTIFIER_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")


def _validate_safe_identifier(value: object, label: str) -> None:
    if not isinstance(value, str) or _SAFE_IDENTIFIER_RE.fullmatch(value) is None:
        raise ValueError(f"{label} must be a safe ASCII identifier")


def _safe_read_error(error_type: object, status: str) -> Dict[str, str]:
    type_name = error_type if isinstance(error_type, str) else "error"
    if re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,63}", type_name) is None:
        type_name = "error"
    safe_status = status if status in {"unreadable", "missing_docid", "ambiguous", "unstable"} else "error"
    return {"type": type_name, "status": safe_status}


_MODIFICATION_FIELDS = (
    "modified",
    "modification_time",
    "modify_time",
    "mtime",
    "client_mtime",
)


def _modification_time(metadata: Mapping[str, object]) -> Tuple[object, Optional[str], str]:
    candidates = {
        key.casefold(): value
        for key, value in metadata.items()
        if isinstance(key, str)
    }
    for field in _MODIFICATION_FIELDS:
        if field not in candidates:
            continue
        raw = candidates[field]
        utc, precision = _modification_time_utc(raw)
        return raw if _json_safe_scalar(raw) else None, utc, precision
    return None, None, "unknown"


def _modification_time_utc(value: object) -> Tuple[Optional[str], str]:
    if isinstance(value, bool):
        return None, "unknown"
    if isinstance(value, (int, float)):
        if isinstance(value, float) and not math.isfinite(value):
            return None, "unknown"
        magnitude = abs(float(value))
        if magnitude < 100_000_000_000:
            divisor, precision = 1.0, "seconds"
        elif magnitude < 100_000_000_000_000:
            divisor, precision = 1_000.0, "milliseconds"
        elif magnitude < 100_000_000_000_000_000:
            divisor, precision = 1_000_000.0, "microseconds"
        else:
            divisor, precision = 1_000_000_000.0, "nanoseconds"
        try:
            timestamp = float(value) / divisor
            utc = datetime.fromtimestamp(timestamp, tz=timezone.utc).isoformat().replace("+00:00", "Z")
        except (OverflowError, OSError, ValueError):
            return None, "unknown"
        return utc, precision
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None, "unknown"
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return None, "unknown"
        if parsed.tzinfo is None:
            return None, "unknown"
        precision = "iso8601"
        return parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"), precision
    return None, "unknown"


def _json_safe_scalar(value: object) -> bool:
    return value is None or isinstance(value, (str, int, float, bool))


_SAFE_AUDIT_KEYS = frozenset({"operation", "method", "result", "status_code", "duration_ms"})
_SAFE_AUDIT_OPERATIONS = frozenset(
    {
        "auth",
        "refresh",
        "directory_list",
        "metadata_read",
        "content_download",
        "content_read",
        "local_read",
        "blocked",
    }
)
_SAFE_AUDIT_RESULTS = frozenset({"ok", "http_error", "protocol_error", "error", "blocked"})


def _audit_records(adapter: object) -> Tuple[object, ...]:
    try:
        audit_log = getattr(adapter, "audit_log")
        records = getattr(audit_log, "records")
    except Exception as exc:
        raise PilotEvidenceError("adapter audit log is unavailable") from exc
    if not isinstance(records, (tuple, list)):
        raise PilotEvidenceError("adapter audit log records are invalid")
    try:
        return tuple(dict(record) if isinstance(record, Mapping) else record for record in records)
    except Exception as exc:
        raise PilotEvidenceError("adapter audit log records are not snapshotable") from exc


def _validate_audit_records(records: Sequence[object]) -> List[Dict[str, object]]:
    validated: List[Dict[str, object]] = []
    for record in records:
        if not isinstance(record, Mapping):
            raise PilotEvidenceError("adapter audit record is not an object")
        if set(record) != _SAFE_AUDIT_KEYS:
            raise PilotEvidenceError("adapter audit record shape is not safe")
        operation = record["operation"]
        method = record["method"]
        result = record["result"]
        status_code = record["status_code"]
        duration_ms = record["duration_ms"]
        if not isinstance(operation, str) or operation not in _SAFE_AUDIT_OPERATIONS:
            raise PilotEvidenceError("adapter audit operation is not safe")
        if not isinstance(method, str) or re.fullmatch(r"[A-Z][A-Z0-9-]{0,11}", method) is None:
            raise PilotEvidenceError("adapter audit method is not safe")
        if not isinstance(result, str) or result not in _SAFE_AUDIT_RESULTS:
            raise PilotEvidenceError("adapter audit result is not safe")
        if status_code is not None and (
            not isinstance(status_code, int) or isinstance(status_code, bool) or not 100 <= status_code <= 599
        ):
            raise PilotEvidenceError("adapter audit status is not safe")
        if (
            not isinstance(duration_ms, (int, float))
            or isinstance(duration_ms, bool)
            or not math.isfinite(float(duration_ms))
            or duration_ms < 0
        ):
            raise PilotEvidenceError("adapter audit duration is not safe")
        validated.append(
            {
                "operation": operation,
                "method": method,
                "result": result,
                "status_code": status_code,
                "duration_ms": round(float(duration_ms), 3),
            }
        )
    return validated


def _audit_jsonl(records: Sequence[Mapping[str, object]]) -> bytes:
    if not records:
        return b""
    return b"".join(_canonical_json(record) for record in records)


def _config_fingerprint(
    root_docid: str,
    *,
    run_id: str,
    data_view: str,
    root_alias: str,
    max_depth: int,
    max_items: int,
    max_download_bytes: int,
    samples_per_size_bucket: int,
) -> str:
    config = {
        "schema_version": 1,
        "root_docid": root_docid,
        "run_id": run_id,
        "data_view": data_view,
        "root_alias": root_alias,
        "limits": {
            "max_depth": max_depth,
            "max_items": max_items,
            "max_download_bytes": max_download_bytes,
            "samples_per_size_bucket": samples_per_size_bucket,
        },
    }
    return hashlib.sha256(_canonical_json(config)).hexdigest()


def _validate_limits(max_depth: int, max_items: int, max_bytes: int, sample_count: int) -> None:
    for value, label in (
        (max_depth, "max_depth"),
        (max_items, "max_items"),
        (max_bytes, "max_download_bytes_per_scan"),
        (sample_count, "samples_per_size_bucket"),
    ):
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise ValueError(f"{label} must be a non-negative integer")
    if max_items == 0 or max_bytes == 0:
        raise ValueError("item and byte limits must be positive")


def _validate_docid(value: object) -> None:
    if not _is_docid(value):
        raise ValueError("invalid AnyShare root document id")


def _is_docid(value: object) -> bool:
    return isinstance(value, str) and value.startswith("gns://") and len(value) > len("gns://")


def _size_bucket(size: Optional[int]) -> str:
    if size is None:
        return "unknown"
    for upper, label in _SIZE_BUCKETS:
        if size < upper:
            return label
    return "gte_100_mib"


def _extension(name: str) -> str:
    suffix = PurePosixPath(unicodedata.normalize("NFC", name)).suffix.casefold()
    return suffix or "(none)"


def _is_special_name(name: str) -> bool:
    return (
        name != unicodedata.normalize("NFC", name)
        or name != name.strip()
        or name.endswith(".")
        or any(ord(character) < 0x20 or ord(character) == 0x7F for character in name)
        or any(character in '<>:"/\\|?*' for character in name)
    )


def _json_type(value: object) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    if isinstance(value, Mapping):
        return "object"
    return "other"


def _is_time_field(field: str) -> bool:
    lowered = field.casefold()
    return lowered in {"modified", "duedate"} or lowered.endswith(
        ("_time", "mtime", "_date")
    )


def _integer_time_unit(value: int) -> str:
    magnitude = abs(value)
    if magnitude < 100_000_000_000:
        return "seconds_range"
    if magnitude < 100_000_000_000_000:
        return "milliseconds_range"
    if magnitude < 100_000_000_000_000_000:
        return "microseconds_range"
    return "nanoseconds_or_larger_range"


def _canonical_json(value: object) -> bytes:
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n").encode(
        "utf-8"
    )


def _snapshot_jsonl(scan: Mapping[str, object]) -> bytes:
    header = {
        key: value for key, value in scan.items() if key not in {"items", "tree_reread_items"}
    }
    lines = [_canonical_json({"record_type": "scan", **header}).rstrip(b"\n")]
    lines.extend(
        _canonical_json({"record_type": "item", **item}).rstrip(b"\n") for item in scan["items"]
    )
    lines.extend(
        _canonical_json({"record_type": "tree_reread_item", **item}).rstrip(b"\n")
        for item in scan["tree_reread_items"]
    )
    return b"\n".join(lines) + b"\n"


def _publish_private_evidence(destination: Path, payloads: Mapping[str, bytes]) -> None:
    """Publish all AnyShare artifacts through the local no-follow contract."""
    # The local collector owns the tested descriptor/temporary-directory and
    # atomic no-replace publication implementation.  Import lazily because it
    # reuses helpers from this module for serialization and validation.
    from .localfs_collector import (
        _close_private_destination_fds,
        _cleanup_private_destination,
        _create_private_destination,
        _ensure_destination_parent_outside_root,
        _publish_private_destination,
        _write_new_private_at,
    )

    private_destination = None
    try:
        private_destination = _create_private_destination(destination, None)
        for filename, encoded in payloads.items():
            _ensure_destination_parent_outside_root(
                private_destination.parent_fd,
                private_destination.root_identity,
            )
            _write_new_private_at(
                private_destination.directory_fd,
                filename,
                encoded,
                identity_sink=private_destination.artifact_identities,
                parent_fd=private_destination.parent_fd,
                root_identity=private_destination.root_identity,
            )
        _publish_private_destination(private_destination, payloads)
    except PilotEvidenceError:
        raise
    except OSError as exc:
        raise PilotEvidenceError("evidence artifacts could not be published safely") from exc
    finally:
        if private_destination is not None:
            _cleanup_private_destination(private_destination)
            _close_private_destination_fds(private_destination)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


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
    """Collect local file-system evidence using the shared pilot artifact contract.

    The implementation lives in a separate module so the AnyShare adapter
    remains independent from local filesystem access.  The import is lazy to
    keep the existing AnyShare-only import path acyclic.
    """

    from .localfs_collector import collect_local_pilot_evidence as _collect

    return _collect(
        root_path,
        output_dir,
        run_id=run_id,
        data_view=data_view,
        root_alias=root_alias,
        max_depth=max_depth,
        max_items=max_items,
        max_read_bytes=max_read_bytes,
        samples_per_size_bucket=samples_per_size_bucket,
    )


def collect_local_filesystem_pilot_evidence(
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
    """Descriptive alias for :func:`collect_local_pilot_evidence`."""

    return collect_local_pilot_evidence(
        root_path,
        output_dir,
        run_id=run_id,
        data_view=data_view,
        root_alias=root_alias,
        max_depth=max_depth,
        max_items=max_items,
        max_read_bytes=max_read_bytes,
        samples_per_size_bucket=samples_per_size_bucket,
    )


def collect_localfs_pilot_evidence(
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
    """Short local-filesystem collector alias."""

    return collect_local_pilot_evidence(
        root_path,
        output_dir,
        run_id=run_id,
        data_view=data_view,
        root_alias=root_alias,
        max_depth=max_depth,
        max_items=max_items,
        max_read_bytes=max_read_bytes,
        samples_per_size_bucket=samples_per_size_bucket,
    )


__all__ = [
    "PilotEvidenceError",
    "ReadOnlyPilotAdapter",
    "collect_anyshare_pilot_evidence",
    "collect_local_pilot_evidence",
    "collect_local_filesystem_pilot_evidence",
    "collect_localfs_pilot_evidence",
]
