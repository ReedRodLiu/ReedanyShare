from __future__ import annotations

from pathlib import PurePosixPath
from typing import Dict, List, Optional

from ..manifest import ManifestGate, ManifestGateError
from ..transport import Transport, validate_relative_path
from ._util import compute_run_root_fingerprint
from .client import AnyShareWebClient

class AnyShareWebTransport(Transport):
    REQUIRED_DIRS = (
        "protocol_v1/messages",
        "protocol_v1/acks",
        "protocol_v1/objects",
    )

    def __init__(
        self, client: AnyShareWebClient, *, manifest_gate: Optional[ManifestGate] = None
    ) -> None:
        self.client = client
        self.root_docid = client.config.root_docid
        self._dir_cache: Dict[str, str] = {"": self.root_docid}
        self._manifest_gate = manifest_gate

    def bind_manifest_gate(self, gate: ManifestGate) -> None:
        if not isinstance(gate, ManifestGate):
            raise TypeError("manifest gate is invalid")
        self._manifest_gate = gate

    def run_root_fingerprint(self) -> str:
        """Return the service-owned fingerprint of this remote run root."""

        config = getattr(self.client, "config", None)
        server_url = getattr(config, "server_url", None)
        configured_root = getattr(config, "root_docid", None)
        if not isinstance(server_url, str) or not isinstance(configured_root, str):
            raise RuntimeError("transport configuration has no canonical run root")
        if self.root_docid != configured_root:
            raise RuntimeError("transport run root binding changed")
        computed = compute_run_root_fingerprint(server_url, configured_root)
        configured = getattr(config, "run_root_fingerprint", computed)
        if configured != computed:
            raise RuntimeError("transport run-root fingerprint is invalid")
        return computed

    remote_root_fingerprint = run_root_fingerprint

    def _require_write_gate(self) -> None:
        if self._manifest_gate is None:
            return
        if not self._manifest_gate.can_probe_write:
            raise ManifestGateError("remote write is blocked until the evidence gate starts")

    def ensure_layout(self) -> None:
        self._require_write_gate()
        for relative_dir in self.REQUIRED_DIRS:
            self._directory_docid(relative_dir, create=True)

    def assert_empty_root(self) -> Dict[str, object]:
        """Read the configured run root and require it to be unused.

        A Phase 2 run must not turn a partially used directory into a new
        run by appending ``protocol_v1`` beside old data.  Keep this check
        separate from :meth:`ensure_layout` so the caller can perform the
        read-only check immediately before the first remote directory write.
        The returned value is deliberately limited to redacted counts.
        """
        listing = self.client.list_dir(self.root_docid)
        if not isinstance(listing, dict):
            raise RuntimeError("remote run root listing is not an object")
        dirs = listing.get("dirs", [])
        files = listing.get("files", [])
        if not isinstance(dirs, list) or not isinstance(files, list):
            raise RuntimeError("remote run root listing has invalid entries")
        if dirs or files:
            raise RuntimeError("remote run root is not empty")
        return {"root_dirs": 0, "root_files": 0, "root_empty": True}

    def assert_layout(self) -> Dict[str, object]:
        """Read-only verification of an already-created probe layout."""
        root_listing = self.client.list_dir(self.root_docid)
        if not isinstance(root_listing, dict):
            raise RuntimeError("remote run root listing is not an object")
        root_dirs = root_listing.get("dirs", [])
        root_files = root_listing.get("files", [])
        if not isinstance(root_dirs, list) or not isinstance(root_files, list):
            raise RuntimeError("remote run root listing has invalid entries")
        root_names = {
            item.get("name") for item in root_dirs if isinstance(item, dict)
        }
        if root_names != {"protocol_v1"} or root_files:
            raise RuntimeError("remote run root does not contain the expected probe layout")
        for relative_dir in self.REQUIRED_DIRS:
            if not self._directory_docid(relative_dir, create=False):
                raise RuntimeError("remote probe layout is incomplete")
        return {"root_dirs": 1, "root_files": 0, "layout_verified": True}

    def write_bytes(self, relative_path: str, data: bytes) -> None:
        self._require_write_gate()
        path = PurePosixPath(validate_relative_path(relative_path))
        parent_docid = self._directory_docid(str(path.parent), create=True)
        if self._file_entry(str(path)) is not None:
            raise FileExistsError(f"immutable remote object already exists: {path}")
        self.client.upload_bytes(parent_docid, path.name, data)

    def read_bytes(self, relative_path: str) -> bytes:
        entry = self._file_entry(relative_path)
        if entry is None:
            raise FileNotFoundError(relative_path)
        return self.client.download_file(
            AnyShareWebClient._docid(entry),
            str(entry.get("name", PurePosixPath(relative_path).name)),
            entry.get("rev", ""),
        )

    def exists(self, relative_path: str) -> bool:
        return self._file_entry(relative_path) is not None

    def list_files(self, relative_dir: str, suffix: str) -> List[str]:
        safe_dir = validate_relative_path(relative_dir)
        docid = self._directory_docid(safe_dir, create=False)
        if not docid:
            return []
        files = self.client.list_dir(docid).get("files", [])
        names = sorted(
            entry["name"]
            for entry in files
            if isinstance(entry.get("name"), str) and entry["name"].endswith(suffix)
        )
        return [f"{safe_dir}/{name}" for name in names]

    def doctor(self) -> Dict[str, object]:
        status = self.client.status()
        status["required_dirs"] = list(self.REQUIRED_DIRS)
        return status

    def _file_entry(self, relative_path: str) -> Optional[Dict[str, object]]:
        path = PurePosixPath(validate_relative_path(relative_path))
        parent_docid = self._directory_docid(str(path.parent), create=False)
        if not parent_docid:
            return None
        for entry in self.client.list_dir(parent_docid).get("files", []):
            if entry.get("name") == path.name:
                return entry
        return None

    def _directory_docid(self, relative_dir: str, create: bool) -> str:
        normalized = "" if relative_dir in ("", ".") else validate_relative_path(relative_dir)
        if normalized in self._dir_cache:
            return self._dir_cache[normalized]
        current_path = ""
        current_docid = self.root_docid
        for part in PurePosixPath(normalized).parts:
            current_path = f"{current_path}/{part}".strip("/")
            if current_path in self._dir_cache:
                current_docid = self._dir_cache[current_path]
                continue
            found = None
            for entry in self.client.list_dir(current_docid).get("dirs", []):
                if entry.get("name") == part:
                    found = AnyShareWebClient._docid(entry)
                    break
            if found is None:
                if not create:
                    return ""
                found = self.client.ensure_dir(current_docid, part)
            self._dir_cache[current_path] = found
            current_docid = found
        return current_docid
