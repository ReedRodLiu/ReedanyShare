"""Read-only + immutable-publish loopback HTTP bridge for the macOS File Provider.

Binds strictly to 127.0.0.1 so the sandboxed .appex can enumerate metadata,
fetch verified version blobs, and publish immutable new/updated versions
without hitting macOS App Group TCC barriers. Never exposes credentials,
tokens, cookies, or AnyShare docids.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import stat
import re
import signal
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from anyshare_bidir_sync.anyshare_endpoint import AnyShareEndpoint, make_anyshare_client
from anyshare_bidir_sync.config import load_config
from anyshare_bidir_sync.endpoint import SyncError, UnsafePathError
from anyshare_bidir_sync.versioned import (
    VersionStore,
    build_version_catalog,
    fetch_verified_version,
    is_temp_save_path,
    publish_version_file,
)

_BLOB_PATH = re.compile(r"^/blob/([0-9a-f]{64})$")


def _emit(payload: dict[str, object]) -> None:
    print(json.dumps(payload, ensure_ascii=False), flush=True)


def _make_live_client(config_path: Path, password_env: str):
    config = load_config(config_path)
    if not config.remote_root_docid:
        raise ValueError("remote_root_docid is required")
    password = os.environ.get(password_env)
    if not password:
        raise ValueError(f"password env {password_env} is not set")
    client = make_anyshare_client(
        server_url=config.server_url,
        username=config.username,
        password=password,
        auth_mode=config.auth_mode,
        root_docid=config.remote_root_docid,
        ca_bundle=config.ca_bundle,
        tls_pinned_leaf_certificate=config.tls_pinned_leaf_certificate,
        tls_pinned_leaf_sha256=config.tls_pinned_leaf_sha256,
        connect_to_host=config.connect_to_host,
        max_file_bytes=config.max_file_mib * 1024 * 1024,
    )
    client.authenticate()
    return client, config.remote_root_docid, config.max_file_mib * 1024 * 1024


_IGNORED_LOCAL_NAMES = frozenset(
    {".DS_Store", ".Spotlight-V100", ".fseventsd", ".Trashes", ".Trash", ".TemporaryItems", ".DocumentRevisions-V100", "Thumbs.db", "desktop.ini"}
)
_DATALESS_FLAG = 0x40000000


def _is_ignored_local_path(relative_path: str) -> bool:
    parts = [part for part in relative_path.replace("\\", "/").split("/") if part]
    if not parts:
        return True
    for part in parts:
        if part in _IGNORED_LOCAL_NAMES:
            return True
        if part.startswith("._") or part.startswith("~$"):
            return True
    return False


def _is_dataless(info: os.stat_result) -> bool:
    flags = int(getattr(info, "st_flags", 0))
    if flags & _DATALESS_FLAG:
        return True
    return info.st_size > 0 and int(getattr(info, "st_blocks", 1)) == 0


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _scan_local_state(root: Path, remote_files: dict[str, dict[str, object]]) -> dict[str, object]:
    pending_temp: list[str] = []
    local_only: list[str] = []
    file_count = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [
            name
            for name in dirnames
            if name not in _IGNORED_LOCAL_NAMES and not name.startswith("._")
        ]
        for name in filenames:
            path = Path(dirpath) / name
            relative = path.relative_to(root).as_posix()
            if _is_ignored_local_path(relative):
                continue
            try:
                info = path.lstat()
            except OSError:
                local_only.append(relative)
                continue
            if stat.S_ISDIR(info.st_mode):
                continue
            file_count += 1
            if is_temp_save_path(relative):
                pending_temp.append(relative)
                continue
            if not stat.S_ISREG(info.st_mode):
                local_only.append(relative)
                continue
            remote = remote_files.get(relative)
            if remote is None:
                local_only.append(relative)
                continue
            try:
                remote_size = int(remote.get("size", -1))
            except (TypeError, ValueError):
                local_only.append(relative)
                continue
            if info.st_size != remote_size:
                local_only.append(relative)
                continue
            if _is_dataless(info):
                # Never trigger download during preflight; metadata/size match is sufficient for a dataless placeholder.
                continue
            try:
                digest = _file_sha256(path)
            except OSError:
                local_only.append(relative)
                continue
            if digest != str(remote.get("sha256", "")):
                local_only.append(relative)
    return {
        "available": True,
        "root": str(root),
        "file_count": file_count,
        "pending_temp_files": sorted(set(pending_temp)),
        "local_only_paths": sorted(set(local_only)),
    }


def _scan_state_state_db(state_db: str) -> tuple[dict[str, object], list[str]]:
    db_path = Path(state_db)
    candidates = [db_path]
    if not db_path.name.endswith(".sqlite3"):
        candidates.append(Path(str(db_path) + ".sqlite3"))
    main_db = db_path if db_path.is_file() else candidates[-1]
    version_intents_db = Path(str(db_path) + ".version-intents.sqlite3")
    remote_intents_db = Path(str(db_path) + ".remote-intents.sqlite3")
    pending_publish_paths: set[str] = set()
    frozen_conflict_paths: set[str] = set()
    pending_intents = 0
    frozen_conflicts = 0
    unavailable_reasons: list[str] = []
    any_db = False
    for candidate in (main_db, version_intents_db, remote_intents_db):
        if not candidate.is_file():
            continue
        any_db = True
        try:
            with sqlite3.connect(f"file:{candidate}?mode=ro", uri=True) as conn:
                tables = {
                    row[0]
                    for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
                }
                if "sync_conflicts" in tables:
                    rows = conn.execute(
                        "SELECT relative_path FROM sync_conflicts WHERE status='frozen'"
                    ).fetchall()
                    frozen_conflicts += len(rows)
                    frozen_conflict_paths.update(str(row[0]) for row in rows if row[0])
                if "version_publish_intents" in tables:
                    rows = conn.execute("SELECT relative_path FROM version_publish_intents").fetchall()
                    pending_intents += len(rows)
                    pending_publish_paths.update(str(row[0]) for row in rows if row[0])
                if "remote_write_intents" in tables:
                    rows = conn.execute("SELECT relative_path FROM remote_write_intents").fetchall()
                    pending_intents += len(rows)
                    pending_publish_paths.update(str(row[0]) for row in rows if row[0])
        except sqlite3.Error:
            unavailable_reasons.append(f"state database unreadable: {candidate.name}")
            continue
    info = {
        "available": not unavailable_reasons,
        "database": str(db_path),
        "exists": any_db,
        "pending_publish_intents": pending_intents,
        "frozen_conflicts": frozen_conflicts,
        "pending_publish_paths": sorted(pending_publish_paths),
        "conflict_paths": sorted(frozen_conflict_paths),
    }
    return info, unavailable_reasons


class _BridgeState:
    def __init__(
        self,
        store: VersionStore,
        catalog_ttl: float,
        max_file_bytes: int,
        *,
        local_root: str | None = None,
        state_db: str | None = None,
        catalog_store: VersionStore | None = None,
    ) -> None:
        self.store = store
        self.catalog_store = catalog_store if catalog_store is not None else store
        self.catalog_ttl = catalog_ttl
        self.max_file_bytes = max_file_bytes
        self.local_root = local_root
        self.state_db = state_db
        self._lock = threading.Lock()
        self._catalog_lock = threading.Lock()
        self._cache_lock = threading.Lock()
        self._cached_catalog: bytes | None = None
        self._cached_at = 0.0
        self._catalog_generation = 0
        self._catalog_refresh_in_progress = False
        self.catalog_builds = 0
        self.blob_fetches = 0
        self.blob_publishes = 0

    def diagnostics(self) -> dict[str, object]:
        remote: dict[str, object] = {"available": False}
        remote_files: dict[str, dict[str, object]] = {}
        remote_conflict_paths: list[str] = []
        unavailable_reasons: list[str] = []
        try:
            with self._catalog_lock:
                catalog = build_version_catalog(self.catalog_store)
            for item in catalog["entries"]:
                relative = item.get("relative_path")
                if isinstance(relative, str) and relative:
                    remote_files[relative] = item
            remote_conflict_paths = [
                str(item.get("relative_path"))
                for item in catalog["conflicts"]
                if isinstance(item, dict) and item.get("relative_path")
            ]
            remote = {
                "available": True,
                "entries": len(catalog["entries"]),
                "conflicts": len(catalog["conflicts"]),
                "conflict_paths": remote_conflict_paths,
            }
        except Exception as exc:  # pragma: no cover - defensive
            remote = {"available": False, "error": type(exc).__name__}
            unavailable_reasons.append("remote version catalog is unavailable")

        local: dict[str, object] = {"available": False}
        pending_temp_files: list[str] = []
        local_only_paths: list[str] = []
        if self.local_root:
            root = Path(self.local_root)
            if root.is_dir():
                local = _scan_local_state(root, remote_files if remote_files else {})
                if not remote_files:
                    # Without a remote catalog every local file cannot be proven synced.
                    local_only_paths = list(local.get("local_only_paths", []))
                pending_temp_files = list(local.get("pending_temp_files", []))
                local_only_paths = list(local.get("local_only_paths", []))
            else:
                local = {"available": False, "root": str(root), "error": "missing_root"}
                unavailable_reasons.append("local root is unavailable")
        else:
            local = {"available": False, "error": "local_root_not_configured"}
            unavailable_reasons.append("local_root is not configured")

        state_info: dict[str, object] = {"available": False}
        pending_publish_paths: list[str] = []
        conflict_paths: list[str] = list(remote_conflict_paths)
        if self.state_db:
            state_info, state_reasons = _scan_state_state_db(self.state_db)
            pending_publish_paths = list(state_info.get("pending_publish_paths", []))
            conflict_paths = sorted(
                set(conflict_paths) | set(state_info.get("conflict_paths", []))
            )
            unavailable_reasons.extend(state_reasons)
            state_info["pending_publish_paths"] = pending_publish_paths
            state_info["conflict_paths"] = conflict_paths
        else:
            state_info = {"available": False, "error": "state_db_not_configured"}
            unavailable_reasons.append("state_db is not configured")

        payload: dict[str, object] = {
            "ok": not unavailable_reasons,
            "bridge": "available",
            "remote": remote,
            "local": local,
            "state": state_info,
            "pending_temp_files": sorted(set(pending_temp_files)),
            "pending_publish_paths": sorted(set(pending_publish_paths)),
            "conflict_paths": sorted(set(conflict_paths)),
            "local_only_paths": sorted(set(local_only_paths)),
        }
        if unavailable_reasons:
            payload["unavailable_reason"] = "; ".join(unavailable_reasons)
        return payload

    def _build_catalog_locked(self) -> bytes:
        with self._cache_lock:
            generation = self._catalog_generation
        last_exc: Exception | None = None
        try:
            for attempt in range(2):
                try:
                    catalog = build_version_catalog(self.catalog_store)
                    encoded = json.dumps(catalog, ensure_ascii=False).encode("utf-8")
                    with self._cache_lock:
                        if generation == self._catalog_generation:
                            self._cached_catalog = encoded
                            self._cached_at = time.monotonic()
                            self.catalog_builds += 1
                            builds = self.catalog_builds
                        else:
                            # A local publish updated the cache while this remote build ran.
                            # Keep the fresher published snapshot instead of overwriting it.
                            self._catalog_refresh_in_progress = False
                            if self._cached_catalog is not None:
                                return self._cached_catalog
                            builds = self.catalog_builds
                    if generation == self._catalog_generation:
                        _emit(
                            {
                                "event": "catalog_built",
                                "entries": len(catalog["entries"]),
                                "conflicts": len(catalog["conflicts"]),
                                "catalog_builds": builds,
                                "blob_fetches": self.blob_fetches,
                                "blob_publishes": self.blob_publishes,
                            }
                        )
                    return encoded
                except Exception as exc:
                    last_exc = exc
                    if attempt == 0:
                        _emit({"event": "catalog_retry", "error": type(exc).__name__})
                        time.sleep(0.3)
            assert last_exc is not None
            raise last_exc
        finally:
            with self._cache_lock:
                self._catalog_refresh_in_progress = False

    def _refresh_catalog_background(self) -> None:
        try:
            with self._catalog_lock:
                with self._cache_lock:
                    cache_fresh = self._cached_catalog is not None and (
                        time.monotonic() - self._cached_at
                    ) < self.catalog_ttl
                if cache_fresh:
                    with self._cache_lock:
                        self._catalog_refresh_in_progress = False
                    return
                self._build_catalog_locked()
        except Exception as exc:  # pragma: no cover - defensive background path
            with self._cache_lock:
                self._catalog_refresh_in_progress = False
            _emit({"event": "catalog_refresh_failed", "error": type(exc).__name__})

    def _start_catalog_refresh_locked(self) -> None:
        if self._catalog_refresh_in_progress:
            return
        self._catalog_refresh_in_progress = True
        threading.Thread(
            target=self._refresh_catalog_background,
            name="catalog-refresh",
            daemon=True,
        ).start()

    def get_catalog_bytes(self) -> bytes:
        with self._cache_lock:
            now = time.monotonic()
            if self._cached_catalog is not None:
                if (now - self._cached_at) < self.catalog_ttl:
                    return self._cached_catalog
                # Never block a File Provider enumeration on a remote catalog build.
                # Serve the last snapshot immediately and refresh it in the background.
                self._start_catalog_refresh_locked()
                return self._cached_catalog
        with self._catalog_lock:
            with self._cache_lock:
                if self._cached_catalog is not None:
                    return self._cached_catalog
            return self._build_catalog_locked()

    def fetch_blob_bytes(self, record_id: str) -> bytes:
        with tempfile.TemporaryDirectory(prefix="as-loopback-") as tmp_dir:
            dest = Path(tmp_dir) / f"{record_id}.data"
            with self._lock:
                record = fetch_verified_version(self.store, record_id, dest)
                self.blob_fetches += 1
                data = dest.read_bytes()
            _emit(
                {
                    "event": "blob_fetched",
                    "record_id": record.record_id,
                    "relative_path": record.relative_path,
                    "size": record.size,
                    "sha256": record.sha256,
                    "blob_fetches": self.blob_fetches,
                }
            )
            return data

    def publish_blob(
        self,
        relative_path: str,
        data: bytes,
        parent_record_id: str | None,
    ) -> dict[str, object]:
        with self._lock:
            record = publish_version_file(
                self.store,
                relative_path,
                data,
                parent_record_id=parent_record_id,
            )
            with self._cache_lock:
                self._catalog_generation += 1
                if self._cached_catalog is not None:
                    try:
                        catalog = json.loads(self._cached_catalog)
                        entries = [
                            item
                            for item in catalog.get("entries", [])
                            if item.get("relative_path") != relative_path
                        ]
                        entries.append(
                            {
                                "record_id": record.record_id,
                                "relative_path": record.relative_path,
                                "parent_record_id": record.parent_record_id,
                                "sha256": record.sha256,
                                "size": record.size,
                                "record_name": record.record_name,
                                "content_name": record.content_name,
                            }
                        )
                        entries.sort(key=lambda item: str(item.get("relative_path", "")))
                        catalog["entries"] = entries
                        self._cached_catalog = json.dumps(catalog, ensure_ascii=False).encode("utf-8")
                        self._cached_at = time.monotonic()
                    except (TypeError, ValueError):
                        self._cached_at = 0.0
            self.blob_publishes += 1
        entry = {
            "record_id": record.record_id,
            "relative_path": record.relative_path,
            "parent_record_id": record.parent_record_id,
            "sha256": record.sha256,
            "size": record.size,
            "record_name": record.record_name,
            "content_name": record.content_name,
        }
        _emit(
            {
                "event": "blob_published",
                "record_id": record.record_id,
                "relative_path": record.relative_path,
                "parent_record_id": record.parent_record_id,
                "size": record.size,
                "sha256": record.sha256,
                "blob_publishes": self.blob_publishes,
            }
        )
        return entry


def _make_handler(state: _BridgeState):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args) -> None:
            return

        def _send(self, code: int, content_type: str, body: bytes) -> None:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            path = urlsplit(self.path).path
            if path == "/health":
                self._send(200, "application/json", b'{"ok":true}')
                return
            if path == "/diagnostics":
                try:
                    payload = state.diagnostics()
                except Exception as exc:
                    payload = {"ok": False, "error": type(exc).__name__}
                self._send(200, "application/json; charset=utf-8", json.dumps(payload, ensure_ascii=False).encode("utf-8"))
                return
            if path == "/catalog":
                try:
                    data = state.get_catalog_bytes()
                except Exception as exc:
                    _emit({"event": "catalog_failed", "error": type(exc).__name__})
                    self._send(503, "text/plain; charset=utf-8", type(exc).__name__.encode("utf-8"))
                    return
                self._send(200, "application/json; charset=utf-8", data)
                return
            match = _BLOB_PATH.fullmatch(path)
            if match:
                record_id = match.group(1)
                try:
                    data = state.fetch_blob_bytes(record_id)
                except Exception as exc:
                    _emit(
                        {
                            "event": "blob_failed",
                            "record_id": record_id,
                            "error": type(exc).__name__,
                        }
                    )
                    self._send(503, "text/plain; charset=utf-8", type(exc).__name__.encode("utf-8"))
                    return
                self._send(200, "application/octet-stream", data)
                return
            self._send(404, "text/plain; charset=utf-8", b"not found")

        def do_POST(self) -> None:
            parsed = urlsplit(self.path)
            if parsed.path != "/publish":
                self._send(404, "text/plain; charset=utf-8", b"not found")
                return
            params = parse_qs(parsed.query, keep_blank_values=False)
            relative_path = params.get("path", [None])[0]
            parent_record_id = params.get("parent", [None])[0]
            if not relative_path:
                self._send(400, "text/plain; charset=utf-8", b"missing path")
                return
            length_header = self.headers.get("Content-Length")
            try:
                content_length = int(length_header) if length_header is not None else -1
            except ValueError:
                content_length = -1
            if content_length < 0 or content_length > state.max_file_bytes:
                self._send(413, "text/plain; charset=utf-8", b"invalid content length")
                return
            body = self.rfile.read(content_length)
            if len(body) != content_length:
                self._send(400, "text/plain; charset=utf-8", b"truncated body")
                return
            try:
                entry = state.publish_blob(relative_path, body, parent_record_id)
            except (UnsafePathError, ValueError) as exc:
                _emit({"event": "publish_rejected", "relative_path": relative_path, "error": type(exc).__name__})
                self._send(400, "text/plain; charset=utf-8", type(exc).__name__.encode("utf-8"))
                return
            except SyncError as exc:
                _emit({"event": "publish_conflict", "relative_path": relative_path, "error": type(exc).__name__})
                self._send(409, "text/plain; charset=utf-8", type(exc).__name__.encode("utf-8"))
                return
            except Exception as exc:
                _emit({"event": "publish_failed", "relative_path": relative_path, "error": type(exc).__name__})
                self._send(503, "text/plain; charset=utf-8", type(exc).__name__.encode("utf-8"))
                return
            self._send(200, "application/json; charset=utf-8", json.dumps(entry, ensure_ascii=False).encode("utf-8"))

    return Handler


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="macOS File Provider loopback version bridge")
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--password-env", default="AS_BIDIR_PASSWORD")
    parser.add_argument("--port", type=int, default=18743)
    parser.add_argument(
        "--catalog-ttl",
        type=float,
        default=30.0,
        help="seconds to reuse a built remote catalog before rebuilding (default: 30)",
    )
    parser.add_argument("--local-root", type=Path, default=None)
    parser.add_argument("--state-db", type=Path, default=None)
    args = parser.parse_args(argv)

    client, root_docid, max_file_bytes = _make_live_client(args.config, args.password_env)
    store = VersionStore(AnyShareEndpoint(client, root_docid))
    catalog_client, catalog_root_docid, _ = _make_live_client(args.config, args.password_env)
    catalog_store = VersionStore(AnyShareEndpoint(catalog_client, catalog_root_docid))
    state = _BridgeState(
        store,
        catalog_ttl=args.catalog_ttl,
        max_file_bytes=max_file_bytes,
        local_root=str(args.local_root) if args.local_root is not None else None,
        state_db=str(args.state_db) if args.state_db is not None else None,
        catalog_store=catalog_store,
    )
    state.get_catalog_bytes()

    server = ThreadingHTTPServer(("127.0.0.1", args.port), _make_handler(state))
    server.daemon_threads = True

    def _stop(signum, frame):
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    _emit({"event": "listening", "host": "127.0.0.1", "port": args.port})
    try:
        server.serve_forever()
        return 0
    finally:
        server.server_close()
        for endpoint_client in (client, catalog_client):
            session = getattr(endpoint_client, "_session", None)
            if session is not None:
                session.close()


if __name__ == "__main__":
    raise SystemExit(main())
