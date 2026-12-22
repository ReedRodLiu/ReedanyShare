"""Read-only + immutable-publish loopback HTTP bridge for the macOS File Provider.

Binds strictly to 127.0.0.1 so the sandboxed .appex can enumerate metadata,
fetch verified version blobs, and publish immutable new/updated versions
without hitting macOS App Group TCC barriers. Never exposes credentials,
tokens, cookies, or AnyShare docids.
"""

from __future__ import annotations

import argparse
import json
import os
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


class _BridgeState:
    def __init__(self, store: VersionStore, catalog_ttl: float, max_file_bytes: int) -> None:
        self.store = store
        self.catalog_ttl = catalog_ttl
        self.max_file_bytes = max_file_bytes
        self._lock = threading.Lock()
        self._cached_catalog: bytes | None = None
        self._cached_at = 0.0
        self.catalog_builds = 0
        self.blob_fetches = 0
        self.blob_publishes = 0

    def get_catalog_bytes(self) -> bytes:
        with self._lock:
            now = time.monotonic()
            if self._cached_catalog is not None and (now - self._cached_at) < self.catalog_ttl:
                return self._cached_catalog
            last_exc: Exception | None = None
            for attempt in range(2):
                try:
                    catalog = build_version_catalog(self.store)
                    encoded = json.dumps(catalog, ensure_ascii=False).encode("utf-8")
                    self._cached_catalog = encoded
                    self._cached_at = time.monotonic()
                    self.catalog_builds += 1
                    _emit(
                        {
                            "event": "catalog_built",
                            "entries": len(catalog["entries"]),
                            "conflicts": len(catalog["conflicts"]),
                            "catalog_builds": self.catalog_builds,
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
            self._cached_catalog = None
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
    parser.add_argument("--catalog-ttl", type=float, default=2.0)
    args = parser.parse_args(argv)

    client, root_docid, max_file_bytes = _make_live_client(args.config, args.password_env)
    store = VersionStore(AnyShareEndpoint(client, root_docid))
    state = _BridgeState(store, catalog_ttl=args.catalog_ttl, max_file_bytes=max_file_bytes)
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
        session = getattr(client, "_session", None)
        if session is not None:
            session.close()


if __name__ == "__main__":
    raise SystemExit(main())
