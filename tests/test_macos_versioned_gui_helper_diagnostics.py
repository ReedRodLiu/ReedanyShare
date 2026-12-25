from __future__ import annotations

import hashlib
import importlib.util
import json
import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
_HELPER = _ROOT / "macOS" / "AnyShareNativeMac" / "scripts" / "macos_versioned_gui_helper.py"


def _load_helper():
    spec = importlib.util.spec_from_file_location("macos_versioned_gui_helper", _HELPER)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class HelperDiagnosticsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.helper = _load_helper()

    def test_local_scan_detects_temp_local_only_and_ignores_os_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "ok.txt").write_bytes(b"good")
            (root / "changed.txt").write_bytes(b"bad!")
            (root / "extra.txt").write_bytes(b"extra")
            (root / "draft.tmp").write_bytes(b"partial")
            (root / ".DS_Store").write_bytes(b"metadata")
            remote = {
                "ok.txt": {
                    "sha256": hashlib.sha256(b"good").hexdigest(),
                    "size": 4,
                },
                "changed.txt": {
                    "sha256": hashlib.sha256(b"good").hexdigest(),
                    "size": 4,
                },
            }
            result = self.helper._scan_local_state(root, remote)
            self.assertTrue(result["available"])
            self.assertEqual(result["pending_temp_files"], ["draft.tmp"])
            self.assertEqual(result["local_only_paths"], ["changed.txt", "extra.txt"])

    def test_state_scan_collects_pending_publish_and_frozen_conflict_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            main_db = Path(tmp) / "state.versioned.sqlite3"
            conn = sqlite3.connect(main_db)
            try:
                conn.execute(
                    "CREATE TABLE sync_conflicts (relative_path TEXT, status TEXT)"
                )
                conn.execute(
                    "INSERT INTO sync_conflicts VALUES ('conflict.txt', 'frozen')"
                )
                conn.commit()
            finally:
                conn.close()
            conn = sqlite3.connect(str(main_db) + ".version-intents.sqlite3")
            try:
                conn.execute(
                    "CREATE TABLE version_publish_intents (relative_path TEXT)"
                )
                conn.execute("INSERT INTO version_publish_intents VALUES ('pending.txt')")
                conn.commit()
            finally:
                conn.close()
            conn = sqlite3.connect(str(main_db) + ".remote-intents.sqlite3")
            try:
                conn.execute("CREATE TABLE remote_write_intents (relative_path TEXT)")
                conn.execute("INSERT INTO remote_write_intents VALUES ('remote-pending.txt')")
                conn.commit()
            finally:
                conn.close()
            info, reasons = self.helper._scan_state_state_db(str(main_db))
            self.assertEqual(reasons, [])
            self.assertEqual(
                info["pending_publish_paths"], ["pending.txt", "remote-pending.txt"]
            )
            self.assertEqual(info["conflict_paths"], ["conflict.txt"])

    def test_diagnostics_payload_fails_closed_when_local_root_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            original = self.helper.build_version_catalog
            self.helper.build_version_catalog = lambda _store: {
                "entries": [{"relative_path": "ok.txt", "sha256": "abc", "size": 1}],
                "conflicts": [],
            }
            try:
                state = self.helper._BridgeState(
                    object(),
                    catalog_ttl=1.0,
                    max_file_bytes=1024,
                    local_root=str(Path(tmp) / "missing"),
                    state_db=str(Path(tmp) / "state.versioned.sqlite3"),
                )
                payload = state.diagnostics()
            finally:
                self.helper.build_version_catalog = original
            self.assertFalse(payload["ok"])
            self.assertIn("local root is unavailable", payload["unavailable_reason"])
            self.assertEqual(payload["local_only_paths"], [])

    def test_diagnostics_payload_reports_safe_when_all_sources_match(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            root.mkdir()
            content = b"good"
            (root / "ok.txt").write_bytes(content)
            original = self.helper.build_version_catalog
            self.helper.build_version_catalog = lambda _store: {
                "entries": [
                    {
                        "relative_path": "ok.txt",
                        "sha256": hashlib.sha256(content).hexdigest(),
                        "size": len(content),
                    }
                ],
                "conflicts": [],
            }
            try:
                state = self.helper._BridgeState(
                    object(),
                    catalog_ttl=1.0,
                    max_file_bytes=1024,
                    local_root=str(root),
                    state_db=str(Path(tmp) / "state.versioned.sqlite3"),
                )
                payload = state.diagnostics()
            finally:
                self.helper.build_version_catalog = original
            self.assertTrue(payload["ok"])
            self.assertNotIn("unavailable_reason", payload)
            self.assertEqual(payload["pending_temp_files"], [])
            self.assertEqual(payload["pending_publish_paths"], [])
            self.assertEqual(payload["conflict_paths"], [])
            self.assertEqual(payload["local_only_paths"], [])

    def test_catalog_builds_are_serialized_between_catalog_and_diagnostics(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            root.mkdir()
            state = self.helper._BridgeState(
                object(),
                catalog_ttl=60.0,
                max_file_bytes=1024,
                local_root=str(root),
                state_db=str(Path(tmp) / "state.versioned.sqlite3"),
            )
            original = self.helper.build_version_catalog
            active = 0
            max_active = 0
            guard = threading.Lock()

            def fake_build(_store):
                nonlocal active, max_active
                with guard:
                    active += 1
                    max_active = max(max_active, active)
                time.sleep(0.05)
                with guard:
                    active -= 1
                return {"entries": [], "conflicts": []}

            self.helper.build_version_catalog = fake_build
            try:
                threads = [
                    threading.Thread(target=state.get_catalog_bytes),
                    threading.Thread(target=state.diagnostics),
                ]
                for thread in threads:
                    thread.start()
                for thread in threads:
                    thread.join()
            finally:
                self.helper.build_version_catalog = original
            self.assertEqual(max_active, 1)

    def test_expired_catalog_serves_cached_snapshot_while_refreshing(self) -> None:
        state = self.helper._BridgeState(
            object(),
            catalog_ttl=0.01,
            max_file_bytes=1024,
        )
        original = self.helper.build_version_catalog
        call_count = 0
        calls_guard = threading.Lock()
        refresh_started = threading.Event()
        release_refresh = threading.Event()

        def fake_build(_store):
            nonlocal call_count
            with calls_guard:
                call_count += 1
                call = call_count
            if call == 1:
                return {
                    "entries": [{"relative_path": "one.txt", "sha256": "a", "size": 1}],
                    "conflicts": [],
                }
            refresh_started.set()
            release_refresh.wait(timeout=2.0)
            return {
                "entries": [{"relative_path": "two.txt", "sha256": "b", "size": 1}],
                "conflicts": [],
            }

        self.helper.build_version_catalog = fake_build
        try:
            first = state.get_catalog_bytes()
            self.assertIn(b"one.txt", first)
            time.sleep(0.03)
            stale = state.get_catalog_bytes()
            self.assertEqual(stale, first)
            self.assertTrue(refresh_started.wait(timeout=1.0))
            release_refresh.set()
            deadline = time.monotonic() + 2.0
            refreshed = state.get_catalog_bytes()
            while b"two.txt" not in refreshed and time.monotonic() < deadline:
                time.sleep(0.01)
                refreshed = state.get_catalog_bytes()
        finally:
            release_refresh.set()
            self.helper.build_version_catalog = original
        self.assertIn(b"two.txt", refreshed)
        self.assertEqual(state.catalog_builds, 2)


if __name__ == "__main__":
    unittest.main()
