"""Tests for versioned-sync issues 03 (conflicts/missing), 04 (fault isolation), and 05 (resume/reconcile)."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from anyshare_bidir_sync.cli import main
from anyshare_bidir_sync.endpoint import (
    EndpointVerificationError,
    SyncError,
    sha256_bytes,
)
from anyshare_bidir_sync.filesystem import FilesystemEndpoint
from anyshare_bidir_sync.state import SyncState, VersionPublishIntents
from anyshare_bidir_sync.versioned import (
    VersionLayoutError,
    VersionStore,
    VersionSyncEngine,
    conflict_copy_path,
    format_version_diagnostics,
)


class _FaultyEndpoint(FilesystemEndpoint):
    def __init__(self, root: Path) -> None:
        super().__init__(root)
        self.fail_reads: dict[str, Exception] = {}
        self.fail_writes: dict[str, Exception] = {}
        self.drop_response_after_write: set[str] = set()
        self.write_counts: dict[str, int] = {}

    def read_bytes(self, relative_path: str) -> bytes:
        err = self.fail_reads.get(relative_path)
        if err is not None:
            raise err
        return super().read_bytes(relative_path)

    def write_bytes(
        self,
        relative_path: str,
        data: bytes,
        *,
        expected_sha256: str | None = None,
    ) -> None:
        err = self.fail_writes.get(relative_path)
        if err is not None:
            raise err
        self.write_counts[relative_path] = self.write_counts.get(relative_path, 0) + 1
        super().write_bytes(relative_path, data, expected_sha256=expected_sha256)
        if relative_path in self.drop_response_after_write:
            self.drop_response_after_write.remove(relative_path)
            raise ConnectionError("response lost after commit")


class VersionedConflictAndRecoveryTests(unittest.TestCase):
    def test_same_parent_concurrent_edits_preserve_both_without_duplicates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            remote = FilesystemEndpoint(root / "remote")
            local_a = FilesystemEndpoint(root / "a")
            local_b = FilesystemEndpoint(root / "b")
            for p in (remote.root, local_a.root, local_b.root):
                p.mkdir()
            state_a = SyncState(root / "state-a.sqlite3")
            state_b = SyncState(root / "state-b.sqlite3")
            store = VersionStore(remote)

            (local_a.root / "doc.txt").write_bytes(b"v1")
            VersionSyncEngine(local_a, store, state_a).sync_once(preserve_conflicts=True)
            VersionSyncEngine(local_b, store, state_b).sync_once(preserve_conflicts=True)

            (local_a.root / "doc.txt").write_bytes(b"v2-from-a")
            VersionSyncEngine(local_a, store, state_a).sync_once(preserve_conflicts=True)

            (local_b.root / "doc.txt").write_bytes(b"v2-from-b")
            res1 = VersionSyncEngine(local_b, store, state_b).sync_once(preserve_conflicts=True)
            self.assertEqual(res1.conflicts, ("doc.txt",))
            self.assertEqual(len(res1.conflict_copies), 2)

            copies = sorted(
                p.relative_to(local_b.root).as_posix()
                for p in (local_b.root / ".anyshare-sync-conflicts").rglob("*")
                if p.is_file()
            )
            self.assertEqual(len(copies), 2)
            payloads = {(local_b.root / p).read_bytes() for p in copies}
            self.assertEqual(payloads, {b"v2-from-a", b"v2-from-b"})

            # Rescan and fresh restart must not duplicate conflict copies.
            VersionSyncEngine(local_b, store, SyncState(root / "state-b.sqlite3")).sync_once(
                preserve_conflicts=True
            )
            copies_after = sorted(
                p.relative_to(local_b.root).as_posix()
                for p in (local_b.root / ".anyshare-sync-conflicts").rglob("*")
                if p.is_file()
            )
            self.assertEqual(copies_after, copies)

    def test_concurrent_same_name_create_and_missing_recovery_during_conflict(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            remote = FilesystemEndpoint(root / "remote")
            local_a = FilesystemEndpoint(root / "a")
            local_b = FilesystemEndpoint(root / "b")
            for p in (remote.root, local_a.root, local_b.root):
                p.mkdir()
            state_a = SyncState(root / "state-a.sqlite3")
            state_b = SyncState(root / "state-b.sqlite3")
            store = VersionStore(remote)

            (local_a.root / "shared.txt").write_bytes(b"alpha")
            (local_a.root / "healthy.txt").write_bytes(b"keep-me")
            VersionSyncEngine(local_a, store, state_a).sync_once(preserve_conflicts=True)

            # Peer creates same logical name independently with different bytes.
            (local_b.root / "shared.txt").write_bytes(b"beta")
            res = VersionSyncEngine(local_b, store, state_b).sync_once(preserve_conflicts=True)
            self.assertEqual(res.conflicts, ("shared.txt",))
            self.assertEqual(res.downloaded, ("healthy.txt",))
            self.assertEqual((local_b.root / "healthy.txt").read_bytes(), b"keep-me")

            # Delete local healthy.txt while shared.txt remains conflicted; recovery must not lose conflict versions.
            (local_b.root / "healthy.txt").unlink()
            res2 = VersionSyncEngine(local_b, store, state_b).sync_once(preserve_conflicts=True)
            self.assertEqual(res2.downloaded, ("healthy.txt",))
            self.assertEqual((local_b.root / "healthy.txt").read_bytes(), b"keep-me")
            copies = [
                p for p in (local_b.root / ".anyshare-sync-conflicts").rglob("*") if p.is_file()
            ]
            self.assertEqual({p.read_bytes() for p in copies}, {b"alpha", b"beta"})
            # Remote history keeps both immutable versions.
            self.assertEqual(len(store.list_records()), 3)


class VersionedFaultIsolationTests(unittest.TestCase):
    def test_single_file_failure_does_not_block_independent_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            remote = _FaultyEndpoint(root / "remote")
            local = _FaultyEndpoint(root / "local")
            peer = FilesystemEndpoint(root / "peer")
            for p in (remote.root, local.root, peer.root):
                p.mkdir()
            state = SyncState(root / "state.sqlite3")
            store = VersionStore(remote)

            (local.root / "a.txt").write_bytes(b"blocked")
            (local.root / "b.txt").write_bytes(b"healthy-b")
            local.fail_reads["a.txt"] = PermissionError("locked")

            res = VersionSyncEngine(local, store, state).sync_once(isolate_failures=True)
            self.assertEqual(res.published, ("b.txt",))
            self.assertEqual(dict(res.failed), {"a.txt": "PermissionError"})

            # Later cycle with new file c.txt still reaches peer while a.txt keeps failing.
            (local.root / "c.txt").write_bytes(b"healthy-c")
            res2 = VersionSyncEngine(local, store, state).sync_once(isolate_failures=True)
            self.assertEqual(res2.published, ("c.txt",))

            VersionSyncEngine(peer, store).sync_once(isolate_failures=True)
            self.assertEqual((peer.root / "b.txt").read_bytes(), b"healthy-b")
            self.assertEqual((peer.root / "c.txt").read_bytes(), b"healthy-c")

    def test_layout_error_still_pauses_cycle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            remote = FilesystemEndpoint(root / "remote")
            local = FilesystemEndpoint(root / "local")
            remote.root.mkdir()
            local.root.mkdir()
            (remote.root / "non-protocol.txt").write_bytes(b"oops")
            with self.assertRaises(VersionLayoutError):
                VersionSyncEngine(local, VersionStore(remote)).sync_once(isolate_failures=True)


class VersionedResumeAndReconcileTests(unittest.TestCase):
    def test_resume_content_only_and_lost_response_without_duplicates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            remote = _FaultyEndpoint(root / "remote")
            local = FilesystemEndpoint(root / "local")
            remote.root.mkdir()
            local.root.mkdir()
            state_path = root / "state.sqlite3"
            state = SyncState(state_path)
            intents = VersionPublishIntents(state, local.identity, remote.identity)
            store = VersionStore(remote)

            # Case 1: Content uploaded, record publish interrupted.
            data_a = b"alpha-resume"
            rec_a = VersionStore._record_for("a.txt", None, data_a)
            (local.root / "a.txt").write_bytes(data_a)
            (local.root / "b.txt").write_bytes(b"independent-b")
            remote.fail_writes[rec_a.record_name] = ConnectionError("dropped before record")

            res1 = VersionSyncEngine(local, store, state).sync_once(
                isolate_failures=True,
                intents=intents,
            )
            self.assertEqual(res1.published, ("b.txt",))
            self.assertIn("a.txt", res1.pending)
            self.assertTrue((remote.root / rec_a.content_name).exists())
            self.assertFalse((remote.root / rec_a.record_name).exists())
            self.assertEqual(intents.pending()["a.txt"].phase, "content_uploaded")

            # Restart with fresh state/engine instances; content must NOT be re-uploaded.
            remote.fail_writes.clear()
            state2 = SyncState(state_path)
            intents2 = VersionPublishIntents(state2, local.identity, remote.identity)
            res2 = VersionSyncEngine(local, store, state2).sync_once(
                isolate_failures=True,
                intents=intents2,
            )
            self.assertEqual(res2.reconciled, ("a.txt",))
            self.assertEqual(intents2.pending(), {})
            self.assertEqual(remote.write_counts[rec_a.content_name], 1)
            self.assertEqual(remote.write_counts[rec_a.record_name], 1)

            # Case 2: Record published remotely, response lost after commit.
            data_c = b"charlie-lost-response"
            rec_c = VersionStore._record_for("c.txt", None, data_c)
            (local.root / "c.txt").write_bytes(data_c)
            remote.drop_response_after_write.add(rec_c.record_name)

            res3 = VersionSyncEngine(local, store, state2).sync_once(
                isolate_failures=True,
                intents=intents2,
            )
            self.assertIn("c.txt", res3.pending)
            self.assertTrue((remote.root / rec_c.record_name).exists())

            state3 = SyncState(state_path)
            intents3 = VersionPublishIntents(state3, local.identity, remote.identity)
            res4 = VersionSyncEngine(local, store, state3).sync_once(
                isolate_failures=True,
                intents=intents3,
            )
            self.assertEqual(res4.reconciled, ("c.txt",))
            self.assertEqual(intents3.pending(), {})
            # Never re-uploaded or duplicated.
            self.assertEqual(remote.write_counts[rec_c.content_name], 1)
            self.assertEqual(remote.write_counts[rec_c.record_name], 1)
            self.assertEqual(state3.version_base_for("c.txt"), rec_c.record_id)


class VersionedDiagnosticsTests(unittest.TestCase):
    def test_diagnostics_distinguish_states_recover_and_redact_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            remote = _FaultyEndpoint(root / "remote")
            local = FilesystemEndpoint(root / "local")
            remote.root.mkdir()
            local.root.mkdir()
            state_path = root / "state.sqlite3"
            state = SyncState(state_path)
            intents = VersionPublishIntents(state, local.identity, remote.identity)
            store = VersionStore(remote)

            data_a = b"stuck-record"
            rec_a = VersionStore._record_for("a.txt", None, data_a)
            (local.root / "a.txt").write_bytes(data_a)
            (local.root / "b.txt").write_bytes(b"ok-b")
            remote.fail_writes[rec_a.record_name] = ConnectionError("secret-token-must-not-leak")

            res = VersionSyncEngine(local, store, state).sync_once(
                isolate_failures=True,
                intents=intents,
            )
            diag = format_version_diagnostics(res, intents=intents)
            rendered = json.dumps(diag, ensure_ascii=False)
            self.assertNotIn("secret-token-must-not-leak", rendered)
            self.assertEqual(diag["confirmed"], [{"relative_path": "b.txt", "outcome": "published"}])
            self.assertEqual(
                diag["retry_waiting"],
                [{"relative_path": "a.txt", "stage": "sync", "error": "ConnectionError"}],
            )
            self.assertEqual(diag["pending_reconcile"][0]["phase"], "content_uploaded")
            self.assertIsNone(diag["cycle_error"])

            # CLI version-status inspects durable state without contacting AnyShare.
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                code = main(
                    [
                        "version-status",
                        "--state-db",
                        str(state_path),
                        "--local-root",
                        str(local.root),
                        "--local-identity",
                        local.identity,
                        "--remote-identity",
                        remote.identity,
                    ]
                )
            self.assertEqual(code, 0)
            cli_diag = json.loads(stdout.getvalue())
            self.assertEqual(cli_diag["pending_reconcile"][0]["relative_path"], "a.txt")

            # After recovery, diagnostics clear pending_reconcile & retry_waiting.
            remote.fail_writes.clear()
            res2 = VersionSyncEngine(local, store, state).sync_once(
                isolate_failures=True,
                intents=intents,
            )
            diag2 = format_version_diagnostics(res2, intents=intents)
            self.assertEqual(diag2["pending_reconcile"], [])
            self.assertEqual(diag2["retry_waiting"], [])
            self.assertIn({"relative_path": "a.txt", "outcome": "reconciled"}, diag2["confirmed"])

            # Global cycle error is reported distinctly.
            cycle_diag = format_version_diagnostics(cycle_error="VersionLayoutError")
            self.assertEqual(cycle_diag["cycle_error"], "VersionLayoutError")


if __name__ == "__main__":
    unittest.main()
