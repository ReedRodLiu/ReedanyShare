"""Focused offline tests for the transport-agnostic sync core.

These tests use only temporary directories and an in-memory endpoint. They do
not authenticate to, or contact, AnyShare.
"""

from __future__ import annotations

import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from anyshare_bidir_sync import (
    ConcurrentModificationError,
    EndpointVerificationError,
    FilesystemEndpoint,
    StateError,
    SyncEngine,
    SyncState,
    UnsafePathError,
    sha256_bytes,
    validate_relative_path,
)


class MemoryEndpoint:
    """Minimal conditional-write endpoint test double with no delete method."""

    def __init__(self, identity: str, files: dict[str, bytes] | None = None) -> None:
        self.identity = identity
        self.files = dict(files or {})
        self.writes: list[str] = []

    def list_files(self) -> list[str]:
        return sorted(self.files)

    def read_bytes(self, relative_path: str) -> bytes:
        try:
            return self.files[relative_path]
        except KeyError:
            raise FileNotFoundError(relative_path) from None

    def write_bytes(
        self,
        relative_path: str,
        data: bytes,
        *,
        expected_sha256: str | None,
    ) -> None:
        current = self.files.get(relative_path)
        current_hash = sha256_bytes(current) if current is not None else None
        if current_hash != expected_sha256:
            raise ConcurrentModificationError("memory endpoint destination changed")
        self.files[relative_path] = data
        self.writes.append(relative_path)


class BidirectionalSyncTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        # Resolve symlinks (e.g. macOS /var -> /private/var) so the state
        # security check sees canonical parent directories.
        self.root = Path(self.temp.name).resolve()
        self.local_root = self.root / "local"
        self.local_root.mkdir()
        self.state_path = self.root / "state" / "sync.sqlite3"
        self.local = FilesystemEndpoint(self.local_root)
        self.remote = MemoryEndpoint("memory:remote")
        self.state = SyncState(self.state_path)
        self.engine = SyncEngine(self.local, self.remote, self.state)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_unknown_remote_write_is_not_replayed_when_remote_is_missing(self) -> None:
        class TimeoutBeforeVisible(MemoryEndpoint):
            def write_bytes(self, relative_path, data, *, expected_sha256):
                self.writes.append(relative_path)
                raise TimeoutError("synthetic uncertain write")

        (self.local_root / "unknown.txt").write_bytes(b"synthetic unknown")
        remote = TimeoutBeforeVisible("memory:uncertain-remote")
        first = SyncEngine(self.local, remote, SyncState(self.state_path))
        with self.assertRaises(TimeoutError):
            first.sync_once()
        self.assertEqual(remote.writes, ["unknown.txt"])
        restarted = SyncEngine(self.local, remote, SyncState(self.state_path))
        with self.assertRaisesRegex(StateError, "unresolved"):
            restarted.sync_once()
        self.assertEqual(remote.writes, ["unknown.txt"])

    def test_unknown_remote_write_with_different_remote_content_is_not_replayed(self) -> None:
        class TimeoutWithOtherContent(MemoryEndpoint):
            def write_bytes(self, relative_path, data, *, expected_sha256):
                self.writes.append(relative_path)
                self.files[relative_path] = b"different remote content"
                raise TimeoutError("synthetic uncertain write")

        (self.local_root / "unknown.txt").write_bytes(b"synthetic unknown")
        remote = TimeoutWithOtherContent("memory:uncertain-remote")
        with self.assertRaises(TimeoutError):
            SyncEngine(self.local, remote, SyncState(self.state_path)).sync_once()
        with self.assertRaisesRegex(StateError, "unresolved"):
            SyncEngine(self.local, remote, SyncState(self.state_path)).sync_once()
        self.assertEqual(remote.writes, ["unknown.txt"])
        self.assertEqual(remote.files["unknown.txt"], b"different remote content")

    def test_reconciled_remote_write_preserves_later_local_change(self) -> None:
        class CommitThenTimeout(MemoryEndpoint):
            failed = False
            def write_bytes(self, relative_path, data, *, expected_sha256):
                super().write_bytes(relative_path, data, expected_sha256=expected_sha256)
                if not self.failed:
                    self.failed = True
                    raise TimeoutError("synthetic uncertain write")

        path = self.local_root / "later.txt"
        path.write_bytes(b"first version")
        remote = CommitThenTimeout("memory:uncertain-remote")
        with self.assertRaises(TimeoutError):
            SyncEngine(self.local, remote, SyncState(self.state_path)).sync_once()
        path.write_bytes(b"later version")
        restarted = SyncEngine(self.local, remote, SyncState(self.state_path))
        restarted.sync_once()
        self.assertEqual(remote.files["later.txt"], b"first version")
        self.assertEqual(remote.writes, ["later.txt"])
        restarted.sync_once()
        self.assertEqual(remote.files["later.txt"], b"later version")

    def test_crash_after_baseline_commit_reconciles_without_second_write(self) -> None:
        (self.local_root / "committed.txt").write_bytes(b"synthetic payload")
        with patch.object(self.engine._remote_intents, "clear_confirmed", side_effect=OSError("synthetic crash")):
            with self.assertRaises(OSError):
                self.engine.sync_once()
        self.assertEqual(self.remote.writes, ["committed.txt"])
        restarted = SyncEngine(self.local, self.remote, SyncState(self.state_path))
        restarted.sync_once()
        self.assertEqual(self.remote.writes, ["committed.txt"])
        self.assertEqual(restarted._remote_intents.pending(), {})

    def test_older_cleanup_does_not_clear_newer_intent_with_same_hash(self) -> None:
        intents = self.engine._remote_intents
        digest = sha256_bytes(b"same bytes")
        older = intents.begin("race.txt", digest, None)
        intents.clear_confirmed({"race.txt": (older, digest)})
        newer = intents.begin("race.txt", digest, None)
        intents.clear_confirmed({"race.txt": (older, digest)})
        self.assertEqual(intents.pending()["race.txt"].intent_id, newer)

    def test_new_and_updated_files_flow_in_both_directions(self) -> None:
        (self.local_root / "nested").mkdir()
        (self.local_root / "nested" / "note.txt").write_bytes(b"local version 1")

        first = self.engine.sync_once()
        self.assertEqual(first.uploaded, ("nested/note.txt",))
        self.assertEqual(self.remote.files["nested/note.txt"], b"local version 1")

        self.remote.files["nested/note.txt"] = b"remote version 2"
        second = self.engine.sync_once()
        self.assertEqual(second.downloaded, ("nested/note.txt",))
        self.assertEqual((self.local_root / "nested" / "note.txt").read_bytes(), b"remote version 2")

        (self.local_root / "nested" / "note.txt").write_bytes(b"local version 3")
        third = self.engine.sync_once()
        self.assertEqual(third.uploaded, ("nested/note.txt",))
        self.assertEqual(self.remote.files["nested/note.txt"], b"local version 3")
        self.assertEqual(
            self.state.baseline_for("nested/note.txt"),
            hashlib.sha256(b"local version 3").hexdigest(),
        )

    def test_remote_only_add_is_downloaded_and_hash_verified(self) -> None:
        self.remote.files["from-cloud.bin"] = b"cloud bytes"
        report = self.engine.sync_once()
        self.assertEqual(report.downloaded, ("from-cloud.bin",))
        local_bytes = (self.local_root / "from-cloud.bin").read_bytes()
        self.assertEqual(sha256_bytes(local_bytes), sha256_bytes(b"cloud bytes"))
        self.assertEqual(self.remote.files["from-cloud.bin"], local_bytes)

    def test_deletion_is_repaired_from_surviving_copy_not_propagated(self) -> None:
        (self.local_root / "kept.txt").write_bytes(b"original")
        self.engine.sync_once()
        (self.local_root / "kept.txt").unlink()  # Simulate a user-side deletion.

        report = self.engine.sync_once()

        self.assertEqual(report.downloaded, ("kept.txt",))
        self.assertEqual((self.local_root / "kept.txt").read_bytes(), b"original")
        self.assertEqual(self.remote.files["kept.txt"], b"original")

    def test_diverged_edits_preserve_remote_copy_and_freeze_until_same_content(self) -> None:
        (self.local_root / "shared.txt").write_bytes(b"base")
        self.engine.sync_once()
        (self.local_root / "shared.txt").write_bytes(b"local edit")
        self.remote.files["shared.txt"] = b"remote edit"

        first = self.engine.sync_once()
        self.assertEqual(first.new_conflicts, ("shared.txt",))
        self.assertEqual((self.local_root / "shared.txt").read_bytes(), b"local edit")
        self.assertEqual(self.remote.files["shared.txt"], b"remote edit")

        conflict_files = list((self.local_root / ".anyshare-sync-conflicts").rglob("*.conflict"))
        self.assertEqual(len(conflict_files), 1)
        self.assertEqual(conflict_files[0].read_bytes(), b"remote edit")
        self.assertEqual(len(self.state.conflicts(status="frozen")), 1)

        # Even later divergence is frozen until both originals have the same
        # content. A repeated cycle must not add another copy.
        (self.local_root / "shared.txt").write_bytes(b"local edit 2")
        self.remote.files["shared.txt"] = b"remote edit 2"
        second = self.engine.sync_once()
        self.assertEqual(second.frozen_conflicts, ("shared.txt",))
        self.assertEqual(len(list((self.local_root / ".anyshare-sync-conflicts").rglob("*.conflict"))), 1)
        self.assertEqual((self.local_root / "shared.txt").read_bytes(), b"local edit 2")
        self.assertEqual(self.remote.files["shared.txt"], b"remote edit 2")

        # A fresh engine and state object demonstrate that the conflict freeze
        # survives a process restart.
        restarted = SyncEngine(self.local, self.remote, SyncState(self.state_path))
        restart_report = restarted.sync_once()
        self.assertEqual(restart_report.frozen_conflicts, ("shared.txt",))
        self.assertEqual(len(list((self.local_root / ".anyshare-sync-conflicts").rglob("*.conflict"))), 1)

        # Matching original files are an explicit same-content resolution.
        (self.local_root / "shared.txt").write_bytes(b"chosen version")
        self.remote.files["shared.txt"] = b"chosen version"
        resolved = restarted.sync_once()
        self.assertEqual(resolved.resolved_conflicts, ("shared.txt",))
        self.assertEqual(restarted.state.baseline_for("shared.txt"), sha256_bytes(b"chosen version"))
        self.assertEqual(restarted.state.conflicts(status="frozen"), [])
        self.assertEqual(len(restarted.state.conflicts(status="resolved")), 1)
        self.assertEqual(len(list((self.local_root / ".anyshare-sync-conflicts").rglob("*.conflict"))), 1)

    def test_conflict_is_detected_for_two_different_new_files(self) -> None:
        (self.local_root / "new.txt").write_bytes(b"local")
        self.remote.files["new.txt"] = b"remote"
        report = self.engine.sync_once()
        self.assertEqual(report.new_conflicts, ("new.txt",))
        self.assertIsNone(self.state.baseline_for("new.txt"))
        self.assertEqual((self.local_root / "new.txt").read_bytes(), b"local")
        self.assertEqual(self.remote.files["new.txt"], b"remote")

    def test_missing_local_side_of_frozen_conflict_is_repaired_from_remote(self) -> None:
        (self.local_root / "shared.txt").write_bytes(b"base")
        self.engine.sync_once()
        (self.local_root / "shared.txt").write_bytes(b"local edit")
        self.remote.files["shared.txt"] = b"remote edit"
        self.engine.sync_once()
        conflict_copy = self.state.conflicts(status="frozen")[0]["conflict_copy_path"]

        (self.local_root / "shared.txt").unlink()
        report = self.engine.sync_once()

        self.assertEqual(report.downloaded, ("shared.txt",))
        self.assertEqual(report.resolved_conflicts, ("shared.txt",))
        self.assertEqual((self.local_root / "shared.txt").read_bytes(), b"remote edit")
        self.assertEqual(self.remote.files["shared.txt"], b"remote edit")
        self.assertEqual(self.local.read_bytes(str(conflict_copy)), b"remote edit")
        self.assertEqual(self.state.conflicts(status="frozen"), [])
        self.assertEqual(self.state.baseline_for("shared.txt"), sha256_bytes(b"remote edit"))

    def test_missing_remote_side_of_frozen_conflict_is_repaired_from_local(self) -> None:
        (self.local_root / "shared.txt").write_bytes(b"base")
        self.engine.sync_once()
        (self.local_root / "shared.txt").write_bytes(b"local edit")
        self.remote.files["shared.txt"] = b"remote edit"
        self.engine.sync_once()
        conflict_copy = self.state.conflicts(status="frozen")[0]["conflict_copy_path"]

        del self.remote.files["shared.txt"]
        report = self.engine.sync_once()

        self.assertEqual(report.uploaded, ("shared.txt",))
        self.assertEqual(report.resolved_conflicts, ("shared.txt",))
        self.assertEqual((self.local_root / "shared.txt").read_bytes(), b"local edit")
        self.assertEqual(self.remote.files["shared.txt"], b"local edit")
        self.assertEqual(self.local.read_bytes(str(conflict_copy)), b"remote edit")
        self.assertEqual(self.state.conflicts(status="frozen"), [])
        self.assertEqual(self.state.baseline_for("shared.txt"), sha256_bytes(b"local edit"))

    def test_deleted_conflict_copy_blocks_repair_that_would_lose_old_remote_version(self) -> None:
        (self.local_root / "shared.txt").write_bytes(b"base")
        self.engine.sync_once()
        (self.local_root / "shared.txt").write_bytes(b"local edit")
        self.remote.files["shared.txt"] = b"remote edit"
        self.engine.sync_once()
        conflict_copy = self.state.conflicts(status="frozen")[0]["conflict_copy_path"]
        (self.local_root / str(conflict_copy)).unlink()
        del self.remote.files["shared.txt"]
        self.remote.writes.clear()

        with self.assertRaises(EndpointVerificationError):
            self.engine.sync_once()

        self.assertEqual(self.remote.writes, [])
        self.assertEqual((self.local_root / "shared.txt").read_bytes(), b"local edit")
        self.assertNotIn("shared.txt", self.remote.files)
        self.assertEqual(len(self.state.conflicts(status="frozen")), 1)

    def test_reserved_conflict_tree_is_never_listed_for_sync(self) -> None:
        conflict_root = self.local_root / ".anyshare-sync-conflicts"
        conflict_root.mkdir()
        (conflict_root / "keep.conflict").write_bytes(b"saved")
        (self.local_root / "ordinary.txt").write_bytes(b"sync")
        self.assertEqual(self.local.list_files(), ["ordinary.txt"])
        self.assertEqual(self.engine.sync_once().uploaded, ("ordinary.txt",))
        self.assertNotIn(".anyshare-sync-conflicts/keep.conflict", self.remote.files)

    def test_filesystem_conditional_write_rejects_stale_destination_hash(self) -> None:
        target = self.local_root / "stale.txt"
        target.write_bytes(b"newer")
        with self.assertRaises(ConcurrentModificationError):
            self.local.write_bytes(
                "stale.txt",
                b"stale replacement",
                expected_sha256=sha256_bytes(b"older"),
            )
        self.assertEqual(target.read_bytes(), b"newer")

    def test_relative_path_validation_rejects_traversal_and_windows_aliases(self) -> None:
        for unsafe in ("../outside", "a/../../b", "/absolute", "C:/drive", "a\\b", "NUL.txt"):
            with self.subTest(path=unsafe), self.assertRaises(UnsafePathError):
                validate_relative_path(unsafe)
        self.assertEqual(validate_relative_path("nested/file.txt"), "nested/file.txt")

    def test_symlinked_files_are_skipped_and_direct_reads_refuse_them(self) -> None:
        outside = self.root / "outside.txt"
        outside.write_bytes(b"outside")
        link = self.local_root / "linked.txt"
        try:
            os.symlink(outside, link)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"symlink creation is unavailable: {exc}")
        self.assertEqual(self.local.list_files(), [])
        with self.assertRaises((UnsafePathError, OSError)):
            self.local.read_bytes("linked.txt")
        self.assertEqual(outside.read_bytes(), b"outside")

    def test_state_database_refuses_rebinding_to_different_endpoints(self) -> None:
        with self.state.cycle(self.local.identity, self.remote.identity):
            pass
        with self.assertRaises(StateError):
            with self.state.cycle(self.local.identity, "memory:another-remote"):
                pass

    def test_source_change_after_scan_aborts_before_destination_write(self) -> None:
        class MutatingEndpoint(MemoryEndpoint):
            reads = 0

            def read_bytes(inner_self, relative_path: str) -> bytes:
                inner_self.reads += 1
                if inner_self.reads == 2:
                    inner_self.files[relative_path] = b"changed after scan"
                return super(MutatingEndpoint, inner_self).read_bytes(relative_path)

        source = MutatingEndpoint("memory:source", {"race.txt": b"initial"})
        destination = MemoryEndpoint("memory:destination")
        engine = SyncEngine(source, destination, self.state)

        with self.assertRaises(ConcurrentModificationError):
            engine.sync_once()
        self.assertNotIn("race.txt", destination.files)
        self.assertIsNone(self.state.baseline_for("race.txt"))

    def test_restart_reconciles_remote_write_that_committed_before_timeout(self) -> None:
        class CommitThenTimeoutEndpoint(MemoryEndpoint):
            fail_after_first_commit = True

            def write_bytes(
                inner_self,
                relative_path: str,
                data: bytes,
                *,
                expected_sha256: str | None,
            ) -> None:
                super(CommitThenTimeoutEndpoint, inner_self).write_bytes(
                    relative_path,
                    data,
                    expected_sha256=expected_sha256,
                )
                if inner_self.fail_after_first_commit:
                    inner_self.fail_after_first_commit = False
                    raise TimeoutError("synthetic lost write response")

        (self.local_root / "resume.txt").write_bytes(b"synthetic durable payload")
        remote = CommitThenTimeoutEndpoint("memory:timeout-remote")
        first_process = SyncEngine(
            self.local,
            remote,
            SyncState(self.state_path),
        )

        with self.assertRaises(TimeoutError):
            first_process.sync_once()

        expected_hash = sha256_bytes(b"synthetic durable payload")
        self.assertEqual(remote.files["resume.txt"], b"synthetic durable payload")
        self.assertIsNone(first_process.state.baseline_for("resume.txt"))
        self.assertEqual(remote.writes, ["resume.txt"])

        restarted_process = SyncEngine(
            self.local,
            remote,
            SyncState(self.state_path),
        )
        resumed = restarted_process.sync_once()

        self.assertEqual(resumed.unchanged, ("resume.txt",))
        self.assertEqual(remote.writes, ["resume.txt"])
        self.assertEqual(
            restarted_process.state.baseline_for("resume.txt"),
            expected_hash,
        )


if __name__ == "__main__":
    unittest.main()
