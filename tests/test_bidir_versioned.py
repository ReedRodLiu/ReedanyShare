from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from anyshare_bidir_sync.endpoint import (
    ConcurrentModificationError,
    EndpointVerificationError,
    SyncError,
    SyncEndpoint,
    sha256_bytes,
)
from anyshare_bidir_sync.filesystem import FilesystemEndpoint
from anyshare_bidir_sync.state import SyncState
from anyshare_bidir_sync.versioned import (
    VersionRecord,
    VersionLayoutError,
    VersionStore,
    VersionSyncEngine,
)


class _MemoryEndpoint:
    def __init__(self, identity: str = "memory:versioned") -> None:
        self.identity = identity
        self.files: dict[str, bytes] = {}
        self.reads: list[str] = []
        self.writes: list[str] = []
        self.operations: list[tuple[str, str]] = []

    def list_files(self) -> list[str]:
        return sorted(self.files)

    def read_bytes(self, relative_path: str) -> bytes:
        self.reads.append(relative_path)
        self.operations.append(("read", relative_path))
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
            raise ConcurrentModificationError("unexpected endpoint state")
        self.writes.append(relative_path)
        self.operations.append(("write", relative_path))
        self.files[relative_path] = data


class _FailingRecordEndpoint(_MemoryEndpoint):
    def __init__(self) -> None:
        super().__init__()
        self.fail_next_record_write = False

    def write_bytes(
        self,
        relative_path: str,
        data: bytes,
        *,
        expected_sha256: str | None,
    ) -> None:
        if relative_path.endswith(".json") and self.fail_next_record_write:
            self.fail_next_record_write = False
            raise OSError("synthetic publish interruption")
        super().write_bytes(
            relative_path,
            data,
            expected_sha256=expected_sha256,
        )


class _PublishTrackingStore(VersionStore):
    def __init__(self, endpoint: SyncEndpoint) -> None:
        super().__init__(endpoint)
        self.local: _MemoryEndpoint | None = None
        self.local_read_counts: list[int] = []

    def publish(
        self,
        relative_path: str,
        data: bytes,
        *,
        parent_record_id: str | None = None,
    ) -> VersionRecord:
        if self.local is not None:
            self.local_read_counts.append(len(self.local.reads))
        return super().publish(
            relative_path,
            data,
            parent_record_id=parent_record_id,
        )


def _put_unchecked_record(
    endpoint: _MemoryEndpoint,
    relative_path: str,
    data: bytes,
) -> None:
    record = VersionStore._record_for(relative_path, None, data)
    endpoint.files[record.record_name] = VersionStore._encode_record(record)
    endpoint.files[record.content_name] = data


class VersionStoreTests(unittest.TestCase):
    def test_catalog_reads_records_without_downloading_content_objects(self) -> None:
        endpoint = _MemoryEndpoint()
        store = VersionStore(endpoint)
        payload = "版本内容\n".encode("utf-8")

        published = store.publish("项目/报告.txt", payload)
        endpoint.reads.clear()
        records = store.list_records()

        self.assertEqual(len(records), 1)
        record = records[0]
        self.assertEqual(record, published)
        self.assertEqual(record.relative_path, "项目/报告.txt")
        self.assertEqual(record.size, len(payload))
        self.assertEqual(record.sha256, sha256_bytes(payload))
        self.assertNotEqual(record.record_name, record.content_name)
        self.assertNotIn("项目", record.record_name)
        self.assertNotIn("报告", record.content_name)
        self.assertEqual(endpoint.writes, [record.content_name, record.record_name])
        self.assertLess(
            endpoint.operations.index(("read", record.content_name)),
            endpoint.operations.index(("write", record.record_name)),
        )
        self.assertEqual(endpoint.reads, [record.record_name])

    def test_exact_version_read_fetches_and_verifies_content_on_demand(self) -> None:
        endpoint = _MemoryEndpoint()
        store = VersionStore(endpoint)
        payload = b"exact version content"
        published = store.publish("exact.txt", payload)
        endpoint.reads.clear()

        record, content = store.read_version(published.record_id)

        self.assertEqual(record, published)
        self.assertEqual(content, payload)
        self.assertEqual(
            endpoint.reads,
            [published.record_name, published.content_name],
        )

        endpoint.files[published.content_name] = b"tampered content"
        with self.assertRaises(EndpointVerificationError):
            store.read_version(published.record_id)

    def test_two_instances_exchange_new_files_by_logical_path_without_republishing(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            local_a = root / "client-a"
            local_b = root / "client-b"
            local_a.mkdir()
            local_b.mkdir()
            remote = _MemoryEndpoint()
            store = VersionStore(remote)
            engine_a = VersionSyncEngine(FilesystemEndpoint(local_a), store)
            engine_b = VersionSyncEngine(FilesystemEndpoint(local_b), store)

            content_a = "甲端内容\n".encode("utf-8")
            content_b = b"client B content\n"
            (local_a / "项目").mkdir()
            (local_a / "项目" / "报告 一.txt").write_bytes(content_a)
            (local_b / "docs").mkdir()
            (local_b / "docs" / "notes.txt").write_bytes(content_b)

            first_a = engine_a.sync_once()
            first_b = engine_b.sync_once()
            first_a_again = engine_a.sync_once()

            self.assertEqual(first_a.published, ("项目/报告 一.txt",))
            self.assertEqual(first_b.downloaded, ("项目/报告 一.txt",))
            self.assertEqual(first_b.published, ("docs/notes.txt",))
            self.assertEqual(first_a_again.downloaded, ("docs/notes.txt",))
            self.assertEqual((local_b / "项目" / "报告 一.txt").read_bytes(), content_a)
            self.assertEqual((local_a / "docs" / "notes.txt").read_bytes(), content_b)

            records = store.list_records()
            self.assertEqual(len(records), 2)
            self.assertEqual(
                {record.relative_path for record in records},
                {"项目/报告 一.txt", "docs/notes.txt"},
            )
            self.assertEqual(
                set(remote.files),
                {
                    name
                    for record in records
                    for name in (record.record_name, record.content_name)
                },
            )

            remote.reads.clear()
            engine_b.sync_once()
            self.assertEqual(
                remote.reads,
                sorted(record.record_name for record in records),
            )

    def test_fresh_instance_rebuilds_mapped_files_from_published_records(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            publisher_root = root / "publisher"
            fresh_root = root / "fresh"
            publisher_root.mkdir()
            fresh_root.mkdir()
            remote = _MemoryEndpoint()
            store = VersionStore(remote)
            engine = VersionSyncEngine(FilesystemEndpoint(publisher_root), store)
            expected = {
                "项目/报告.txt": "首次发布\n".encode("utf-8"),
                "plain.txt": b"plain file",
            }
            for path, content in expected.items():
                target = publisher_root.joinpath(*path.split("/"))
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(content)

            engine.sync_once()
            records_before = store.list_records()
            fresh = VersionSyncEngine(FilesystemEndpoint(fresh_root), store)
            result = fresh.sync_once()

            self.assertEqual(result.downloaded, tuple(sorted(expected)))
            for path, content in expected.items():
                self.assertEqual(fresh_root.joinpath(*path.split("/")).read_bytes(), content)
            self.assertEqual(store.list_records(), records_before)
            self.assertEqual(
                set(path.relative_to(fresh_root).as_posix() for path in fresh_root.rglob("*") if path.is_file()),
                set(expected),
            )

    def test_content_first_orphan_is_invisible_and_sender_retry_reuses_it(self) -> None:
        remote = _FailingRecordEndpoint()
        store = VersionStore(remote)
        already_published = store.publish("already-published.txt", b"remote content")
        local = _MemoryEndpoint()
        local.files["retry.txt"] = b"retry content"
        engine = VersionSyncEngine(local, store)
        remote.fail_next_record_write = True

        with self.assertRaises(OSError):
            engine.sync_once()

        retry_record = VersionStore._record_for("retry.txt", None, b"retry content")
        self.assertIn(retry_record.content_name, remote.files)
        self.assertNotIn(retry_record.record_name, remote.files)
        self.assertEqual(store.list_records(), (already_published,))

        remote.writes.clear()
        result = engine.sync_once()

        self.assertEqual(result.published, ("retry.txt",))
        self.assertEqual(result.downloaded, ("already-published.txt",))
        self.assertEqual(local.files["already-published.txt"], b"remote content")
        self.assertEqual(remote.files[retry_record.content_name], b"retry content")
        self.assertEqual(remote.files[retry_record.record_name], VersionStore._encode_record(retry_record))
        self.assertEqual(remote.writes, [retry_record.record_name])

    def test_receiver_progress_ignores_unpublished_orphan_content(self) -> None:
        remote = _MemoryEndpoint()
        publisher = VersionStore(remote)
        orphan = publisher.publish("retry.txt", b"not yet published")
        visible = publisher.publish("visible.txt", b"published content")
        del remote.files[orphan.record_name]
        receiver = _MemoryEndpoint()

        result = VersionSyncEngine(receiver, publisher).sync_once()

        self.assertEqual(result.downloaded, ("visible.txt",))
        self.assertEqual(receiver.files, {"visible.txt": b"published content"})
        self.assertEqual(publisher.list_records(), (visible,))

    def test_sync_reads_each_local_file_before_moving_to_the_next(self) -> None:
        local = _MemoryEndpoint()
        local.files.update({"first.txt": b"first", "second.txt": b"second"})
        store = _PublishTrackingStore(_MemoryEndpoint())
        store.local = local

        VersionSyncEngine(local, store).sync_once()

        self.assertEqual(store.local_read_counts, [1, 2])

    def test_paths_are_validated_before_reads_or_writes(self) -> None:
        cases = (
            ("unsafe-local", {"../outside.txt": b"unsafe"}, None),
            (
                "casefold",
                {"reports/TITLE.txt": b"local"},
                ("Reports/title.txt", b"remote"),
            ),
            (
                "reserved-local",
                {".Anyshare-Sync-Conflicts/user.txt": b"local"},
                None,
            ),
            (
                "reserved-remote",
                {},
                (".anyshare-sync-conflicts/user.txt", b"remote"),
            ),
        )
        for case, local_files, remote_record in cases:
            with self.subTest(case=case):
                local = _MemoryEndpoint()
                local.files.update(local_files)
                remote = _MemoryEndpoint()
                if remote_record is not None:
                    _put_unchecked_record(remote, *remote_record)
                local.reads.clear()
                local.writes.clear()
                remote.writes.clear()

                with self.assertRaises(SyncError):
                    VersionSyncEngine(local, VersionStore(remote)).sync_once()

                self.assertEqual(local.reads, [])
                self.assertEqual(local.writes, [])
                self.assertEqual(remote.writes, [])

    def test_versioned_sync_rejects_direct_mixed_and_partial_layouts_before_writing(self) -> None:
        cases = ("direct", "mixed", "missing-content")
        for case in cases:
            with self.subTest(case=case), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve()
                local_root = root / "local"
                local_root.mkdir()
                local_file = local_root / "new-local.txt"
                local_file.write_bytes(b"must not be published")
                remote = _MemoryEndpoint()
                store = VersionStore(remote)
                if case == "direct":
                    remote.files["ordinary.txt"] = b"direct-layout file"
                elif case == "mixed":
                    store.publish("existing.txt", b"published record")
                    remote.files["ordinary.txt"] = b"direct-layout file"
                elif case == "missing-content":
                    record = store.publish("existing.txt", b"published record")
                    del remote.files[record.content_name]
                files_before = dict(remote.files)
                writes_before = list(remote.writes)

                engine = VersionSyncEngine(FilesystemEndpoint(local_root), store)
                with self.assertRaises(VersionLayoutError):
                    engine.sync_once()

                self.assertEqual(remote.files, files_before)
                self.assertEqual(remote.writes, writes_before)
                self.assertEqual(
                    set(FilesystemEndpoint(local_root).list_files()),
                    {"new-local.txt"},
                )


class VersionSyncStableUpdateTests(unittest.TestCase):
    def test_same_path_changed_content_publishes_new_version(self) -> None:
        remote = _MemoryEndpoint()
        store = VersionStore(remote)
        local = _MemoryEndpoint()
        engine = VersionSyncEngine(local, store)
        local.files["doc.txt"] = b"v1"
        first = engine.sync_once()
        self.assertEqual(first.published, ("doc.txt",))
        old_record = store.list_records()[0]

        local.files["doc.txt"] = b"v2"
        second = engine.sync_once()
        self.assertEqual(second.published, ("doc.txt",))
        records = store.list_records()
        self.assertEqual(len(records), 2)
        new_record = next(item for item in records if item.record_id != old_record.record_id)
        self.assertEqual(new_record.parent_record_id, old_record.record_id)
        self.assertEqual(remote.files[old_record.content_name], b"v1")
        self.assertEqual(remote.files[new_record.content_name], b"v2")

    def test_same_path_unchanged_content_stays_unchanged(self) -> None:
        remote = _MemoryEndpoint()
        store = VersionStore(remote)
        local = _MemoryEndpoint()
        engine = VersionSyncEngine(local, store)
        local.files["doc.txt"] = b"v1"
        first = engine.sync_once()
        self.assertEqual(first.published, ("doc.txt",))
        second = engine.sync_once()
        self.assertEqual(second.unchanged, ("doc.txt",))
        self.assertEqual(second.published, ())

    def test_remote_latest_version_is_downloaded(self) -> None:
        remote = _MemoryEndpoint()
        store = VersionStore(remote)
        local_a = _MemoryEndpoint()
        local_b = _MemoryEndpoint()
        engine_a = VersionSyncEngine(local_a, store)
        engine_b = VersionSyncEngine(local_b, store)

        local_a.files["doc.txt"] = b"v1"
        engine_a.sync_once()

        local_b.files["doc.txt"] = b"v1"
        engine_b.sync_once()
        self.assertEqual(local_b.files["doc.txt"], b"v1")

        local_a.files["doc.txt"] = b"v2"
        engine_a.sync_once()

        result = engine_b.sync_once()
        self.assertEqual(result.downloaded, ("doc.txt",))
        self.assertEqual(local_b.files["doc.txt"], b"v2")

    def test_incomplete_or_mismatched_remote_content_is_not_delivered(self) -> None:
        remote = _MemoryEndpoint()
        store = VersionStore(remote)
        record = store.publish("doc.txt", b"v1")
        del remote.files[record.content_name]
        receiver = _MemoryEndpoint()
        with self.assertRaises(VersionLayoutError):
            VersionSyncEngine(receiver, store).sync_once()
        self.assertNotIn("doc.txt", receiver.files)

        remote.files[record.content_name] = b"wrong"
        receiver = _MemoryEndpoint()
        result = VersionSyncEngine(receiver, store).sync_once()
        self.assertEqual(result.downloaded, ())
        self.assertNotIn("doc.txt", receiver.files)

    def test_multiple_versions_require_selection(self) -> None:
        remote = _MemoryEndpoint()
        store = VersionStore(remote)
        first = store.publish("doc.txt", b"v1")
        store.publish("doc.txt", b"v2a", parent_record_id=first.record_id)
        store.publish("doc.txt", b"v2b", parent_record_id=first.record_id)
        receiver = _MemoryEndpoint()
        with self.assertRaises(SyncError):
            VersionSyncEngine(receiver, store).sync_once()

    def test_state_persistence_identifies_remote_and_local_updates(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            local_a = root / "client-a"
            local_b = root / "client-b"
            local_a.mkdir()
            local_b.mkdir()
            state_a = root / "state-a.sqlite3"
            state_b = root / "state-b.sqlite3"
            remote = _MemoryEndpoint()
            store = VersionStore(remote)

            engine_a = VersionSyncEngine(
                FilesystemEndpoint(local_a), store, SyncState(state_a)
            )
            engine_b = VersionSyncEngine(
                FilesystemEndpoint(local_b), store, SyncState(state_b)
            )

            (local_a / "doc.txt").write_bytes(b"v1")
            first = engine_a.sync_once()
            self.assertEqual(first.published, ("doc.txt",))

            engine_b.sync_once()
            self.assertEqual((local_b / "doc.txt").read_bytes(), b"v1")

            (local_a / "doc.txt").write_bytes(b"v2")
            second = engine_a.sync_once()
            self.assertEqual(second.published, ("doc.txt",))

            restarted_b = VersionSyncEngine(
                FilesystemEndpoint(local_b), store, SyncState(state_b)
            )
            downloaded = restarted_b.sync_once()
            self.assertEqual(downloaded.downloaded, ("doc.txt",))
            self.assertEqual((local_b / "doc.txt").read_bytes(), b"v2")

            (local_b / "doc.txt").write_bytes(b"v1")
            published = restarted_b.sync_once()
            self.assertEqual(published.published, ("doc.txt",))
            records = store.list_records()
            new_record = next(
                record for record in records if record.sha256 == sha256_bytes(b"v1")
                and record.record_id
                not in {r.record_id for r in records if r.sha256 == sha256_bytes(b"v2")}
            )
            v2_record = next(record for record in records if record.sha256 == sha256_bytes(b"v2"))
            self.assertEqual(new_record.parent_record_id, v2_record.record_id)

    def test_locked_old_objects_do_not_block_new_versions(self) -> None:
        remote = _MemoryEndpoint()
        store = VersionStore(remote)
        local = _MemoryEndpoint()
        engine = VersionSyncEngine(local, store)

        local.files["doc.txt"] = b"v1"
        engine.sync_once()
        old_record = store.list_records()[0]

        original_write = remote.write_bytes

        def locked_write(relative_path, data, *, expected_sha256):
            if relative_path in {old_record.content_name, old_record.record_name}:
                raise ConcurrentModificationError("old object is locked")
            return original_write(
                relative_path, data, expected_sha256=expected_sha256
            )

        remote.write_bytes = locked_write

        local.files["doc.txt"] = b"v2"
        local.files["new.txt"] = b"new"
        result = engine.sync_once()

        self.assertEqual(result.published, ("doc.txt", "new.txt"))
        records = store.list_records()
        self.assertEqual(len(records), 3)
        v2_record = next(
            record for record in records
            if record.relative_path == "doc.txt" and record.sha256 == sha256_bytes(b"v2")
        )
        self.assertEqual(v2_record.parent_record_id, old_record.record_id)
        self.assertEqual(remote.files[v2_record.content_name], b"v2")
        self.assertEqual(remote.files[old_record.content_name], b"v1")

    def test_corrupted_remote_head_retains_complete_local_version(self) -> None:
        remote = _MemoryEndpoint()
        store = VersionStore(remote)
        local_a = _MemoryEndpoint()
        local_b = _MemoryEndpoint()
        engine_a = VersionSyncEngine(local_a, store)
        engine_b = VersionSyncEngine(local_b, store)

        local_a.files["doc.txt"] = b"v1"
        engine_a.sync_once()

        local_b.files["doc.txt"] = b"v1"
        engine_b.sync_once()

        local_a.files["doc.txt"] = b"v2"
        engine_a.sync_once()

        v2_record = next(
            record for record in store.list_records()
            if record.sha256 == sha256_bytes(b"v2")
        )
        remote.files[v2_record.content_name] = b"corrupted"

        result = engine_b.sync_once()
        self.assertEqual(result.downloaded, ())
        self.assertEqual(local_b.files["doc.txt"], b"v1")

    def test_concurrent_edits_raise_sync_error(self) -> None:
        remote = _MemoryEndpoint()
        store = VersionStore(remote)
        local_a = _MemoryEndpoint()
        local_b = _MemoryEndpoint()
        engine_a = VersionSyncEngine(local_a, store)
        engine_b = VersionSyncEngine(local_b, store)

        local_a.files["doc.txt"] = b"v1"
        engine_a.sync_once()

        local_b.files["doc.txt"] = b"v1"
        engine_b.sync_once()

        local_a.files["doc.txt"] = b"v2a"
        engine_a.sync_once()

        local_b.files["doc.txt"] = b"v2b"
        with self.assertRaises(SyncError):
            engine_b.sync_once()

    def test_unstable_file_is_skipped_then_converges(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            endpoint = FilesystemEndpoint(root)
            (root / "doc.txt").write_bytes(b"v1")
            remote = _MemoryEndpoint()
            store = VersionStore(remote)
            engine = VersionSyncEngine(endpoint, store)

            original_read = endpoint.read_bytes

            def mutating_read(path):
                data = original_read(path)
                (root / "doc.txt").write_bytes(data + b"x")
                return data

            endpoint.read_bytes = mutating_read
            skipped = engine.sync_once()
            self.assertEqual(skipped.published, ())

            endpoint.read_bytes = original_read
            (root / "doc.txt").write_bytes(b"v1")
            converged = engine.sync_once()
            self.assertEqual(converged.published, ("doc.txt",))
            self.assertEqual((root / "doc.txt").read_bytes(), b"v1")

    def test_open_read_handle_does_not_prevent_stable_sync(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            endpoint = FilesystemEndpoint(root)
            target = root / "doc.txt"
            target.write_bytes(b"stable")
            remote = _MemoryEndpoint()
            store = VersionStore(remote)
            engine = VersionSyncEngine(endpoint, store)

            with target.open("rb") as handle:
                result = engine.sync_once()
                self.assertEqual(result.published, ("doc.txt",))
                self.assertEqual(handle.read(), b"stable")

    def test_state_rejects_null_record_id(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            state = SyncState(Path(temporary).resolve() / "state.sqlite3")
            with self.assertRaises(ValueError):
                state.set_version_base("doc.txt", None)  # type: ignore[arg-type]

if __name__ == "__main__":
    unittest.main()
