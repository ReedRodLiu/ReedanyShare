import hashlib
import json
import os
from collections import Counter
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import contextmanager
from unittest import mock

from anyshare_sync_probe.pilot_collector import (
    PilotEvidenceError,
    collect_local_pilot_evidence,
)
import anyshare_sync_probe.localfs_collector as localfs_collector


def _run(root: Path, output: Path, **overrides):
    options = {
        "run_id": "run-20260909-001",
        "data_view": "local",
        "root_alias": "pilot-root",
        "max_depth": 8,
        "max_items": 100,
        "max_read_bytes": 10_000,
        "samples_per_size_bucket": 2,
    }
    options.update(overrides)
    return collect_local_pilot_evidence(root, output, **options)


def _canonical_test_tmp_parent() -> Path:
    candidates = []
    if sys.platform == "darwin":
        candidates.append(Path("/private/tmp"))
    candidates.append(Path(tempfile.gettempdir()))
    for candidate in candidates:
        try:
            candidate = candidate.absolute()
            if not candidate.is_dir() or candidate.is_symlink():
                continue
            current = Path(candidate.anchor)
            safe = True
            for component in candidate.parts[1:]:
                current /= component
                metadata = os.lstat(current)
                if os.path.islink(current) or not stat.S_ISDIR(metadata.st_mode):
                    safe = False
                    break
            if safe and os.access(candidate, os.W_OK):
                return candidate
        except OSError:
            continue
    raise unittest.SkipTest("no canonical writable temporary directory is available")


@contextmanager
def _temporary_directory():
    parent = _canonical_test_tmp_parent()
    with tempfile.TemporaryDirectory(dir=str(parent)) as temporary:
        yield temporary


@unittest.skipIf(
    os.name == "nt",
    "Windows localfs traversal is intentionally fail-closed until no-reparse support exists",
)
class LocalFilesystemPilotCollectorTestCase(unittest.TestCase):
    def test_private_destination_closes_bootstrap_root_fd_exactly_once(self):
        with _temporary_directory() as temporary:
            base = Path(temporary)
            root = base / "root"
            root.mkdir()
            parent = base / "output-parent"
            parent.mkdir()
            opened = []
            closed = []
            original_open = localfs_collector.os.open
            original_close = localfs_collector.os.close

            def track_open(*args, **kwargs):
                descriptor = original_open(*args, **kwargs)
                opened.append(descriptor)
                return descriptor

            def track_close(descriptor):
                closed.append(descriptor)
                return original_close(descriptor)

            with mock.patch.object(localfs_collector.os, "open", side_effect=track_open), mock.patch.object(
                localfs_collector.os, "close", side_effect=track_close
            ):
                for index in range(3):
                    state = localfs_collector._create_private_destination(
                        parent / f"evidence-{index}", os.lstat(root)
                    )
                    localfs_collector._cleanup_private_destination(state)
                    localfs_collector._close_private_destination_fds(state)

            self.assertEqual(Counter(opened), Counter(closed))

    def test_two_round_hash_private_contract_and_local_audit(self):
        with _temporary_directory() as temporary:
            base = Path(temporary)
            root = base / "root"
            root.mkdir()
            (root / "report.txt").write_bytes(b"report")
            (root / ".hidden").write_bytes(b"hidden")
            nested = root / "nested"
            nested.mkdir()
            (nested / "data.bin").write_bytes(b"data")
            output = base / "evidence"

            result = _run(root, output)
            summary = result["summary"]
            first = summary["scan_summaries"][0]
            self.assertTrue(summary["complete"])
            self.assertEqual(first["file_count"], 3)
            self.assertEqual(first["directory_count"], 1)
            self.assertEqual(first["hidden_item_count"], 1)
            self.assertTrue(first["all_ordinary_files_hashed"])
            self.assertEqual(summary["audit_kind"], "local_read")
            self.assertEqual(summary["stability"]["source_identity_change_count"], 0)
            self.assertEqual(summary["stability"]["root_change_count"], 0)

            rows = [
                json.loads(line)
                for line in (output / "snapshot-1.jsonl").read_text(encoding="utf-8").splitlines()
            ]
            report = next(row for row in rows if row.get("relative_path") == "report.txt")
            self.assertEqual(report["sha256"], hashlib.sha256(b"report").hexdigest())
            self.assertEqual(report["hash_status"], "ok")
            self.assertEqual(set(report["source_identity"]), {"st_dev", "st_ino"})
            self.assertIn(report["modification_time_precision"], {"seconds", "milliseconds", "microseconds", "nanoseconds"})
            self.assertEqual(report["mtime_precision"], report["modification_time_precision"])
            self.assertNotIn(str(root), (output / "summary.json").read_text())

            audit_lines = (output / "api-audit.jsonl").read_text().splitlines()
            self.assertTrue(audit_lines)
            for line in audit_lines:
                record = json.loads(line)
                self.assertEqual(record["operation"], "local_read")
                self.assertIn(record["method"], {"LSTAT", "SCANDIR", "READ", "FSTAT", "SKIP"})
                self.assertIsNone(record["status_code"])
            self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE((output / "summary.json").stat().st_mode), 0o600)

    def test_deep_file_is_read_and_intermediate_directory_descriptors_close_once(self):
        with _temporary_directory() as temporary:
            base = Path(temporary)
            root = base / "root"
            nested = root / "a" / "b" / "c"
            nested.mkdir(parents=True)
            (nested / "deep.txt").write_bytes(b"deep")

            opened = []
            closed = []
            original_open = localfs_collector.os.open
            original_close = localfs_collector.os.close

            def track_open(*args, **kwargs):
                descriptor = original_open(*args, **kwargs)
                opened.append(descriptor)
                return descriptor

            def track_close(descriptor):
                closed.append(descriptor)
                return original_close(descriptor)

            with mock.patch.object(
                localfs_collector.os, "open", side_effect=track_open
            ) as open_mock, mock.patch.object(
                localfs_collector.os, "close", side_effect=track_close
            ):
                with mock.patch.object(
                    localfs_collector.os,
                    "supports_dir_fd",
                    (open_mock, localfs_collector.os.stat),
                ):
                    result = localfs_collector._open_directory_path_no_follow(nested)
                    self.assertEqual(sorted(opened), sorted(closed + [result]))
                    localfs_collector.os.close(result)

            self.assertEqual(sorted(opened), sorted(closed))
            result = _run(root, base / "evidence")
            rows = [
                json.loads(line)
                for line in (base / "evidence" / "snapshot-1.jsonl").read_text().splitlines()
            ]
            item = next(row for row in rows if row.get("relative_path") == "a/b/c/deep.txt")
            self.assertEqual(item["hash_status"], "ok")
            self.assertTrue(result["summary"]["complete"])

    def test_symlink_is_recorded_but_never_followed_and_special_node_is_skipped(self):
        with _temporary_directory() as temporary:
            base = Path(temporary)
            root = base / "root"
            outside = base / "outside.txt"
            root.mkdir()
            outside.write_text("outside-secret", encoding="utf-8")
            (root / "inside.txt").write_text("inside", encoding="utf-8")
            os.symlink(outside, root / "outside-link")
            if hasattr(os, "mkfifo"):
                os.mkfifo(root / "pipe")
            output = base / "evidence"

            result = _run(root, output)
            first = result["summary"]["scan_summaries"][0]
            self.assertEqual(first["symlink_count"], 1)
            if hasattr(os, "mkfifo"):
                self.assertEqual(first["special_node_count"], 1)
            self.assertEqual(first["file_count"], 1)
            self.assertNotIn("outside-secret", json.dumps(result, ensure_ascii=False))
            rows = [
                json.loads(line)
                for line in (output / "snapshot-1.jsonl").read_text().splitlines()
                if '"record_type":"item"' in line
            ]
            link = next(row for row in rows if row["name"] == "outside-link")
            self.assertEqual(link["item_type"], "symlink")
            self.assertFalse(link["symlink_followed"])
            self.assertIsNone(link["sha256"])

    def test_file_change_gets_one_private_retry_and_stable_hash(self):
        with _temporary_directory() as temporary:
            base = Path(temporary)
            root = base / "root"
            root.mkdir()
            target = root / "changing.txt"
            target.write_bytes(b"first")
            original_read = os.read
            changed = False

            def read_then_replace(descriptor, size):
                nonlocal changed
                value = original_read(descriptor, size)
                if value and not changed:
                    changed = True
                    target.write_bytes(b"second")
                return value

            with mock.patch("anyshare_sync_probe.localfs_collector.os.read", side_effect=read_then_replace):
                result = _run(root, base / "evidence")
            rows = [
                json.loads(line)
                for line in (base / "evidence" / "snapshot-1.jsonl").read_text().splitlines()
                if '"record_type":"item"' in line
            ]
            item = rows[0]
            self.assertEqual(item["retry_count"], 1)
            self.assertEqual(item["hash_status"], "ok")
            self.assertEqual(item["sha256"], hashlib.sha256(b"second").hexdigest())
            self.assertTrue(result["summary"]["complete"])
            read_audits = [
                json.loads(line)
                for line in (base / "evidence" / "api-audit.jsonl").read_text().splitlines()
                if '"method":"READ"' in line
            ]
            self.assertEqual([record["result"] for record in read_audits], ["blocked", "ok", "ok"])

    def test_retry_reads_exactly_to_the_declared_byte_budget(self):
        with _temporary_directory() as temporary:
            base = Path(temporary)
            root = base / "root"
            root.mkdir()
            target = root / "changing.txt"
            target.write_bytes(b"first")
            original_read = os.read
            changed = False

            def read_then_replace(descriptor, size):
                nonlocal changed
                value = original_read(descriptor, size)
                if value and not changed:
                    changed = True
                    target.write_bytes(b"other")
                return value

            with mock.patch("anyshare_sync_probe.localfs_collector.os.read", side_effect=read_then_replace):
                result = _run(root, base / "evidence", max_read_bytes=10)
            first = result["summary"]["scan_summaries"][0]
            self.assertEqual(first["bytes_read"], 10)
            self.assertTrue(result["summary"]["complete"])

    def test_unicode_and_case_collisions_are_explicitly_incomplete(self):
        with _temporary_directory() as temporary:
            root = Path(temporary) / "root"
            root.mkdir()
            (root / "README.TXT").write_text("upper", encoding="utf-8")
            (root / "readme.txt").write_text("lower", encoding="utf-8")
            (root / "Café.txt").write_text("composed", encoding="utf-8")
            (root / "Cafe\u0301.txt").write_text("decomposed", encoding="utf-8")
            if len({path.name for path in root.iterdir()}) < 4:
                self.skipTest("filesystem normalizes or folds one of the collision fixtures")

            result = _run(root, Path(temporary) / "evidence")
            first = result["summary"]["scan_summaries"][0]
            self.assertEqual(first["casefold_collision_group_count"], 1)
            self.assertEqual(first["nfc_collision_group_count"], 1)
            self.assertTrue(first["all_ordinary_files_hashed"])
            self.assertFalse(result["summary"]["complete"])

    def test_limit_and_existing_output_fail_before_file_reads_or_overwrite(self):
        with _temporary_directory() as temporary:
            base = Path(temporary)
            root = base / "root"
            root.mkdir()
            (root / "large.bin").write_bytes(b"123456")
            output = base / "evidence"
            with self.assertRaises(PilotEvidenceError):
                _run(root, output, max_read_bytes=10)
            self.assertFalse(output.exists())

            output.mkdir()
            marker = output / "marker"
            marker.write_text("keep", encoding="utf-8")
            with self.assertRaises(PilotEvidenceError):
                _run(root, output)
            self.assertEqual(marker.read_text(encoding="utf-8"), "keep")

    def test_output_inside_root_and_symlink_root_are_rejected(self):
        with _temporary_directory() as temporary:
            base = Path(temporary)
            root = base / "root"
            root.mkdir()
            (root / "file.txt").write_text("x", encoding="utf-8")
            with self.assertRaises(PilotEvidenceError):
                _run(root, root / "evidence")
            symlink_root = base / "root-link"
            os.symlink(root, symlink_root)
            with self.assertRaises(PilotEvidenceError):
                _run(symlink_root, base / "evidence-2")

    def test_case_folded_output_alias_inside_root_is_rejected_by_fd_identity(self):
        with _temporary_directory() as temporary:
            base = Path(temporary)
            root = base / "Root"
            root.mkdir()
            (root / "file.txt").write_text("inside", encoding="utf-8")
            output = base / "root" / "evidence"
            if output.parent != root and not output.parent.exists():
                self.skipTest("filesystem does not fold output parent spelling")
            if not (base / "root").samefile(root):
                self.skipTest("filesystem does not provide a case-folded directory alias")
            with self.assertRaises(PilotEvidenceError):
                _run(root, output)
            self.assertFalse(output.exists())

    def test_root_rebound_to_same_inode_symlink_cannot_complete_two_round_scan(self):
        with _temporary_directory() as temporary:
            base = Path(temporary)
            root = base / "root"
            root.mkdir()
            (root / "file.txt").write_text("inside", encoding="utf-8")
            old_root = base / "old-root"
            output = base / "evidence"
            original_open_root = localfs_collector._open_local_root
            swapped = False

            def open_then_rebind(path, expected_identity):
                nonlocal swapped
                descriptor = original_open_root(path, expected_identity)
                if not swapped and Path(path) == root:
                    swapped = True
                    root.rename(old_root)
                    os.symlink(old_root, root)
                return descriptor

            try:
                with mock.patch.object(
                    localfs_collector,
                    "_open_local_root",
                    side_effect=open_then_rebind,
                ):
                    with self.assertRaises(PilotEvidenceError):
                        _run(root, output)
                self.assertFalse(output.exists())
            finally:
                if root.is_symlink():
                    root.unlink()
                if old_root.exists():
                    old_root.rename(root)

    def test_first_output_fsync_failure_cleans_temporary_directory_and_final_name(self):
        with _temporary_directory() as temporary:
            base = Path(temporary)
            root = base / "root"
            root.mkdir()
            (root / "file.txt").write_text("inside", encoding="utf-8")
            output = base / "evidence"
            with mock.patch.object(
                localfs_collector.os, "fsync", side_effect=OSError("injected fsync failure")
            ):
                with self.assertRaises(PilotEvidenceError):
                    _run(root, output)
            self.assertFalse(output.exists())
            self.assertFalse(any(path.name.startswith(".phase2-tmp-") for path in base.iterdir()))

    def test_publication_race_does_not_replace_target_created_after_preflight(self):
        with _temporary_directory() as temporary:
            base = Path(temporary)
            root = base / "root"
            root.mkdir()
            (root / "file.txt").write_text("inside", encoding="utf-8")
            output = base / "evidence"
            original_rename = localfs_collector._rename_directory_noreplace

            def create_target_then_publish(parent_fd, source, target):
                output.mkdir()
                (output / "marker").write_text("keep", encoding="utf-8")
                return original_rename(parent_fd, source, target)

            with mock.patch.object(
                localfs_collector,
                "_rename_directory_noreplace",
                side_effect=create_target_then_publish,
            ):
                with self.assertRaises(PilotEvidenceError):
                    _run(root, output)
            self.assertEqual((output / "marker").read_text(encoding="utf-8"), "keep")
            self.assertFalse(any(path.name.startswith(".phase2-tmp-") for path in base.iterdir()))

    def test_postpublication_verification_rejects_changed_artifact(self):
        with _temporary_directory() as temporary:
            base = Path(temporary)
            root = base / "root"
            root.mkdir()
            (root / "file.txt").write_bytes(b"inside")
            output = base / "evidence"
            original_verify = localfs_collector._verify_published_private_destination

            def replace_after_publish(destination, payloads):
                published = output / "snapshot-1.jsonl"
                published.write_bytes(b"x" * published.stat().st_size)
                return original_verify(destination, payloads)

            with mock.patch.object(
                localfs_collector,
                "_verify_published_private_destination",
                side_effect=replace_after_publish,
            ):
                with self.assertRaises(PilotEvidenceError):
                    _run(root, output)
            self.assertTrue(output.exists())
            self.assertFalse(any(path.name.startswith(".phase2-tmp-") for path in base.iterdir()))

    def test_temp_identity_binding_failure_cleans_new_empty_directory(self):
        with _temporary_directory() as temporary:
            base = Path(temporary)
            root = base / "root"
            root.mkdir()
            parent = base / "output-parent"
            parent.mkdir()
            destination = parent / "evidence"
            original_open = localfs_collector.os.open
            original_fstat = localfs_collector.os.fstat
            temporary_fd = None

            def track_open(path, *args, **kwargs):
                nonlocal temporary_fd
                descriptor = original_open(path, *args, **kwargs)
                if isinstance(path, str) and path.startswith(".phase2-tmp-"):
                    temporary_fd = descriptor
                return descriptor

            def fail_temporary_fstat(descriptor):
                if descriptor == temporary_fd:
                    raise OSError("injected temporary fstat failure")
                return original_fstat(descriptor)

            with mock.patch.object(localfs_collector.os, "open", side_effect=track_open), mock.patch.object(
                localfs_collector.os, "fstat", side_effect=fail_temporary_fstat
            ):
                with self.assertRaises(PilotEvidenceError):
                    localfs_collector._create_private_destination(
                        destination, os.lstat(root)
                    )
            self.assertFalse(any(path.name.startswith(".phase2-tmp-") for path in parent.iterdir()))

    def test_temp_name_swap_file_directory_or_symlink_is_not_published_or_deleted(self):
        for replacement_kind in ("file", "directory", "symlink"):
            with self.subTest(
                replacement_kind=replacement_kind
            ), _temporary_directory() as temporary:
                base = Path(temporary)
                root = base / "root"
                root.mkdir()
                (root / "file.txt").write_bytes(b"source")
                output = base / "evidence"
                original_validate = localfs_collector._validate_private_directory
                validation_calls = 0
                def validate_then_swap(directory_fd, payloads, expected_identities=None):
                    nonlocal validation_calls
                    validation_calls += 1
                    result = original_validate(directory_fd, payloads, expected_identities)
                    if validation_calls == 1:
                        temporary_path = next(base.glob(".phase2-tmp-*"))
                        held_name = base / ".held-private-temp"
                        temporary_path.rename(held_name)
                        if replacement_kind == "file":
                            temporary_path.write_bytes(b"attacker")
                        elif replacement_kind == "directory":
                            temporary_path.mkdir()
                        else:
                            os.symlink(root, temporary_path)
                    return result

                with mock.patch.object(
                    localfs_collector,
                    "_validate_private_directory",
                    side_effect=validate_then_swap,
                ):
                    with self.assertRaises(PilotEvidenceError):
                        _run(root, output)
                self.assertFalse(output.exists())
                self.assertTrue((base / ".held-private-temp").exists())
                self.assertTrue(next(base.glob(".phase2-tmp-*"), None) is not None)

    def test_artifact_hardlink_symlink_and_same_size_content_swap_are_rejected(self):
        for replacement_kind in ("hardlink", "symlink", "content"):
            with self.subTest(
                replacement_kind=replacement_kind
            ), _temporary_directory() as temporary:
                base = Path(temporary)
                root = base / "root"
                root.mkdir()
                (root / "file.txt").write_bytes(b"source")
                output = base / "evidence"
                original_validate = localfs_collector._validate_private_directory
                validation_calls = 0
                external = base / "external-artifact"

                def validate_then_replace(directory_fd, payloads, expected_identities=None):
                    nonlocal validation_calls
                    validation_calls += 1
                    if validation_calls == 1:
                        temporary_path = next(base.glob(".phase2-tmp-*"))
                        artifact = temporary_path / "snapshot-1.jsonl"
                        original = artifact.read_bytes()
                        if replacement_kind == "hardlink":
                            external.write_bytes(original)
                            artifact.unlink()
                            os.link(external, artifact)
                        elif replacement_kind == "symlink":
                            external.write_bytes(original)
                            artifact.unlink()
                            os.symlink(external, artifact)
                        else:
                            artifact.unlink()
                            artifact.write_bytes(b"x" * len(original))
                    return original_validate(directory_fd, payloads, expected_identities)

                with mock.patch.object(
                    localfs_collector,
                    "_validate_private_directory",
                    side_effect=validate_then_replace,
                ):
                    with self.assertRaises(PilotEvidenceError):
                        _run(root, output)
                self.assertFalse(output.exists())

    def test_private_validation_streams_and_reads_at_most_one_extra_byte(self):
        with _temporary_directory() as temporary:
            base = Path(temporary)
            private = base / "private"
            private.mkdir(mode=0o700)
            artifact = private / "snapshot-1.jsonl"
            artifact.write_bytes(b"abc")
            artifact.chmod(0o600)
            original_read = localfs_collector.os.read
            read_bytes = []
            appended = False

            def read_then_grow(descriptor, size):
                nonlocal appended
                value = original_read(descriptor, size)
                read_bytes.append(len(value))
                if value and not appended:
                    appended = True
                    with artifact.open("ab") as stream:
                        stream.write(b"d")
                return value

            directory_fd = os.open(private, localfs_collector._directory_open_flags())
            try:
                with mock.patch.object(localfs_collector.os, "read", side_effect=read_then_grow):
                    with self.assertRaises(PilotEvidenceError):
                        localfs_collector._validate_private_directory(
                            directory_fd,
                            {"snapshot-1.jsonl": b"abc"},
                        )
            finally:
                os.close(directory_fd)
            self.assertLessEqual(sum(read_bytes), len(b"abc") + 1)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "FIFO is not available")
    def test_private_validation_fifo_returns_error_without_blocking(self):
        with _temporary_directory() as temporary:
            base = Path(temporary)
            private = base / "private"
            private.mkdir(mode=0o700)
            artifact = private / "snapshot-1.jsonl"
            artifact.write_bytes(b"abc")
            artifact.chmod(0o600)
            artifact.unlink()
            os.mkfifo(artifact, 0o600)

            script = """
import os
import sys

from anyshare_sync_probe.localfs_collector import _directory_open_flags, _validate_private_directory
from anyshare_sync_probe.pilot_collector import PilotEvidenceError

directory_fd = os.open(sys.argv[1], _directory_open_flags())
try:
    try:
        _validate_private_directory(directory_fd, {"snapshot-1.jsonl": b"abc"})
    except PilotEvidenceError:
        raise SystemExit(0)
    raise SystemExit(1)
finally:
    os.close(directory_fd)
"""
            completed = subprocess.run(
                [sys.executable, "-c", script, str(private)],
                cwd=str(Path(__file__).resolve().parents[1]),
                timeout=3,
                check=False,
            )
            self.assertEqual(completed.returncode, 0)

    def test_serialization_failure_happens_before_private_destination_creation(self):
        with _temporary_directory() as temporary:
            base = Path(temporary)
            root = base / "root"
            root.mkdir()
            (root / "file.txt").write_bytes(b"source")
            output = base / "evidence"
            with mock.patch.object(
                localfs_collector, "_snapshot_jsonl", side_effect=TypeError("payload")
            ):
                with self.assertRaises(TypeError):
                    _run(root, output)
            self.assertFalse(output.exists())
            self.assertFalse(any(path.name.startswith(".phase2-tmp-") for path in base.iterdir()))

    def test_parent_moved_into_root_before_write_is_rejected_and_temp_is_bound(self):
        with _temporary_directory() as temporary:
            base = Path(temporary)
            root = base / "root"
            root.mkdir()
            (root / "file.txt").write_bytes(b"source")
            output_parent = base / "output-parent"
            output_parent.mkdir()
            output = output_parent / "evidence"
            original_write = localfs_collector._write_new_private_at
            moved = False

            def move_parent_then_write(*args, **kwargs):
                nonlocal moved
                if not moved:
                    moved = True
                    output_parent.rename(root / "moved-output-parent")
                return original_write(*args, **kwargs)

            with mock.patch.object(
                localfs_collector,
                "_write_new_private_at",
                side_effect=move_parent_then_write,
            ):
                with self.assertRaises(PilotEvidenceError):
                    _run(root, output)
            self.assertFalse(output.exists())
            moved_parent = root / "moved-output-parent"
            self.assertTrue(moved_parent.exists())
            self.assertFalse(any(moved_parent.glob(".phase2-tmp-*")))

    def test_parent_fsync_failure_retains_complete_published_manifest(self):
        with _temporary_directory() as temporary:
            base = Path(temporary)
            root = base / "root"
            root.mkdir()
            (root / "file.txt").write_bytes(b"source")
            output = base / "evidence"
            original_rename = localfs_collector._rename_directory_noreplace
            original_fsync = localfs_collector.os.fsync
            parent_fd = None

            def remember_parent(parent, source, target):
                nonlocal parent_fd
                parent_fd = parent
                return original_rename(parent, source, target)

            def fail_parent_fsync(descriptor):
                if parent_fd is not None and descriptor == parent_fd:
                    raise OSError("injected parent fsync failure")
                return original_fsync(descriptor)

            with mock.patch.object(
                localfs_collector,
                "_rename_directory_noreplace",
                side_effect=remember_parent,
            ), mock.patch.object(
                localfs_collector.os, "fsync", side_effect=fail_parent_fsync
            ):
                with self.assertRaisesRegex(PilotEvidenceError, "published.*retained"):
                    _run(root, output)
            manifest = json.loads((output / "manifest.json").read_text(encoding="utf-8"))
            for filename, expected_hash in manifest["artifact_hashes"].items():
                self.assertEqual(
                    hashlib.sha256((output / filename).read_bytes()).hexdigest(),
                    expected_hash,
                )
            self.assertFalse(any(path.name.startswith(".phase2-tmp-") for path in base.iterdir()))

    def test_ancestor_symlink_root_is_rejected_without_reading_source(self):
        with _temporary_directory() as temporary:
            base = Path(temporary)
            real_parent = base / "real-parent"
            real_parent.mkdir()
            root = real_parent / "root"
            root.mkdir()
            (root / "file.txt").write_text("inside", encoding="utf-8")
            alias_parent = base / "parent-alias"
            os.symlink(real_parent, alias_parent)
            aliased_root = alias_parent / "root"
            output = base / "evidence"
            with mock.patch.object(localfs_collector.os, "read") as read:
                with self.assertRaises(PilotEvidenceError):
                    _run(aliased_root, output)
            read.assert_not_called()
            self.assertFalse(output.exists())

    def test_component_symlink_swap_never_enumerates_outside_directory(self):
        with _temporary_directory() as temporary:
            base = Path(temporary)
            root = base / "root"
            outside = base / "outside"
            root.mkdir()
            outside.mkdir()
            component = root / "sub"
            component.mkdir()
            (component / "inside.bin").write_bytes(b"inside")
            (outside / "secret.bin").write_bytes(b"outside-secret")
            output = base / "evidence"
            original = localfs_collector._local_item_from_direntry
            swapped = False

            def recognize_and_swap(*args, **kwargs):
                nonlocal swapped
                item = original(*args, **kwargs)
                if not swapped and item["relative_path"] == "sub" and item["item_type"] == "directory":
                    swapped = True
                    component.rename(root / "old-sub")
                    os.symlink(outside, component)
                return item

            with mock.patch.object(
                localfs_collector,
                "_local_item_from_direntry",
                side_effect=recognize_and_swap,
            ):
                result = _run(root, output)
            self.assertFalse(result["summary"]["complete"])
            snapshot = (output / "snapshot-1.jsonl").read_text(encoding="utf-8")
            self.assertNotIn("secret.bin", snapshot)
            self.assertNotIn("outside-secret", snapshot)

    def test_root_identity_swap_fails_before_any_file_read(self):
        with _temporary_directory() as temporary:
            base = Path(temporary)
            root = base / "root"
            outside = base / "outside"
            root.mkdir()
            outside.mkdir()
            (root / "inside.txt").write_bytes(b"inside")
            (outside / "secret.txt").write_bytes(b"outside-secret")
            output = base / "evidence"
            original_lstat = localfs_collector.os.lstat
            swapped = False

            def lstat_then_swap(path):
                nonlocal swapped
                result = original_lstat(path)
                if not swapped and Path(path) == root:
                    swapped = True
                    root.rename(base / "old-root")
                    os.symlink(outside, root)
                return result

            with mock.patch.object(localfs_collector.os, "lstat", side_effect=lstat_then_swap):
                with self.assertRaises(PilotEvidenceError):
                    _run(root, output)
            self.assertFalse(output.exists())

    def test_missing_no_follow_capability_fails_before_reads(self):
        with _temporary_directory() as temporary:
            base = Path(temporary)
            root = base / "root"
            root.mkdir()
            (root / "file.txt").write_bytes(b"data")
            output = base / "evidence"
            with mock.patch.object(localfs_collector.os, "O_NOFOLLOW", 0), mock.patch.object(
                localfs_collector.os, "read"
            ) as read:
                with self.assertRaises(PilotEvidenceError):
                    _run(root, output)
            self.assertEqual(read.call_count, 0)
            self.assertFalse(output.exists())

    @unittest.skipUnless(hasattr(os, "mkfifo"), "FIFO is not available")
    def test_fifo_swap_is_nonblocking_and_not_read_as_a_regular_file(self):
        with _temporary_directory() as temporary:
            base = Path(temporary)
            root = base / "root"
            root.mkdir()
            target = root / "file.txt"
            target.write_bytes(b"data")
            output = base / "evidence"
            original_open = localfs_collector._open_local_file_no_follow
            swapped = False

            def replace_before_open(*args, **kwargs):
                nonlocal swapped
                if not swapped:
                    swapped = True
                    target.unlink()
                    os.mkfifo(target)
                return original_open(*args, **kwargs)

            with mock.patch.object(
                localfs_collector,
                "_open_local_file_no_follow",
                side_effect=replace_before_open,
            ):
                result = _run(root, output)
            self.assertFalse(result["summary"]["complete"])
            self.assertEqual(result["summary"]["scan_summaries"][0]["file_count"], 1)


if __name__ == "__main__":
    unittest.main()
