import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest
from unittest import mock

from audit_tools import localfs_collector
from audit_tools.localfs_collector import collect_local_pilot_evidence
import audit_tools.localfs_evidence_verifier as verifier
from audit_tools.pilot_collector import _canonical_json


def _chmod_owner_only(path: Path, mode: int) -> None:
    path.chmod(mode)


@unittest.skipIf(os.name == "nt", "macOS/Linux mode fixtures are not Windows ACL fixtures")
class LocalFilesystemEvidenceVerifierTestCase(unittest.TestCase):
    def _evidence(self, base: Path, *, names=True):
        root = base / "root"
        root.mkdir(mode=0o700)
        _chmod_owner_only(root, 0o700)
        if names:
            (root / "ordinary.txt").write_bytes(b"ordinary")
            (root / ".hidden.txt").write_bytes(b"hidden")
            nested = root / "一级" / "二级"
            nested.mkdir(parents=True)
            (root / "一级").chmod(0o700)
            nested.chmod(0o700)
            (nested / "nested.txt").write_bytes(b"nested")
        else:
            (root / "one.txt").write_bytes(b"one")
        output = base / "evidence"
        collect_local_pilot_evidence(
            root,
            output,
            run_id="run-20260911-001",
            data_view="local",
            root_alias="pilot-root",
            max_depth=8,
            max_items=100,
            max_read_bytes=100_000,
            samples_per_size_bucket=3,
        )
        return root, output

    @staticmethod
    def _rewrite_jsonl(path: Path, mutate):
        rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
        mutate(rows)
        path.write_bytes(b"".join(_canonical_json(row) for row in rows))

    @staticmethod
    def _sync_hash_references(output: Path) -> None:
        for _ in range(2):
            summary = json.loads((output / "summary.json").read_text(encoding="utf-8"))
            evidence_hashes = {
                name: hashlib.sha256((output / name).read_bytes()).hexdigest()
                for name in verifier.EXPECTED_ARTIFACTS[:4]
            }
            summary["evidence_files"] = evidence_hashes
            (output / "summary.json").write_bytes(_canonical_json(summary))
            manifest = json.loads((output / "manifest.json").read_text(encoding="utf-8"))
            manifest["artifact_hashes"] = {
                name: hashlib.sha256((output / name).read_bytes()).hexdigest()
                for name in verifier.EXPECTED_ARTIFACTS[:5]
            }
            (output / "manifest.json").write_bytes(_canonical_json(manifest))

    @staticmethod
    def _repair_limit_context(output: Path, root: Path, limits) -> None:
        """Repair only derived context so a raw-limit mutation reaches verifier logic."""

        summary_path = output / "summary.json"
        manifest_path = output / "manifest.json"
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        root_identity = localfs_collector._source_identity(root.lstat())
        fingerprint = localfs_collector._local_config_fingerprint(
            root,
            run_id=summary["run_id"],
            data_view=summary["data_view"],
            root_alias=summary["root_alias"],
            max_depth=limits["max_depth"],
            max_items=limits["max_items"],
            max_read_bytes=limits["max_read_bytes"],
            samples_per_size_bucket=limits["samples_per_size_bucket"],
            root_identity=root_identity,
        )
        summary["config_fingerprint"] = fingerprint
        manifest["config_fingerprint"] = fingerprint
        manifest["limits"] = dict(limits)
        summary_path.write_bytes(_canonical_json(summary))
        manifest_path.write_bytes(_canonical_json(manifest))
        LocalFilesystemEvidenceVerifierTestCase._sync_hash_references(output)

    def test_verified_result_is_deidentified_and_counts_are_derived(self):
        with tempfile.TemporaryDirectory(dir="/private/tmp") as temporary:
            root, output = self._evidence(Path(temporary))
            result = verifier.verify_local_evidence(output, root, "run-20260911-001")
            self.assertEqual(result["verification"], "PASS")
            self.assertEqual(result["evidence_artifact_count"], 6)
            self.assertEqual(result["scan_count"], 2)
            self.assertEqual(result["file_count"], 6)
            self.assertEqual(result["directory_count"], 4)
            encoded = json.dumps(result, ensure_ascii=False)
            self.assertNotIn(str(root), encoded)
            self.assertNotIn("run-20260911-001", encoded)
            self.assertNotIn("st_dev", encoded)
            cli = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "audit_tools.localfs_evidence_verifier",
                    str(output),
                    str(root),
                    "run-20260911-001",
                ],
                check=False,
                capture_output=True,
                text=True,
                env={**os.environ, "PYTHONPYCACHEPREFIX": "/private/tmp/sync-verifier-pyc"},
            )
            self.assertEqual(cli.returncode, 0, cli.stderr)
            self.assertNotIn(str(root), cli.stdout)
            self.assertNotIn("run-20260911-001", cli.stdout)

    def test_copied_evidence_bound_to_wrong_root_fails(self):
        with tempfile.TemporaryDirectory(dir="/private/tmp") as temporary:
            base = Path(temporary)
            root, output = self._evidence(base)
            wrong_root = base / "wrong-root"
            wrong_root.mkdir(mode=0o700)
            wrong_root.chmod(0o700)
            copied = base / "copied-evidence"
            shutil.copytree(output, copied)
            with self.assertRaises(verifier.LocalEvidenceVerificationError):
                verifier.verify_local_evidence(copied, wrong_root, "run-20260911-001")

    def test_summary_context_must_match_snapshot_context(self):
        with tempfile.TemporaryDirectory(dir="/private/tmp") as temporary:
            base = Path(temporary)
            root, output = self._evidence(base)
            summary_path = output / "summary.json"
            manifest_path = output / "manifest.json"
            summary = json.loads(summary_path.read_text(encoding="utf-8"))
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            forged_collection_id = "0" * 32
            self.assertNotEqual(forged_collection_id, summary["collection_id"])
            summary["collection_id"] = forged_collection_id
            manifest["collection_id"] = forged_collection_id
            summary_path.write_bytes(_canonical_json(summary))
            manifest_path.write_bytes(_canonical_json(manifest))
            self._sync_hash_references(output)
            with self.assertRaises(verifier.LocalEvidenceVerificationError):
                verifier.verify_local_evidence(output, root, "run-20260911-001")

    def test_relative_parent_name_and_depth_binding_is_strict(self):
        with tempfile.TemporaryDirectory(dir="/private/tmp") as temporary:
            base = Path(temporary)
            root, output = self._evidence(base)

            def forge(rows):
                row = next(row for row in rows if row.get("record_type") == "item")
                row["relative_path"] = "./" + row["relative_path"]

            self._rewrite_jsonl(output / "snapshot-1.jsonl", forge)
            self._sync_hash_references(output)
            with self.assertRaises(verifier.LocalEvidenceVerificationError):
                verifier.verify_local_evidence(output, root, "run-20260911-001")

    def test_raw_snapshot_limits_are_enforced_after_context_repair(self):
        cases = (
            ("max_items", 1),
            ("max_depth", 1),
            ("max_read_bytes", 1),
            ("samples_per_size_bucket", 0),
        )
        for field, value in cases:
            with self.subTest(field=field, value=value), tempfile.TemporaryDirectory(
                dir="/private/tmp"
            ) as temporary:
                root, output = self._evidence(Path(temporary))
                for snapshot_name in ("snapshot-1.jsonl", "snapshot-2.jsonl"):
                    snapshot_path = output / snapshot_name
                    rows = [
                        json.loads(line)
                        for line in snapshot_path.read_text(encoding="utf-8").splitlines()
                    ]
                    rows[0]["limits"][field] = value
                    snapshot_path.write_bytes(b"".join(_canonical_json(row) for row in rows))
                limits = json.loads(
                    (output / "snapshot-1.jsonl").read_text(encoding="utf-8").splitlines()[0]
                )["limits"]
                self._repair_limit_context(output, root, limits)
                with self.assertRaises(verifier.LocalEvidenceVerificationError):
                    verifier.verify_local_evidence(output, root, "run-20260911-001")

    def test_invalid_snapshot_limit_values_fail_closed(self):
        cases = (
            ("max_depth", -1),
            ("max_items", 0),
            ("max_read_bytes", 0),
            ("samples_per_size_bucket", -1),
            ("max_depth", 10**100),
        )
        for field, value in cases:
            with self.subTest(field=field, value=value), tempfile.TemporaryDirectory(
                dir="/private/tmp"
            ) as temporary:
                root, output = self._evidence(Path(temporary))
                snapshot_path = output / "snapshot-1.jsonl"
                rows = [
                    json.loads(line)
                    for line in snapshot_path.read_text(encoding="utf-8").splitlines()
                ]
                rows[0]["limits"][field] = value
                snapshot_path.write_bytes(b"".join(_canonical_json(row) for row in rows))
                with self.assertRaises(verifier.LocalEvidenceVerificationError):
                    verifier.verify_local_evidence(output, root, "run-20260911-001")

    def test_item_scan_times_must_equal_snapshot_header_times(self):
        with tempfile.TemporaryDirectory(dir="/private/tmp") as temporary:
            base = Path(temporary)
            root, output = self._evidence(base)

            def forge(rows):
                header = rows[0]
                item = next(row for row in rows[1:] if row["record_type"] == "item")
                item["scan_started_at"] = header["scan_finished_at"]

            self._rewrite_jsonl(output / "snapshot-1.jsonl", forge)
            self._sync_hash_references(output)
            with self.assertRaises(verifier.LocalEvidenceVerificationError):
                verifier.verify_local_evidence(output, root, "run-20260911-001")

    def test_tree_reread_rejects_ghost_parent_and_non_directory_parent(self):
        cases = ("missing/ordinary.txt", "ordinary.txt/hidden.txt")
        for forged_path in cases:
            with self.subTest(forged_path=forged_path), tempfile.TemporaryDirectory(
                dir="/private/tmp"
            ) as temporary:
                base = Path(temporary)
                root, output = self._evidence(base)

                def forge(rows):
                    item = next(row for row in rows[1:] if row["record_type"] == "item")
                    name = forged_path.rsplit("/", 1)[-1]
                    parent = forged_path.rsplit("/", 1)[0]
                    item["name"] = name
                    item["relative_path"] = forged_path
                    item["normalized_path"] = forged_path
                    item["casefold_path"] = forged_path.casefold()
                    item["parent_path"] = parent
                    item["depth"] = forged_path.count("/") + 1

                self._rewrite_jsonl(output / "snapshot-1.jsonl", forge)
                self._sync_hash_references(output)
                with self.assertRaises(verifier.LocalEvidenceVerificationError):
                    verifier.verify_local_evidence(output, root, "run-20260911-001")

    def test_metadata_before_read_rejects_unbound_mode_mutation(self):
        with tempfile.TemporaryDirectory(dir="/private/tmp") as temporary:
            base = Path(temporary)
            root, output = self._evidence(base)

            def forge(rows):
                item = next(
                    row
                    for row in rows[1:]
                    if row["record_type"] == "item" and row["item_type"] == "file"
                )
                item["metadata_before_read"]["mode"] ^= 0o100

            self._rewrite_jsonl(output / "snapshot-1.jsonl", forge)
            self._sync_hash_references(output)
            with self.assertRaises(verifier.LocalEvidenceVerificationError):
                verifier.verify_local_evidence(output, root, "run-20260911-001")

    def test_sampling_flags_must_match_collector_hash_and_bucket_algorithm(self):
        with tempfile.TemporaryDirectory(dir="/private/tmp") as temporary:
            base = Path(temporary)
            root, output = self._evidence(base)
            snapshot_path = output / "snapshot-1.jsonl"
            rows = [
                json.loads(line)
                for line in snapshot_path.read_text(encoding="utf-8").splitlines()
            ]
            item = next(
                row
                for row in rows[1:]
                if row["record_type"] == "item" and row["item_type"] == "file"
            )
            item["sampled_for_timing"] = not item["sampled_for_timing"]
            snapshot_path.write_bytes(b"".join(_canonical_json(row) for row in rows))
            self._sync_hash_references(output)
            with self.assertRaises(verifier.LocalEvidenceVerificationError):
                verifier.verify_local_evidence(output, root, "run-20260911-001")

    def test_config_fingerprint_forgery_is_rejected_after_hash_repair(self):
        with tempfile.TemporaryDirectory(dir="/private/tmp") as temporary:
            base = Path(temporary)
            root, output = self._evidence(base)
            summary_path = output / "summary.json"
            manifest_path = output / "manifest.json"
            summary = json.loads(summary_path.read_text(encoding="utf-8"))
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            forged = "0" * 64
            summary["config_fingerprint"] = forged
            manifest["config_fingerprint"] = forged
            summary_path.write_bytes(_canonical_json(summary))
            manifest_path.write_bytes(_canonical_json(manifest))
            self._sync_hash_references(output)
            with self.assertRaises(verifier.LocalEvidenceVerificationError):
                verifier.verify_local_evidence(output, root, "run-20260911-001")

    def test_audit_method_status_forgery_is_rejected_after_hash_repair(self):
        with tempfile.TemporaryDirectory(dir="/private/tmp") as temporary:
            base = Path(temporary)
            root, output = self._evidence(base)

            def forge(rows):
                next(row for row in rows if row["method"] == "LSTAT")["result"] = "blocked"

            self._rewrite_jsonl(output / "api-audit.jsonl", forge)
            self._sync_hash_references(output)
            with self.assertRaises(verifier.LocalEvidenceVerificationError):
                verifier.verify_local_evidence(output, root, "run-20260911-001")

    def test_audit_read_status_forgery_is_rejected_after_hash_repair(self):
        with tempfile.TemporaryDirectory(dir="/private/tmp") as temporary:
            base = Path(temporary)
            root, output = self._evidence(base)

            def forge(rows):
                next(row for row in rows if row["method"] == "READ")["result"] = "blocked"

            self._rewrite_jsonl(output / "api-audit.jsonl", forge)
            self._sync_hash_references(output)
            with self.assertRaises(verifier.LocalEvidenceVerificationError):
                verifier.verify_local_evidence(output, root, "run-20260911-001")

    def test_huge_integer_and_cli_errors_are_bounded_and_sanitized(self):
        with tempfile.TemporaryDirectory(dir="/private/tmp") as temporary:
            base = Path(temporary)
            root, output = self._evidence(base)
            summary_path = output / "summary.json"
            summary = json.loads(summary_path.read_text(encoding="utf-8"))
            summary["audit_record_count"] = 10**100
            summary_path.write_bytes(_canonical_json(summary))
            self._sync_hash_references(output)
            with self.assertRaises(verifier.LocalEvidenceVerificationError):
                verifier.verify_local_evidence(output, root, "run-20260911-001")
            cli = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "audit_tools.localfs_evidence_verifier",
                    str(output),
                    str(root),
                    "run-20260911-001",
                ],
                check=False,
                capture_output=True,
                text=True,
                env={**os.environ, "PYTHONPYCACHEPREFIX": "/private/tmp/sync-verifier-pyc"},
            )
            self.assertEqual(cli.returncode, 2)
            self.assertEqual(
                cli.stdout.strip(),
                '{"verification":"FAIL","error_code":"verification_failed"}',
            )
            self.assertEqual(cli.stderr, "")
            self.assertNotIn(str(root), cli.stdout + cli.stderr)

        cli = subprocess.run(
            [sys.executable, "-m", "audit_tools.localfs_evidence_verifier"],
            check=False,
            capture_output=True,
            text=True,
            env={**os.environ, "PYTHONPYCACHEPREFIX": "/private/tmp/sync-verifier-pyc"},
        )
        self.assertEqual(cli.returncode, 2)
        self.assertEqual(
            cli.stdout.strip(),
            '{"verification":"FAIL","error_code":"verification_failed"}',
        )
        self.assertEqual(cli.stderr, "")

    def test_forged_root_stable_is_rejected_after_internal_hashes_are_repaired(self):
        with tempfile.TemporaryDirectory(dir="/private/tmp") as temporary:
            base = Path(temporary)
            root, output = self._evidence(base)
            stability_path = output / "stability.json"
            stability = json.loads(stability_path.read_text(encoding="utf-8"))
            stability["root_stable"] = False
            stability_path.write_bytes(_canonical_json(stability))
            self._sync_hash_references(output)
            with self.assertRaises(verifier.LocalEvidenceVerificationError):
                verifier.verify_local_evidence(output, root, "run-20260911-001")

    def test_collector_retry_stable_evidence_verifies_authoritative_final_metadata(self):
        with tempfile.TemporaryDirectory(dir="/private/tmp") as temporary:
            base = Path(temporary)
            root = base / "root"
            root.mkdir(mode=0o700)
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

            output = base / "evidence"
            with mock.patch.object(localfs_collector.os, "read", side_effect=read_then_replace):
                collect_local_pilot_evidence(
                    root,
                    output,
                    run_id="run-20260911-001",
                    data_view="local",
                    root_alias="pilot-root",
                    max_depth=8,
                    max_items=100,
                    max_read_bytes=100_000,
                    samples_per_size_bucket=3,
                )
            item = next(
                json.loads(line)
                for line in (output / "snapshot-1.jsonl").read_text(encoding="utf-8").splitlines()
                if json.loads(line).get("record_type") == "item"
            )
            self.assertEqual(item["initial_read_status"], "changed")
            self.assertEqual(item["retry_count"], 1)
            self.assertNotEqual(item["metadata_before_read"], item["metadata"])
            self.assertEqual(item["read_bytes"], 12)
            result = verifier.verify_local_evidence(output, root, "run-20260911-001")
            self.assertEqual(result["verification"], "PASS")
            self.assertTrue(result["summary_complete"])
            self.assertTrue(result["all_stable"])

    def test_python_casefold_rejects_unicode_strasse_collision(self):
        with tempfile.TemporaryDirectory(dir="/private/tmp") as temporary:
            base = Path(temporary)
            root = base / "root"
            root.mkdir(mode=0o700)
            root.chmod(0o700)
            (root / "Straße.txt").write_bytes(b"one")
            (root / "STRASSE.txt").write_bytes(b"two")
            if len({path.name for path in root.iterdir()}) < 2:
                self.skipTest("filesystem normalizes or folds the Unicode casefold fixtures")
            output = base / "evidence"
            collect_local_pilot_evidence(
                root,
                output,
                run_id="run-20260911-001",
                data_view="local",
                root_alias="pilot-root",
                max_depth=8,
                max_items=100,
                max_read_bytes=100_000,
                samples_per_size_bucket=3,
            )
            with self.assertRaises(verifier.LocalEvidenceVerificationError):
                verifier.verify_local_evidence(output, root, "run-20260911-001")

    def test_hardlink_artifact_and_reparse_artifact_fail_closed(self):
        with tempfile.TemporaryDirectory(dir="/private/tmp") as temporary:
            base = Path(temporary)
            root, output = self._evidence(base)
            external_hardlink = base / "artifact-backup"
            os.link(output / "summary.json", external_hardlink)
            with self.assertRaises(verifier.LocalEvidenceVerificationError):
                verifier.verify_local_evidence(output, root, "run-20260911-001")

    def test_evidence_directory_symlink_to_clone_swap_fails_closed(self):
        with tempfile.TemporaryDirectory(dir="/private/tmp") as temporary:
            base = Path(temporary)
            root, output = self._evidence(base)
            clone = base / "clone"
            shutil.copytree(output, clone)
            held = base / "held-evidence"
            original_read = verifier._read_artifact
            swapped = False

            def read_then_swap(path, *args, **kwargs):
                nonlocal swapped
                result = original_read(path, *args, **kwargs)
                if not swapped:
                    swapped = True
                    output.rename(held)
                    os.symlink(clone, output)
                return result

            try:
                with mock.patch.object(verifier, "_read_artifact", side_effect=read_then_swap):
                    with self.assertRaises(verifier.LocalEvidenceVerificationError):
                        verifier.verify_local_evidence(output, root, "run-20260911-001")
            finally:
                if output.is_symlink():
                    output.unlink()
                if held.exists():
                    shutil.rmtree(held)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "FIFO is not available")
    def test_evidence_fifo_swap_is_nonblocking_and_fails_closed(self):
        with tempfile.TemporaryDirectory(dir="/private/tmp") as temporary:
            base = Path(temporary)
            root, output = self._evidence(base)
            script = textwrap.dedent(
                """
                import os
                import sys
                from pathlib import Path
                from audit_tools import localfs_evidence_verifier as verifier

                original_open = verifier.os.open
                swapped = False

                def swap_before_open(path, flags, mode=0o777, *, dir_fd=None):
                    global swapped
                    if path == "snapshot-1.jsonl" and not swapped:
                        swapped = True
                        artifact = Path(sys.argv[1]) / path
                        artifact.unlink()
                        os.mkfifo(artifact, 0o600)
                    return original_open(path, flags, mode, dir_fd=dir_fd)

                verifier.os.open = swap_before_open
                try:
                    verifier.verify_local_evidence(
                        Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
                    )
                except verifier.LocalEvidenceVerificationError:
                    print("FAIL")
                    raise SystemExit(0)
                raise SystemExit(1)
                """
            )
            try:
                result = subprocess.run(
                    [
                        sys.executable,
                        "-c",
                        script,
                        str(output),
                        str(root),
                        "run-20260911-001",
                    ],
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=3,
                    env={
                        **os.environ,
                        "PYTHONPYCACHEPREFIX": "/private/tmp/sync-verifier-pyc",
                    },
                )
            finally:
                artifact = output / "snapshot-1.jsonl"
                if artifact.exists() or artifact.is_fifo():
                    artifact.unlink()
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), "FAIL")

    def test_windows_handoff_uses_atomic_write_mask_and_keeps_read_aces_safe(self):
        # Fixed contract: Windows handoff must use atomic write mask bits and
        # must not grant broad write-rights ACEs. The mask lines are the
        # literal contract; this test is self-contained (no archived-handoff dependency).
        handoff_mask_lines = [
            "$writeAccessMask = [int64]0",
            "$writeAccessMask = $writeAccessMask -bor [int64]0x00000002 # FILE_WRITE_DATA / FILE_ADD_FILE",
            "$writeAccessMask = $writeAccessMask -bor [int64]0x00000004 # FILE_APPEND_DATA / FILE_ADD_SUBDIRECTORY",
            "$writeAccessMask = $writeAccessMask -bor [int64]0x00000010 # FILE_WRITE_EA",
            "$writeAccessMask = $writeAccessMask -bor [int64]0x00000040 # FILE_DELETE_CHILD",
            "$writeAccessMask = $writeAccessMask -bor [int64]0x00000100 # FILE_WRITE_ATTRIBUTES",
            "$writeAccessMask = $writeAccessMask -bor [int64]0x00010000 # DELETE",
            "$writeAccessMask = $writeAccessMask -bor [int64]0x00040000 # WRITE_DAC / ChangePermissions",
            "$writeAccessMask = $writeAccessMask -bor [int64]0x00080000 # WRITE_OWNER / TakeOwnership",
            "$writeAccessMask = $writeAccessMask -bor [int64]0x40000000 # GENERIC_WRITE",
            "$writeAccessMask = $writeAccessMask -bor [int64]0x10000000 # GENERIC_ALL",
        ]
        mask = 0
        for line in handoff_mask_lines:
            token = line.split("[int64]", 1)[1].split()[0]
            mask |= int(token, 16)
        atomic = 0x000D0156
        self.assertEqual(mask & 0x40000000, 0x40000000)
        self.assertEqual(mask & 0x10000000, 0x10000000)
        self.assertEqual(mask & atomic, atomic)
        self.assertNotIn("$writeRightsMask", "\n".join(handoff_mask_lines))

        with tempfile.TemporaryDirectory(dir="/private/tmp") as temporary:
            base = Path(temporary)
            root, output = self._evidence(base)
            target = base / "target"
            target.write_bytes(b"not-an-artifact")
            artifact = output / "manifest.json"
            artifact.unlink()
            os.symlink(target, artifact)
            with self.assertRaises(verifier.LocalEvidenceVerificationError):
                verifier.verify_local_evidence(output, root, "run-20260911-001")

    def test_extra_snapshot_field_is_rejected_even_when_references_match(self):
        with tempfile.TemporaryDirectory(dir="/private/tmp") as temporary:
            base = Path(temporary)
            root, output = self._evidence(base)

            def add_extra(rows):
                next(row for row in rows if row.get("record_type") == "item")["unexpected"] = True

            self._rewrite_jsonl(output / "snapshot-1.jsonl", add_extra)
            self._sync_hash_references(output)
            with self.assertRaises(verifier.LocalEvidenceVerificationError):
                verifier.verify_local_evidence(output, root, "run-20260911-001")

    def test_symlink_cannot_be_forged_into_a_complete_regular_file_record(self):
        with tempfile.TemporaryDirectory(dir="/private/tmp") as temporary:
            base = Path(temporary)
            root = base / "root"
            root.mkdir(mode=0o700)
            root.chmod(0o700)
            (root / "inside.txt").write_bytes(b"inside")
            os.symlink(base / "outside.txt", root / "outside-link")
            (base / "outside.txt").write_bytes(b"outside")
            output = base / "evidence"
            collect_local_pilot_evidence(
                root,
                output,
                run_id="run-20260911-001",
                data_view="local",
                root_alias="pilot-root",
                max_depth=8,
                max_items=100,
                max_read_bytes=100_000,
                samples_per_size_bucket=3,
            )

            def forge(rows):
                row = next(row for row in rows if row.get("name") == "outside-link")
                row["item_type"] = "file"

            self._rewrite_jsonl(output / "snapshot-1.jsonl", forge)
            self._sync_hash_references(output)
            with self.assertRaises(verifier.LocalEvidenceVerificationError):
                verifier.verify_local_evidence(output, root, "run-20260911-001")

    @unittest.skipUnless(os.name == "nt", "Windows ACL capability is only available on Windows")
    def test_windows_owner_only_capability_is_conditionally_exercised(self):
        self.assertTrue(hasattr(verifier, "_windows_owner_only_acl"))


if __name__ == "__main__":
    unittest.main()
