import hashlib
import json
import os
import stat
import tempfile
import unittest
from contextlib import contextmanager
from copy import deepcopy
from pathlib import Path
from unittest import mock

from anyshare_sync_probe.pilot_collector import (
    PilotEvidenceError,
    collect_anyshare_pilot_evidence,
)


class FakeReadOnlyAdapter:
    def __init__(self, scans, downloads, *, listing_sequences=None):
        self.downloads = downloads
        self.download_calls = []
        self.audit_log = type("AuditLog", (), {"records": []})()
        self._download_counts = {}
        self._list_counts = {}
        self._listing_sequences = {}
        if listing_sequences is not None:
            self._listing_sequences = listing_sequences
        else:
            for scan in scans:
                for docid, value in scan.items():
                    self._listing_sequences.setdefault(docid, []).extend([value, value])

    def list_directory(self, docid):
        index = self._list_counts.get(docid, 0)
        self._list_counts[docid] = index + 1
        try:
            value = self._listing_sequences[docid][index]
            if isinstance(value, Exception):
                raise value
            result = deepcopy(value)
        except Exception:
            self.audit_log.records.append(
                {
                    "operation": "directory_list",
                    "method": "POST",
                    "result": "error",
                    "status_code": None,
                    "duration_ms": 1.0,
                }
            )
            raise
        self.audit_log.records.append(
            {
                "operation": "directory_list",
                "method": "POST",
                "result": "ok",
                "status_code": 200,
                "duration_ms": 1.0,
            }
        )
        return result

    def download_content(self, docid, item_name, rev="", *, max_bytes):
        index = self._download_counts.get(docid, 0)
        self._download_counts[docid] = index + 1
        self.download_calls.append((index, docid, item_name, rev))
        value = None
        try:
            value = self.downloads[(index, docid)]
            if isinstance(value, Exception):
                raise value
            if isinstance(value, bytes) and len(value) > max_bytes:
                raise RuntimeError("bounded content read exceeded the remaining byte limit")
        except Exception:
            result = "protocol_error" if isinstance(value, bytes) else "error"
            self.audit_log.records.extend(
                [
                    {
                        "operation": "content_download",
                        "method": "POST",
                        "result": result,
                        "status_code": 200,
                        "duration_ms": 1.0,
                    },
                    {
                        "operation": "content_read",
                        "method": "GET",
                        "result": result,
                        "status_code": 200,
                        "duration_ms": 1.0,
                    },
                ]
            )
            raise
        self.audit_log.records.extend(
            [
                {
                    "operation": "content_download",
                    "method": "POST",
                    "result": "ok",
                    "status_code": 200,
                    "duration_ms": 1.0,
                },
                {
                    "operation": "content_read",
                    "method": "GET",
                    "result": "ok",
                    "status_code": 200,
                    "duration_ms": 1.0,
                },
            ]
        )
        return value


class AuditedFakeReadOnlyAdapter(FakeReadOnlyAdapter):
    def __init__(self, scans, downloads, *, listing_sequences=None):
        super().__init__(scans, downloads, listing_sequences=listing_sequences)
        self.audit_log = type("AuditLog", (), {"records": []})()
        self.audit_log.records.append(
            {
                "operation": "auth",
                "method": "POST",
                "result": "ok",
                "status_code": 200,
                "duration_ms": 0.5,
            }
        )

def _file(name, docid, *, size, rev="secret-rev", **extra):
    return {"name": name, "docid": docid, "size": size, "rev": rev, **extra}


def _run(adapter, output, **overrides):
    options = {
        "run_id": "run-20260908-001",
        "data_view": "anyshare",
        "root_alias": "pilot-root",
        "max_depth": 4,
        "max_items": 100,
        "max_download_bytes_per_scan": 10_000,
        "samples_per_size_bucket": 2,
    }
    options.update(overrides)
    return collect_anyshare_pilot_evidence(
        adapter,
        "gns://secret-root",
        output,
        **options,
    )


@contextmanager
def _temporary_directory():
    parent = Path("/private/tmp") if Path("/private/tmp").is_dir() else Path(tempfile.gettempdir())
    with tempfile.TemporaryDirectory(dir=str(parent)) as temporary:
        yield temporary


REQUIRES_POSIX_OUTPUT_PATHS = unittest.skipIf(
    os.name == "nt",
    "localfs collector output paths require POSIX absolute paths",
)


class PilotCollectorTestCase(unittest.TestCase):
    def test_missing_audit_log_fails_closed_before_collection(self):
        listing = {"dirs": [], "files": []}
        adapter = FakeReadOnlyAdapter(
            [{"gns://secret-root": listing}, {"gns://secret-root": listing}], {}
        )
        del adapter.audit_log
        with _temporary_directory() as temporary:
            output = Path(temporary) / "evidence"
            with self.assertRaises(PilotEvidenceError):
                _run(adapter, output)
            self.assertFalse(output.exists())
            self.assertEqual(adapter._list_counts, {})

    def test_no_new_audit_records_fails_closed(self):
        listing = {"dirs": [], "files": []}

        class SilentAuditAdapter:
            audit_log = type("AuditLog", (), {"records": []})()

            def list_directory(self, docid):
                return deepcopy(listing)

            def download_content(self, docid, item_name, rev="", *, max_bytes):
                return b""

        with _temporary_directory() as temporary:
            output = Path(temporary) / "evidence"
            with self.assertRaises(PilotEvidenceError):
                _run(SilentAuditAdapter(), output)
            self.assertFalse(output.exists())

    def test_adapter_without_bounded_content_contract_fails_closed(self):
        listing = {"dirs": [], "files": [_file("one.txt", "gns://file", size=1)]}

        class LegacyAdapter(FakeReadOnlyAdapter):
            def download_content(self, docid, item_name, rev=""):
                return b"x"

        adapter = LegacyAdapter(
            [{"gns://secret-root": listing}, {"gns://secret-root": listing}], {}
        )
        with _temporary_directory() as temporary:
            output = Path(temporary) / "evidence"
            with self.assertRaises(PilotEvidenceError):
                _run(adapter, output)
            self.assertFalse(output.exists())
            self.assertEqual(adapter.download_calls, [])

    def test_public_collector_rejects_path_and_control_character_names(self):
        for name in ("a/b", r"a\b", "..", "../secret", "bad\x00name", "bad\nname"):
            with self.subTest(name=repr(name)):
                listing = {"dirs": [], "files": [_file(name, "gns://file", size=1)]}
                adapter = FakeReadOnlyAdapter(
                    [{"gns://secret-root": listing}, {"gns://secret-root": listing}],
                    {},
                )
                with _temporary_directory() as temporary:
                    output = Path(temporary) / "evidence"
                    with self.assertRaises(PilotEvidenceError):
                        _run(adapter, output)
                    self.assertFalse(output.exists())
                    self.assertEqual(adapter.download_calls, [])

    def test_anyshare_output_ancestor_symlink_is_rejected_without_redirected_write(self):
        listing = {"dirs": [], "files": [_file("one.txt", "gns://file", size=1)]}
        adapter = FakeReadOnlyAdapter(
            [{"gns://secret-root": listing}, {"gns://secret-root": listing}],
            {(0, "gns://file"): b"x", (1, "gns://file"): b"x"},
        )
        with _temporary_directory() as temporary:
            base = Path(temporary)
            real_parent = base / "real-parent"
            real_parent.mkdir()
            alias_parent = base / "alias-parent"
            os.symlink(real_parent, alias_parent)
            output = alias_parent / "evidence"
            with self.assertRaises(PilotEvidenceError):
                _run(adapter, output)
            self.assertFalse(output.exists())
            self.assertFalse(any(real_parent.glob(".phase2-tmp-*")))

    def test_anyshare_write_failure_cleans_temporary_directory_and_final_name(self):
        listing = {"dirs": [], "files": [_file("one.txt", "gns://file", size=1)]}
        adapter = FakeReadOnlyAdapter(
            [{"gns://secret-root": listing}, {"gns://secret-root": listing}],
            {(0, "gns://file"): b"x", (1, "gns://file"): b"x"},
        )
        with _temporary_directory() as temporary:
            base = Path(temporary)
            output = base / "evidence"
            with mock.patch(
                "anyshare_sync_probe.localfs_collector.os.fsync",
                side_effect=OSError("injected fsync failure"),
            ):
                with self.assertRaises(PilotEvidenceError):
                    _run(adapter, output)
            self.assertFalse(output.exists())
            self.assertFalse(any(base.glob(".phase2-tmp-*")))

    @REQUIRES_POSIX_OUTPUT_PATHS
    def test_full_hash_summary_collisions_metadata_privacy_and_jsonl(self):
        root_files = [
            _file("private-alpha.txt", "gns://file-a", size=3, create_time=1_725_000_000),
            _file("README.TXT", "gns://file-b", size=4, modified=1_725_000_000_000),
            _file("readme.txt", "gns://file-c", size=5),
            _file("Café.txt", "gns://file-d", size=6),
            _file("Cafe\u0301.txt", "gns://file-e", size=7),
            _file(".hidden", "gns://file-f", size=8),
        ]
        listing = {"dirs": [], "files": root_files}
        scans = [
            {"gns://secret-root": deepcopy(listing)},
            {"gns://secret-root": {"dirs": [], "files": list(reversed(root_files))}},
        ]
        contents = {
            (scan, f"gns://file-{letter}"): bytes([index]) * size
            for scan in (0, 1)
            for index, (letter, size) in enumerate(zip("abcdef", (3, 4, 5, 6, 7, 8)), 1)
        }
        adapter = FakeReadOnlyAdapter(scans, contents)

        with _temporary_directory() as temporary:
            output = Path(temporary) / "controlled"
            result = _run(adapter, output)
            summary = result["summary"]
            first = summary["scan_summaries"][0]

            self.assertEqual(len(adapter.download_calls), 12)
            self.assertFalse(first["all_files_hashed"])
            self.assertFalse(summary["complete"])
            self.assertEqual(first["file_count"], 6)
            self.assertEqual(first["directory_count"], 0)
            self.assertEqual(first["hidden_item_count"], 1)
            self.assertEqual(first["special_name_count"], 1)
            self.assertEqual(first["nfc_collision_group_count"], 1)
            self.assertEqual(first["casefold_collision_group_count"], 1)
            self.assertEqual(first["end_nfc_collision_group_count"], 1)
            self.assertEqual(first["end_casefold_collision_group_count"], 1)
            self.assertEqual(first["extension_distribution"], {"(none)": 1, ".txt": 5})
            self.assertEqual(
                first["integer_time_representations"],
                {
                    "create_time": {"seconds_range": 1},
                    "modified": {"milliseconds_range": 1},
                },
            )
            self.assertEqual(summary["stability"]["presence_change_count"], 0)
            self.assertEqual(summary["stability"]["sha256_change_count"], 0)

            safe_json = json.dumps(result, ensure_ascii=False, sort_keys=True)
            for secret in (
                "secret-root",
                "private-alpha",
                "README",
                "Café",
                "file-a",
                "secret-rev",
                hashlib.sha256(b"\x01" * 3).hexdigest(),
            ):
                self.assertNotIn(secret, safe_json)

            lines = (output / "snapshot-1.jsonl").read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 13)
            self.assertEqual(json.loads(lines[0])["record_type"], "scan")
            self.assertTrue(all(json.loads(line)["record_type"] == "item" for line in lines[1:7]))
            self.assertTrue(
                all(json.loads(line)["record_type"] == "tree_reread_item" for line in lines[7:])
            )
            self.assertIn("private-alpha.txt", (output / "snapshot-1.jsonl").read_text())
            self.assertEqual(stat.S_IMODE((output / "snapshot-1.jsonl").stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o700)

            sampled_1 = {
                json.loads(line)["relative_path"]
                for line in lines[1:7]
                if json.loads(line)["sampled_for_timing"]
            }
            sampled_2 = {
                json.loads(line)["relative_path"]
                for line in (output / "snapshot-2.jsonl").read_text().splitlines()[1:7]
                if json.loads(line)["sampled_for_timing"]
            }
            self.assertEqual(sampled_1, sampled_2)
            self.assertEqual(len(sampled_1), 2)

    def test_item_depth_and_duplicate_id_bounds_fail_before_download(self):
        cases = {
            "items": (
                {"dirs": [], "files": [_file("a", "gns://a", size=1), _file("b", "gns://b", size=1)]},
                {"max_items": 1},
            ),
            "depth": (
                {"dirs": [{"name": "folder", "docid": "gns://dir"}], "files": []},
                {"max_depth": 0},
            ),
            "cycle": (
                {"dirs": [{"name": "folder", "docid": "gns://secret-root"}], "files": []},
                {},
            ),
            "duplicate": (
                {
                    "dirs": [],
                    "files": [_file("a", "gns://same", size=1), _file("b", "gns://same", size=1)],
                },
                {},
            ),
        }
        for label, (listing, overrides) in cases.items():
            with self.subTest(label=label), _temporary_directory() as temporary:
                adapter = FakeReadOnlyAdapter(
                    [{"gns://secret-root": listing}, {"gns://secret-root": listing}],
                    {},
                )
                output = Path(temporary) / "evidence"
                with self.assertRaises(PilotEvidenceError):
                    _run(adapter, output, **overrides)
                self.assertEqual(adapter.download_calls, [])
                self.assertFalse(output.exists())

    @REQUIRES_POSIX_OUTPUT_PATHS
    def test_audit_suffix_and_manifest_are_safe(self):
        content = b"xyz"
        listing = {
            "dirs": [],
            "files": [
                _file(
                    "private-report.txt",
                    "gns://private-docid",
                    size=len(content),
                    rev="private-revision",
                    editor="private-editor",
                    account="private-account",
                )
            ],
        }
        adapter = AuditedFakeReadOnlyAdapter(
            [{"gns://secret-root": listing}, {"gns://secret-root": listing}],
            {(0, "gns://private-docid"): content, (1, "gns://private-docid"): content},
        )

        with _temporary_directory() as temporary:
            output = Path(temporary) / "evidence"
            result = _run(adapter, output)
            audit_lines = (output / "api-audit.jsonl").read_text().splitlines()
            summary_text = (output / "summary.json").read_text()
            manifest_text = (output / "manifest.json").read_text()
            manifest = json.loads(manifest_text)
            artifact_bytes = {
                filename: (output / filename).read_bytes()
                for filename in manifest["artifact_hashes"]
            }

        self.assertEqual(result["summary"]["audit_record_count"], len(audit_lines))
        self.assertEqual(result["summary"]["audit_record_count"], 8)
        self.assertNotIn('"operation":"auth"', "\n".join(audit_lines))
        for line in audit_lines:
            self.assertEqual(
                set(json.loads(line)),
                {"operation", "method", "result", "status_code", "duration_ms"},
            )
        self.assertRegex(result["summary"]["config_fingerprint"], r"\A[0-9a-f]{64}\Z")
        self.assertEqual(
            manifest["config_fingerprint"], result["summary"]["config_fingerprint"]
        )
        self.assertEqual(
            manifest["artifact_hashes"]["summary.json"],
            hashlib.sha256(artifact_bytes["summary.json"]).hexdigest(),
        )
        sensitive_values = (
            "gns://secret-root",
            "private-report.txt",
            "private-docid",
            "private-revision",
            hashlib.sha256(content).hexdigest(),
            "private-editor",
            "private-account",
        )
        for safe_text in (summary_text, manifest_text):
            for secret in sensitive_values:
                self.assertNotIn(secret, safe_text)
        for forbidden in (
            "root_docid",
            "name",
            "path",
            "docid",
            "rev",
            "content",
            "editor",
            "account",
        ):
            self.assertNotIn(forbidden, manifest_text)
        for filename, digest in manifest["artifact_hashes"].items():
            self.assertEqual(digest, hashlib.sha256(artifact_bytes[filename]).hexdigest())

    @REQUIRES_POSIX_OUTPUT_PATHS
    def test_config_fingerprint_changes_when_collection_limits_change(self):
        listing = {"dirs": [], "files": [_file("one.txt", "gns://file", size=1)]}
        contents = {(0, "gns://file"): b"x", (1, "gns://file"): b"x"}
        with _temporary_directory() as temporary:
            first = _run(
                FakeReadOnlyAdapter(
                    [{"gns://secret-root": listing}, {"gns://secret-root": listing}],
                    contents,
                ),
                Path(temporary) / "first",
                max_depth=4,
            )
            second = _run(
                FakeReadOnlyAdapter(
                    [{"gns://secret-root": listing}, {"gns://secret-root": listing}],
                    contents,
                ),
                Path(temporary) / "second",
                max_depth=3,
            )

        self.assertNotEqual(
            first["summary"]["config_fingerprint"],
            second["summary"]["config_fingerprint"],
        )

    @REQUIRES_POSIX_OUTPUT_PATHS
    def test_item_context_and_time_projection_are_persisted(self):
        listing = {
            "dirs": [],
            "files": [_file("one.txt", "gns://file", size=1, modified=1_725_000_000)],
        }
        adapter = FakeReadOnlyAdapter(
            [{"gns://secret-root": listing}, {"gns://secret-root": listing}],
            {(0, "gns://file"): b"x", (1, "gns://file"): b"x"},
        )

        with _temporary_directory() as temporary:
            output = Path(temporary) / "evidence"
            _run(adapter, output)
            item = json.loads((output / "snapshot-1.jsonl").read_text().splitlines()[1])

        self.assertEqual(item["run_id"], "run-20260908-001")
        self.assertEqual(item["data_view"], "anyshare")
        self.assertEqual(item["root_alias"], "pilot-root")
        self.assertTrue(item["collection_id"])
        self.assertEqual(item["scan_index"], 1)
        self.assertTrue(item["scan_started_at"].endswith("Z"))
        self.assertTrue(item["scan_finished_at"].endswith("Z"))
        self.assertEqual(item["modification_time_raw"], 1_725_000_000)
        self.assertTrue(item["modification_time_utc"].endswith("Z"))
        self.assertEqual(item["modification_time_precision"], "seconds")

    @REQUIRES_POSIX_OUTPUT_PATHS
    def test_every_snapshot_item_and_reread_item_has_scan_context(self):
        listing = {
            "dirs": [],
            "files": [_file("context.txt", "gns://context-file", size=1, modified=1_725_000_000)],
        }
        adapter = FakeReadOnlyAdapter(
            [{"gns://secret-root": listing}, {"gns://secret-root": listing}],
            {(0, "gns://context-file"): b"x", (1, "gns://context-file"): b"x"},
        )

        with _temporary_directory() as temporary:
            output = Path(temporary) / "evidence"
            _run(adapter, output)
            for scan_index in (1, 2):
                rows = [
                    json.loads(line)
                    for line in (output / f"snapshot-{scan_index}.jsonl").read_text().splitlines()
                ]
                header = rows[0]
                self.assertEqual(header["record_type"], "scan")
                for item in rows[1:]:
                    self.assertIn(item["record_type"], {"item", "tree_reread_item"})
                    for field in (
                        "run_id",
                        "data_view",
                        "root_alias",
                        "collection_id",
                        "scan_index",
                        "scan_started_at",
                        "scan_finished_at",
                    ):
                        self.assertEqual(item[field], header[field])
                    self.assertEqual(item["scan_index"], scan_index)
                    self.assertEqual(item["modification_time_raw"], 1_725_000_000)
                    self.assertTrue(item["modification_time_utc"].endswith("Z"))
                    self.assertEqual(item["modification_time_precision"], "seconds")

    def test_audit_suffix_rejects_non_exact_records(self):
        listing = {"dirs": [], "files": [_file("one.txt", "gns://file", size=1)]}
        adapter = AuditedFakeReadOnlyAdapter(
            [{"gns://secret-root": listing}, {"gns://secret-root": listing}],
            {(0, "gns://file"): b"x", (1, "gns://file"): b"x"},
        )
        original_list = adapter.list_directory
        injected = False

        def list_with_bad_audit(docid):
            nonlocal injected
            value = original_list(docid)
            if not injected:
                adapter.audit_log.records.append(None)
                injected = True
            return value

        adapter.list_directory = list_with_bad_audit
        with _temporary_directory() as temporary:
            output = Path(temporary) / "evidence"
            with self.assertRaises(PilotEvidenceError):
                _run(adapter, output)
            self.assertFalse(output.exists())

    def test_declared_byte_budget_fails_before_download(self):
        listing = {"dirs": [], "files": [_file("large.bin", "gns://large", size=11)]}
        adapter = FakeReadOnlyAdapter(
            [{"gns://secret-root": listing}, {"gns://secret-root": listing}],
            {},
        )
        with _temporary_directory() as temporary:
            with self.assertRaises(PilotEvidenceError):
                _run(adapter, Path(temporary) / "evidence", max_download_bytes_per_scan=10)
        self.assertEqual(adapter.download_calls, [])

    def test_missing_size_fails_before_download_because_budget_cannot_be_proven(self):
        listing = {
            "dirs": [],
            "files": [{"name": "unknown.bin", "docid": "gns://unknown", "rev": "r1"}],
        }
        adapter = FakeReadOnlyAdapter(
            [{"gns://secret-root": listing}, {"gns://secret-root": listing}],
            {},
        )
        with _temporary_directory() as temporary:
            with self.assertRaises(PilotEvidenceError):
                _run(adapter, Path(temporary) / "evidence")
        self.assertEqual(adapter.download_calls, [])

    @REQUIRES_POSIX_OUTPUT_PATHS
    def test_unreadable_nonbytes_and_size_mismatch_are_explicit(self):
        files = [
            _file("unreadable.bin", "gns://bad", size=1),
            _file("wrong-type.bin", "gns://type", size=1),
            _file("wrong-size.bin", "gns://size", size=9),
        ]
        listing = {"dirs": [], "files": files}
        downloads = {}
        for scan in (0, 1):
            downloads[(scan, "gns://bad")] = OSError("private failure detail")
            downloads[(scan, "gns://type")] = "not bytes"
            downloads[(scan, "gns://size")] = b"x"
        adapter = FakeReadOnlyAdapter(
            [{"gns://secret-root": listing}, {"gns://secret-root": listing}], downloads
        )

        with _temporary_directory() as temporary:
            result = _run(adapter, Path(temporary) / "evidence")
        first = result["summary"]["scan_summaries"][0]
        self.assertFalse(result["summary"]["complete"])
        self.assertFalse(first["all_files_hashed"])
        self.assertEqual(first["unreadable_item_count"], 2)
        self.assertEqual(first["size_mismatch_count"], 1)
        self.assertNotIn("private failure detail", json.dumps(result))

    @REQUIRES_POSIX_OUTPUT_PATHS
    def test_second_scan_reports_identifier_revision_size_and_hash_changes(self):
        first = _file("changing.bin", "gns://first-id", size=3, rev="first-rev")
        second = _file("changing.bin", "gns://second-id", size=4, rev="second-rev")
        adapter = FakeReadOnlyAdapter(
            [
                {"gns://secret-root": {"dirs": [], "files": [first]}},
                {"gns://secret-root": {"dirs": [], "files": [second]}},
            ],
            {(0, "gns://first-id"): b"one", (0, "gns://second-id"): b"four"},
        )

        with _temporary_directory() as temporary:
            output = Path(temporary) / "evidence"
            result = _run(adapter, output)
            stability = json.loads((output / "stability.json").read_text())["records"][0]

        safe = result["summary"]["stability"]
        self.assertEqual(safe["docid_change_count"], 1)
        self.assertEqual(safe["rev_change_count"], 1)
        self.assertEqual(safe["size_change_count"], 1)
        self.assertEqual(safe["sha256_change_count"], 1)
        self.assertFalse(stability["docid_stable"])
        self.assertFalse(stability["sha256_stable"])

    @REQUIRES_POSIX_OUTPUT_PATHS
    def test_metadata_change_retries_content_once_and_accepts_only_stable_retry(self):
        old = {"dirs": [], "files": [_file("changing.bin", "gns://old", size=3, rev="r1", mtime=1)]}
        new = {"dirs": [], "files": [_file("changing.bin", "gns://new", size=4, rev="r2", mtime=2)]}
        adapter = FakeReadOnlyAdapter(
            [],
            {
                (0, "gns://old"): b"old",
                (0, "gns://new"): b"new!",
                (1, "gns://new"): b"new!",
            },
            listing_sequences={"gns://secret-root": [old, new, new, new, new]},
        )
        with _temporary_directory() as temporary:
            output = Path(temporary) / "evidence"
            result = _run(adapter, output)
            first_items = [
                json.loads(line)
                for line in (output / "snapshot-1.jsonl").read_text().splitlines()
                if json.loads(line)["record_type"] == "item"
            ]
        self.assertEqual(first_items[0]["retry_count"], 1)
        self.assertFalse(first_items[0]["unstable_during_scan"])
        self.assertEqual(first_items[0]["hash_status"], "ok")
        self.assertEqual(len(adapter.download_calls), 3)
        self.assertTrue(result["summary"]["scan_summaries"][0]["complete"])

    @REQUIRES_POSIX_OUTPUT_PATHS
    def test_second_metadata_change_marks_unstable_and_not_computable(self):
        old = {"dirs": [], "files": [_file("changing.bin", "gns://old", size=3, rev="r1", mtime=1)]}
        changed = {
            "dirs": [],
            "files": [_file("changing.bin", "gns://changed", size=4, rev="r2", mtime=2)],
        }
        changed_again = {
            "dirs": [],
            "files": [_file("changing.bin", "gns://changed-again", size=5, rev="r3", mtime=3)],
        }
        adapter = FakeReadOnlyAdapter(
            [],
            {
                (0, "gns://old"): b"old",
                (0, "gns://changed"): b"next",
                (0, "gns://changed-again"): b"final",
            },
            listing_sequences={
                "gns://secret-root": [old, changed, changed_again, changed_again, changed_again]
            },
        )
        with _temporary_directory() as temporary:
            output = Path(temporary) / "evidence"
            result = _run(adapter, output)
            first_items = [
                json.loads(line)
                for line in (output / "snapshot-1.jsonl").read_text().splitlines()
                if json.loads(line)["record_type"] == "item"
            ]
        self.assertEqual(first_items[0]["retry_count"], 1)
        self.assertTrue(first_items[0]["unstable_during_scan"])
        self.assertEqual(first_items[0]["hash_status"], "not_computable")
        self.assertIsNone(first_items[0]["sha256"])
        self.assertEqual(result["summary"]["scan_summaries"][0]["unstable_during_scan_count"], 1)
        self.assertFalse(result["summary"]["complete"])

    @REQUIRES_POSIX_OUTPUT_PATHS
    def test_end_tree_presence_change_is_explicit_and_incomplete(self):
        present = {"dirs": [], "files": [_file("removed.bin", "gns://removed", size=3)]}
        empty = {"dirs": [], "files": []}
        adapter = FakeReadOnlyAdapter(
            [],
            {(0, "gns://removed"): b"old"},
            listing_sequences={"gns://secret-root": [present, empty, empty, empty]},
        )
        with _temporary_directory() as temporary:
            result = _run(adapter, Path(temporary) / "evidence")
        first = result["summary"]["scan_summaries"][0]
        self.assertEqual(first["tree_presence_change_count"], 1)
        self.assertEqual(first["unstable_during_scan_count"], 1)
        self.assertFalse(first["complete"])
        self.assertFalse(result["summary"]["approved_baseline"])

    @REQUIRES_POSIX_OUTPUT_PATHS
    def test_unreadable_subdirectory_is_counted_without_guessing_contents(self):
        root = {"dirs": [{"name": "private-dir", "docid": "gns://dir"}], "files": []}
        scans = [
            {"gns://secret-root": root, "gns://dir": OSError("denied")},
            {"gns://secret-root": root, "gns://dir": OSError("denied")},
        ]
        adapter = FakeReadOnlyAdapter(scans, {})
        with _temporary_directory() as temporary:
            result = _run(adapter, Path(temporary) / "evidence")
        first = result["summary"]["scan_summaries"][0]
        self.assertEqual(first["unreadable_item_count"], 1)
        self.assertFalse(first["complete"])
        self.assertEqual(result["summary"]["stability"]["sha256_change_count"], 0)

    @REQUIRES_POSIX_OUTPUT_PATHS
    def test_unreadable_directory_keeps_item_level_safe_error_record(self):
        root = {"dirs": [{"name": "private-dir", "docid": "gns://dir"}], "files": []}
        scans = [
            {"gns://secret-root": root, "gns://dir": OSError("private detail")},
            {"gns://secret-root": root, "gns://dir": OSError("private detail")},
        ]
        adapter = FakeReadOnlyAdapter(scans, {})
        with _temporary_directory() as temporary:
            output = Path(temporary) / "evidence"
            result = _run(adapter, output)
            for scan_index in (1, 2):
                rows = [
                    json.loads(line)
                    for line in (output / f"snapshot-{scan_index}.jsonl").read_text().splitlines()
                ]
                directory_records = [
                    row
                    for row in rows[1:]
                    if row["item_type"] == "directory"
                ]
                self.assertEqual(len(directory_records), 2)
                for record in directory_records:
                    self.assertEqual(
                        record["read_error"],
                        {"type": "OSError", "status": "unreadable"},
                    )
            self.assertNotIn("private detail", json.dumps(result))

    @REQUIRES_POSIX_OUTPUT_PATHS
    def test_nfc_normalized_comparison_and_path_collision_are_incomplete(self):
        decomposed = "Cafe\u0301.txt"
        composed = "Caf\u00e9.txt"
        first = _file(decomposed, "gns://same-file", size=1, rev="same-rev")
        second = _file(composed, "gns://same-file", size=1, rev="same-rev")
        adapter = FakeReadOnlyAdapter(
            [
                {"gns://secret-root": {"dirs": [], "files": [first]}},
                {"gns://secret-root": {"dirs": [], "files": [second]}},
            ],
            {(0, "gns://same-file"): b"x", (1, "gns://same-file"): b"x"},
        )
        with _temporary_directory() as temporary:
            normalized = _run(adapter, Path(temporary) / "normalized")

        self.assertEqual(normalized["summary"]["stability"]["presence_change_count"], 0)
        self.assertEqual(normalized["summary"]["stability"]["compared_item_count"], 1)
        self.assertTrue(normalized["summary"]["complete"])

        collision_files = [
            _file("README.TXT", "gns://upper", size=1, rev="upper-rev"),
            _file("readme.txt", "gns://lower", size=1, rev="lower-rev"),
        ]
        collision_listing = {"dirs": [], "files": collision_files}
        collision_adapter = FakeReadOnlyAdapter(
            [{"gns://secret-root": collision_listing}, {"gns://secret-root": collision_listing}],
            {
                (0, "gns://upper"): b"u",
                (0, "gns://lower"): b"l",
                (1, "gns://upper"): b"u",
                (1, "gns://lower"): b"l",
            },
        )
        with _temporary_directory() as temporary:
            collision = _run(collision_adapter, Path(temporary) / "collision")

        first_scan = collision["summary"]["scan_summaries"][0]
        self.assertEqual(first_scan["nfc_collision_group_count"], 0)
        self.assertEqual(first_scan["casefold_collision_group_count"], 1)
        self.assertTrue(first_scan["all_files_hashed"])
        self.assertFalse(first_scan["complete"])
        self.assertFalse(collision["summary"]["complete"])

    def test_existing_output_is_never_overwritten(self):
        adapter = FakeReadOnlyAdapter([], {})
        with _temporary_directory() as temporary:
            output = Path(temporary) / "evidence"
            output.mkdir()
            marker = output / "marker"
            marker.write_text("keep")
            with self.assertRaises(PilotEvidenceError):
                _run(adapter, output)
            self.assertEqual(marker.read_text(), "keep")


if __name__ == "__main__":
    unittest.main()
