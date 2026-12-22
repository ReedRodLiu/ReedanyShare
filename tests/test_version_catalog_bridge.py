"""Tests for the read-only version catalog bridge used by native on-demand clients."""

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
    UnsafePathError,
    sha256_bytes,
)
from anyshare_bidir_sync.filesystem import FilesystemEndpoint
from anyshare_bidir_sync.versioned import (
    VERSION_CATALOG_SCHEMA,
    VersionStore,
    build_version_catalog,
    fetch_verified_version,
    is_temp_save_path,
    publish_version_file,
)


class _ReadTrackingFilesystemEndpoint(FilesystemEndpoint):
    def __init__(self, root: Path) -> None:
        super().__init__(root)
        self.read_names: list[str] = []

    def read_bytes(self, relative_path: str) -> bytes:
        self.read_names.append(relative_path)
        return super().read_bytes(relative_path)


class VersionCatalogBridgeTests(unittest.TestCase):
    def test_build_catalog_selects_linear_heads_without_reading_content(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve() / "remote"
            root.mkdir()
            endpoint = _ReadTrackingFilesystemEndpoint(root)
            store = VersionStore(endpoint)

            v1 = store.publish("项目/报告.docx", b"draft-1")
            v2 = store.publish("项目/报告.docx", b"final-2", parent_record_id=v1.record_id)
            other = store.publish("docs/readme.txt", b"hello")
            endpoint.read_names.clear()

            catalog = build_version_catalog(store)

            self.assertEqual(catalog["schema"], VERSION_CATALOG_SCHEMA)
            self.assertEqual(catalog["conflicts"], [])
            # Strictly metadata only: no .data content object may be read.
            self.assertTrue(all(name.endswith(".json") for name in endpoint.read_names))
            self.assertEqual(
                catalog["entries"],
                [
                    {
                        "record_id": other.record_id,
                        "relative_path": "docs/readme.txt",
                        "parent_record_id": None,
                        "sha256": other.sha256,
                        "size": other.size,
                        "record_name": other.record_name,
                        "content_name": other.content_name,
                    },
                    {
                        "record_id": v2.record_id,
                        "relative_path": "项目/报告.docx",
                        "parent_record_id": v1.record_id,
                        "sha256": v2.sha256,
                        "size": v2.size,
                        "record_name": v2.record_name,
                        "content_name": v2.content_name,
                    },
                ],
            )

    def test_build_catalog_reports_forks_without_hiding_healthy_entries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve() / "remote"
            root.mkdir()
            store = VersionStore(FilesystemEndpoint(root))

            healthy = store.publish("ok.txt", b"ok")
            base = store.publish("shared.txt", b"v1")
            left = store.publish("shared.txt", b"v2a", parent_record_id=base.record_id)
            right = store.publish("shared.txt", b"v2b", parent_record_id=base.record_id)

            catalog = build_version_catalog(store)

            self.assertEqual(
                [item["relative_path"] for item in catalog["entries"]],
                ["ok.txt"],
            )
            self.assertEqual(catalog["entries"][0]["record_id"], healthy.record_id)
            self.assertEqual(
                catalog["conflicts"],
                [
                    {
                        "relative_path": "shared.txt",
                        "head_record_ids": sorted([left.record_id, right.record_id]),
                    }
                ],
            )

    def test_build_catalog_rejects_case_insensitive_path_collision(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve() / "remote"
            root.mkdir()
            store = VersionStore(FilesystemEndpoint(root))
            store.publish("Notes.txt", b"a")
            store.publish("notes.txt", b"b")

            with self.assertRaises(SyncError):
                build_version_catalog(store)

    def test_fetch_verified_version_writes_atomically_and_rejects_corruption(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            root = base / "remote"
            root.mkdir()
            out = base / "out" / "report.docx"
            store = VersionStore(FilesystemEndpoint(root))
            record = store.publish("项目/报告.docx", b"verified-bytes")

            fetched = fetch_verified_version(store, record.record_id, out)
            self.assertEqual(fetched, record)
            self.assertEqual(out.read_bytes(), b"verified-bytes")
            self.assertEqual(sha256_bytes(out.read_bytes()), record.sha256)

            # Corrupt the backing content object; output must not be replaced.
            (root / record.content_name).write_bytes(b"corrupted")
            failed_out = base / "out" / "corrupt.docx"
            with self.assertRaises(EndpointVerificationError):
                fetch_verified_version(store, record.record_id, failed_out)
            self.assertFalse(failed_out.exists())
            self.assertEqual(list(failed_out.parent.glob("*.tmp")), [])

    def test_cli_version_list_and_fetch_local_version_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            root = base / "remote"
            root.mkdir()
            store = VersionStore(FilesystemEndpoint(root))
            record = store.publish("项目/报告.docx", b"cli-roundtrip-content")
            out = base / "downloads" / "报告.docx"

            stdout = io.StringIO()
            with redirect_stdout(stdout):
                exit_code = main(["version-list", "--local-version-root", str(root)])
            self.assertEqual(exit_code, 0)
            listed = json.loads(stdout.getvalue())
            self.assertEqual(listed["schema"], VERSION_CATALOG_SCHEMA)
            self.assertEqual(len(listed["entries"]), 1)
            self.assertEqual(listed["entries"][0]["relative_path"], "项目/报告.docx")
            self.assertEqual(listed["entries"][0]["record_id"], record.record_id)

            stdout = io.StringIO()
            with redirect_stdout(stdout):
                exit_code = main(
                    [
                        "version-fetch",
                        "--local-version-root",
                        str(root),
                        "--record-id",
                        record.record_id,
                        "--output",
                        str(out),
                    ]
                )
            self.assertEqual(exit_code, 0)
            fetched = json.loads(stdout.getvalue())
            self.assertEqual(fetched["sha256"], record.sha256)
            self.assertEqual(fetched["size"], record.size)
            self.assertEqual(out.read_bytes(), b"cli-roundtrip-content")

    def test_is_temp_save_path_filters_editor_and_os_noise(self) -> None:
        for temp_path in (
            ".DS_Store",
            "docs/.DS_Store",
            "docs/._readme.txt",
            "项目/~$报告.docx",
            "项目/~WRL0001.tmp",
            "docs/report.docx.tmp",
            "docs/.report.docx.sb-abcdef12",
            "docs/notes.txt~",
            "docs/edit.swp",
            "docs/partial.part",
            ".as-stage-1234",
        ):
            self.assertTrue(is_temp_save_path(temp_path), f"expected temp: {temp_path}")

        for real_path in (
            "docs/readme.txt",
            "项目/报告.docx",
            "folder/a~b.txt",
            "notes/final-v2.md",
        ):
            self.assertFalse(is_temp_save_path(real_path), f"expected real: {real_path}")

    def test_publish_version_file_creates_immutable_chain_and_enforces_parent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            root = base / "remote"
            root.mkdir()
            store = VersionStore(FilesystemEndpoint(root))

            with self.assertRaises(UnsafePathError):
                publish_version_file(store, "项目/~$报告.docx", b"temp")

            v1 = publish_version_file(store, "项目/报告.docx", b"draft-v1")
            self.assertIsNone(v1.parent_record_id)
            self.assertTrue((root / v1.record_name).exists())
            self.assertTrue((root / v1.content_name).exists())

            # Re-publishing identical content at the current head is a no-op.
            same = publish_version_file(
                store,
                "项目/报告.docx",
                b"draft-v1",
                parent_record_id=v1.record_id,
            )
            self.assertEqual(same.record_id, v1.record_id)
            self.assertEqual(len(list(root.iterdir())), 2)

            v2 = publish_version_file(
                store,
                "项目/报告.docx",
                b"final-v2",
                parent_record_id=v1.record_id,
            )
            self.assertEqual(v2.parent_record_id, v1.record_id)
            # v1 immutable objects are still preserved intact.
            self.assertEqual((root / v1.content_name).read_bytes(), b"draft-v1")
            self.assertEqual((root / v2.content_name).read_bytes(), b"final-v2")
            self.assertEqual(len(list(root.iterdir())), 4)

            # Stale parent must fail closed without creating a fork.
            with self.assertRaises(SyncError):
                publish_version_file(
                    store,
                    "项目/报告.docx",
                    b"stale-write",
                    parent_record_id=v1.record_id,
                )
            self.assertEqual(len(list(root.iterdir())), 4)

    def test_cli_version_publish_local_version_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            root = base / "remote"
            root.mkdir()
            src = base / "报告.docx"
            src.write_bytes(b"v1-bytes")

            stdout = io.StringIO()
            with redirect_stdout(stdout):
                code = main(
                    [
                        "version-publish",
                        "--local-version-root",
                        str(root),
                        "--relative-path",
                        "项目/报告.docx",
                        "--input",
                        str(src),
                    ]
                )
            self.assertEqual(code, 0)
            v1 = json.loads(stdout.getvalue())
            self.assertIsNone(v1["parent_record_id"])
            self.assertEqual(v1["size"], 8)

            src.write_bytes(b"v2-updated-bytes")
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                code = main(
                    [
                        "version-publish",
                        "--local-version-root",
                        str(root),
                        "--relative-path",
                        "项目/报告.docx",
                        "--input",
                        str(src),
                        "--parent-record-id",
                        v1["record_id"],
                    ]
                )
            self.assertEqual(code, 0)
            v2 = json.loads(stdout.getvalue())
            self.assertEqual(v2["parent_record_id"], v1["record_id"])
            self.assertEqual(v2["sha256"], sha256_bytes(b"v2-updated-bytes"))
            self.assertEqual(len(list(root.iterdir())), 4)


if __name__ == "__main__":
    unittest.main()
