"""Cross-language bridge test for the Windows read-only version catalog."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from anyshare_bidir_sync.filesystem import FilesystemEndpoint
from anyshare_bidir_sync.versioned import VersionStore

REPO_ROOT = Path(__file__).resolve().parents[1]
NATIVE_BUILD_ROOT = REPO_ROOT / "windows" / "AnyShareNativeWindows" / "build"
MINICONDA_PYTHON = Path(os.environ.get("PYTHON", sys.executable))
NATIVE_TESTS = Path(
    os.environ.get(
        "ASNW_NATIVE_TESTS",
        str(NATIVE_BUILD_ROOT / "anyshare_native_windows_tests.exe"),
    )
)
ASNW_EXE = Path(
    os.environ.get(
        "ASNW_EXE",
        str(NATIVE_BUILD_ROOT / "AnyShareNativeWindows.exe"),
    )
)

_REQUIRES_WINDOWS_NATIVE = (
    sys.platform == "win32"
    and MINICONDA_PYTHON.is_file()
    and NATIVE_TESTS.is_file()
)
_REQUIRES_WINDOWS_EXE = (
    sys.platform == "win32"
    and MINICONDA_PYTHON.is_file()
    and ASNW_EXE.is_file()
)
_SKIP_WINDOWS_NATIVE = "Windows-only: requires built native test binary and Windows Python (ASNW_NATIVE_TESTS/PYTHON)"
_SKIP_WINDOWS_EXE = "Windows-only: requires built AnyShareNativeWindows.exe and Windows Python (ASNW_EXE/PYTHON)"



@unittest.skipUnless(_REQUIRES_WINDOWS_NATIVE, _SKIP_WINDOWS_NATIVE)
class WindowsVersionCatalogBridgeTests(unittest.TestCase):
    def test_python_version_list_output_parses_in_native_catalog(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            root = base / "remote"
            root.mkdir()
            store = VersionStore(FilesystemEndpoint(root))
            record = store.publish("项目/报告.docx", b"cross-language-content")

            cli = subprocess.run(
                [
                    str(MINICONDA_PYTHON),
                    "-m",
                    "anyshare_bidir_sync",
                    "version-list",
                    "--local-version-root",
                    str(root),
                ],
                check=True,
                capture_output=True,
                text=True,
                encoding="utf-8",
                env={**os.environ, "PYTHONIOENCODING": "utf-8", "PYTHONUTF8": "1"},
            )
            catalog = json.loads(cli.stdout)
            self.assertEqual(catalog["schema"], "anyshare-version-catalog-v1")
            self.assertEqual(catalog["entries"][0]["relative_path"], "项目/报告.docx")
            self.assertEqual(catalog["entries"][0]["record_id"], record.record_id)

            catalog_path = base / "catalog.json"
            catalog_path.write_text(cli.stdout, encoding="utf-8")

            native = subprocess.run(
                [str(NATIVE_TESTS), "--parse-catalog", str(catalog_path)],
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
            self.assertEqual(
                native.returncode,
                0,
                msg=f"native parser failed:\n{native.stderr}",
            )
            self.assertIn("parsed 2 nodes, 1 entries, 0 conflicts", native.stdout)


@unittest.skipUnless(_REQUIRES_WINDOWS_NATIVE, _SKIP_WINDOWS_NATIVE)
class WindowsVersionedFetchBridgeTests(unittest.TestCase):
    def test_native_bridge_roundtrip_verifies_fetched_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            root = base / "remote"
            root.mkdir()
            store = VersionStore(FilesystemEndpoint(root))
            store.publish("项目/报告.docx", b"cross-language-content")

            temp_dir = base / "fetchtmp"
            temp_dir.mkdir()
            native = subprocess.run(
                [
                    str(NATIVE_TESTS),
                    "--bridge-roundtrip",
                    "--python",
                    str(MINICONDA_PYTHON),
                    "--local-version-root",
                    str(root),
                    "--temp-dir",
                    str(temp_dir),
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
            self.assertEqual(native.returncode, 0, msg=native.stderr)
            self.assertIn("1 files verified", native.stdout)
            self.assertEqual(list(temp_dir.iterdir()), [])

    def test_native_versioned_fetch_rejects_tampered_content(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            root = base / "remote"
            root.mkdir()
            store = VersionStore(FilesystemEndpoint(root))
            record = store.publish("项目/报告.docx", b"cross-language-content")

            data_path = root / f"{record.record_id}.data"
            data_path.write_bytes(b"tampered")

            temp_dir = base / "fetchtmp"
            temp_dir.mkdir()
            output = base / "out.bin"
            native = subprocess.run(
                [
                    str(ASNW_EXE),
                    "versioned-fetch",
                    "--record-id",
                    record.record_id,
                    "--output",
                    str(output),
                    "--python",
                    str(MINICONDA_PYTHON),
                    "--local-version-root",
                    str(root),
                    "--temp-dir",
                    str(temp_dir),
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
            self.assertNotEqual(native.returncode, 0)
            self.assertFalse(output.exists())
            self.assertEqual(list(temp_dir.iterdir()), [])

    def test_native_bridge_rejects_bad_python_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            root = base / "remote"
            root.mkdir()
            store = VersionStore(FilesystemEndpoint(root))
            store.publish("项目/报告.docx", b"cross-language-content")

            native = subprocess.run(
                [
                    str(NATIVE_TESTS),
                    "--bridge-roundtrip",
                    "--python",
                    str(base / "missing-python.exe"),
                    "--local-version-root",
                    str(root),
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
            self.assertNotEqual(native.returncode, 0)


    def test_native_bridge_rejects_missing_local_version_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            missing_root = base / "missing-root"

            native = subprocess.run(
                [
                    str(NATIVE_TESTS),
                    "--bridge-roundtrip",
                    "--python",
                    str(MINICONDA_PYTHON),
                    "--local-version-root",
                    str(missing_root),
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
            self.assertNotEqual(native.returncode, 0)


@unittest.skipUnless(_REQUIRES_WINDOWS_EXE, _SKIP_WINDOWS_EXE)
class WindowsVersionedPublishBridgeTests(unittest.TestCase):
    def _publish(
        self,
        root: Path,
        relative_path: str,
        input_path: Path,
        parent_record_id: str | None = None,
    ) -> subprocess.CompletedProcess[str]:
        executable = os.environ.get("ASNW_EXE", str(ASNW_EXE))
        arguments = [
            str(executable),
            "versioned-publish",
            "--relative-path",
            relative_path,
            "--input",
            str(input_path),
            "--python",
            str(MINICONDA_PYTHON),
            "--local-version-root",
            str(root),
        ]
        if parent_record_id is not None:
            arguments.extend(["--parent-record-id", parent_record_id])
        return subprocess.run(
            arguments,
            capture_output=True,
            text=True,
            encoding="utf-8",
            env={**os.environ, "PYTHONIOENCODING": "utf-8", "PYTHONUTF8": "1"},
        )

    def test_versioned_publish_creates_v1_and_immutable_v2_and_rejects_temp_saves(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            root = base / "remote"
            root.mkdir()
            source_dir = base / "source"
            source_dir.mkdir()
            source = source_dir / "报告.docx"
            relative_path = "项目/报告.docx"

            source.write_bytes(b"version-one-content")
            first = self._publish(root, relative_path, source)
            self.assertEqual(first.returncode, 0, msg=first.stderr)
            v1 = json.loads(first.stdout)
            self.assertEqual(v1["relative_path"], relative_path)
            self.assertIsNone(v1["parent_record_id"])
            self.assertEqual(v1["size"], len(b"version-one-content"))
            self.assertEqual(len(v1["record_id"]), 64)
            self.assertEqual(len(v1["sha256"]), 64)
            self.assertEqual(v1["record_name"], f"{v1['record_id']}.json")
            self.assertEqual(v1["content_name"], f"{v1['record_id']}.data")
            self.assertEqual((root / f"{v1['record_id']}.data").read_bytes(), b"version-one-content")
            self.assertTrue((root / f"{v1['record_id']}.json").is_file())

            source.write_bytes(b"version-two-updated-content")
            second = self._publish(root, relative_path, source, v1["record_id"])
            self.assertEqual(second.returncode, 0, msg=second.stderr)
            v2 = json.loads(second.stdout)
            self.assertNotEqual(v2["record_id"], v1["record_id"])
            self.assertEqual(v2["parent_record_id"], v1["record_id"])
            self.assertEqual(v2["relative_path"], relative_path)
            self.assertEqual(
                (root / f"{v1['record_id']}.data").read_bytes(),
                b"version-one-content",
            )
            self.assertEqual(
                (root / f"{v2['record_id']}.data").read_bytes(),
                b"version-two-updated-content",
            )

            before_temp = sorted(path.name for path in root.iterdir())
            temp_source = source_dir / "temp.docx"
            temp_source.write_bytes(b"must-not-publish")
            for temp_relative_path in ("项目/~$报告.docx", "项目/报告.docx.tmp"):
                with self.subTest(relative_path=temp_relative_path):
                    rejected = self._publish(
                        root,
                        temp_relative_path,
                        temp_source,
                        v1["record_id"],
                    )
                    self.assertNotEqual(rejected.returncode, 0)
                    self.assertIn("unsafepatherror", rejected.stderr.lower())
            self.assertEqual(sorted(path.name for path in root.iterdir()), before_temp)


if __name__ == "__main__":
    unittest.main()
