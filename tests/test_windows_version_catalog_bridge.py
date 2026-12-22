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

MINICONDA_PYTHON = Path(os.environ.get("PYTHON", sys.executable))
NATIVE_TESTS = Path(
    os.environ.get(
        "ASNW_NATIVE_TESTS",
        str(
            Path(__file__).resolve().parents[1]
            / "windows"
            / "AnyShareNativeWindows"
            / "build"
            / "anyshare_native_windows_tests.exe"
        ),
    )
)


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


class WindowsVersionedFetchBridgeTests(unittest.TestCase):
    def test_native_bridge_roundtrip_verifies_fetched_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            root = base / "remote"
            root.mkdir()
            store = VersionStore(FilesystemEndpoint(root))
            record = store.publish("项目/报告.docx", b"cross-language-content")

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
                    str(
                        Path(
                            os.environ.get(
                                "ASNW_EXE",
                                str(
                                    Path(__file__).resolve().parents[1]
                                    / "windows"
                                    / "AnyShareNativeWindows"
                                    / "build"
                                    / "AnyShareNativeWindows.exe"
                                ),
                            )
                        )
                    ),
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


if __name__ == "__main__":
    unittest.main()
