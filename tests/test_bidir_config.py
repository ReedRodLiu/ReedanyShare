from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from anyshare_bidir_sync.config import (
    UserConfig,
    default_state_path,
    load_config,
    save_config,
)


class BidirectionalConfigTests(unittest.TestCase):
    def test_round_trip_keeps_password_out_of_configuration(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "config.json"
            config = UserConfig(
                server_url="https://Sync.Example.Invalid:443/",
                username="user-name",
                local_root=str(Path(temporary) / "local"),
                remote_root_docid="gns://acceptance-root",
            )
            save_config(config, path)
            raw = path.read_text(encoding="utf-8")
            self.assertNotIn("password", raw.casefold())
            self.assertEqual(load_config(path), config)
            self.assertEqual(config.server_url, "https://sync.example.invalid")
            self.assertNotIn("username", config.safe_summary())

    def test_rejects_non_https_and_url_userinfo(self) -> None:
        common = {"username": "user", "local_root": "C:\\sync"}
        with self.assertRaises(ValueError):
            UserConfig(server_url="http://sync.example.invalid", **common)
        with self.assertRaises(ValueError):
            UserConfig(server_url="https://user:pass@sync.example.invalid", **common)

    def test_file_size_limit_is_bounded(self) -> None:
        common = {"server_url": "https://sync.example.invalid", "username": "user", "local_root": "C:\\sync"}
        with self.assertRaises(ValueError):
            UserConfig(max_file_mib=0, **common)
        with self.assertRaises(ValueError):
            UserConfig(max_file_mib=257, **common)

    def test_versioned_sync_is_explicit_and_requires_a_dedicated_remote_root(self) -> None:
        common = {
            "server_url": "https://sync.example.invalid",
            "username": "user",
            "local_root": str(Path(tempfile.gettempdir()) / "synthetic-versioned-sync"),
        }
        with self.assertRaisesRegex(ValueError, "dedicated remote root"):
            UserConfig(sync_mode="versioned", **common)

        config = UserConfig(
            sync_mode="versioned",
            remote_root_docid="gns://versioned-root",
            **common,
        )

        self.assertEqual(config.sync_mode, "versioned")
        self.assertTrue(config.safe_summary()["versioned_sync"])

    def test_pinned_tls_requires_complete_strict_mapping(self) -> None:
        fixture_root = Path(tempfile.gettempdir()) / "synthetic-pinned-tls"
        certificate_path = fixture_root / "leaf.pem"
        ca_bundle_path = fixture_root / "roots.pem"
        common = {
            "server_url": "https://192.0.2.10",
            "username": "user",
            "local_root": str(fixture_root / "local"),
        }
        with self.assertRaisesRegex(ValueError, "configured together"):
            UserConfig(tls_pinned_leaf_sha256="a" * 64, **common)
        with self.assertRaisesRegex(ValueError, "IP address"):
            UserConfig(
                tls_pinned_leaf_certificate=str(certificate_path),
                tls_pinned_leaf_sha256="a" * 64,
                connect_to_host="sync.example.invalid",
                **common,
            )
        with self.assertRaisesRegex(ValueError, "either a CA bundle"):
            UserConfig(
                ca_bundle=str(ca_bundle_path),
                tls_pinned_leaf_certificate=str(certificate_path),
                tls_pinned_leaf_sha256="a" * 64,
                connect_to_host="192.0.2.11",
                **common,
            )

    def test_pinned_tls_options_round_trip_without_fingerprints_in_summary(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "config.json"
            certificate_path = Path(temporary) / "leaf.pem"
            config = UserConfig(
                server_url="https://192.0.2.10",
                username="user",
                local_root=str(Path(temporary) / "local"),
                tls_pinned_leaf_certificate=str(certificate_path),
                tls_pinned_leaf_sha256="A" * 64,
                connect_to_host="192.0.2.11",
            )
            save_config(config, path)
            restored = load_config(path)
            self.assertEqual(restored, config)
            self.assertEqual(restored.tls_pinned_leaf_sha256, "a" * 64)
            self.assertTrue(restored.safe_summary()["tls_verification"])
            self.assertTrue(restored.safe_summary()["pinned_tls_configured"])
            self.assertNotIn("sha256", json.dumps(restored.safe_summary()).casefold())

    def test_rejects_unknown_fields(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "config.json"
            path.write_text(
                json.dumps(
                    {
                        "version": 1,
                        "server_url": "https://sync.example.invalid",
                        "username": "user",
                        "local_root": "C:\\sync",
                        "password": "must-not-be-supported",
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                load_config(path)

    def test_versioned_sync_uses_separate_state_database(self) -> None:
        direct = default_state_path()
        versioned = default_state_path("versioned")

        self.assertNotEqual(versioned, direct)
        self.assertIn("versioned", versioned.name)


if __name__ == "__main__":
    unittest.main()
