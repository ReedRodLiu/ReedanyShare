from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
import json
import os
import tempfile
import unittest
from unittest.mock import call, patch

from anyshare_bidir_sync import cli
from anyshare_bidir_sync.config import UserConfig, load_config
from anyshare_bidir_sync.filesystem import FilesystemEndpoint
from anyshare_bidir_sync.state import RemoteWriteIntents, SyncState
from anyshare_bidir_sync.versioned import VersionLayoutError


class _MemoryRemote:
    def __init__(self) -> None:
        self.directories: dict[str, dict[str, list[dict[str, object]]]] = {
            "gns://versioned-root": {"dirs": [], "files": []}
        }
        self.files: dict[str, bytes] = {}


class _MemorySession:
    def __init__(self) -> None:
        self.closed = False

    def close(self) -> None:
        self.closed = True


class _MemoryAnyShareClient:
    class Config:
        server_url = "https://sync.example.invalid"
        max_direct_upload_bytes = 64 * 1024 * 1024
        timeout_seconds = 10

    def __init__(self, remote: _MemoryRemote) -> None:
        self.config = self.Config()
        self.remote = remote
        self._session = None

    def authenticate(self) -> None:
        self._session = _MemorySession()

    def list_dir(self, docid: str) -> dict[str, list[dict[str, object]]]:
        return {
            "dirs": list(self.remote.directories[docid]["dirs"]),
            "files": list(self.remote.directories[docid]["files"]),
        }

    def ensure_dir(self, parent_docid: str, name: str) -> str:
        for entry in self.remote.directories[parent_docid]["dirs"]:
            if entry["name"] == name:
                return str(entry["docid"])
        docid = f"gns://directory-{len(self.remote.directories)}"
        self.remote.directories[parent_docid]["dirs"].append(
            {"name": name, "docid": docid}
        )
        self.remote.directories[docid] = {"dirs": [], "files": []}
        return docid

    def upload_bytes(
        self,
        parent_docid: str,
        name: str,
        data: bytes,
        *,
        ondup: int,
    ) -> str:
        existing = next(
            (
                entry
                for entry in self.remote.directories[parent_docid]["files"]
                if entry["name"] == name
            ),
            None,
        )
        if existing is not None and ondup == 0:
            raise FileExistsError(name)
        if existing is None:
            docid = f"gns://file-{len(self.remote.files)}"
            existing = {"name": name, "docid": docid, "rev": "1", "size": len(data)}
            self.remote.directories[parent_docid]["files"].append(existing)
        else:
            docid = str(existing["docid"])
            existing["rev"] = str(int(str(existing["rev"])) + 1)
            existing["size"] = len(data)
        self.remote.files[docid] = data
        return docid

    def download_file(self, docid: str, name: str, rev: object = "") -> bytes:
        return self.remote.files[docid]


class BidirCliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.config = UserConfig(
            server_url="https://anyshare.example.test",
            username="test-user",
            local_root=str(Path.cwd() / "temporary-sync-root"),
            remote_root_docid="gns://root",
            poll_interval_seconds=2,
        )
        self.args = SimpleNamespace(
            interval=None,
            once=False,
            credential_source="prompt",
            password_env="AS_BIDIR_PASSWORD",
        )

    def test_pending_writes_reports_local_journal_without_network(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            local_root = root / "files"
            local_root.mkdir()
            self.config = replace(self.config, local_root=str(local_root))
            state_path = root / "state.sqlite3"
            remote_identity = f"anyshare:{self.config.server_url}:{self.config.remote_root_docid}"
            intents = RemoteWriteIntents(SyncState(state_path), FilesystemEndpoint(local_root).identity, remote_identity)
            digest = "a" * 64
            intents.begin("pending.txt", digest, None)
            output = StringIO()
            with (patch.object(cli, "_load", return_value=self.config),
                  patch.object(cli, "default_state_path", return_value=state_path),
                  patch.object(cli, "_make_client", side_effect=AssertionError("network not allowed")),
                  redirect_stdout(output)):
                self.assertEqual(cli._handle_pending_writes(self.args), 0)
            result = json.loads(output.getvalue())
            self.assertEqual(result["count"], 1)
            self.assertEqual(result["files"][0]["path"], "pending.txt")
            self.assertEqual(result["files"][0]["desired_sha256"], digest)

    def test_sync_reuses_password_caps_backoff_and_resets_after_success(self) -> None:
        stdout = StringIO()
        stderr = StringIO()
        with (
            patch.object(cli, "_load", return_value=self.config),
            patch.object(cli, "_password", return_value="synthetic-password") as password,
            patch.object(cli, "_MAX_RETRY_DELAY_SECONDS", 6),
            patch.object(
                cli,
                "_run_cycle",
                side_effect=[
                    ConnectionError("offline-1"),
                    ConnectionError("offline-2"),
                    ConnectionError("offline-3"),
                    ConnectionError("offline-4"),
                    {"uploaded": 1},
                ],
            ) as run_cycle,
            patch.object(
                cli.time,
                "sleep",
                side_effect=[None, None, None, None, KeyboardInterrupt],
            ) as sleep,
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            with self.assertRaises(KeyboardInterrupt):
                cli._handle_sync(self.args)

        password.assert_called_once_with(self.config, self.args)
        self.assertEqual(
            run_cycle.call_args_list,
            [
                call(self.config, self.args, password="synthetic-password"),
                call(self.config, self.args, password="synthetic-password"),
                call(self.config, self.args, password="synthetic-password"),
                call(self.config, self.args, password="synthetic-password"),
                call(self.config, self.args, password="synthetic-password"),
            ],
        )
        self.assertEqual(
            sleep.call_args_list,
            [call(2), call(4), call(6), call(6), call(2)],
        )
        self.assertIn('"uploaded": 1', stdout.getvalue())
        self.assertIn("retrying after 2 seconds", stderr.getvalue())
        self.assertIn("retrying after 4 seconds", stderr.getvalue())
        self.assertIn("retrying after 6 seconds", stderr.getvalue())
        self.assertNotIn("synthetic-password", stdout.getvalue() + stderr.getvalue())

    def test_sync_once_returns_failure_without_replaying_cycle(self) -> None:
        self.args.once = True
        with (
            patch.object(cli, "_load", return_value=self.config),
            patch.object(cli, "_password", return_value="synthetic-password") as password,
            patch.object(cli, "_run_cycle", side_effect=ConnectionError("offline")) as run_cycle,
            redirect_stderr(StringIO()),
        ):
            result = cli._handle_sync(self.args)

        self.assertEqual(result, 1)
        password.assert_called_once_with(self.config, self.args)
        run_cycle.assert_called_once_with(
            self.config, self.args, password="synthetic-password"
        )

    def test_list_libraries_exposes_safe_auth_diagnostics_flag(self) -> None:
        args = cli.build_parser().parse_args(
            [
                "--config",
                "config.json",
                "list-libraries",
                "--safe-auth-diagnostics",
            ]
        )

        self.assertIs(args.safe_auth_diagnostics, True)

    def test_sync_exposes_safe_auth_diagnostics_flag(self) -> None:
        args = cli.build_parser().parse_args(
            ["--config", "config.json", "sync", "--once", "--safe-auth-diagnostics"]
        )

        self.assertIs(args.safe_auth_diagnostics, True)

    def test_configure_exposes_versioned_sync_mode(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            config_path = Path(temporary) / "config.json"
            args = cli.build_parser().parse_args(
                [
                    "--config",
                    str(config_path),
                    "configure",
                    "--server-url",
                    "https://sync.example.invalid",
                    "--username",
                    "synthetic-user",
                    "--local-root",
                    str(Path(temporary) / "local"),
                    "--remote-root-docid",
                    "gns://versioned-root",
                    "--sync-mode",
                    "versioned",
                ]
            )

            with redirect_stdout(StringIO()):
                self.assertEqual(cli._handle_configure(args), 0)

            self.assertEqual(load_config(config_path).sync_mode, "versioned")

    def test_versioned_sync_cli_exchanges_new_files_between_independent_instances(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            local_a = root / "client-a"
            local_b = root / "client-b"
            config_a = root / "client-a.json"
            config_b = root / "client-b.json"
            local_a.mkdir()
            local_b.mkdir()
            remote = _MemoryRemote()
            configure_stdout = StringIO()
            with (
                patch.object(cli, "_configure_logging"),
                redirect_stdout(configure_stdout),
            ):
                for config_path, local_root in ((config_a, local_a), (config_b, local_b)):
                    self.assertEqual(
                        cli.main(
                            [
                                "--config",
                                str(config_path),
                                "configure",
                                "--server-url",
                                "https://sync.example.invalid",
                                "--username",
                                "synthetic-user",
                                "--local-root",
                                str(local_root),
                                "--remote-root-docid",
                                "gns://versioned-root",
                                "--sync-mode",
                                "versioned",
                                "--poll-interval",
                                "2",
                            ]
                        ),
                        0,
                    )

            self.assertEqual(load_config(config_a).local_root, str(local_a))
            self.assertEqual(load_config(config_b).local_root, str(local_b))
            (local_a / "photos").mkdir()
            (local_a / "photos" / "日落.jpg").write_bytes(b"from client A")
            (local_b / "client-b.txt").write_bytes(b"from client B")

            clients: list[_MemoryAnyShareClient] = []

            def make_client(*_args: object, **_kwargs: object) -> _MemoryAnyShareClient:
                client = _MemoryAnyShareClient(remote)
                clients.append(client)
                return client

            def sync_once(config_path: Path, state_path: Path) -> dict[str, int]:
                output = StringIO()
                with (
                    patch.object(cli, "default_state_path", return_value=state_path),
                    redirect_stdout(output),
                    redirect_stderr(StringIO()),
                ):
                    self.assertEqual(
                        cli.main(
                            [
                                "--config",
                                str(config_path),
                                "sync",
                                "--once",
                                "--credential-source",
                                "environment",
                                "--password-env",
                                "AS_BIDIR_PASSWORD",
                            ]
                        ),
                        0,
                    )
                return json.loads(output.getvalue())

            with (
                patch.object(cli, "_configure_logging"),
                patch.object(cli, "_make_client", side_effect=make_client),
                patch.dict(os.environ, {"AS_BIDIR_PASSWORD": "synthetic-password"}),
            ):
                first_a = sync_once(config_a, root / "state-a.sqlite3")
                first_b = sync_once(config_b, root / "state-b.sqlite3")
                second_a = sync_once(config_a, root / "state-a.sqlite3")

            self.assertEqual(
                first_a,
                {
                    "published": 1,
                    "downloaded": 0,
                    "unchanged": 0,
                    "reconciled": 0,
                    "conflicts": 0,
                    "failed": 0,
                    "pending": 0,
                },
            )
            self.assertEqual(
                first_b,
                {
                    "published": 1,
                    "downloaded": 1,
                    "unchanged": 0,
                    "reconciled": 0,
                    "conflicts": 0,
                    "failed": 0,
                    "pending": 0,
                },
            )
            self.assertEqual(
                second_a,
                {
                    "published": 0,
                    "downloaded": 1,
                    "unchanged": 1,
                    "reconciled": 0,
                    "conflicts": 0,
                    "failed": 0,
                    "pending": 0,
                },
            )
            self.assertEqual((local_b / "photos" / "日落.jpg").read_bytes(), b"from client A")
            self.assertEqual((local_a / "client-b.txt").read_bytes(), b"from client B")
            self.assertEqual(len(clients), 3)
            self.assertEqual(len({id(client) for client in clients}), 3)
            self.assertTrue(all(client._session.closed for client in clients))

    def test_direct_sync_refuses_versioned_root_before_state_or_file_write(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            publisher_root = root / "publisher"
            direct_root = root / "direct"
            publisher_root.mkdir()
            direct_root.mkdir()
            remote = _MemoryRemote()
            client = _MemoryAnyShareClient(remote)
            versioned = replace(
                self.config,
                local_root=str(publisher_root),
                sync_mode="versioned",
                remote_root_docid="gns://versioned-root",
            )
            direct = replace(
                versioned,
                local_root=str(direct_root),
                sync_mode="direct",
            )
            (publisher_root / "logical.txt").write_bytes(b"published logical file")
            args = SimpleNamespace(safe_auth_diagnostics=False)
            with (
                patch.object(cli, "_make_client", return_value=client),
                patch.object(cli, "default_state_path", return_value=root / "versioned.sqlite3"),
            ):
                cli._run_cycle(versioned, args, password="synthetic-password")
            files_before = dict(remote.files)

            with (
                patch.object(cli, "_make_client", return_value=client),
                patch.object(
                    cli,
                    "default_state_path",
                    side_effect=AssertionError("state opened before layout guard"),
                ),
            ):
                with self.assertRaises(VersionLayoutError):
                    cli._run_cycle(direct, args, password="synthetic-password")

            self.assertEqual(remote.files, files_before)
            self.assertEqual(FilesystemEndpoint(direct_root).list_files(), [])

    def test_direct_sync_still_imports_an_ordinary_remote_file(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            local_root = root / "direct"
            local_root.mkdir()
            state_path = root / "state" / "direct.sqlite3"
            remote = _MemoryRemote()
            client = _MemoryAnyShareClient(remote)
            client.upload_bytes(
                "gns://versioned-root",
                "ordinary.txt",
                b"ordinary direct content",
                ondup=0,
            )
            direct = replace(
                self.config,
                local_root=str(local_root),
                sync_mode="direct",
                remote_root_docid="gns://versioned-root",
            )
            args = SimpleNamespace(safe_auth_diagnostics=False)

            with (
                patch.object(cli, "_make_client", return_value=client),
                patch.object(cli, "default_state_path", return_value=state_path),
            ):
                result = cli._run_cycle(direct, args, password="synthetic-password")

            self.assertEqual(result["downloaded"], 1)
            self.assertEqual(
                (local_root / "ordinary.txt").read_bytes(),
                b"ordinary direct content",
            )


if __name__ == "__main__":
    unittest.main()
