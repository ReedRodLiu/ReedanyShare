"""Command line entry points for AnyShare Bidir Sync."""

from __future__ import annotations

import argparse
import getpass
import json
import logging
from logging.handlers import RotatingFileHandler
import os
import re
import sys
import time
from pathlib import Path
from typing import Callable

from .anyshare_endpoint import (
    AnyShareEndpoint,
    make_anyshare_client,
    owned_libraries,
)
from .config import (
    UserConfig,
    app_data_directory,
    default_config_path,
    default_log_path,
    default_state_path,
    load_config,
    save_config,
)
from .credentials import WindowsCredentialStore
from .engine import SyncEngine
from .filesystem import FilesystemEndpoint
from .state import RemoteWriteIntents, SyncState, VersionPublishIntents
from .versioned import (
    VersionStore,
    VersionSyncEngine,
    build_version_catalog,
    fetch_verified_version,
    format_version_diagnostics,
    publish_version_file,
)


_LOGGER = logging.getLogger("anyshare_bidir_sync")
_MAX_RETRY_DELAY_SECONDS = 300


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="AnyShareBidirSync",
        description="Synchronize a local directory with a configured AnyShare directory.",
    )
    parser.add_argument("--config", type=Path, help="user configuration file")
    commands = parser.add_subparsers(dest="command", required=True)

    configure = commands.add_parser("configure", help="write non-secret sync settings")
    configure.add_argument("--server-url", required=True, help="AnyShare HTTPS origin")
    configure.add_argument("--username", required=True, help="AnyShare user account name")
    configure.add_argument("--local-root", required=True, help="absolute local sync directory")
    configure.add_argument(
        "--auth-mode",
        choices=("eac-user", "web-oauth"),
        default="eac-user",
        help="normal client username/password API flow (default) or web OAuth flow",
    )
    configure.add_argument(
        "--sync-mode",
        choices=("direct", "versioned"),
        default="direct",
        help="direct same-name files (default) or version records in a dedicated remote directory",
    )
    configure.add_argument("--remote-root-docid", help="AnyShare gns:// directory id")
    configure.add_argument("--ca-bundle", help="optional PEM CA bundle for this server")
    configure.add_argument(
        "--tls-pinned-leaf-certificate",
        help="optional exact server leaf certificate PEM used as the sole trust anchor",
    )
    configure.add_argument(
        "--tls-pinned-leaf-sha256",
        help="SHA-256 of the pinned server leaf certificate in DER form",
    )
    configure.add_argument(
        "--connect-to-host",
        help="explicit IP target for a pinned HTTPS origin whose certificate SAN differs from its route",
    )
    configure.add_argument("--poll-interval", type=int, default=30)
    configure.add_argument("--max-file-mib", type=int, default=64)
    configure.set_defaults(handler=_handle_configure)

    show = commands.add_parser("show-config", help="show non-secret configuration")
    show.set_defaults(handler=_handle_show_config)

    store = commands.add_parser("credential-store", help="save the password in Windows Credential Manager")
    store.set_defaults(handler=_handle_credential_store)

    clear = commands.add_parser("credential-clear", help="remove the saved password")
    clear.set_defaults(handler=_handle_credential_clear)

    libraries = commands.add_parser("list-libraries", help="independently log in and list owned libraries")
    _add_credential_source(libraries)
    libraries.add_argument(
        "--safe-auth-diagnostics",
        action="store_true",
        help="log web-login route, status, redirect category, and request/response field names only",
    )
    libraries.set_defaults(handler=_handle_list_libraries)

    children = commands.add_parser("list-children", help="inspect folders under one AnyShare directory")
    children.add_argument("--docid", required=True, help="AnyShare gns:// directory id")
    _add_credential_source(children)
    children.set_defaults(handler=_handle_list_children)

    create_acceptance = commands.add_parser(
        "create-acceptance-folder",
        help="create one isolated synthetic-file acceptance folder under the selected parent",
    )
    create_acceptance.add_argument("--parent-docid", required=True)
    create_acceptance.add_argument("--name", required=True)
    _add_credential_source(create_acceptance)
    create_acceptance.set_defaults(handler=_handle_create_acceptance_folder)

    login_test = commands.add_parser("login-test", help="authenticate independently and read the configured directory")
    _add_credential_source(login_test)
    login_test.set_defaults(handler=_handle_login_test)

    sync = commands.add_parser("sync", help="run one sync cycle or keep syncing")
    sync.add_argument("--once", action="store_true", help="run one cycle and exit")
    sync.add_argument("--interval", type=int, help="override the configured interval in seconds")
    _add_credential_source(sync)
    sync.add_argument(
        "--safe-auth-diagnostics",
        action="store_true",
        help="log web-login route, status, redirect category, and request/response field names only",
    )
    sync.set_defaults(handler=_handle_sync)

    pending = commands.add_parser("pending-writes", help="inspect unresolved remote writes locally")
    pending.set_defaults(handler=_handle_pending_writes)

    version_list = commands.add_parser(
        "version-list",
        help="list latest version metadata without reading content objects",
    )
    version_list.add_argument(
        "--local-version-root",
        type=Path,
        help="read from a local versioned protocol directory instead of AnyShare",
    )
    _add_credential_source(version_list)
    version_list.set_defaults(handler=_handle_version_list)

    version_fetch = commands.add_parser(
        "version-fetch",
        help="download and verify one version record's content object atomically",
    )
    version_fetch.add_argument("--record-id", required=True, help="64-hex SHA-256 version record id")
    version_fetch.add_argument("--output", type=Path, required=True, help="destination file path")
    version_fetch.add_argument(
        "--local-version-root",
        type=Path,
        help="read from a local versioned protocol directory instead of AnyShare",
    )
    _add_credential_source(version_fetch)
    version_fetch.set_defaults(handler=_handle_version_fetch)

    version_publish = commands.add_parser(
        "version-publish",
        help="publish one immutable version record and content object for a logical path",
    )
    version_publish.add_argument("--relative-path", required=True, help="logical relative path using / separators")
    version_publish.add_argument("--input", type=Path, required=True, help="source file path containing final complete bytes")
    version_publish.add_argument(
        "--parent-record-id",
        default=None,
        help="64-hex SHA-256 record id of current head when updating an existing path",
    )
    version_publish.add_argument(
        "--local-version-root",
        type=Path,
        help="write to a local versioned protocol directory instead of AnyShare",
    )
    _add_credential_source(version_publish)
    version_publish.set_defaults(handler=_handle_version_publish)

    version_status = commands.add_parser(
        "version-status",
        help="show credential-free versioned sync diagnostics (pending reconcile, conflicts)",
    )
    version_status.add_argument("--state-db", type=Path, required=True, help="versioned SQLite state path")
    version_status.add_argument("--local-root", type=Path, required=True, help="local sync directory path")
    version_status.add_argument("--local-identity", required=True, help="bound local endpoint identity")
    version_status.add_argument("--remote-identity", required=True, help="bound remote endpoint identity")
    version_status.set_defaults(handler=_handle_version_status)

    doctor = commands.add_parser("doctor", help="check configuration and local paths without contacting AnyShare")
    doctor.set_defaults(handler=_handle_doctor)
    return parser


def _add_credential_source(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--credential-source",
        choices=("auto", "prompt", "environment"),
        default="auto",
        help="auto uses Windows Credential Manager, then a hidden prompt",
    )
    parser.add_argument(
        "--password-env",
        default="AS_BIDIR_PASSWORD",
        help="environment variable name used only with --credential-source environment",
    )


def _load(args: argparse.Namespace) -> UserConfig:
    return load_config(getattr(args, "config", None))


def _handle_configure(args: argparse.Namespace) -> int:
    config = UserConfig(
        server_url=args.server_url,
        username=args.username,
        local_root=args.local_root,
        auth_mode=args.auth_mode,
        sync_mode=args.sync_mode,
        remote_root_docid=args.remote_root_docid,
        ca_bundle=args.ca_bundle,
        tls_pinned_leaf_certificate=args.tls_pinned_leaf_certificate,
        tls_pinned_leaf_sha256=args.tls_pinned_leaf_sha256,
        connect_to_host=args.connect_to_host,
        poll_interval_seconds=args.poll_interval,
        max_file_mib=args.max_file_mib,
    )
    path = save_config(config, args.config)
    print(f"Configuration saved: {path}")
    print("The configuration contains no password or session token.")
    print("Next: AnyShareBidirSync list-libraries")
    return 0


def _handle_show_config(args: argparse.Namespace) -> int:
    config = _load(args)
    print(json.dumps(config.safe_summary(), ensure_ascii=False, indent=2))
    return 0


def _handle_credential_store(args: argparse.Namespace) -> int:
    config = _load(args)
    first = getpass.getpass("AnyShare password (input is hidden): ")
    second = getpass.getpass("Re-enter password to confirm: ")
    if first != second:
        raise ValueError("password entries did not match")
    WindowsCredentialStore(config.server_url, config.username).store_password(first)
    print("Password saved in the current Windows user's Credential Manager.")
    return 0


def _handle_credential_clear(args: argparse.Namespace) -> int:
    config = _load(args)
    removed = WindowsCredentialStore(config.server_url, config.username).delete()
    print("Saved password removed." if removed else "No saved password was present.")
    return 0


def _password(config: UserConfig, args: argparse.Namespace) -> str:
    source = getattr(args, "credential_source", "auto")
    if source == "environment":
        name = getattr(args, "password_env", "AS_BIDIR_PASSWORD")
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
            raise ValueError("password environment variable name is invalid")
        value = os.environ.get(name)
        if not value:
            raise ValueError("the selected password environment variable is not set")
        return value
    if source == "auto":
        try:
            stored = WindowsCredentialStore(config.server_url, config.username).read_password()
        except OSError:
            stored = None
        if stored:
            return stored
    value = getpass.getpass("AnyShare password (input is hidden): ")
    if not value:
        raise ValueError("password must not be empty")
    return value


def _make_client(
    config: UserConfig,
    args: argparse.Namespace,
    *,
    root_docid: str | None = None,
    password: str | None = None,
):
    if password is None:
        password = _password(config, args)
    return make_anyshare_client(
        server_url=config.server_url,
        username=config.username,
        password=password,
        auth_mode=config.auth_mode,
        root_docid=root_docid or config.remote_root_docid or "gns://temporary-config-only",
        ca_bundle=config.ca_bundle,
        tls_pinned_leaf_certificate=config.tls_pinned_leaf_certificate,
        tls_pinned_leaf_sha256=config.tls_pinned_leaf_sha256,
        connect_to_host=config.connect_to_host,
        max_file_bytes=config.max_file_mib * 1024 * 1024,
        safe_auth_diagnostics=getattr(args, "safe_auth_diagnostics", False),
    )


def _with_client(config: UserConfig, args: argparse.Namespace, action: Callable[[object], int], *, root_docid: str | None = None) -> int:
    client = _make_client(config, args, root_docid=root_docid)
    try:
        client.authenticate()
        return action(client)
    finally:
        session = getattr(client, "_session", None)
        if session is not None:
            session.close()


def _handle_list_libraries(args: argparse.Namespace) -> int:
    config = _load(args)

    def action(client: object) -> int:
        libraries = owned_libraries(client)
        print(json.dumps(libraries, ensure_ascii=False, indent=2))
        return 0

    return _with_client(config, args, action)


def _handle_list_children(args: argparse.Namespace) -> int:
    docid = args.docid
    if not docid.startswith("gns://"):
        raise ValueError("docid must begin with gns://")
    config = _load(args)

    def action(client: object) -> int:
        listing = client.list_dir(docid)
        dirs = listing.get("dirs", [])
        files = listing.get("files", [])
        if not isinstance(dirs, list) or not isinstance(files, list):
            raise ValueError("directory listing shape is invalid")
        folders = []
        for item in dirs:
            if isinstance(item, dict):
                folders.append({"name": item.get("name", ""), "docid": item.get("docid") or item.get("id")})
        print(json.dumps({"folders": folders, "file_count": len(files)}, ensure_ascii=False, indent=2))
        return 0

    return _with_client(config, args, action, root_docid=docid)


def _handle_create_acceptance_folder(args: argparse.Namespace) -> int:
    if not args.parent_docid.startswith("gns://"):
        raise ValueError("parent docid must begin with gns://")
    if not re.fullmatch(r"Codex-Sync-Acceptance-[A-Za-z0-9-]{1,40}", args.name):
        raise ValueError("acceptance folder name must use Codex-Sync-Acceptance-<short-id>")
    config = _load(args)

    def action(client: object) -> int:
        docid = client.ensure_dir(args.parent_docid, args.name)
        print(json.dumps({"name": args.name, "docid": docid}, ensure_ascii=False))
        return 0

    return _with_client(config, args, action, root_docid=args.parent_docid)


def _require_remote_root(config: UserConfig) -> str:
    if not config.remote_root_docid:
        raise ValueError("remote root is not configured; use configure --remote-root-docid")
    return config.remote_root_docid


def _handle_login_test(args: argparse.Namespace) -> int:
    config = _load(args)
    root_docid = _require_remote_root(config)

    def action(client: object) -> int:
        listing = client.list_dir(root_docid)
        dirs = listing.get("dirs", [])
        files = listing.get("files", [])
        print(json.dumps({"authenticated": True, "root_docid": root_docid, "folder_count": len(dirs), "file_count": len(files)}, ensure_ascii=False))
        return 0

    return _with_client(config, args, action, root_docid=root_docid)


def _handle_pending_writes(args: argparse.Namespace) -> int:
    config = _load(args)
    root_docid = _require_remote_root(config)
    local = FilesystemEndpoint(config.local_root, max_file_bytes=config.max_file_mib * 1024 * 1024)
    remote_identity = f"anyshare:{config.server_url}:{root_docid}"
    intents = RemoteWriteIntents(
        SyncState(default_state_path(config.sync_mode)),
        local.identity,
        remote_identity,
    ).pending()
    files = [
        {"path": path, "desired_sha256": intent.desired_sha256,
         "expected_sha256": intent.expected_sha256, "created_at": intent.created_at}
        for path, intent in sorted(intents.items())
    ]
    print(json.dumps({"count": len(files), "files": files}, ensure_ascii=False))
    return 0


def _run_cycle(
    config: UserConfig,
    args: argparse.Namespace,
    *,
    password: str | None = None,
) -> dict[str, object]:
    root_docid = _require_remote_root(config)
    client = _make_client(config, args, root_docid=root_docid, password=password)
    try:
        client.authenticate()
        local = FilesystemEndpoint(
            config.local_root,
            max_file_bytes=config.max_file_mib * 1024 * 1024,
        )
        remote = AnyShareEndpoint(client, root_docid)
        if config.sync_mode == "versioned":
            state = SyncState(default_state_path(config.sync_mode))
            intents = VersionPublishIntents(state, local.identity, remote.identity)
            result = VersionSyncEngine(
                local, VersionStore(remote), state
            ).sync_once(
                preserve_conflicts=True,
                isolate_failures=True,
                intents=intents,
            )
            counts = {
                "published": len(result.published),
                "downloaded": len(result.downloaded),
                "unchanged": len(result.unchanged),
                "reconciled": len(result.reconciled),
                "conflicts": len(result.conflicts),
                "failed": len(result.failed),
                "pending": len(result.pending),
            }
            for failed_path, error_name in result.failed:
                _LOGGER.warning(
                    "versioned sync file failed (path=%s error=%s); other files continue",
                    failed_path,
                    error_name,
                )
            for conflict_path in result.conflicts:
                _LOGGER.warning("versioned sync conflict preserved (path=%s)", conflict_path)
        else:
            VersionStore(remote).assert_direct_mode_compatible()
            state = SyncState(default_state_path(config.sync_mode))
            result = SyncEngine(local, remote, state).sync_once()
            counts = {
                "uploaded": len(result.uploaded),
                "downloaded": len(result.downloaded),
                "new_conflicts": len(result.new_conflicts),
                "frozen_conflicts": len(result.frozen_conflicts),
                "resolved_conflicts": len(result.resolved_conflicts),
                "unchanged": len(result.unchanged),
            }
        _LOGGER.info("sync cycle completed: %s", json.dumps(counts, sort_keys=True))
        return counts
    finally:
        session = getattr(client, "_session", None)
        if session is not None:
            session.close()


def _handle_sync(args: argparse.Namespace) -> int:
    config = _load(args)
    interval = args.interval if args.interval is not None else config.poll_interval_seconds
    if isinstance(interval, bool) or not 2 <= interval <= 3600:
        raise ValueError("sync interval must be between 2 and 3600 seconds")
    password = _password(config, args)
    retry_delay = interval
    max_retry_delay = max(interval, _MAX_RETRY_DELAY_SECONDS)
    while True:
        sleep_delay = interval
        try:
            counts = _run_cycle(config, args, password=password)
        except KeyboardInterrupt:
            raise
        except Exception as exc:
            _LOGGER.warning("sync cycle failed (%s)", type(exc).__name__)
            if args.once:
                return 1
            sleep_delay = retry_delay
            retry_delay = min(max_retry_delay, max(interval, retry_delay * 2))
            print(
                f"Sync cycle failed ({type(exc).__name__}); retrying after {sleep_delay} seconds.",
                file=sys.stderr,
            )
        else:
            retry_delay = interval
            print(json.dumps(counts, ensure_ascii=False))
            if args.once:
                return 0
        if args.once:
            return 1
        time.sleep(sleep_delay)


def _handle_version_list(args: argparse.Namespace) -> int:
    if args.local_version_root is not None:
        if not args.local_version_root.is_dir():
            raise FileNotFoundError("local version root does not exist")
        store = VersionStore(FilesystemEndpoint(args.local_version_root))
        print(json.dumps(build_version_catalog(store), ensure_ascii=False))
        return 0
    config = _load(args)
    root_docid = _require_remote_root(config)

    def action(client: object) -> int:
        store = VersionStore(AnyShareEndpoint(client, root_docid))
        print(json.dumps(build_version_catalog(store), ensure_ascii=False))
        return 0

    return _with_client(config, args, action, root_docid=root_docid)


def _handle_version_fetch(args: argparse.Namespace) -> int:
    if args.local_version_root is not None:
        if not args.local_version_root.is_dir():
            raise FileNotFoundError("local version root does not exist")
        store = VersionStore(FilesystemEndpoint(args.local_version_root))
        record = fetch_verified_version(store, args.record_id, args.output)
        print(
            json.dumps(
                {
                    "record_id": record.record_id,
                    "relative_path": record.relative_path,
                    "sha256": record.sha256,
                    "size": record.size,
                },
                ensure_ascii=False,
            )
        )
        return 0
    config = _load(args)
    root_docid = _require_remote_root(config)

    def action(client: object) -> int:
        store = VersionStore(AnyShareEndpoint(client, root_docid))
        record = fetch_verified_version(store, args.record_id, args.output)
        print(
            json.dumps(
                {
                    "record_id": record.record_id,
                    "relative_path": record.relative_path,
                    "sha256": record.sha256,
                    "size": record.size,
                },
                ensure_ascii=False,
            )
        )
        return 0

    return _with_client(config, args, action, root_docid=root_docid)


def _format_version_record(record: object) -> str:
    return json.dumps(
        {
            "record_id": record.record_id,
            "relative_path": record.relative_path,
            "parent_record_id": record.parent_record_id,
            "sha256": record.sha256,
            "size": record.size,
            "record_name": record.record_name,
            "content_name": record.content_name,
        },
        ensure_ascii=False,
    )


def _handle_version_publish(args: argparse.Namespace) -> int:
    data = args.input.read_bytes()
    if args.local_version_root is not None:
        if not args.local_version_root.is_dir():
            raise FileNotFoundError("local version root does not exist")
        store = VersionStore(FilesystemEndpoint(args.local_version_root))
        record = publish_version_file(
            store,
            args.relative_path,
            data,
            parent_record_id=args.parent_record_id,
        )
        print(_format_version_record(record))
        return 0
    config = _load(args)
    root_docid = _require_remote_root(config)

    def action(client: object) -> int:
        store = VersionStore(AnyShareEndpoint(client, root_docid))
        record = publish_version_file(
            store,
            args.relative_path,
            data,
            parent_record_id=args.parent_record_id,
        )
        print(_format_version_record(record))
        return 0

    return _with_client(config, args, action, root_docid=root_docid)


def _handle_version_status(args: argparse.Namespace) -> int:
    state = SyncState(args.state_db)
    intents = VersionPublishIntents(state, args.local_identity, args.remote_identity)
    conflict_root = Path(args.local_root) / ".anyshare-sync-conflicts"
    copies: list[str] = []
    if conflict_root.is_dir():
        for candidate in conflict_root.rglob("*"):
            if candidate.is_file():
                copies.append(candidate.relative_to(args.local_root).as_posix())
    report = format_version_diagnostics(intents=intents, conflict_copy_paths=copies)
    print(json.dumps(report, ensure_ascii=False))
    return 0


def _handle_doctor(args: argparse.Namespace) -> int:
    config = _load(args)
    local_root = Path(config.local_root)
    state_path = default_state_path(config.sync_mode)
    if local_root == state_path or local_root in state_path.parents:
        raise ValueError("state database must be outside the local sync directory")
    report = config.safe_summary()
    report.update(
        {
            "config_path": str(Path(args.config) if args.config else default_config_path()),
            "state_path": str(state_path),
            "log_path": str(default_log_path()),
            "local_root_exists": local_root.exists(),
            "local_root_is_directory": local_root.is_dir(),
            "network_checked": False,
        }
    )
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


def _configure_logging() -> None:
    log_path = default_log_path()
    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        handler = RotatingFileHandler(
            log_path,
            maxBytes=2 * 1024 * 1024,
            backupCount=4,
            encoding="utf-8",
        )
    except OSError:
        logging.basicConfig(level=logging.INFO, stream=sys.stderr, format="%(asctime)s %(levelname)s %(message)s")
        return
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    _LOGGER.setLevel(logging.INFO)
    _LOGGER.addHandler(handler)


def main(argv: list[str] | None = None) -> int:
    _configure_logging()
    parser = build_parser()
    args = parser.parse_args(argv)
    handler = getattr(args, "handler", None)
    if not callable(handler):
        parser.error("a command is required")
    try:
        return int(handler(args))
    except KeyboardInterrupt:
        _LOGGER.info("operation interrupted by user")
        print("Stopped.", file=sys.stderr)
        return 130
    except Exception as exc:
        _LOGGER.error("operation failed (%s)", type(exc).__name__)
        print(
            f"Operation failed ({type(exc).__name__}); error details were omitted to protect credentials.",
            file=sys.stderr,
        )
        return 1
