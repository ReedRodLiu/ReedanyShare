"""User-scoped, non-secret configuration for the Windows sync application."""

from __future__ import annotations

import json
import ipaddress
import os
import re
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit


_CONFIG_VERSION = 1
_AUTH_MODES = {"eac-user", "web-oauth"}
_SYNC_MODES = {"direct", "versioned"}


def app_data_directory() -> Path:
    """Return the per-user application data directory without creating it."""

    local = os.environ.get("LOCALAPPDATA")
    if local:
        return Path(local) / "AnyShareBidirSync"
    roaming = os.environ.get("APPDATA")
    if roaming:
        return Path(roaming) / "AnyShareBidirSync"
    return Path.home() / ".anyshare-bidir-sync"


def default_config_path() -> Path:
    return app_data_directory() / "config.json"


def default_state_path(sync_mode: str = "direct") -> Path:
    if sync_mode == "direct":
        return app_data_directory() / "state.sqlite3"
    if sync_mode == "versioned":
        return app_data_directory() / "state.versioned.sqlite3"
    raise ValueError("sync mode must be 'direct' or 'versioned'")


def default_log_path() -> Path:
    return app_data_directory() / "logs" / "sync.log"


def canonical_server_origin(value: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("server URL is required")
    parsed = urlsplit(value.strip())
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise ValueError("server URL must use HTTPS and include a host")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("server URL must not contain credentials, query, or fragment")
    if parsed.path not in ("", "/"):
        raise ValueError("server URL must be an origin without a path")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("server URL contains an invalid port") from exc
    host = parsed.hostname.lower()
    netloc = f"[{host}]" if ":" in host else host
    if port is not None and port != 443:
        netloc = f"{netloc}:{port}"
    return urlunsplit(("https", netloc, "", "", ""))


@dataclass(frozen=True)
class UserConfig:
    server_url: str
    username: str
    local_root: str
    auth_mode: str = "eac-user"
    remote_root_docid: str | None = None
    ca_bundle: str | None = None
    tls_pinned_leaf_certificate: str | None = None
    tls_pinned_leaf_sha256: str | None = None
    connect_to_host: str | None = None
    poll_interval_seconds: int = 30
    max_file_mib: int = 64
    version: int = _CONFIG_VERSION
    sync_mode: str = "direct"

    def __post_init__(self) -> None:
        object.__setattr__(self, "server_url", canonical_server_origin(self.server_url))
        if not isinstance(self.username, str) or not self.username.strip():
            raise ValueError("username is required")
        if not isinstance(self.local_root, str) or not self.local_root.strip():
            raise ValueError("local root is required")
        if self.auth_mode not in _AUTH_MODES:
            raise ValueError("authentication mode must be 'eac-user' or 'web-oauth'")
        if self.sync_mode not in _SYNC_MODES:
            raise ValueError("sync mode must be 'direct' or 'versioned'")
        local = Path(self.local_root).expanduser()
        if not local.is_absolute():
            raise ValueError("local root must be an absolute path")
        object.__setattr__(self, "local_root", str(local.resolve(strict=False)))
        if self.remote_root_docid is not None:
            if not isinstance(self.remote_root_docid, str) or not self.remote_root_docid.startswith("gns://"):
                raise ValueError("remote root must be an AnyShare gns:// document id")
        if self.sync_mode == "versioned" and self.remote_root_docid is None:
            raise ValueError("versioned sync requires a dedicated remote root")
        if self.ca_bundle is not None:
            ca = Path(self.ca_bundle).expanduser()
            if not ca.is_absolute():
                raise ValueError("CA bundle path must be absolute")
            object.__setattr__(self, "ca_bundle", str(ca.resolve(strict=False)))
        pin_values = (
            self.tls_pinned_leaf_certificate,
            self.tls_pinned_leaf_sha256,
            self.connect_to_host,
        )
        if any(value is not None for value in pin_values):
            if any(value is None for value in pin_values):
                raise ValueError("pinned TLS certificate, SHA-256, and connect target must be configured together")
            if self.ca_bundle is not None:
                raise ValueError("configure either a CA bundle or a pinned leaf certificate, not both")
            certificate = Path(self.tls_pinned_leaf_certificate).expanduser()
            if not certificate.is_absolute():
                raise ValueError("pinned TLS certificate path must be absolute")
            object.__setattr__(
                self,
                "tls_pinned_leaf_certificate",
                str(certificate.resolve(strict=False)),
            )
            fingerprint = self.tls_pinned_leaf_sha256
            if not isinstance(fingerprint, str) or not re.fullmatch(r"[0-9A-Fa-f]{64}", fingerprint):
                raise ValueError("pinned TLS SHA-256 must contain 64 hexadecimal characters")
            object.__setattr__(self, "tls_pinned_leaf_sha256", fingerprint.lower())
            target = self.connect_to_host
            if not isinstance(target, str) or not target.strip():
                raise ValueError("pinned TLS connect target must be an IP address")
            try:
                normalized_target = ipaddress.ip_address(target.strip())
            except ValueError as exc:
                raise ValueError("pinned TLS connect target must be an IP address") from exc
            if getattr(normalized_target, "scope_id", None):
                raise ValueError("pinned TLS connect target must not include an IPv6 scope id")
            object.__setattr__(self, "connect_to_host", normalized_target.compressed)
        if isinstance(self.poll_interval_seconds, bool) or not isinstance(self.poll_interval_seconds, int):
            raise ValueError("poll interval must be an integer")
        if not 2 <= self.poll_interval_seconds <= 3600:
            raise ValueError("poll interval must be between 2 and 3600 seconds")
        if isinstance(self.max_file_mib, bool) or not isinstance(self.max_file_mib, int):
            raise ValueError("maximum file size must be an integer number of MiB")
        if not 1 <= self.max_file_mib <= 256:
            raise ValueError("maximum file size must be between 1 and 256 MiB")
        if self.version != _CONFIG_VERSION:
            raise ValueError("unsupported configuration version")

    def safe_summary(self) -> dict[str, object]:
        return {
            "server_url": self.server_url,
            "username_configured": bool(self.username),
            "local_root": self.local_root,
            "auth_mode": self.auth_mode,
            "sync_mode": self.sync_mode,
            "versioned_sync": self.sync_mode == "versioned",
            "remote_root_configured": self.remote_root_docid is not None,
            "poll_interval_seconds": self.poll_interval_seconds,
            "max_file_mib": self.max_file_mib,
            "tls_verification": True,
            "custom_ca_configured": self.ca_bundle is not None,
            "pinned_tls_configured": self.tls_pinned_leaf_certificate is not None,
            "mapped_connect_target_configured": self.connect_to_host is not None,
            "version": self.version,
        }


def load_config(path: str | os.PathLike[str] | None = None) -> UserConfig:
    config_path = Path(path) if path is not None else default_config_path()
    try:
        raw = json.loads(config_path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise FileNotFoundError("configuration is missing; run 'configure' first") from None
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("configuration file could not be read") from exc
    if not isinstance(raw, dict):
        raise ValueError("configuration must be a JSON object")
    allowed = {
        "version",
        "server_url",
        "username",
        "local_root",
        "auth_mode",
        "sync_mode",
        "remote_root_docid",
        "ca_bundle",
        "tls_pinned_leaf_certificate",
        "tls_pinned_leaf_sha256",
        "connect_to_host",
        "poll_interval_seconds",
        "max_file_mib",
    }
    if set(raw) - allowed:
        raise ValueError("configuration contains unsupported fields")
    try:
        return UserConfig(**raw)
    except TypeError as exc:
        raise ValueError("configuration is missing required fields") from exc


def save_config(config: UserConfig, path: str | os.PathLike[str] | None = None) -> Path:
    config_path = Path(path) if path is not None else default_config_path()
    config_path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(asdict(config), ensure_ascii=False, indent=2) + "\n"
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=".config-", suffix=".tmp", dir=str(config_path.parent)
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, config_path)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
    return config_path
