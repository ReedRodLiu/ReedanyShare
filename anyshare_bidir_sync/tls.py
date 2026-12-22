"""Strict TLS helpers for the independent AnyShare web session."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import ssl
from functools import partial
from pathlib import Path
from urllib.parse import urlsplit

import requests
from urllib3.connection import HTTPSConnection
from urllib3.connectionpool import HTTPSConnectionPool
from urllib3.poolmanager import PoolManager


def _certificate_der_and_fingerprint(path: Path) -> tuple[bytes, str]:
    try:
        pem = path.read_text(encoding="ascii")
        der = ssl.PEM_cert_to_DER_cert(pem)
    except (OSError, UnicodeError, ValueError) as exc:
        raise ValueError("pinned TLS certificate could not be read") from exc
    if not isinstance(der, bytes):
        # CPython returns bytes; this protects alternate implementations.
        der = bytes.fromhex(der)
    return der, hashlib.sha256(der).hexdigest()


def _normalize_ip(value: str, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label} must be an IP address")
    try:
        parsed = ipaddress.ip_address(value.strip())
    except ValueError as exc:
        raise ValueError(f"{label} must be an IP address") from exc
    if getattr(parsed, "scope_id", None):
        raise ValueError(f"{label} must not include an IPv6 scope id")
    return parsed.compressed


def _pinned_ssl_context(certificate_path: str | Path, expected_sha256: str) -> ssl.SSLContext:
    path = Path(certificate_path)
    if not path.is_absolute() or not path.is_file():
        raise ValueError("pinned TLS certificate path must name an existing absolute file")
    if not isinstance(expected_sha256, str) or len(expected_sha256) != 64:
        raise ValueError("pinned TLS SHA-256 must contain 64 hexadecimal characters")
    try:
        expected = bytes.fromhex(expected_sha256)
    except ValueError as exc:
        raise ValueError("pinned TLS SHA-256 must contain 64 hexadecimal characters") from exc
    if len(expected) != 32:
        raise ValueError("pinned TLS SHA-256 must contain 64 hexadecimal characters")

    der, actual_hex = _certificate_der_and_fingerprint(path)
    if not hmac.compare_digest(bytes.fromhex(actual_hex), expected):
        raise ValueError("pinned TLS certificate does not match its configured SHA-256")
    if not hasattr(ssl, "VERIFY_X509_PARTIAL_CHAIN"):
        raise RuntimeError("this Python TLS runtime cannot enforce a leaf certificate pin")

    # A fresh TLS_CLIENT context has no ambient trust roots. The exact pinned
    # server leaf is the sole trust anchor, and hostname matching stays on.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.verify_mode = ssl.CERT_REQUIRED
    context.check_hostname = True
    context.hostname_checks_common_name = False
    context.load_verify_locations(cafile=str(path))
    context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    return context


class _ConnectToHTTPSConnection(HTTPSConnection):
    """Connect to one IP while retaining the URL host for TLS and HTTP."""

    def __init__(self, *args, connect_to_host: str, **kwargs) -> None:
        self._connect_to_host = connect_to_host
        super().__init__(*args, **kwargs)

    def _new_conn(self):
        original_host = self.host
        self.host = self._connect_to_host
        try:
            return super()._new_conn()
        finally:
            self.host = original_host


class _ConnectToHTTPSConnectionPool(HTTPSConnectionPool):
    ConnectionCls = _ConnectToHTTPSConnection

    def __init__(self, host, port=None, *, connect_to_host: str, **kwargs) -> None:
        super().__init__(host, port, connect_to_host=connect_to_host, **kwargs)


class _MappedPoolManager(PoolManager):
    def __init__(self, *args, connect_to_host: str, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.pool_classes_by_scheme = dict(self.pool_classes_by_scheme)
        self.pool_classes_by_scheme["https"] = partial(
            _ConnectToHTTPSConnectionPool,
            connect_to_host=connect_to_host,
        )


class PinnedOriginAdapter(requests.adapters.HTTPAdapter):
    """Strictly validate one pinned leaf and SAN, with an explicit TCP map."""

    def __init__(
        self,
        *,
        origin: str,
        certificate_path: str | Path,
        certificate_sha256: str,
        connect_to_host: str,
    ) -> None:
        parsed = urlsplit(origin)
        if parsed.scheme != "https" or not parsed.hostname or parsed.path not in ("", "/"):
            raise ValueError("pinned TLS origin must be an HTTPS origin")
        self._origin = origin.rstrip("/")
        self._connect_to_host = _normalize_ip(connect_to_host, "connect target")
        self._ssl_context = _pinned_ssl_context(certificate_path, certificate_sha256)
        super().__init__(max_retries=0)

    def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs) -> None:
        self._pool_connections = connections
        self._pool_maxsize = maxsize
        self._pool_block = block
        self.poolmanager = _MappedPoolManager(
            num_pools=connections,
            maxsize=maxsize,
            block=block,
            ssl_context=self._ssl_context,
            connect_to_host=self._connect_to_host,
            **pool_kwargs,
        )

    def build_connection_pool_key_attributes(self, request, verify, cert=None):
        if verify is not True:
            raise requests.exceptions.SSLError("pinned TLS verification cannot be disabled or replaced")
        if cert is not None:
            raise requests.exceptions.SSLError("client certificates are not configured for this origin")
        parsed = urlsplit(request.url)
        if parsed.scheme != "https" or self._origin_for(parsed) != self._origin:
            raise requests.exceptions.InvalidURL("pinned TLS adapter received a different origin")
        host_params, pool_kwargs = super().build_connection_pool_key_attributes(request, True, None)
        pool_kwargs.pop("ca_certs", None)
        pool_kwargs.pop("ca_cert_dir", None)
        pool_kwargs["cert_reqs"] = ssl.CERT_REQUIRED
        pool_kwargs["ssl_context"] = self._ssl_context
        return host_params, pool_kwargs

    def cert_verify(self, conn, url, verify, cert) -> None:
        if verify is not True or cert is not None:
            raise requests.exceptions.SSLError("pinned TLS verification cannot be changed")
        conn.cert_reqs = ssl.CERT_REQUIRED
        conn.ca_certs = None
        conn.ca_cert_dir = None

    def get_connection_with_tls_context(self, request, verify, proxies=None, cert=None):
        if requests.adapters.select_proxy(request.url, proxies):
            raise requests.exceptions.ProxyError("pinned AnyShare connections require the configured direct route")
        return super().get_connection_with_tls_context(request, verify, proxies, cert)

    @staticmethod
    def _origin_for(parsed) -> str:
        host = parsed.hostname.lower() if parsed.hostname else ""
        port = parsed.port
        netloc = f"[{host}]" if ":" in host else host
        if port is not None and port != 443:
            netloc = f"{netloc}:{port}"
        return f"https://{netloc}"


def mount_pinned_origin(
    session,
    *,
    origin: str,
    certificate_path: str | Path,
    certificate_sha256: str,
    connect_to_host: str,
) -> None:
    adapter = PinnedOriginAdapter(
        origin=origin,
        certificate_path=certificate_path,
        certificate_sha256=certificate_sha256,
        connect_to_host=connect_to_host,
    )
    session.mount(origin.rstrip("/") + "/", adapter)
