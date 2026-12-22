"""Strictly read-only AnyShare calls for the Phase 2 evidence probe.

The Phase 1 web client intentionally still owns its upload and directory
creation operations.  This module is a separate, narrow façade: callers get
only directory listing, metadata-from-listing, and content download methods.
The HTTP requester is injected so policy tests never need a real network.
"""

from __future__ import annotations

from collections.abc import Mapping
import re
from threading import RLock
from time import monotonic
from typing import Any, Callable, Dict, Optional, Protocol, Sequence, Tuple
from urllib.parse import urlparse

from .anyshare_web import (
    AnyShareWebClient,
    _canonical_https_origin,
    _canonical_https_url_origin,
)


class ReadOnlyPolicyError(RuntimeError):
    """Raised before an operation outside the read-only allowlist is sent."""


class ReadOnlyHTTPError(RuntimeError):
    """Raised for an HTTP failure without copying response details into logs."""


class ReadOnlyResponseError(RuntimeError):
    """Raised when an allowed endpoint returns a shape the façade cannot use."""


class ReadOnlyContentLimitError(ReadOnlyResponseError):
    """Raised when a signed content response exceeds the caller's byte limit."""

    bounded_limit_exceeded = True


class ReadOnlyResponse(Protocol):
    status_code: int
    content: bytes

    def json(self) -> object: ...


RequestFn = Callable[..., ReadOnlyResponse]


class ReadOnlyAuditLog:
    """In-memory structured audit with only non-sensitive fields."""

    _SAFE_RESULTS = frozenset({"ok", "http_error", "protocol_error", "error", "blocked"})
    _SAFE_OPERATIONS = frozenset(
        {
            "auth",
            "refresh",
            "directory_list",
            "metadata_read",
            "content_download",
            "content_read",
            "blocked",
        }
    )

    def __init__(self) -> None:
        self._records = []
        self._lock = RLock()

    @property
    def records(self) -> Tuple[Dict[str, object], ...]:
        """Return copies so a caller cannot mutate the audit history."""
        with self._lock:
            return tuple(dict(record) for record in self._records)

    def begin(self, operation: str, method: str) -> Dict[str, object]:
        """Start one physical request; completion appends exactly one record."""
        return {
            "operation": self._safe_operation(operation),
            "method": self._safe_method(method),
            "started": monotonic(),
            "finished": False,
        }

    def finish(self, handle: object, result: str, status_code: Optional[int]) -> None:
        """Complete a request handle once, mapping fields to safe values."""
        with self._lock:
            if not isinstance(handle, dict) or handle.get("finished"):
                return
            handle["finished"] = True
            started = handle.get("started", monotonic())
            elapsed_ms = (monotonic() - started) * 1000 if isinstance(started, (int, float)) else 0.0
            self.record(
                str(handle.get("operation", "blocked")),
                str(handle.get("method", "UNKNOWN")),
                result,
                status_code,
                elapsed_ms,
            )

    def record(
        self,
        operation: str,
        method: str,
        result: str,
        status_code: Optional[int],
        duration_ms: float,
    ) -> None:
        with self._lock:
            safe_operation = self._safe_operation(operation)
            safe_method = self._safe_method(method)
            safe_result = result if isinstance(result, str) and result in self._SAFE_RESULTS else "error"
            safe_status = status_code if isinstance(status_code, int) and not isinstance(status_code, bool) else None
            self._records.append(
                {
                    "operation": safe_operation,
                    "method": safe_method,
                    "result": safe_result,
                    "status_code": safe_status,
                    "duration_ms": round(max(float(duration_ms), 0.0), 3),
                }
            )

    @classmethod
    def _safe_operation(cls, operation: object) -> str:
        return operation if isinstance(operation, str) and operation in cls._SAFE_OPERATIONS else "blocked"

    @staticmethod
    def _safe_method(method: object) -> str:
        return (
            method.upper()
            if isinstance(method, str) and method.isalpha() and len(method) <= 12
            else "UNKNOWN"
        )


class ReadOnlyRequestPolicy:
    """Allow only the fixed read operations used by the Phase 2 probe."""

    # Endpoint categories deliberately differ from concrete URL/path values.
    # The latter never enter the audit record and cannot be selected by a
    # caller through the public façade.
    _ALLOWED_CALLS = frozenset(
        {
            ("directory_list", "POST", "directory_list"),
            ("metadata_read", "POST", "metadata_from_directory_list"),
            ("content_download", "POST", "content_download"),
            ("content_read", "GET", "signed_content_read"),
        }
    )
    _FIXED_TARGETS = {
        "directory_list": "/api/efast/v1/dir/list",
        "metadata_from_directory_list": "/api/efast/v1/dir/list",
        "content_download": "/api/efast/v1/file/osdownload",
    }

    def authorize(
        self,
        operation: str,
        method: str,
        endpoint_category: str,
        target: Optional[str] = None,
    ) -> None:
        normalized_method = method.upper() if isinstance(method, str) else ""
        allowed = (operation, normalized_method, endpoint_category) in self._ALLOWED_CALLS
        expected_target = self._FIXED_TARGETS.get(endpoint_category)
        target_matches = expected_target is None or target == expected_target
        if endpoint_category == "signed_content_read":
            try:
                _canonical_https_url_origin(target)
            except (TypeError, ValueError):
                target_matches = False
        if not allowed or not target_matches:
            raise ReadOnlyPolicyError("read-only policy blocked this operation")


class AnyShareReadOnlyAdapter:
    """Narrow read-only façade backed by an injected HTTP requester.

    The requester is an internal dependency boundary.  The façade itself has
    no generic request method and exposes no write operation from the Phase 1
    client.  Production code can use :meth:`from_web_client` to reuse the
    existing OAuth/session implementation; tests inject a fake callable.
    """

    DIRECTORY_LIST_PATH = "/api/efast/v1/dir/list"
    CONTENT_DOWNLOAD_PATH = "/api/efast/v1/file/osdownload"

    def __init__(
        self,
        requester: RequestFn,
        *,
        audit_log: Optional[ReadOnlyAuditLog] = None,
        storage_origin_allowlist: Optional[Sequence[str]] = None,
        signed_header_allowlist: Optional[Sequence[str]] = None,
    ) -> None:
        if not callable(requester):
            raise TypeError("read-only requester must be callable")
        self.__requester = requester
        self.__audit_log = audit_log or ReadOnlyAuditLog()
        self.__policy = ReadOnlyRequestPolicy()
        if isinstance(storage_origin_allowlist, str):
            raise ValueError("storage_origin_allowlist must be a sequence of HTTPS origins")
        try:
            origins = tuple(storage_origin_allowlist or ())
        except TypeError as exc:
            raise ValueError("storage_origin_allowlist must be a sequence of HTTPS origins") from exc
        try:
            self.__storage_origins = frozenset(_canonical_https_origin(origin) for origin in origins)
        except ValueError as exc:
            raise ValueError("storage_origin_allowlist contains an invalid origin") from exc
        self.__signed_header_allowlist = self._normalize_signed_header_allowlist(signed_header_allowlist)

    @classmethod
    def from_web_client(
        cls,
        client: AnyShareWebClient,
        *,
        audit_log: Optional[ReadOnlyAuditLog] = None,
    ) -> "AnyShareReadOnlyAdapter":
        """Build the façade on top of the existing authenticated web client."""
        shared_audit_log = audit_log if audit_log is not None else ReadOnlyAuditLog()
        return cls(
            _AnyShareWebClientRequester(client, shared_audit_log),
            audit_log=shared_audit_log,
            storage_origin_allowlist=getattr(client.config, "storage_origin_allowlist", ()),
            signed_header_allowlist=getattr(client.config, "signed_header_allowlist", ()),
        )

    @property
    def audit_log(self) -> ReadOnlyAuditLog:
        return self.__audit_log

    @property
    def policy(self) -> ReadOnlyRequestPolicy:
        return self.__policy

    def list_directory(self, docid: str) -> Dict[str, object]:
        """Read one directory listing, including the server's item metadata."""
        self._validate_docid(docid)
        value, finish = self._request_json_pending(
            operation="directory_list",
            method="POST",
            endpoint_category="directory_list",
            target=self.DIRECTORY_LIST_PATH,
            payload={"docid": docid},
        )
        try:
            if not isinstance(value, dict):
                raise ReadOnlyResponseError("directory listing is not an object")
            self._validate_listing_collections(value)
        except ReadOnlyResponseError:
            finish("protocol_error")
            raise
        finish("ok")
        return value

    def read_metadata(self, parent_docid: str, item_name: str) -> Dict[str, object]:
        """Read one item's metadata from its containing directory listing.

        The observed efast contract exposes item metadata in ``dir/list``.
        Reusing that response avoids inventing an unverified metadata endpoint.
        """
        self._validate_docid(parent_docid)
        self._validate_item_name(item_name)
        value, finish = self._request_json_pending(
            operation="metadata_read",
            method="POST",
            endpoint_category="metadata_from_directory_list",
            target=self.DIRECTORY_LIST_PATH,
            payload={"docid": parent_docid},
        )
        try:
            if not isinstance(value, dict):
                raise ReadOnlyResponseError("metadata listing is not an object")
            self._validate_listing_collections(value)
            for collection_name in ("dirs", "files"):
                collection = value.get(collection_name, [])
                for entry in collection:
                    if isinstance(entry, Mapping) and entry.get("name") == item_name:
                        finish("ok")
                        return dict(entry)
            finish("error")
            raise FileNotFoundError("read-only metadata item was not found")
        except ReadOnlyResponseError:
            finish("protocol_error")
            raise

    def download_content(
        self,
        docid: str,
        item_name: str,
        rev: object = "",
        *,
        max_bytes: Optional[int] = None,
    ) -> bytes:
        """Download content using the observed signed-read flow only."""
        self._validate_docid(docid)
        self._validate_item_name(item_name)
        if max_bytes is not None and (
            not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or max_bytes < 0
        ):
            raise ValueError("max_bytes must be a non-negative integer")
        signed, finish = self._request_json_pending(
            operation="content_download",
            method="POST",
            endpoint_category="content_download",
            target=self.CONTENT_DOWNLOAD_PATH,
            payload={
                "docid": docid,
                "authtype": "",
                "savename": item_name,
                "usehttps": True,
                "rev": rev,
            },
        )
        try:
            if not isinstance(signed, dict):
                raise ReadOnlyResponseError("download negotiation is not an object")
            signed_method, signed_url, headers = AnyShareWebClient._parse_auth_request(
                signed.get("authrequest"),
                allow_missing_headers=True,
                allow_flat_headers=True,
            )
            self._validate_signed_headers(headers)
            signed_origin = self._signed_url_origin(signed_url)
            if signed_origin not in self.__storage_origins:
                raise ReadOnlyResponseError("signed content URL is outside the storage origin allowlist")
        except Exception as exc:
            finish("protocol_error")
            if isinstance(exc, ReadOnlyResponseError):
                raise
            raise ReadOnlyResponseError("download negotiation omitted a usable signed read") from exc
        if signed_method.upper() != "GET":
            finish("protocol_error")
            self._request_pending(
                operation="content_read",
                method=signed_method,
                endpoint_category="signed_content_read",
                target=signed_url,
                headers=headers,
                allow_redirects=False,
            )
            raise ReadOnlyPolicyError("read-only policy blocked this operation")
        finish("ok")
        response, finish_storage = self._request_pending(
            operation="content_read",
            method=signed_method,
            endpoint_category="signed_content_read",
            target=signed_url,
            headers=headers,
            allow_redirects=False,
        )
        try:
            content = self._read_content(response, max_bytes=max_bytes)
        except ReadOnlyContentLimitError:
            finish_storage("protocol_error")
            raise
        except ReadOnlyResponseError:
            finish_storage("protocol_error")
            raise
        except Exception:
            finish_storage("error")
            raise
        finish_storage("ok")
        return content

    def _request_json_pending(
        self,
        *,
        operation: str,
        method: str,
        endpoint_category: str,
        target: str,
        payload: Mapping[str, object],
    ) -> Tuple[object, Callable[[str], None]]:
        response, finish = self._request_pending(
            operation=operation,
            method=method,
            endpoint_category=endpoint_category,
            target=target,
            payload=payload,
        )
        try:
            json_method = getattr(response, "json", None)
        except Exception:
            finish("error")
            raise
        if not callable(json_method):
            finish("protocol_error")
            raise ReadOnlyResponseError("read-only endpoint omitted a JSON reader")
        try:
            value = json_method()
        except (ValueError, TypeError) as exc:
            finish("protocol_error")
            raise ReadOnlyResponseError("read-only endpoint returned invalid JSON") from exc
        except Exception:
            finish("error")
            raise
        return value, finish

    def _request_pending(
        self,
        *,
        operation: str,
        method: str,
        endpoint_category: str,
        target: str,
        payload: Optional[Mapping[str, object]] = None,
        headers: Optional[Mapping[str, str]] = None,
        allow_redirects: Optional[bool] = None,
    ) -> Tuple[ReadOnlyResponse, Callable[[str], None]]:
        try:
            self.__policy.authorize(operation, method, endpoint_category, target)
        except ReadOnlyPolicyError:
            self.__audit_log.record(
                operation,
                method,
                "blocked",
                None,
                0.0,
            )
            raise

        if isinstance(self.__requester, _AnyShareWebClientRequester):
            try:
                response = self.__requester.request(
                    operation,
                    method,
                    target,
                    payload=payload,
                    headers=headers,
                    allow_redirects=allow_redirects,
                )
            except Exception:
                raise
            finish = response.finish if isinstance(response, _AuditedResponse) else (lambda _result: None)
        else:
            handle = self.__audit_log.begin(operation, method)
            request_kwargs: Dict[str, object] = {"payload": payload, "headers": headers}
            if allow_redirects is not None:
                request_kwargs["allow_redirects"] = allow_redirects
            try:
                response = self.__requester(method, target, **request_kwargs)
            except Exception:
                self.__audit_log.finish(handle, "error", None)
                raise

            def finish(result: str) -> None:
                self.__audit_log.finish(handle, result, self._status_code_or_none(response))

        try:
            status_code = self._status_code(response)
        except ReadOnlyResponseError:
            finish("protocol_error")
            raise
        except Exception:
            finish("error")
            raise
        if not 200 <= status_code < 300:
            finish("http_error")
            raise ReadOnlyHTTPError("read-only request failed")
        return response, finish

    @staticmethod
    def _status_code(response: ReadOnlyResponse) -> int:
        status_code = getattr(response, "status_code", None)
        if not isinstance(status_code, int) or isinstance(status_code, bool):
            raise ReadOnlyResponseError("read-only response omitted an HTTP status")
        return status_code

    @staticmethod
    def _status_code_or_none(response: Optional[ReadOnlyResponse]) -> Optional[int]:
        try:
            status_code = getattr(response, "status_code", None)
        except Exception:
            return None
        return status_code if isinstance(status_code, int) and not isinstance(status_code, bool) else None

    @staticmethod
    def _validate_docid(value: str) -> None:
        if not isinstance(value, str) or not value.startswith("gns://") or len(value) <= len("gns://"):
            raise ValueError("invalid AnyShare document id")

    @staticmethod
    def _validate_item_name(value: str) -> None:
        if (
            not isinstance(value, str)
            or not value
            or value in {".", ".."}
            or "/" in value
            or "\\" in value
            or any(ord(character) < 0x20 or ord(character) == 0x7F for character in value)
        ):
            raise ValueError("unsafe AnyShare item name")

    @staticmethod
    def _read_content(response: ReadOnlyResponse, *, max_bytes: Optional[int]) -> bytes:
        """Read signed content without materializing more than ``max_bytes + 1``.

        The unbounded form preserves the historical direct-adapter contract.
        Collection callers always provide a limit, which requires a streaming
        reader so that a response body cannot be loaded before the limit check.
        """
        if max_bytes is None:
            try:
                content = getattr(response, "content", None)
            except Exception:
                raise
            if not isinstance(content, bytes):
                raise ReadOnlyResponseError("signed content response omitted bytes")
            return content

        read_limit = max_bytes + 1
        iterator = None
        chunks = []
        total = 0
        try:
            raw = getattr(response, "raw", None)
            reader = getattr(raw, "read", None) if raw is not None else None
            if not callable(reader):
                iter_content = getattr(response, "iter_content", None)
                if not callable(iter_content):
                    raise ReadOnlyResponseError("signed content response has no bounded reader")
                iterator = iter_content(chunk_size=min(64 * 1024, max(1, read_limit)))

            while total < read_limit:
                if reader is not None:
                    chunk = reader(min(64 * 1024, read_limit - total))
                else:
                    try:
                        chunk = next(iterator)
                    except StopIteration:
                        break
                if not chunk:
                    break
                if not isinstance(chunk, (bytes, bytearray)):
                    raise ReadOnlyResponseError("signed content response omitted bytes")
                chunk_bytes = bytes(chunk)
                if len(chunk_bytes) > read_limit - total:
                    raise ReadOnlyContentLimitError("signed content response exceeded byte limit")
                chunks.append(chunk_bytes)
                total += len(chunk_bytes)
            if total > max_bytes:
                raise ReadOnlyContentLimitError("signed content response exceeded byte limit")
            return b"".join(chunks)
        finally:
            if iterator is not None:
                iterator_close = getattr(iterator, "close", None)
                if callable(iterator_close):
                    try:
                        iterator_close()
                    except Exception:
                        pass
            close = getattr(response, "close", None)
            if callable(close):
                close()

    @staticmethod
    def _validate_listing_collections(value: Mapping[str, object]) -> None:
        for collection_name in ("dirs", "files"):
            collection = value.get(collection_name, [])
            if not isinstance(collection, list):
                raise ReadOnlyResponseError("directory listing has an invalid collection")

    _HOP_BY_HOP_HEADERS = frozenset(
        {
            "connection",
            "keep-alive",
            "proxy-authenticate",
            "te",
            "trailer",
            "transfer-encoding",
            "upgrade",
        }
    )
    _FORBIDDEN_SIGNED_HEADERS = frozenset(
        {
            "cookie",
            "host",
            "content-length",
            "proxy-authorization",
            "set-cookie",
            "forwarded",
            "via",
            "x-forwarded-for",
            "x-forwarded-host",
            "x-forwarded-port",
            "x-forwarded-proto",
            "x-real-ip",
        }
    )

    @classmethod
    def _normalize_signed_header_allowlist(
        cls, value: Optional[Sequence[str]]
    ) -> frozenset:
        if value is None:
            return frozenset()
        if isinstance(value, str):
            raise ValueError("signed_header_allowlist must be a sequence")
        try:
            names = tuple(value)
        except TypeError as exc:
            raise ValueError("signed_header_allowlist must be a sequence") from exc
        normalized = set()
        for name in names:
            if not isinstance(name, str) or not name or not re.fullmatch(
                r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name
            ):
                raise ValueError("signed_header_allowlist contains an invalid header name")
            normalized.add(name.lower())
        return frozenset(normalized)

    @staticmethod
    def _has_header_controls(value: str) -> bool:
        return any(ord(character) < 0x20 or ord(character) == 0x7F for character in value)

    def _validate_signed_headers(self, headers: Mapping[str, str]) -> None:
        if not isinstance(headers, Mapping):
            raise ReadOnlyResponseError("signed content response contained invalid headers")
        try:
            items = tuple(headers.items())
        except Exception as exc:
            raise ReadOnlyResponseError("signed content response contained invalid headers") from exc
        seen_names = set()
        for name, value in items:
            if not isinstance(name, str) or not isinstance(value, str):
                raise ReadOnlyResponseError("signed content response contained an unsafe header")
            if not name or not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name):
                raise ReadOnlyResponseError("signed content response contained an unsafe header")
            if self._has_header_controls(name) or self._has_header_controls(value):
                raise ReadOnlyResponseError("signed content response contained an unsafe header")
            normalized_name = name.lower()
            if normalized_name in seen_names:
                raise ReadOnlyResponseError("signed content response contained duplicate headers")
            seen_names.add(normalized_name)
            if (
                normalized_name not in self.__signed_header_allowlist
                or normalized_name in self._HOP_BY_HOP_HEADERS
                or normalized_name in self._FORBIDDEN_SIGNED_HEADERS
                or normalized_name.startswith("proxy-")
            ):
                raise ReadOnlyResponseError("signed content response contained an unsafe header")

    @staticmethod
    def _signed_url_origin(value: str) -> str:
        try:
            return _canonical_https_url_origin(value)
        except ValueError as exc:
            raise ReadOnlyResponseError("signed content URL is not an allowed HTTPS URL") from exc


class _AuditedResponse:
    """Response proxy carrying the finalizer for exactly this HTTP response."""

    def __init__(self, response: ReadOnlyResponse, finish: Callable[[str], None]) -> None:
        self.__response = response
        self.__finish = finish

    def finish(self, result: str) -> None:
        self.__finish(result)

    def __getattr__(self, name: str) -> object:
        return getattr(self.__response, name)


class _AnyShareWebClientRequester:
    """Private bridge that reuses the Phase 1 client's authenticated session."""

    def __init__(self, client: AnyShareWebClient, audit_log: ReadOnlyAuditLog) -> None:
        self.__client = client
        self.__audit_log = audit_log

    def __call__(
        self,
        method: str,
        target: str,
        *,
        payload: Optional[Mapping[str, object]] = None,
        headers: Optional[Mapping[str, str]] = None,
        allow_redirects: Optional[bool] = None,
    ) -> ReadOnlyResponse:
        operation = "content_read" if urlparse(target).scheme.lower() == "https" else "directory_list"
        return self.request(
            operation,
            method,
            target,
            payload=payload,
            headers=headers,
            allow_redirects=allow_redirects,
        )

    def request(
        self,
        operation: str,
        method: str,
        target: str,
        *,
        payload: Optional[Mapping[str, object]] = None,
        headers: Optional[Mapping[str, str]] = None,
        allow_redirects: Optional[bool] = None,
    ) -> ReadOnlyResponse:
        # The client has one mutable audit hook shared by all its adapters.
        # Serialize only the physical request/authentication section while
        # carrying the response's own finalizer out of the critical section.
        with self.__client._readonly_audit_lock:
            previous_hook = self.__client._readonly_audit_hook
            self.__client._readonly_audit_hook = self.__audit_log
            is_storage = operation == "content_read"
            try:
                session = self._storage_session() if is_storage else self.__client._session_or_authenticate()
                response, finish = self._send(
                    session,
                    operation,
                    method,
                    target,
                    payload=payload,
                    headers=headers,
                    allow_redirects=False,
                    stream=is_storage,
                )
                try:
                    status_code = self._status_code_or_none(response)
                except Exception:
                    finish("error")
                    raise
                if status_code in (401, 403) and not is_storage:
                    finish("http_error")
                    self.__client._refresh_or_reauthenticate()
                    response, finish = self._send(
                        self.__client._session_or_authenticate(),
                        operation,
                        method,
                        target,
                        payload=payload,
                        headers=headers,
                        allow_redirects=False,
                        stream=False,
                    )
                    try:
                        status_code = self._status_code_or_none(response)
                    except Exception:
                        finish("error")
                        raise
                audited_response = _AuditedResponse(response, finish)
                if status_code is None:
                    finish("protocol_error")
                elif not 200 <= status_code < 300:
                    finish("http_error")
                return audited_response
            finally:
                self.__client._readonly_audit_hook = previous_hook

    def _send(
        self,
        session: Any,
        operation: str,
        method: str,
        target: str,
        *,
        payload: Optional[Mapping[str, object]],
        headers: Optional[Mapping[str, str]],
        allow_redirects: Optional[bool],
        stream: bool,
    ):
        parsed_target = urlparse(target)
        url = target if parsed_target.scheme.lower() == "https" else self.__client._url(target)
        request_kwargs: Dict[str, object] = {
            "timeout": self.__client.config.timeout_seconds,
            "verify": self.__client.config.verify,
        }
        if payload is not None:
            request_kwargs["json"] = dict(payload)
        if headers:
            request_kwargs["headers"] = dict(headers)
        if allow_redirects is not None:
            request_kwargs["allow_redirects"] = allow_redirects
        return self.__client._audited_request(
            session,
            method,
            url,
            operation=operation,
            # Signed storage URLs are dynamic by design and therefore cannot
            # be classified from their path.  This narrow façade has already
            # performed the explicit storage-origin/header preflight; bind the
            # physical request to that route here instead of making any
            # unknown HTTPS URL a storage fallback.
            endpoint_category="storage_download" if operation == "content_read" else None,
            stream=stream,
            **request_kwargs,
        )

    def _storage_session(self):
        session = self.__client._requests().Session()
        session.verify = self.__client.config.verify
        for attribute in ("headers", "cookies"):
            value = getattr(session, attribute, None)
            if hasattr(value, "clear"):
                value.clear()
        if hasattr(session, "auth"):
            session.auth = None
        return session

    @staticmethod
    def _status_code_or_none(response: object) -> Optional[int]:
        status_code = getattr(response, "status_code", None)
        return status_code if isinstance(status_code, int) and not isinstance(status_code, bool) else None
