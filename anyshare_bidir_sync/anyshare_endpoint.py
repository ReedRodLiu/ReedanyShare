"""AnyShare EFS endpoint backed by an independent user-authenticated session."""

from __future__ import annotations

import json
import ipaddress
import logging
import os
from hashlib import md5
from pathlib import Path, PurePosixPath
import re
import time
from typing import Any
from urllib.parse import urljoin, urlsplit, urlunsplit
import zlib
from anyshare_sync_probe.anyshare_web import AnyShareWebClient, AnyShareWebConfig

from .endpoint import ConcurrentModificationError, SyncError, sha256_bytes, validate_relative_path
from .tls import mount_pinned_origin


_LOGGER = logging.getLogger(__name__)
_EAC_LOGIN_TIMEOUT_SECONDS = 60.0
_AUTH_REDIRECT_ROUTES = frozenset(
    {
        "auth.login",
        "auth.authorize",
        "auth.signin",
        "auth.verifier",
        "auth.consent",
        "auth.code",
        "auth.callback",
    }
)


def _exception_class_chain(error: BaseException, *, limit: int = 6) -> str:
    """Return only exception type names; exception messages may contain secrets."""

    names: list[str] = []
    seen: set[int] = set()
    current: BaseException | None = error
    while current is not None and id(current) not in seen and len(names) < limit:
        seen.add(id(current))
        names.append(type(current).__name__)
        current = current.__cause__ or current.__context__
    return ">".join(names)


class _IndependentAnyShareWebClient(AnyShareWebClient):
    """AnyShare client with selectable user auth and a deployment-bound TLS pin."""

    def __init__(
        self,
        config: AnyShareWebConfig,
        *,
        tls_pinned_leaf_certificate: str | None,
        tls_pinned_leaf_sha256: str | None,
        connect_to_host: str | None,
        auth_mode: str,
        safe_auth_diagnostics: bool,
    ) -> None:
        if auth_mode not in {"eac-user", "web-oauth"}:
            raise ValueError("unsupported AnyShare authentication mode")
        self._tls_pinned_leaf_certificate = tls_pinned_leaf_certificate
        self._tls_pinned_leaf_sha256 = tls_pinned_leaf_sha256
        self._connect_to_host = connect_to_host
        self.auth_mode = auth_mode
        self.safe_auth_diagnostics = safe_auth_diagnostics
        self._eac_userid: str | None = None
        super().__init__(config)

    def _new_session(self):
        session = super()._new_session()
        # Use only this product's explicit credentials and TLS settings; do
        # not inherit proxy, CA override, or netrc authentication from env.
        session.trust_env = False
        if self._tls_pinned_leaf_certificate is not None:
            mount_pinned_origin(
                session,
                origin=self.config.server_url,
                certificate_path=self._tls_pinned_leaf_certificate,
                certificate_sha256=self._tls_pinned_leaf_sha256 or "",
                connect_to_host=self._connect_to_host or "",
            )
        return session

    @staticmethod
    def _origin_key(url: str) -> tuple[str, str, int] | None:
        try:
            parsed = urlsplit(url)
            if not parsed.scheme or not parsed.hostname:
                return None
            port = parsed.port
        except (TypeError, ValueError):
            return None
        scheme = parsed.scheme.casefold()
        default_port = 443 if scheme == "https" else 80
        return scheme, parsed.hostname.casefold(), port or default_port

    def _canonicalize_pinned_auth_alias(
        self, url: str, *, route: object, method: object
    ) -> str:
        """Map only the configured pinned IP alias back to its verified host.

        Some deployments return their explicit TCP mapping address in OAuth
        redirects. Rewriting that exact HTTPS IP:port to the configured origin
        keeps SNI and hostname validation on the configured SAN while the
        pinned adapter still connects to the same configured IP.
        """

        if (
            self.auth_mode != "web-oauth"
            or route not in _AUTH_REDIRECT_ROUTES
            or not isinstance(method, str)
            or method.upper() != "GET"
            or not isinstance(url, str)
            or not self._tls_pinned_leaf_certificate
            or not self._tls_pinned_leaf_sha256
            or not self._connect_to_host
        ):
            return url
        try:
            parsed = urlsplit(url)
            configured = urlsplit(self.config.server_url)
            if (
                parsed.scheme.casefold() != "https"
                or not parsed.hostname
                or parsed.username is not None
                or parsed.password is not None
                or parsed.fragment
            ):
                return url
            redirect_key = self._origin_key(url)
            configured_key = self._origin_key(self.config.server_url)
            if redirect_key is None or configured_key is None:
                return url
            if redirect_key == configured_key:
                return url
            redirect_ip = ipaddress.ip_address(parsed.hostname).compressed
            connect_ip = ipaddress.ip_address(self._connect_to_host).compressed
            if (
                redirect_ip != connect_ip
                or redirect_key[0] != configured_key[0]
                or redirect_key[2] != configured_key[2]
            ):
                return url
            return urlunsplit(
                (
                    configured.scheme,
                    configured.netloc,
                    parsed.path,
                    parsed.query,
                    "",
                )
            )
        except (TypeError, ValueError):
            return url

    def _redirect_route_category(
        self, response, fallback_url: str, *, route: object, method: object
    ) -> str:
        location = getattr(response, "headers", {}).get("Location")
        if not isinstance(location, str) or not location:
            return "none"
        response_url = getattr(response, "url", None)
        if not isinstance(response_url, str) or not response_url:
            response_url = fallback_url
        target = urljoin(response_url, location)
        target = self._canonicalize_pinned_auth_alias(
            target, route=route, method=method
        )
        if self._origin_key(target) != self._origin_key(self.config.server_url):
            return "external_origin_blocked"
        path = urlsplit(target).path
        safe_path_categories = {
            "/authorize": "auth.authorize",
            "/oauth2/auth": "auth.oauth2_auth",
            "/signin": "auth.signin",
            "/oauth2/signin": "auth.signin",
            "/verifier": "auth.verifier",
            "/consent": "auth.consent",
            "/oauth2/consent": "auth.consent",
            "/code": "auth.code",
            "/callback": "auth.callback",
            "/anyshare/oauth2/login/callback": "auth.callback",
        }
        return safe_path_categories.get(path, "unknown_same_origin_path")

    @staticmethod
    def _safe_field_names(*values: object) -> str:
        names: set[str] = set()
        for value in values:
            if not isinstance(value, dict):
                continue
            for name in value:
                if isinstance(name, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}", name):
                    names.add(name)
        return ",".join(sorted(names)) or "none"

    def _safe_response_field_names(self, response: object) -> str:
        headers = getattr(response, "headers", None)
        if headers is None or not callable(getattr(headers, "get", None)):
            return "unavailable"
        content_type = headers.get("Content-Type", "")
        if not isinstance(content_type, str):
            return "unavailable"
        if "json" not in content_type.casefold():
            return "not_json"
        parser = getattr(response, "json", None)
        if not callable(parser):
            return "unavailable"
        try:
            payload = parser()
        except Exception:
            return "invalid_json"
        if not isinstance(payload, dict):
            return "non_object"
        return self._safe_field_names(payload)

    def _physical_request(self, *args, **kwargs):
        """Keep web-login traffic on the configured origin and log safe metadata only."""

        if self.auth_mode != "web-oauth":
            return super()._physical_request(*args, **kwargs)

        method_value = args[1] if len(args) > 1 else kwargs.get("method")
        url_value = args[2] if len(args) > 2 else kwargs.get("url")
        method = method_value.upper() if isinstance(method_value, str) else "OTHER"
        route_value = kwargs.get("endpoint_category")
        route = (
            route_value
            if isinstance(route_value, str)
            and re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", route_value)
            else "unknown"
        )
        url = url_value if isinstance(url_value, str) else ""
        mapped_url = self._canonicalize_pinned_auth_alias(
            url, route=route, method=method
        )
        origin_alias_mapped = mapped_url != url
        if origin_alias_mapped:
            if len(args) > 2:
                mutable_args = list(args)
                mutable_args[2] = mapped_url
                args = tuple(mutable_args)
            else:
                kwargs = dict(kwargs)
                kwargs["url"] = mapped_url
            url = mapped_url
        if self._origin_key(url) != self._origin_key(self.config.server_url):
            if self.safe_auth_diagnostics:
                _LOGGER.info(
                    "web_oauth_http method=%s route=%s status=none result=external_origin_blocked",
                    method,
                    route,
                )
            raise RuntimeError("AnyShare web OAuth request must stay on the configured origin")

        if not self.safe_auth_diagnostics:
            return super()._physical_request(*args, **kwargs)

        request_fields = self._safe_field_names(
            kwargs.get("payload"), kwargs.get("params")
        )
        try:
            result = super()._physical_request(*args, **kwargs)
        except Exception as exc:
            _LOGGER.info(
                "web_oauth_http method=%s route=%s status=none result=transport_error exceptions=%s",
                method,
                route,
                _exception_class_chain(exc),
            )
            raise

        response = result[0] if isinstance(result, tuple) and result else None
        status = getattr(response, "status_code", None)
        if not isinstance(status, int) or isinstance(status, bool):
            status = "none"
        redirect_route = self._redirect_route_category(
            response, url, route=route, method=method
        )
        response_fields = self._safe_response_field_names(response)
        _LOGGER.info(
            "web_oauth_http method=%s route=%s status=%s redirect_route=%s origin_alias_mapped=%s request_fields=%s response_fields=%s",
            method,
            route,
            status,
            redirect_route,
            origin_alias_mapped,
            request_fields,
            response_fields,
        )
        return result

    def _audited_request(self, session, method: str, url: str, *args, **kwargs):
        """Canonicalize the one pinned IP alias before URL preflight."""

        route = kwargs.get("endpoint_category")
        url = self._canonicalize_pinned_auth_alias(
            url, route=route, method=method
        )
        return super()._audited_request(session, method, url, *args, **kwargs)

    def _location(self, response) -> str:
        location = AnyShareWebClient._location(response)
        parsed = urlsplit(location)
        if (
            parsed.scheme.lower() != "https"
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
        ):
            raise RuntimeError("AnyShare OAuth redirect must use HTTPS without URL credentials")
        location = self._canonicalize_pinned_auth_alias(
            location, route="auth.verifier", method="GET"
        )
        if self._origin_key(location) != self._origin_key(self.config.server_url):
            raise RuntimeError("AnyShare OAuth redirect must stay on the configured origin")
        return location

    def authenticate(self) -> None:
        """Authenticate with the selected independent user login flow."""

        if self.auth_mode == "web-oauth":
            try:
                result = super().authenticate()
            except Exception as exc:
                if self.safe_auth_diagnostics:
                    _LOGGER.info(
                        "web_oauth_authentication result=failed exceptions=%s",
                        _exception_class_chain(exc),
                    )
                raise
            if self.safe_auth_diagnostics:
                _LOGGER.info("web_oauth_authentication result=completed")
            return result

        previous = self._session
        self._session = None
        self._access_token = None
        self._eac_userid = None
        if previous is not None:
            previous.close()

        session = None
        phase = "eac.session_setup"
        try:
            session = self._new_session()
            session.headers.update(
                {
                    "User-Agent": "AnyShareBidirSync/0.1",
                    "Authorization": "Bearer null",
                }
            )
            payload = {
                "account": self.config.username,
                "deviceinfo": {"ostype": 4},  # Windows, as defined by the shipped client.
                "password": self._encrypt_password(),
            }
            phase = "eac.login_request"
            response = session.request(
                "POST",
                self._url("/api/eacp/v1/auth1/getnew"),
                data=json.dumps(payload, ensure_ascii=False, separators=(",", ":")),
                headers={"Content-Type": "text/plain;charset=utf-8"},
                # The shipped EAC request factory allows an hour; keep this
                # independent login bounded, but longer than normal API calls
                # so a slow directory-backed authentication is not cut off at
                # the sync request timeout.
                timeout=max(self.config.timeout_seconds, _EAC_LOGIN_TIMEOUT_SECONDS),
                allow_redirects=False,
            )
            phase = "eac.response_status"
            status = getattr(response, "status_code", None)
            if not isinstance(status, int) or isinstance(status, bool) or not 200 <= status < 300:
                raise RuntimeError("AnyShare user authentication returned a non-success status")
            phase = "eac.parse_response"
            try:
                body = response.json()
            except Exception as exc:
                raise RuntimeError("AnyShare user authentication returned invalid JSON") from exc
            phase = "eac.validate_session"
            if not isinstance(body, dict) or body.get("issucceed") is False:
                raise RuntimeError("AnyShare user authentication was rejected")
            result = body.get("data", body)
            if not isinstance(result, dict):
                raise RuntimeError("AnyShare user authentication returned an unexpected response")
            userid = result.get("userid")
            tokenid = result.get("tokenid")
            if (
                not isinstance(userid, str)
                or not userid.strip()
                or not isinstance(tokenid, str)
                or not tokenid.strip()
                or any(ord(char) <= 0x20 or ord(char) == 0x7F for char in tokenid)
            ):
                raise RuntimeError("AnyShare user authentication omitted its session credentials")

            # EAC returns an independent bearer token. Do not retain response
            # cookies or any state from the installed AnyShare application.
            session.cookies.clear()
            session.headers["Authorization"] = f"Bearer {tokenid}"
            self._eac_userid = userid
            self._access_token = tokenid
            self._session = session
        except Exception as exc:
            response = locals().get("response")
            status_code = getattr(response, "status_code", None)
            if not isinstance(status_code, int) or isinstance(status_code, bool):
                status_code = "none"
            _LOGGER.warning(
                "independent user authentication failed "
                "(phase=%s, exceptions=%s, http_status=%s)",
                phase,
                _exception_class_chain(exc),
                status_code,
            )
            if session is not None:
                session.close()
            raise
        finally:
            close_response = getattr(locals().get("response"), "close", None)
            if callable(close_response):
                close_response()

    def _eac_json(self, method: str, path: str, payload: dict[str, object] | None = None) -> object:
        """Call one shipped EAC/EFS JSON route with one bounded auth recovery."""

        for attempt in range(2):
            session = self._session_or_authenticate()
            request_kwargs: dict[str, object] = {
                "timeout": self.config.timeout_seconds,
                "allow_redirects": False,
            }
            if payload is not None:
                request_kwargs["data"] = json.dumps(
                    payload, ensure_ascii=False, separators=(",", ":")
                )
                request_kwargs["headers"] = {"Content-Type": "text/plain;charset=utf-8"}
            response = session.request(method, self._url(path), **request_kwargs)
            try:
                status = getattr(response, "status_code", None)
                if status in (401, 403) and attempt == 0:
                    self._refresh_or_reauthenticate()
                    continue
                if not isinstance(status, int) or isinstance(status, bool) or not 200 <= status < 300:
                    raise RuntimeError("AnyShare EAC request returned a non-success status")
                try:
                    body = response.json()
                except Exception as exc:
                    raise RuntimeError("AnyShare EAC request returned invalid JSON") from exc
                if isinstance(body, dict):
                    if body.get("issucceed") is False:
                        raise RuntimeError("AnyShare EAC request was rejected")
                    if "data" in body and isinstance(body["data"], (dict, list)):
                        return body["data"]
                    return body
                if isinstance(body, list):
                    return body
                raise RuntimeError("AnyShare EAC request returned an unexpected response")
            finally:
                close_response = getattr(response, "close", None)
                if callable(close_response):
                    close_response()
        raise RuntimeError("AnyShare EAC request remained unauthorized after one re-login")

    def list_dir(self, docid: str) -> dict[str, object]:
        if self.auth_mode != "eac-user":
            return super().list_dir(docid)
        value = self._eac_json("POST", "/api/efshttp/v1/dir/list", {"docid": docid})
        if not isinstance(value, dict):
            raise RuntimeError("AnyShare directory listing had an unexpected response")
        result = dict(value)
        result.setdefault("dirs", [])
        result.setdefault("files", [])
        if not isinstance(result["dirs"], list) or not isinstance(result["files"], list):
            raise RuntimeError("AnyShare directory listing had invalid entries")
        return result

    def ensure_dir(self, parent_docid: str, name: str) -> str:
        if self.auth_mode != "eac-user":
            return super().ensure_dir(parent_docid, name)
        self._validate_name(name)
        for entry in self.list_dir(parent_docid).get("dirs", []):
            if isinstance(entry, dict) and entry.get("name") == name:
                return self._docid(entry)
        created = self._eac_json(
            "POST",
            "/api/efshttp/v1/dir/create",
            {"docid": parent_docid, "name": name, "ondup": 2},
        )
        if not isinstance(created, dict):
            raise RuntimeError("AnyShare directory creation returned an unexpected response")
        docid = self._docid(created)
        # Confirm the exact requested name before caching the returned id.
        if not any(
            isinstance(entry, dict)
            and entry.get("name") == name
            and self._docid(entry) == docid
            for entry in self.list_dir(parent_docid).get("dirs", [])
        ):
            raise RuntimeError("AnyShare did not expose the created directory under its requested name")
        return docid

    def download_file(self, docid: str, name: str, rev: object = "") -> bytes:
        if self.auth_mode == "web-oauth":
            signed = self._request_json(
                "POST", "/api/efast/v1/file/osdownload",
                {"docid": docid, "authtype": "", "savename": name, "usehttps": True, "rev": rev},
            )
        else:
            signed = self._eac_json(
                "POST",
                "/api/efshttp/v1/file/osdownload",
                {
                    "docid": docid,
                    "rev": rev,
                    "authtype": "QUERY_STRING",
                    "reqhost": urlsplit(self.config.server_url).netloc,
                    "usehttps": True,
                    "savename": name,
                },
            )
        if not isinstance(signed, dict):
            raise RuntimeError("AnyShare download signing response had an unexpected shape")
        method, url, headers = self._parse_auth_request(
            signed.get("authrequest"),
            allow_missing_headers=True,
            allow_flat_headers=True,
        )
        if method.upper() != "GET":
            raise RuntimeError("AnyShare download signing response selected an unsupported method")
        if self.auth_mode == "web-oauth":
            url, headers = self._web_signed_download_request(url, headers)
        else:
            url = self._same_origin_storage_url(url)
            self._validate_storage_headers(headers)
        session = self._isolated_storage_session()
        try:
            response = session.request(
                method,
                url,
                headers=headers,
                timeout=self.config.timeout_seconds,
                allow_redirects=False,
            )
            try:
                status = getattr(response, "status_code", None)
                if not isinstance(status, int) or isinstance(status, bool) or not 200 <= status < 300:
                    raise RuntimeError("AnyShare signed download returned a non-success status")
                content = getattr(response, "content", None)
                if not isinstance(content, bytes):
                    raise RuntimeError("AnyShare signed download returned non-byte content")
                return content
            finally:
                close_response = getattr(response, "close", None)
                if callable(close_response):
                    close_response()
        finally:
            session.close()

    def _web_signed_download_request(
        self, url: str, headers: dict[str, str]
    ) -> tuple[str, dict[str, str]]:
        """Constrain signed GETs to the verified origin or its pinned TCP alias."""
        resolved = urljoin(self.config.server_url.rstrip("/") + "/", url)
        parsed = urlsplit(resolved)
        expected = urlsplit(self.config.server_url)
        try:
            safe = (
                parsed.scheme.lower() == "https" and parsed.hostname
                and parsed.username is None and parsed.password is None
                and not parsed.fragment and (parsed.port or 443) == (expected.port or 443)
            )
        except ValueError as exc:
            raise RuntimeError("AnyShare signed storage URL has an invalid port") from exc
        if not safe:
            raise RuntimeError("AnyShare signed storage URL is not a safe HTTPS URL")
        names = [key.casefold() for key in headers]
        if len(set(names)) != len(names) or any(
            key.casefold() not in {"authorization", "x-amz-date"}
            or not self._header_name_is_safe(key)
            or not self._header_value_is_safe(value)
            for key, value in headers.items()
        ):
            raise RuntimeError("AnyShare signed download contains unsupported headers")
        result_headers = dict(headers)
        if parsed.hostname.casefold() == (expected.hostname or "").casefold():
            return resolved, result_headers
        if not (self._tls_pinned_leaf_certificate and self._tls_pinned_leaf_sha256
                and self._connect_to_host
                and parsed.hostname.casefold() == self._connect_to_host.casefold()):
            raise RuntimeError("AnyShare signed storage origin is not the configured server")
        # The S3 signature binds the original Host. TLS still validates the
        # pinned server origin and connects only to the configured target.
        result_headers["Host"] = parsed.netloc
        return urlunsplit((expected.scheme, expected.netloc, parsed.path, parsed.query, "")), result_headers

    def upload_bytes(
        self,
        parent_docid: str,
        name: str,
        data: bytes,
        *,
        ondup: int = 1,
    ) -> str:
        if self.auth_mode != "eac-user":
            if isinstance(ondup, bool) or ondup not in (0, 1):
                raise ValueError("ondup must be 0 (no duplicate replacement) or 1 (replace)")
            # The EFAST contract uses 1 for reject and 3 for replacement;
            # the endpoint's internal modes are 0 and 1 respectively.
            return super().upload_bytes(
                parent_docid, name, data, ondup=ondup,
                efast_ondup=1 if ondup == 0 else 3,
            )
        self._validate_name(name)
        if isinstance(ondup, bool) or ondup not in (0, 1):
            raise ValueError("ondup must be 0 (no duplicate replacement) or 1 (replace)")
        if not isinstance(data, bytes) or len(data) > self.config.max_direct_upload_bytes:
            raise ValueError("file content is invalid or exceeds the configured file limit")

        digest = md5(data, usedforsecurity=False).hexdigest()
        slice_digest = md5(data[:204800], usedforsecurity=False).hexdigest()
        crc = str(zlib.crc32(data) & 0xFFFFFFFF)
        preflight = self._eac_json(
            "POST",
            "/api/efshttp/v1/file/predupload",
            {"slice_md5": slice_digest, "length": len(data)},
        )
        if not isinstance(preflight, dict):
            raise RuntimeError("AnyShare upload preflight returned an unexpected response")
        common = {
            "client_mtime": int(time.time()),
            "docid": parent_docid,
            "length": len(data),
            "name": name,
            "ondup": ondup,
        }
        if preflight.get("match") is True:
            completed = self._eac_json(
                "POST",
                "/api/efshttp/v1/file/dupload",
                {**common, "crc32": crc, "md5": digest, "csflevel": 5},
            )
            if not isinstance(completed, dict):
                raise RuntimeError("AnyShare direct upload returned an unexpected response")
            return self._docid(completed)

        begun = self._eac_json(
            "POST",
            "/api/efshttp/v1/file/osbeginupload",
            {
                **common,
                "reqmethod": "POST",
                "reqhost": urlsplit(self.config.server_url).netloc,
                "usehttps": True,
                "csflevel": 5,
            },
        )
        if not isinstance(begun, dict):
            raise RuntimeError("AnyShare upload initialization returned an unexpected response")
        uploaded_docid = self._docid(begun)
        rev = begun.get("rev")
        if rev is None or not begun.get("authrequest"):
            raise RuntimeError("AnyShare upload initialization omitted revision or signed request")
        self._upload_signed_multipart(begun["authrequest"], name, data)
        self._eac_json(
            "POST",
            "/api/efshttp/v1/file/osendupload",
            {
                "docid": uploaded_docid,
                "rev": rev,
                "md5": digest,
                "crc32": crc,
                "slice_md5": slice_digest,
                "csflevel": 5,
            },
        )
        return uploaded_docid

    def _upload_signed_multipart(self, auth_request: object, name: str, data: bytes) -> None:
        method, url, fields = self._parse_auth_request(
            auth_request, allow_flat_form_fields=True
        )
        if method.upper() != "POST":
            raise RuntimeError("AnyShare upload signing response selected an unsupported method")
        self._validate_name(name)
        url = self._same_origin_storage_url(url)
        self._validate_storage_headers(fields)
        file_content_type = fields.get("Content-Type") or "application/octet-stream"
        session = self._isolated_storage_session()
        try:
            response = session.request(
                method,
                url,
                data=fields,
                files={"file": (name, data, file_content_type)},
                timeout=self.config.timeout_seconds,
                allow_redirects=False,
            )
            try:
                status = getattr(response, "status_code", None)
                if not isinstance(status, int) or isinstance(status, bool) or not 200 <= status < 300:
                    raise RuntimeError("AnyShare signed upload returned a non-success status")
            finally:
                close_response = getattr(response, "close", None)
                if callable(close_response):
                    close_response()
        finally:
            session.close()

    def _curl_multipart_upload(self, auth_request: object, name: str, data: bytes) -> None:
        if self.auth_mode != "web-oauth":
            return super()._curl_multipart_upload(auth_request, name, data)
        method, url, fields = self._parse_auth_request(auth_request, allow_flat_form_fields=True)
        if method.upper() != "POST" or not isinstance(data, bytes):
            raise RuntimeError("AnyShare signed upload has an unsupported shape")
        self._validate_name(name)
        # These names occur in the previously reviewed signed multipart schema.
        # Never log their values or admit unexpected fields automatically.
        allowed = {"AWSAccessKeyId", "Content-Type", "Policy", "Signature", "key"}
        safe_names = all(isinstance(k, str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]*", k) for k in fields)
        if self.safe_auth_diagnostics:
            _LOGGER.info("signed_upload_form_fields=%s", ",".join(sorted(fields)) if safe_names else "unsafe")
        if not safe_names or not set(fields).issubset(allowed) or any(
            not self._header_value_is_safe(value) for value in fields.values()
        ):
            raise RuntimeError("AnyShare signed upload contains unsupported form fields")
        mapped_url, host_headers = self._web_signed_download_request(url, {})
        session = self._isolated_storage_session()
        try:
            response = session.request(
                "POST", mapped_url, headers=host_headers, data=fields,
                files={"file": (name, data, fields.get("Content-Type") or "application/octet-stream")},
                timeout=self.config.timeout_seconds, allow_redirects=False,
            )
            try:
                status = getattr(response, "status_code", None)
                if not isinstance(status, int) or isinstance(status, bool) or not 200 <= status < 300:
                    raise RuntimeError("AnyShare signed upload returned a non-success status")
            finally:
                close_response = getattr(response, "close", None)
                if callable(close_response):
                    close_response()
        finally:
            session.close()

    def _same_origin_storage_url(self, value: str) -> str:
        resolved = urljoin(self.config.server_url.rstrip("/") + "/", value)
        parsed = urlsplit(resolved)
        if (
            parsed.scheme.lower() != "https"
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.fragment
        ):
            raise RuntimeError("AnyShare signed storage URL is not a safe HTTPS URL")
        expected = urlsplit(self.config.server_url)
        try:
            actual_port = parsed.port or 443
            expected_port = expected.port or 443
        except ValueError as exc:
            raise RuntimeError("AnyShare signed storage URL has an invalid port") from exc
        if (
            parsed.hostname.casefold() != (expected.hostname or "").casefold()
            or actual_port != expected_port
        ):
            raise RuntimeError("AnyShare signed storage origin is not the configured server")
        return resolved

    @staticmethod
    def _validate_storage_headers(headers: dict[str, str]) -> None:
        forbidden = {
            "authorization",
            "cookie",
            "host",
            "content-length",
            "proxy-authorization",
            "set-cookie",
            "connection",
            "keep-alive",
            "proxy-authenticate",
            "te",
            "trailer",
            "transfer-encoding",
            "upgrade",
        }
        for name, value in headers.items():
            if (
                not AnyShareWebClient._header_name_is_safe(name)
                or not AnyShareWebClient._header_value_is_safe(value)
                or name.casefold() in forbidden
                or name.casefold().startswith("proxy-")
            ):
                raise RuntimeError("AnyShare signed storage request contains unsafe fields")

    def _refresh_or_reauthenticate(self) -> None:
        """Use the known user credential for one bounded EAC re-login.

        The shipped source defines a refresh endpoint but does not establish
        its accepted ``expirestype`` or rotation contract. Re-login avoids
        guessing those semantics; the inherited request wrapper still limits
        the original API retry to one attempt.
        """

        if self.auth_mode == "web-oauth":
            return super()._refresh_or_reauthenticate()

        temporary_permit = False
        if self._manifest_gate is not None:
            if self._auth_recovery_permit is None:
                self._fail_auth_recovery("authentication recovery requires an internal permit")
                raise RuntimeError("authentication recovery requires an internal permit")
            if self._auth_recovery_state == "armed":
                self._mark_original_auth_failure()
            elif self._auth_recovery_state != "refreshing":
                raise RuntimeError("authentication recovery is not in its reauthentication phase")
        elif self._auth_recovery_permit is None:
            self._issue_auth_recovery_permit()
            self._mark_original_auth_failure()
            temporary_permit = True

        try:
            self._mark_reauth_started()
            self.authenticate()
            self._mark_recovery_ready_for_retry()
        finally:
            if temporary_permit:
                self._discard_auth_recovery_permit()


class AnyShareEndpoint:
    """Map a configured AnyShare directory into the generic sync endpoint API.

    Existing files are updated only while holding the deployment's ordinary
    EAC autolock and after the expected SHA-256 is rechecked under that lock.
    New files use the server's no-duplicate upload mode. Every upload is
    followed by a fresh download and hash check before the sync baseline moves.
    """

    def __init__(self, client: AnyShareWebClient, root_docid: str) -> None:
        if not root_docid.startswith("gns://"):
            raise ValueError("root_docid must be an AnyShare gns:// document id")
        self.client = client
        self.root_docid = root_docid
        self.identity = f"anyshare:{client.config.server_url}:{root_docid}"
        self.max_file_bytes = int(client.config.max_direct_upload_bytes)
        self._directory_cache: dict[str, str] = {"": root_docid}

    def list_files(self) -> list[str]:
        self._directory_cache = {"": self.root_docid}
        found: list[str] = []
        pending = [("", self.root_docid)]
        visited_docids = {self.root_docid}
        folded_directories: dict[str, str] = {"": ""}
        while pending:
            relative_dir, docid = pending.pop()
            listing = self.client.list_dir(docid)
            dirs = listing.get("dirs", [])
            files = listing.get("files", [])
            if not isinstance(dirs, list) or not isinstance(files, list):
                raise SyncError("AnyShare directory listing had an unexpected shape")
            for entry in dirs:
                if not isinstance(entry, dict) or not isinstance(entry.get("name"), str):
                    raise SyncError("AnyShare directory listing contains an invalid folder")
                name = entry["name"]
                relative = validate_relative_path(f"{relative_dir}/{name}".strip("/"))
                child_docid = self._docid(entry)
                prior_path = folded_directories.get(relative.casefold())
                if prior_path is not None and prior_path != relative:
                    raise SyncError("AnyShare contains case-colliding folder paths")
                folded_directories[relative.casefold()] = relative
                if child_docid in visited_docids:
                    raise SyncError("AnyShare directory listing contains a cycle or repeated folder id")
                visited_docids.add(child_docid)
                self._directory_cache[relative] = child_docid
                pending.append((relative, child_docid))
            for entry in files:
                if not isinstance(entry, dict) or not isinstance(entry.get("name"), str):
                    raise SyncError("AnyShare directory listing contains an invalid file")
                self._check_declared_size(entry)
                name = entry["name"]
                relative = validate_relative_path(f"{relative_dir}/{name}".strip("/"))
                found.append(relative)
        if len({path.casefold() for path in found}) != len(found):
            raise SyncError("AnyShare returned case-colliding file paths")
        return sorted(found)

    def read_bytes(self, relative_path: str) -> bytes:
        path = PurePosixPath(validate_relative_path(relative_path))
        entry = self._file_entry(str(path))
        if entry is None:
            raise FileNotFoundError(relative_path)
        content = self.client.download_file(
            self._docid(entry),
            str(entry["name"]),
            entry.get("rev", ""),
        )
        if not isinstance(content, bytes):
            raise SyncError("AnyShare download returned non-byte content")
        if len(content) > self.max_file_bytes:
            raise SyncError("AnyShare file exceeds the configured per-file limit")
        return content

    def write_bytes(
        self,
        relative_path: str,
        data: bytes,
        *,
        expected_sha256: str | None,
    ) -> None:
        safe = validate_relative_path(relative_path)
        if not isinstance(data, bytes):
            raise TypeError("AnyShare writes require bytes")
        if len(data) > self.max_file_bytes:
            raise SyncError("file exceeds the configured per-file limit")
        path = PurePosixPath(safe)
        parent_docid = self._directory_docid(str(path.parent), create=True)
        current = self._file_entry(safe)

        if expected_sha256 is None:
            if current is not None:
                raise ConcurrentModificationError("remote file appeared before add")
            # ondup=0 is the ordinary client default for multi-upload. The
            # server must reject a concurrent duplicate; read-back below also
            # rejects a server response that selected a different object.
            self._upload(parent_docid, path.name, data, ondup=0)
            observed = self.read_bytes(safe)
            if sha256_bytes(observed) != sha256_bytes(data):
                raise ConcurrentModificationError("remote add read-back did not match")
            return

        if current is None:
            raise ConcurrentModificationError("remote file disappeared before update")
        docid = self._docid(current)
        self._acquire_lock(docid)
        unlock_error: Exception | None = None
        try:
            current = self._file_entry(safe)
            if current is None or self._docid(current) != docid:
                raise ConcurrentModificationError("remote file identity changed under lock")
            current_bytes = self.client.download_file(
                docid, str(current["name"]), current.get("rev", "")
            )
            if sha256_bytes(current_bytes) != expected_sha256:
                raise ConcurrentModificationError("remote file changed before update")
            self._upload(parent_docid, path.name, data, ondup=1)
            observed = self.read_bytes(safe)
            if sha256_bytes(observed) != sha256_bytes(data):
                raise ConcurrentModificationError("remote update read-back did not match")
        finally:
            try:
                self._release_lock(docid)
            except Exception as exc:  # surface lock cleanup failures without secret text
                unlock_error = exc
        if unlock_error is not None:
            raise SyncError(f"remote update completed but lock release failed ({type(unlock_error).__name__})")

    def _upload(self, parent_docid: str, name: str, data: bytes, *, ondup: int) -> None:
        # Keep the probe client's reviewed signed-storage validation and HTTPS
        # verification, while passing the explicit duplicate policy selected
        # for this add or update operation.
        self.client.upload_bytes(parent_docid, name, data, ondup=ondup)

    def _file_entry(self, relative_path: str) -> dict[str, Any] | None:
        path = PurePosixPath(validate_relative_path(relative_path))
        parent_docid = self._directory_docid(str(path.parent), create=False)
        if not parent_docid:
            return None
        listing = self.client.list_dir(parent_docid)
        files = listing.get("files", [])
        if not isinstance(files, list):
            raise SyncError("AnyShare directory listing has invalid files")
        matches = [item for item in files if isinstance(item, dict) and item.get("name") == path.name]
        if len(matches) > 1:
            raise SyncError("AnyShare directory contains duplicate names")
        if matches:
            self._check_declared_size(matches[0])
        return matches[0] if matches else None

    def _check_declared_size(self, entry: dict[str, Any]) -> None:
        value = entry.get("size")
        if value is None:
            return
        if isinstance(value, bool):
            raise SyncError("AnyShare file size has an invalid type")
        try:
            size = int(value)
        except (TypeError, ValueError) as exc:
            raise SyncError("AnyShare file size has an invalid value") from exc
        if size < 0:
            raise SyncError("AnyShare file size is negative")
        if size > self.max_file_bytes:
            raise SyncError("AnyShare file exceeds the configured per-file limit")

    def _directory_docid(self, relative_dir: str, *, create: bool) -> str:
        normalized = "" if relative_dir in ("", ".") else validate_relative_path(relative_dir)
        cached = self._directory_cache.get(normalized)
        if cached is not None:
            return cached
        current_path = ""
        current_docid = self.root_docid
        for part in PurePosixPath(normalized).parts:
            current_path = f"{current_path}/{part}".strip("/")
            if current_path in self._directory_cache:
                current_docid = self._directory_cache[current_path]
                continue
            listing = self.client.list_dir(current_docid)
            dirs = listing.get("dirs", [])
            if not isinstance(dirs, list):
                raise SyncError("AnyShare directory listing has invalid directories")
            match = next(
                (item for item in dirs if isinstance(item, dict) and item.get("name") == part),
                None,
            )
            if match is None:
                if not create:
                    return ""
                current_docid = self.client.ensure_dir(current_docid, part)
            else:
                current_docid = self._docid(match)
            self._directory_cache[current_path] = current_docid
        return current_docid

    def _lock_request(self, route: str, payload: dict[str, object]) -> dict[str, object]:
        if (
            isinstance(self.client, _IndependentAnyShareWebClient)
            and self.client.auth_mode == "eac-user"
        ):
            body = self.client._eac_json(
                "POST", f"/api/eacp/v1/autolock/{route}", payload
            )
            if not isinstance(body, dict):
                raise SyncError("AnyShare lock response had an unexpected shape")
            if body.get("issucceed") is False:
                raise SyncError("AnyShare refused the requested lock operation")
            return body

        session = self.client._session_or_authenticate()
        response = session.request(
            "POST",
            self.client._url(f"/api/eacp/v1/autolock/{route}"),
            data=json.dumps(payload, ensure_ascii=False, separators=(",", ":")),
            headers={"Content-Type": "text/plain;charset=utf-8"},
            timeout=self.client.config.timeout_seconds,
            allow_redirects=False,
        )
        try:
            response.raise_for_status()
            # This deployment returns HTTP 200 with no body for a successful
            # unlock. Preserve JSON validation for all other cases.
            if (route == "unlock" and getattr(response, "status_code", None) in (200, 204)
                    and getattr(response, "content", None) == b""):
                body = {}
            else:
                body = response.json()
        finally:
            close_response = getattr(response, "close", None)
            if callable(close_response):
                close_response()
        if isinstance(body, dict) and isinstance(body.get("data"), dict):
            body = body["data"]
        if not isinstance(body, dict):
            raise SyncError("AnyShare lock response had an unexpected shape")
        if body.get("issucceed") is False:
            raise SyncError("AnyShare refused the requested lock operation")
        return body

    def _acquire_lock(self, docid: str) -> None:
        result = self._lock_request(
            "trylock", {"docid": docid, "force": False, "expiretime": -1}
        )
        if result.get("issucceed") is not True:
            raise ConcurrentModificationError("AnyShare did not grant the file lock")

    def _release_lock(self, docid: str) -> None:
        self._lock_request("unlock", {"docid": docid})

    @staticmethod
    def _docid(entry: dict[str, Any]) -> str:
        docid = entry.get("docid") or entry.get("id")
        if not isinstance(docid, str) or not docid.startswith("gns://"):
            raise SyncError("AnyShare response omitted a valid document id")
        return docid


def make_anyshare_client(
    *,
    server_url: str,
    username: str,
    password: str,
    auth_mode: str = "eac-user",
    root_docid: str = "gns://temporary-config-only",
    signin_public_key: str | Path | None = None,
    ca_bundle: str | None = None,
    tls_pinned_leaf_certificate: str | None = None,
    tls_pinned_leaf_sha256: str | None = None,
    connect_to_host: str | None = None,
    timeout_seconds: float = 20.0,
    max_file_bytes: int = 64 * 1024 * 1024,
    safe_auth_diagnostics: bool = False,
) -> AnyShareWebClient:
    if signin_public_key is not None:
        key_path = Path(signin_public_key).expanduser()
    elif os.environ.get("ANYSHARE_SIGNIN_PUBLIC_KEY"):
        key_path = Path(os.environ["ANYSHARE_SIGNIN_PUBLIC_KEY"]).expanduser()
    else:
        asset_dir = Path(__file__).parent / "assets"
        key_name = (
            "signin-web-public.pem"
            if auth_mode == "web-oauth"
            else "signin-public.pem"
        )
        key_path = asset_dir / key_name
    if not key_path.is_file():
        raise FileNotFoundError(
            "AnyShare sign-in public key not found; pass signin_public_key, set "
            "ANYSHARE_SIGNIN_PUBLIC_KEY, or place your deployment's public key in "
            "anyshare_bidir_sync/assets/"
        )
    return _IndependentAnyShareWebClient(
        AnyShareWebConfig(
            server_url=server_url,
            root_docid=root_docid,
            username=username,
            password=password,
            signin_public_key=key_path,
            verify=ca_bundle or True,
            timeout_seconds=timeout_seconds,
            max_direct_upload_bytes=max_file_bytes,
        ),
        tls_pinned_leaf_certificate=tls_pinned_leaf_certificate,
        tls_pinned_leaf_sha256=tls_pinned_leaf_sha256,
        connect_to_host=connect_to_host,
        auth_mode=auth_mode,
        safe_auth_diagnostics=safe_auth_diagnostics,
    )


def owned_libraries(client: AnyShareWebClient) -> list[dict[str, object]]:
    if isinstance(client, _IndependentAnyShareWebClient) and client.auth_mode == "eac-user":
        # The shipped client uses the efast entry-doc-lib route to enumerate
        # libraries; ``owned-doc-lib`` belongs to the older web adapter.
        value = client._eac_json("GET", "/api/efast/v1/entry-doc-lib")
    else:
        value = client._request_json_value("GET", "/api/efast/v1/owned-doc-lib")
    if isinstance(value, list):
        libraries = value
    elif isinstance(value, dict) and isinstance(value.get("items"), list):
        libraries = value["items"]
    else:
        raise SyncError("AnyShare owned-library response had an unexpected shape")
    result: list[dict[str, object]] = []
    for item in libraries:
        if not isinstance(item, dict):
            raise SyncError("AnyShare owned-library response contains an invalid item")
        docid = item.get("docid") or item.get("id")
        name = item.get("name") or item.get("title")
        if not isinstance(docid, str) or not docid.startswith("gns://"):
            raise SyncError("AnyShare owned-library response omitted a valid document id")
        result.append({"name": name if isinstance(name, str) else "", "docid": docid})
    return result
