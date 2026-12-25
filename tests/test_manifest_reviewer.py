import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
import importlib.util
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
from urllib.parse import urlparse

import requests

from anyshare_sync_probe import cli, manifest
from anyshare_sync_probe.manifest import (
    ManifestGate,
    ManifestGateError,
    ManifestValidationError,
    resolve_trusted_code_commit,
)
from anyshare_sync_probe.anyshare_web import (
    AnyShareWebClient,
    AnyShareWebConfig,
    AnyShareWebTransport,
)
from anyshare_sync_probe.service import ProbeService
from anyshare_sync_probe.transport import LocalDirectoryTransport
from tests.helpers import fake_encrypt_password as _fake_encrypt_password

RFC8785_AVAILABLE = importlib.util.find_spec("rfc8785") is not None


_ROUTE_PATHS = {
    "auth_login": "/anyshare/oauth2/login",
    "auth_authorize": "/authorize",
    "auth_signin_page": "/signin",
    "auth_signin_submit": "/oauth2/signin",
    "auth_verifier": "/verifier",
    "auth_consent": "/consent",
    "auth_code": "/code",
    "auth_callback": "/callback",
    "refresh": "/anyshare/oauth2/login/refreshToken",
    "owned": "/api/efast/v1/owned-doc-lib",
    "quota": "/api/efast/v1/quota/user",
    "dir_list": "/api/efast/v1/dir/list",
    "dir_create": "/api/efast/v1/dir/create",
    "preupload": "/api/efast/v1/file/predupload",
    "dupload": "/api/efast/v1/file/dupload",
    "osbegin": "/api/efast/v1/file/osbeginupload",
    "signed_upload": "<opaque-signed-storage-path>",
    "osend": "/api/efast/v1/file/osendupload",
    "osdownload": "/api/efast/v1/file/osdownload",
    "signed_download": "<opaque-signed-storage-path>",
}


def _endpoint(name, *, request=None, response=None, media=None, statuses=None):
    return {
        "path_template": _ROUTE_PATHS[name],
        "method": manifest.APPROVED_ENDPOINT_METHODS[name],
        "allowed_statuses": list(statuses or [200]),
        "allowed_media_types": list(media or ["application/json"]),
        "request_field_types": {} if request is None else request,
        "response_field_types": {} if response is None else response,
        "additional_fields": False,
    }


def _manifest():
    return {
        "manifest_schema_version": 1,
        "canonicalization": {
            "algorithm": "RFC8785",
            "unicode_normalization": "NFC",
            "encoding": "UTF-8",
        },
        "code_commit": "a" * 40,
        "dependency_lock_fingerprint": "b" * 64,
        "endpoints": {
            "auth_login": _endpoint(
                "auth_login", request={"lang": "string", "redirect": "string"},
                response={"Location": "string"}, statuses=[302], media=["text/html"]
            ),
            "auth_authorize": _endpoint(
                "auth_authorize", response={"Location": "string"},
                statuses=[302], media=["text/html"]
            ),
            "auth_signin_page": _endpoint(
                "auth_signin_page", response={
                    "props": {"type": "object", "fields": {
                        "pageProps": {"type": "object", "fields": {
                            "challenge": "string", "csrftoken": "string"
                        }, "additional_fields": False}
                    }, "additional_fields": False}
                }, media=["text/html"]
            ),
            "auth_signin_submit": _endpoint(
                "auth_signin_submit", request={
                    "_csrf": "string", "challenge": "string", "account": "string",
                    "password": "string",
                    "vcode": {
                        "type": "object",
                        "fields": {"id": "string", "content": "string"},
                        "additional_fields": False,
                    },
                    "dualfactorauthinfo": {
                        "type": "object",
                        "fields": {
                            "validcode": {
                                "type": "object",
                                "fields": {"vcode": "string"},
                                "additional_fields": False,
                            },
                            "OTP": {
                                "type": "object",
                                "fields": {"OTP": "string"},
                                "additional_fields": False,
                            },
                        },
                        "additional_fields": False,
                    },
                    "remember": "boolean",
                    "device": {
                        "type": "object",
                        "fields": {
                            "name": "string",
                            "description": "string",
                            "client_type": "string",
                            "udids": {"type": "array", "items": "string"},
                        },
                        "additional_fields": False,
                    },
                }, response={"redirect": "string"}
            ),
            "auth_verifier": _endpoint(
                "auth_verifier", response={"Location": "string"},
                statuses=[302], media=["text/html"]
            ),
            "auth_consent": _endpoint(
                "auth_consent", response={"Location": "string"},
                statuses=[302], media=["text/html"]
            ),
            "auth_code": _endpoint(
                "auth_code", response={"Location": "string"},
                statuses=[302, 303], media=["text/html"]
            ),
            "auth_callback": _endpoint("auth_callback", media=["text/html"]),
            "refresh": _endpoint(
                "refresh",
                request={"isforced": "string"},
                response={"code": "integer", "message": "string"},
            ),
            "owned": _endpoint("owned", response={
                "result": {"type": "object", "fields": {}, "additional_fields": False}
            }),
            "quota": _endpoint("quota", response={
                "result": {"type": "object", "fields": {}, "additional_fields": False}
            }),
            "dir_list": _endpoint("dir_list", request={"docid": "string"}, response={
                "result": {"type": "object", "fields": {}, "additional_fields": False}
            }),
            "dir_create": _endpoint("dir_create", request={
                "docid": "string", "name": "string", "ondup": "integer"
            }, response={"id": "string"}),
            "preupload": _endpoint("preupload", request={
                "slice_md5": "string", "length": "integer"
            }, response={"match": "boolean"}),
            "dupload": _endpoint("dupload", request={
                "client_mtime": "integer", "docid": "string", "length": "integer",
                "name": "string", "ondup": "integer", "crc32": "string",
                "md5": "string", "csflevel": "integer"
            }, response={"id": "string"}),
            "osbegin": _endpoint("osbegin", request={
                "client_mtime": "integer", "docid": "string", "length": "integer",
                "name": "string", "ondup": "integer", "reqmethod": "string"
            }, response={
                "id": "string",
                "rev": "string",
                "authrequest": {
                    "type": "array",
                    "items": {"type": "array", "items": "string"},
                },
            }),
            "signed_upload": _endpoint("signed_upload", request={
                "Key": "string", "Policy": "string", "Signature": "string", "file": "bytes"
            }, statuses=[204]),
            "osend": _endpoint("osend", request={
                "docid": "string", "rev": "string", "csflevel": "integer"
            }),
            "osdownload": _endpoint("osdownload", request={
                "docid": "string", "authtype": "string", "savename": "string",
                "usehttps": "boolean", "rev": "string"
            }, response={
                "authrequest": {
                    "type": "array",
                    "items": {"type": "array", "items": "string"},
                },
            }),
            "signed_download": _endpoint(
                "signed_download", media=["application/octet-stream"]
            ),
        },
        "tls_mode": "https-unverified",
        "direct_upload_size_bytes": 64 * 1024,
        "retry_policy": {
            "max_attempts": 1,
            "retryable_statuses": [408, 429, 500, 502, 503, 504],
            "backoff_seconds": 0,
            "new_name_retry": False,
        },
    }


class _ProbeResponse:
    def __init__(
        self,
        url,
        *,
        status_code=200,
        media_type="application/json",
        value=None,
        text="",
        location=None,
    ):
        self.url = url
        self.status_code = status_code
        self.headers = {"Content-Type": media_type}
        if location is not None:
            self.headers["Location"] = location
        self._value = value
        self.text = text

    def json(self):
        if isinstance(self._value, Exception):
            raise self._value
        return self._value


class _ProbeSession:
    def __init__(self, owner):
        self.owner = owner
        self.headers = {}
        self.cookies = {}
        self.auth = None
        self.verify = True
        self.calls = []

    def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        self.owner.calls.append((method, url, kwargs))
        path = urlparse(url).path
        if path == "/anyshare/oauth2/login":
            return _ProbeResponse(
                url,
                status_code=302,
                media_type="text/html",
                location="https://api.example/authorize",
            )
        if path == "/authorize":
            return _ProbeResponse(
                url,
                status_code=302,
                media_type="text/html",
                location="/signin",
            )
        if path == "/signin":
            return _ProbeResponse(
                url,
                media_type="text/html",
                text=self.owner.signin_page_text,
            )
        if path == "/oauth2/signin":
            return _ProbeResponse(
                url,
                value={"redirect": "https://api.example/verifier"},
            )
        if path == "/verifier":
            return _ProbeResponse(
                url,
                status_code=302,
                media_type="text/html",
                location="/consent",
            )
        if path == "/consent":
            return _ProbeResponse(
                url,
                status_code=302,
                media_type="text/html",
                location="/code",
            )
        if path == "/code":
            return _ProbeResponse(
                url,
                status_code=302,
                media_type="text/html",
                location="/callback",
            )
        if path == "/callback":
            self.cookies["client.oauth2_token"] = "token"
            return _ProbeResponse(url, media_type="text/html")
        if path == "/anyshare/oauth2/login/refreshToken":
            if self.owner.refresh_status != 200:
                return _ProbeResponse(
                    url,
                    status_code=self.owner.refresh_status,
                    media_type=self.owner.refresh_media_type,
                    value=copy.deepcopy(self.owner.refresh_payload),
                )
            if self.owner.refresh_cookie_mode == "missing":
                self.cookies.pop("client.oauth2_token", None)
            elif self.owner.refresh_cookie_mode == "same":
                # Keep the pre-refresh cookie untouched to model a 200 body
                # that did not rotate the authenticated session.
                pass
            else:
                self.cookies["client.oauth2_token"] = "token-refresh"
            return _ProbeResponse(url, value=copy.deepcopy(self.owner.refresh_payload))
        if path == "/api/efast/v1/owned-doc-lib":
            return _ProbeResponse(url, value=copy.deepcopy(self.owner.owned_payload))
        if path == "/api/efast/v1/quota/user":
            return _ProbeResponse(
                url,
                status_code=self.owner.quota_status,
                media_type=self.owner.quota_media_type,
                value=copy.deepcopy(self.owner.quota_payload),
            )
        if path == "/api/efast/v1/dir/list":
            if self.owner.always_dir_list_unauthorized:
                return _ProbeResponse(url, status_code=401, value=None)
            if self.owner.dir_list_unauthorized_once and not self.owner.dir_list_unauthorized_seen:
                self.owner.dir_list_unauthorized_seen = True
                return _ProbeResponse(url, status_code=401, value=None)
            return _ProbeResponse(
                url,
                status_code=self.owner.dir_list_status,
                media_type=self.owner.dir_list_media_type,
                value=copy.deepcopy(self.owner.dir_list_payload),
            )
        if path == "/api/efast/v1/dir/create":
            self.owner.created_directories += 1
            return _ProbeResponse(
                url,
                value={"id": f"gns://created-{self.owner.created_directories}"},
            )
        if path == "/api/efast/v1/file/predupload":
            return _ProbeResponse(url, value={"match": False})
        if path == "/api/efast/v1/file/dupload":
            return _ProbeResponse(
                url,
                value={"id": "gns://uploaded"},
            )
        raise AssertionError(f"unexpected fake route: {path}")


class _ProbeRequests:
    def __init__(self):
        self.sessions = []
        self.calls = []
        self.owned_payload = {"result": {}}
        self.refresh_payload = {"code": 200, "message": "active"}
        self.refresh_status = 200
        self.refresh_media_type = "application/json"
        self.refresh_cookie_mode = "new"
        self.signin_page_text = (
            '<script id="__NEXT_DATA__">'
            '{"props":{"pageProps":{"challenge":"c","csrftoken":"csrf"}}}'
            "</script>"
        )
        self.quota_status = 200
        self.quota_media_type = "application/json"
        self.quota_payload = {"result": {}}
        self.dir_list_status = 200
        self.dir_list_media_type = "application/json"
        self.dir_list_payload = {"result": {}}
        self.dir_list_unauthorized_once = False
        self.dir_list_unauthorized_seen = False
        self.always_dir_list_unauthorized = False
        self.created_directories = 0

    def __call__(self):
        return self

    def Session(self):
        session = _ProbeSession(self)
        self.sessions.append(session)
        return session



def _live_client():
    requests_module = _ProbeRequests()
    config = AnyShareWebConfig(
        server_url="https://api.example",
        root_docid="gns://root",
        username="account",
        password="password",
        signin_public_key=Path(tempfile.gettempdir()) / "unused-signin-key.pem",
        verify=False,
    )
    client = AnyShareWebClient(config)
    client._requests = requests_module
    client._encrypt_password = _fake_encrypt_password
    return client, requests_module


def _bind_test_physical_sink(client):
    """Bind a durable sink through the real ProbeService handshake.

    These tests exercise the client's low-level evidence paths directly, but
    use in-memory response/session fakes only: they do not touch a real
    network and are not lifecycle evidence.  A required sink is still
    production-authorized only by ProbeService.  The service is intentionally
    not started here; callers that need a running service must use
    ``_start_test_probe_service`` below.
    """
    context = tempfile.TemporaryDirectory()
    state_root = Path(context.name) / "state"
    state_root.mkdir(parents=True, exist_ok=True)
    value = _manifest()
    gate_fingerprint = "a" * 64
    if importlib.util.find_spec("rfc8785") is not None:
        gate_fingerprint = manifest.snapshot_contract_manifest(
            value, evidence_mode=True
        ).fingerprint
    service = ProbeService(
        "node_a",
        AnyShareWebTransport(client),
        state_root,
        evidence_mode=True,
        evidence_manifest=value,
        evidence_gate=manifest.ManifestGate(gate_fingerprint, evidence_mode=True),
        evidence_client=client,
    )
    capability = service._evidence_binding_token
    # Low-level callers that deliberately test a pre-start gate retain the
    # opaque capability for their fake-only ``gate.start``.  This helper does
    # not claim lifecycle evidence; lifecycle tests use ``ensure_layout``.
    client._test_service_evidence_capability = capability
    # Keep the concrete owner alive for the duration of the low-level test.
    client._test_service_owner = service
    return context


def _start_test_probe_service(client):
    """Start a previously bound test service through its public lifecycle.

    The low-level tests often need to install a response fault before the
    request under test, so binding and startup remain separate helpers.  This
    function is the only test fixture entry point that starts an evidence
    service; it deliberately delegates to the production ``ensure_layout``
    startup/manifest handshake instead of mutating gate or sink internals.
    """
    service = getattr(client, "_test_service_owner", None)
    if not isinstance(service, ProbeService):
        raise AssertionError("test client has no ProbeService binding")
    service.ensure_layout()
    return service


def _live_service(state_root, value=None):
    value = _manifest() if value is None else value
    snapshot = manifest.snapshot_contract_manifest(value, evidence_mode=True)
    client, requests_module = _live_client()
    transport = AnyShareWebTransport(client)
    service = ProbeService(
        "node_a",
        transport,
        Path(state_root),
        evidence_mode=True,
        evidence_manifest=value,
        evidence_gate=manifest.ManifestGate(snapshot.fingerprint, evidence_mode=True),
        evidence_client=client,
    )
    return service, client, requests_module, value, snapshot


class ManifestReviewerTestCase(unittest.TestCase):
    def test_refresh_contract_uses_real_request_and_response_shape(self):
        value = _manifest()
        value["endpoints"]["refresh"]["request_field_types"] = {"isforced": "string"}
        value["endpoints"]["refresh"]["response_field_types"] = {
            "code": "integer",
            "message": "string",
        }
        self.assertIsInstance(manifest.validate_contract_manifest(value), dict)

        drifted = copy.deepcopy(value)
        drifted["endpoints"]["refresh"]["request_field_types"] = {}
        with self.assertRaises(manifest.ManifestValidationError):
            manifest.validate_contract_manifest(drifted)

        drifted = copy.deepcopy(value)
        drifted["endpoints"]["refresh"]["response_field_types"] = {"ok": "object"}
        with self.assertRaises(manifest.ManifestValidationError):
            manifest.validate_contract_manifest(drifted)

    def test_bootstrap_refresh_uses_the_runtime_request_contract(self):
        value = _manifest()
        value["endpoints"]["refresh"]["request_field_types"] = {"isforced": "string"}
        value["endpoints"]["refresh"]["response_field_types"] = {
            "code": "integer",
            "message": "string",
        }
        client, requests_module = _live_client()
        client.live_manifest_probe(value, return_details=True)
        refresh_calls = [
            kwargs
            for method, url, kwargs in requests_module.calls
            if urlparse(url).path == "/anyshare/oauth2/login/refreshToken"
        ]
        self.assertEqual(len(refresh_calls), 1)
        self.assertEqual(refresh_calls[0].get("params"), {"isforced": "true"})

    @unittest.skipUnless(importlib.util.find_spec("rfc8785"), "rfc8785 is required for JCS gate tests")
    def test_gate_started_401_refreshes_once_and_retries_once(self):
        value = _manifest()
        value["endpoints"]["refresh"]["request_field_types"] = {"isforced": "string"}
        value["endpoints"]["refresh"]["response_field_types"] = {
            "code": "integer",
            "message": "string",
        }
        with tempfile.TemporaryDirectory() as temp_dir:
            service, client, requests_module, _value, _snapshot = _live_service(
                Path(temp_dir) / "state", value
            )
            service.ensure_layout()
            baseline_calls = len(requests_module.calls)
            session = requests_module.Session()
            session.cookies["client.oauth2_token"] = "token"
            session.headers["Authorization"] = "Bearer token"
            client._session = session
            requests_module.dir_list_unauthorized_once = True

            self.assertEqual(
                client._request_json(
                    "POST", "/api/efast/v1/dir/list", {"docid": "gns://root"}
                ),
                {"result": {}},
            )
            calls = [
                (method, urlparse(url).path, kwargs)
                for method, url, kwargs in requests_module.calls[baseline_calls:]
            ]
        dir_calls = [item for item in calls if item[1] == "/api/efast/v1/dir/list"]
        refresh_calls = [item for item in calls if item[1] == "/anyshare/oauth2/login/refreshToken"]
        self.assertEqual(len(dir_calls), 2)
        self.assertEqual(len(refresh_calls), 1)
        self.assertEqual(refresh_calls[0][2].get("params"), {"isforced": "true"})

    def test_unexpected_refresh_json_enters_one_reauthentication_chain(self):
        client, requests_module = _live_client()
        client._session = requests_module.Session()
        client._session.cookies["client.oauth2_token"] = "token"
        client._session.headers["Authorization"] = "Bearer token"
        requests_module.refresh_payload = {"unexpected": {"nested": True}}
        client._refresh_or_reauthenticate()
        paths = [urlparse(url).path for _method, url, _kwargs in requests_module.calls]
        self.assertEqual(
            paths,
            [
                "/anyshare/oauth2/login/refreshToken",
                "/anyshare/oauth2/login",
                "/authorize",
                "/signin",
                "/oauth2/signin",
                "/verifier",
                "/consent",
                "/code",
                "/callback",
            ],
        )
        self.assertEqual(client.physical_audit_records[0]["result"], "protocol_error")
        self.assertEqual(len(client.physical_audit_records), 9)

    def test_refresh_with_unchanged_cookie_is_protocol_error_and_reauthenticates_once(self):
        client, requests_module = _live_client()
        client._session = requests_module.Session()
        client._session.cookies["client.oauth2_token"] = "token"
        client._session.headers["Authorization"] = "Bearer token"
        client._access_token = "token"
        requests_module.refresh_cookie_mode = "same"

        client._refresh_or_reauthenticate()

        refresh_records = [
            record for record in client.physical_audit_records
            if record["endpoint_category"] == "refresh"
        ]
        self.assertEqual(len(refresh_records), 1)
        self.assertEqual(refresh_records[0]["result"], "protocol_error")
        self.assertEqual(
            [urlparse(url).path for _method, url, _kwargs in requests_module.calls],
            [
                "/anyshare/oauth2/login/refreshToken",
                "/anyshare/oauth2/login",
                "/authorize",
                "/signin",
                "/oauth2/signin",
                "/verifier",
                "/consent",
                "/code",
                "/callback",
            ],
        )

    def test_refresh_without_cookie_is_protocol_error_and_reauthenticates_once(self):
        client, requests_module = _live_client()
        client._session = requests_module.Session()
        client._session.cookies["client.oauth2_token"] = "token"
        client._session.headers["Authorization"] = "Bearer token"
        client._access_token = "token"
        requests_module.refresh_cookie_mode = "missing"

        client._refresh_or_reauthenticate()

        refresh_records = [
            record for record in client.physical_audit_records
            if record["endpoint_category"] == "refresh"
        ]
        self.assertEqual(len(refresh_records), 1)
        self.assertEqual(refresh_records[0]["result"], "protocol_error")
        self.assertEqual(
            sum(urlparse(url).path == "/anyshare/oauth2/login" for _method, url, _kwargs in requests_module.calls),
            1,
        )

    def test_bootstrap_non_allowed_status_is_http_error_not_protocol_error(self):
        for status in (500, 302):
            with self.subTest(status=status):
                client, requests_module = _live_client()
                requests_module.quota_status = status
                with self.assertRaises(manifest.ManifestGateError):
                    client.live_manifest_probe(_manifest(), return_details=True)
                quota_records = [
                    record for record in client.physical_audit_records
                    if record["endpoint_category"] == "quota"
                ]
                self.assertEqual(len(quota_records), 1)
                self.assertEqual(quota_records[0]["status_code"], status)
                self.assertEqual(quota_records[0]["result"], "http_error")

    @unittest.skipUnless(importlib.util.find_spec("rfc8785"), "rfc8785 is required for JCS gate tests")
    def test_running_reauth_signin_page_extra_field_fails_closed_before_signin(self):
        value = _manifest()
        with tempfile.TemporaryDirectory() as temp_dir:
            service, client, requests_module, _value, _snapshot = _live_service(
                Path(temp_dir) / "state", value
            )
            service.ensure_layout()
            baseline_calls = len(requests_module.calls)
            baseline_records = len(client.physical_audit_records)
            requests_module.signin_page_text = (
                '<script id="__NEXT_DATA__">'
                '{"props":{"pageProps":{"challenge":"c","csrftoken":"csrf",'
                '"unexpected":"drift"}}}'
                "</script>"
            )

            with self.assertRaises(manifest.ManifestGateError):
                client.authenticate()

            gate = service.evidence_gate
            self.assertEqual(gate.state, "fail_closed")
            signin_records = [
                record for record in client.physical_audit_records[baseline_records:]
                if record["endpoint_category"] == "auth.signin"
            ]
            calls = [
                urlparse(url).path
                for _method, url, _kwargs in requests_module.calls[baseline_calls:]
            ]
        self.assertEqual(len(signin_records), 1)
        self.assertEqual(signin_records[0]["result"], "protocol_error")
        self.assertEqual(
            calls,
            ["/anyshare/oauth2/login", "/authorize", "/signin"],
        )

    def test_refresh_failure_enters_one_reauth_chain_and_retries_original_once(self):
        client, requests_module = _live_client()
        requests_module.refresh_status = 500
        client._session = requests_module.Session()
        client._session.cookies["client.oauth2_token"] = "token"
        client._session.headers["Authorization"] = "Bearer token"
        requests_module.dir_list_unauthorized_once = True

        value = client._request_json(
            "POST", "/api/efast/v1/dir/list", {"docid": "gns://root"}
        )
        self.assertEqual(value, {"result": {}})
        records = client.physical_audit_records
        self.assertEqual(
            [(record["endpoint_category"], record["result"]) for record in records],
            [
                ("directory_list", "http_error"),
                ("refresh", "http_error"),
                ("auth.login", "ok"),
                ("auth.authorize", "ok"),
                ("auth.signin", "ok"),
                ("auth.signin_submit", "ok"),
                ("auth.verifier", "ok"),
                ("auth.consent", "ok"),
                ("auth.code", "ok"),
                ("auth.callback", "ok"),
                ("directory_list", "ok"),
            ],
        )
        self.assertEqual(
            sum(urlparse(url).path == "/api/efast/v1/dir/list" for _method, url, _kwargs in requests_module.calls),
            2,
        )
        self.assertEqual(
            sum(urlparse(url).path == "/anyshare/oauth2/login/refreshToken" for _method, url, _kwargs in requests_module.calls),
            1,
        )

    def test_refresh_protocol_failure_is_audited_and_enters_one_reauth_chain(self):
        client, requests_module = _live_client()
        requests_module.refresh_payload = ValueError("malformed JSON")
        client._session = requests_module.Session()
        client._session.cookies["client.oauth2_token"] = "token"
        client._session.headers["Authorization"] = "Bearer token"
        requests_module.dir_list_unauthorized_once = True

        value = client._request_json(
            "POST", "/api/efast/v1/dir/list", {"docid": "gns://root"}
        )
        self.assertEqual(value, {"result": {}})
        records = client.physical_audit_records
        refresh_records = [record for record in records if record["endpoint_category"] == "refresh"]
        self.assertEqual(len(refresh_records), 1)
        self.assertEqual(refresh_records[0]["result"], "protocol_error")
        self.assertEqual(
            sum(urlparse(url).path == "/anyshare/oauth2/login/refreshToken" for _method, url, _kwargs in requests_module.calls),
            1,
        )
        self.assertEqual(
            sum(urlparse(url).path == "/api/efast/v1/dir/list" for _method, url, _kwargs in requests_module.calls),
            2,
        )

    def test_refresh_body_read_oserror_is_audited_as_error_before_reauth(self):
        client, requests_module = _live_client()
        requests_module.refresh_payload = OSError("body read failed")
        client._session = requests_module.Session()
        client._session.cookies["client.oauth2_token"] = "token"
        client._session.headers["Authorization"] = "Bearer token"
        requests_module.dir_list_unauthorized_once = True

        value = client._request_json(
            "POST", "/api/efast/v1/dir/list", {"docid": "gns://root"}
        )
        self.assertEqual(value, {"result": {}})
        refresh_records = [record for record in client.physical_audit_records if record["endpoint_category"] == "refresh"]
        self.assertEqual(len(refresh_records), 1)
        self.assertEqual(refresh_records[0]["result"], "error")

    def test_refresh_failure_then_second_original_401_stops_without_loop(self):
        client, requests_module = _live_client()
        requests_module.refresh_status = 500
        requests_module.dir_list_unauthorized_once = True
        # Keep the retry unauthorized as well, independently of the fake's
        # normal one-shot switch, so the original request cannot recurse.
        original_session = requests_module.Session()
        original_session.cookies["client.oauth2_token"] = "token"
        original_session.headers["Authorization"] = "Bearer token"
        client._session = original_session

        # Replace only the current session's request method; re-authentication
        # still uses the normal fake session and must not be invoked because
        # refresh itself succeeds in this case.
        def always_unauthorized(method, url, **kwargs):
            if urlparse(url).path == "/api/efast/v1/dir/list":
                requests_module.calls.append((method, url, kwargs))
                return _ProbeResponse(url, status_code=401, value=None)
            return _ProbeSession.request(original_session, method, url, **kwargs)

        original_session.request = always_unauthorized
        with self.assertRaises(RuntimeError):
            client._request_json(
                "POST", "/api/efast/v1/dir/list", {"docid": "gns://root"}
            )
        dir_records = [record for record in client.physical_audit_records if record["endpoint_category"] == "directory_list"]
        self.assertEqual(len(dir_records), 2)
        self.assertEqual([record["status_code"] for record in dir_records], [401, 401])
        self.assertEqual(
            sum(urlparse(url).path == "/anyshare/oauth2/login/refreshToken" for _method, url, _kwargs in requests_module.calls),
            1,
        )

    def test_auth_refresh_policy_is_fixed_to_one_attempt(self):
        with self.assertRaises(ValueError):
            AnyShareWebConfig(
                server_url="https://api.example",
                root_docid="gns://root",
                username="account",
                password="password",
                signin_public_key=Path(tempfile.gettempdir()) / "unused-signin-key.pem",
                auth_refresh_max_attempts=2,
            )

    def test_refresh_failure_reauth_then_second_original_401_has_no_loop(self):
        client, requests_module = _live_client()
        requests_module.refresh_status = 500
        requests_module.always_dir_list_unauthorized = True
        client._session = requests_module.Session()
        client._session.cookies["client.oauth2_token"] = "token"
        client._session.headers["Authorization"] = "Bearer token"

        with self.assertRaises(RuntimeError):
            client._request_json(
                "POST", "/api/efast/v1/dir/list", {"docid": "gns://root"}
            )
        records = client.physical_audit_records
        self.assertEqual(
            sum(record["endpoint_category"] == "directory_list" for record in records),
            2,
        )
        self.assertEqual(
            sum(record["endpoint_category"] == "refresh" for record in records),
            1,
        )
        self.assertEqual(
            sum(record["endpoint_category"] == "auth.login" for record in records),
            1,
        )
        self.assertEqual(
            sum(urlparse(url).path == "/anyshare/oauth2/login/refreshToken" for _method, url, _kwargs in requests_module.calls),
            1,
        )

    @unittest.skipUnless(importlib.util.find_spec("rfc8785"), "rfc8785 is required for JCS gate tests")
    def test_active_gate_refresh_failures_keep_one_recovery_window_open(self):
        """Refresh terminal failures are audited before one complete reauth."""
        for name, updates, expected_refresh_result in (
            ("status", {"refresh_status": 500}, "http_error"),
            ("redirect", {"refresh_status": 302, "refresh_media_type": "text/html"}, "http_error"),
            ("non_json", {"refresh_payload": ValueError("malformed JSON")}, "protocol_error"),
            ("body_error", {"refresh_payload": OSError("body read failed")}, "error"),
        ):
            with self.subTest(failure=name):
                with tempfile.TemporaryDirectory() as temp_dir:
                    service, client, requests_module, _value, _snapshot = _live_service(
                        Path(temp_dir) / "state"
                    )
                    service.ensure_layout()
                    baseline_records = len(client.physical_audit_records)
                    session = requests_module.Session()
                    session.cookies["client.oauth2_token"] = "token"
                    session.headers["Authorization"] = "Bearer token"
                    client._session = session
                    requests_module.dir_list_unauthorized_once = True
                    for key, replacement in updates.items():
                        setattr(requests_module, key, replacement)

                    result = client._request_json(
                        "POST", "/api/efast/v1/dir/list", {"docid": "gns://root"}
                    )

                    self.assertEqual(result, {"result": {}})
                    self.assertEqual(service.evidence_gate.state, "started")
                    refresh_records = [
                        record
                        for record in client.physical_audit_records[baseline_records:]
                        if record["endpoint_category"] == "refresh"
                    ]
                    self.assertEqual(len(refresh_records), 1)
                    self.assertEqual(refresh_records[0]["result"], expected_refresh_result)
                    self.assertEqual(
                        [
                            record["endpoint_category"]
                            for record in client.physical_audit_records[baseline_records:]
                        ],
                        [
                            "directory_list",
                            "refresh",
                            "auth.login",
                            "auth.authorize",
                            "auth.signin",
                            "auth.signin_submit",
                            "auth.verifier",
                            "auth.consent",
                            "auth.code",
                            "auth.callback",
                            "directory_list",
                        ],
                    )

    @unittest.skipUnless(importlib.util.find_spec("rfc8785"), "rfc8785 is required for JCS gate tests")
    def test_active_gate_reauth_failure_closes_without_retry_or_loop(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            service, client, requests_module, _value, _snapshot = _live_service(
                Path(temp_dir) / "state"
            )
            service.ensure_layout()
            baseline_records = len(client.physical_audit_records)
            baseline_calls = len(requests_module.calls)
            session = requests_module.Session()
            session.cookies["client.oauth2_token"] = "token"
            session.headers["Authorization"] = "Bearer token"
            client._session = session
            requests_module.refresh_status = 500
            requests_module.dir_list_unauthorized_once = True

            original_request = _ProbeSession.request

            def fail_reauth_login(current, method, url, **kwargs):
                if urlparse(url).path == "/anyshare/oauth2/login" and current is not session:
                    return _ProbeResponse(url, status_code=500, media_type="text/html")
                return original_request(current, method, url, **kwargs)

            with mock.patch.object(_ProbeSession, "request", fail_reauth_login):
                with self.assertRaises(RuntimeError):
                    client._request_json(
                        "POST", "/api/efast/v1/dir/list", {"docid": "gns://root"}
                    )

            self.assertEqual(service.evidence_gate.state, "fail_closed")
            post_start_records = client.physical_audit_records[baseline_records:]
            self.assertEqual(
                sum(record["endpoint_category"] == "directory_list" for record in post_start_records),
                1,
            )
            self.assertEqual(
                sum(record["endpoint_category"] == "refresh" for record in post_start_records),
                1,
            )
            self.assertEqual(
                sum(
                    urlparse(url).path == "/api/efast/v1/dir/list"
                    for _method, url, _kwargs in requests_module.calls[baseline_calls:]
                ),
                1,
            )

    @unittest.skipUnless(importlib.util.find_spec("rfc8785"), "rfc8785 is required for JCS gate tests")
    def test_non_mapping_request_parts_are_one_preflight_and_never_physical(self):
        invalid_parts = {
            "payload": ["not", "a", "mapping"],
            "params": ("not", "a", "mapping"),
            "headers": "not-a-mapping",
            "data": ["not", "a", "mapping"],
            "files": "not-a-mapping",
        }
        for part, value in invalid_parts.items():
            with self.subTest(part=part):
                manifest_value = _manifest()
                snapshot = manifest.snapshot_contract_manifest(manifest_value, evidence_mode=True)
                client, requests_module = _live_client()
                gate = manifest.ManifestGate(snapshot.fingerprint, evidence_mode=True)
                gate.start(manifest_value, owner_token=manifest._new_service_evidence_capability())
                client.set_manifest_gate(gate)

                with self.assertRaises(manifest.ManifestGateError):
                    client._preflight_request(
                        "GET",
                        "/api/efast/v1/owned-doc-lib",
                        endpoint_category="owned",
                        **{part: value},
                    )

                self.assertEqual(requests_module.sessions, [])
                self.assertEqual(client.physical_audit_records, ())
                self.assertEqual(len(client.preflight_audit_records), 1)
                self.assertEqual(client.preflight_audit_records[0]["result"], "blocked_preflight")
                self.assertEqual(gate.state, "fail_closed")

    def test_route_binding_source_is_complete_and_rejects_duplicate_or_missing_records(self):
        bindings = list(manifest.validate_route_contract_bindings())
        self.assertEqual(len(bindings), len(manifest.REQUIRED_ENDPOINTS))

        duplicate_category = list(bindings)
        duplicate_category[1] = manifest.RouteBinding(
            duplicate_category[1].endpoint_category,
            duplicate_category[0].contract_category,
            duplicate_category[1].method,
            duplicate_category[1].path_template,
        )
        with mock.patch.object(manifest, "ROUTE_CONTRACT_BINDINGS", tuple(duplicate_category)):
            with self.assertRaises(manifest.ManifestValidationError):
                manifest.validate_route_contract_bindings()

        duplicate_method_path = list(bindings)
        duplicate_method_path[1] = manifest.RouteBinding(
            duplicate_method_path[1].endpoint_category,
            duplicate_method_path[1].contract_category,
            duplicate_method_path[0].method,
            duplicate_method_path[0].path_template,
        )
        with mock.patch.object(manifest, "ROUTE_CONTRACT_BINDINGS", tuple(duplicate_method_path)):
            with self.assertRaises(manifest.ManifestValidationError):
                manifest.validate_route_contract_bindings()

        missing_route = tuple(bindings[:-1])
        with mock.patch.object(manifest, "ROUTE_CONTRACT_BINDINGS", missing_route):
            with self.assertRaises(manifest.ManifestValidationError):
                manifest.validate_route_contract_bindings()

    def test_service_manifest_rebuild_fails_closed_when_route_source_is_tampered(self):
        value = _manifest()
        observation = {
            "endpoint_category": "directory_list",
            "contract_category": "dir_list",
            "method": "POST",
            "path_template": "/api/efast/v1/dir/list",
            "status_code": 200,
            "media_type": "application/json",
            "request_field_types": {"docid": "string"},
            "response_field_types": {
                "result": {"type": "object", "fields": {}, "additional_fields": False}
            },
            "additional_fields": False,
            "result": "ok",
        }
        bindings = list(manifest.validate_route_contract_bindings())
        bindings[-1] = manifest.RouteBinding(
            bindings[-1].endpoint_category,
            bindings[-1].contract_category,
            "POST",
            bindings[-1].path_template,
        )
        with mock.patch.object(manifest, "ROUTE_CONTRACT_BINDINGS", tuple(bindings)):
            with self.assertRaises(manifest.ManifestValidationError):
                manifest.manifest_from_observations(value, [observation])

    def test_observation_endpoint_label_mismatch_fails_closed(self):
        value = _manifest()
        value["endpoints"]["refresh"]["request_field_types"] = {"isforced": "string"}
        value["endpoints"]["refresh"]["response_field_types"] = {
            "code": "integer",
            "message": "string",
        }
        observation = {
            "endpoint_category": "quota",
            "contract_category": "dir_list",
            "method": "POST",
            "path_template": "/api/efast/v1/dir/list",
            "status_code": 200,
            "media_type": "application/json",
            "request_field_types": {"docid": "string"},
            "response_field_types": {
                "result": {"type": "object", "fields": {}, "additional_fields": False}
            },
            "additional_fields": False,
            "result": "ok",
        }
        with self.assertRaises(manifest.ManifestValidationError):
            manifest.manifest_from_observations(value, [observation])

        valid = copy.deepcopy(observation)
        valid["endpoint_category"] = "directory_list"
        for field, replacement in (
            ("method", "GET"),
            ("path_template", "/api/efast/v1/quota/user"),
            ("contract_category", "quota"),
        ):
            with self.subTest(route_field=field):
                drifted = copy.deepcopy(valid)
                drifted[field] = replacement
                with self.assertRaises(manifest.ManifestValidationError):
                    manifest.manifest_from_observations(value, [drifted])

        with self.assertRaises(manifest.ManifestValidationError):
            manifest.manifest_from_observations(value, [valid, copy.deepcopy(valid)])

    def test_evidence_manifest_forces_single_attempt_and_no_new_name_retry(self):
        value = _manifest()
        value["retry_policy"]["max_attempts"] = 2
        with self.assertRaises(manifest.ManifestValidationError):
            manifest.validate_contract_manifest(value, evidence_mode=True)

        value = _manifest()
        value["retry_policy"]["new_name_retry"] = True
        with self.assertRaises(manifest.ManifestValidationError):
            manifest.snapshot_contract_manifest(value, evidence_mode=True)

    def test_endpoint_path_and_media_allowlists_are_category_bound(self):
        for category, path in (("auth_login", "/business/root"), ("quota", "/api/efast/v1/quota/user-input"), ("dir_list", "/api/efast/v1/dir/list/gns://root")):
            value = _manifest()
            value["endpoints"][category]["path_template"] = path
            with self.subTest(category=category):
                with self.assertRaises(manifest.ManifestValidationError):
                    manifest.validate_contract_manifest(value)

        value = _manifest()
        value["endpoints"]["quota"]["allowed_media_types"] = ["application/json; charset=utf-8"]
        with self.assertRaises(manifest.ManifestValidationError):
            manifest.validate_contract_manifest(value)

    def test_static_manifest_provider_cannot_be_injected(self):
        client, _requests = _live_client()
        transport = AnyShareWebTransport(client)
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(TypeError):
                ProbeService(
                    "node_a",
                    transport,
                    Path(tmp) / "state",
                    evidence_mode=True,
                    evidence_manifest=_manifest(),
                    evidence_gate=manifest.ManifestGate("0" * 64),
                    evidence_client=client,
                    evidence_manifest_provider=object(),
                )

    def test_evidence_binding_requires_exact_classes_and_class_methods(self):
        value = _manifest()

        class SubclassClient(AnyShareWebClient):
            pass

        base_client, requests_module = _live_client()
        subclass_client = SubclassClient(base_client.config)
        subclass_client._requests = requests_module
        subclass_client._encrypt_password = _fake_encrypt_password

        duck_transport = type("DuckTransport", (), {"client": base_client})()
        fake_transport = mock.Mock()
        fake_transport.client = base_client

        overridden_live_client, _ = _live_client()
        overridden_live_client.live_manifest_probe = lambda *args, **kwargs: {}
        overridden_live_transport = AnyShareWebTransport(overridden_live_client)

        overridden_request_client, _ = _live_client()
        overridden_request_client._physical_request = lambda *args, **kwargs: None
        overridden_request_transport = AnyShareWebTransport(overridden_request_client)

        cases = (
            ("subclass client", subclass_client, AnyShareWebTransport(subclass_client)),
            ("duck transport", base_client, duck_transport),
            ("mock transport", base_client, fake_transport),
            ("instance live override", overridden_live_client, overridden_live_transport),
            ("instance request override", overridden_request_client, overridden_request_transport),
        )
        for name, client, transport in cases:
            with self.subTest(binding=name):
                with tempfile.TemporaryDirectory() as tmp:
                    state_root = Path(tmp) / "state"
                    with self.assertRaises(TypeError):
                        ProbeService(
                            "node_a",
                            transport,
                            state_root,
                            evidence_mode=True,
                            evidence_manifest=value,
                            evidence_gate=manifest.ManifestGate("0" * 64, evidence_mode=True),
                            evidence_client=client,
                        )
                    self.assertFalse(state_root.exists())

    def test_client_manifest_or_live_flag_is_not_a_service_proof(self):
        value = _manifest()
        client, requests_module = _live_client()
        transport = AnyShareWebTransport(client)

        def fake_live_probe(self, *args, **kwargs):
            return {"manifest": value, "live_probe_complete": True}

        with tempfile.TemporaryDirectory() as tmp:
            service = ProbeService(
                "node_a",
                transport,
                Path(tmp) / "state",
                evidence_mode=True,
                evidence_manifest=value,
                evidence_gate=manifest.ManifestGate("0" * 64, evidence_mode=True),
                evidence_client=client,
            )
            with mock.patch.object(AnyShareWebClient, "live_manifest_probe", fake_live_probe):
                with self.assertRaises(manifest.ManifestGateError):
                    service.ensure_layout()
            self.assertFalse(any(url.endswith("/dir/create") for _method, url, _kwargs in requests_module.calls))

    @unittest.skipUnless(importlib.util.find_spec("rfc8785"), "rfc8785 is required for JCS gate tests")
    def test_live_observed_extra_missing_type_status_media_change_end_fails_closed(self):
        mutations = {
            "extra": {"quota_payload": {"result": {}, "extra": "drift"}},
            "missing": {"quota_payload": {}},
            "type": {"quota_payload": {"result": []}},
            "status": {"quota_status": 201},
            "media": {"quota_media_type": "text/plain"},
        }
        for name, updates in mutations.items():
            with self.subTest(observation=name):
                with tempfile.TemporaryDirectory() as tmp:
                    service, client, requests_module, _value, snapshot = _live_service(
                        Path(tmp) / "state"
                    )
                    service.ensure_layout()
                    start_probe = client.last_live_manifest_probe
                    self.assertIsNotNone(start_probe)
                    start_observations = start_probe["observations"]
                    for key, value in updates.items():
                        setattr(requests_module, key, value)
                    with self.assertRaises(manifest.ManifestGateError):
                        service.finish_evidence()
                    self.assertEqual(service.evidence_gate.state, "fail_closed")
                    self.assertFalse(service.summary()["phase2_evidence_eligible"])
                    if name in {"extra", "missing"}:
                        observed = client.last_live_manifest_probe
                        self.assertIsNotNone(observed)
                        self.assertNotEqual(observed["observations"], start_observations)

    @unittest.skipUnless(importlib.util.find_spec("rfc8785"), "rfc8785 is required for JCS gate tests")
    def test_new_and_fail_closed_gate_blocks_quota_create_download_without_network(self):
        value = _manifest()
        snapshot = manifest.snapshot_contract_manifest(value, evidence_mode=True)
        for state in ("new", "fail_closed"):
            with self.subTest(state=state):
                client, requests_module = _live_client()
                gate = manifest.ManifestGate(snapshot.fingerprint, evidence_mode=True)
                if state == "fail_closed":
                    gate.fail_closed("test gate closure")
                client.set_manifest_gate(gate)
                for operation in ("quota", "create", "download"):
                    with self.subTest(operation=operation):
                        with self.assertRaises(manifest.ManifestGateError):
                            if operation == "quota":
                                client._request_json("GET", "/api/efast/v1/quota/user")
                            elif operation == "create":
                                client._request_json(
                                    "POST",
                                    "/api/efast/v1/dir/create",
                                    {"docid": "gns://root", "name": "probe", "ondup": 2},
                                )
                            else:
                                client.download_file("gns://file", "probe.bin", "rev")
                self.assertEqual(requests_module.calls, [])

        client, requests_module = _live_client()
        sink_context = _bind_test_physical_sink(client)
        self.addCleanup(sink_context.cleanup)
        gate = manifest.ManifestGate(snapshot.fingerprint, evidence_mode=True)
        client.set_manifest_gate(gate)
        client.live_manifest_probe(value)
        paths = {urlparse(url).path for _method, url, _kwargs in requests_module.calls}
        self.assertTrue(paths)
        self.assertFalse(any(path.endswith("/dir/create") for path in paths))
        self.assertFalse(any("/file/" in path for path in paths))
        self.assertTrue(
            paths.issubset(
                {
                    "/anyshare/oauth2/login", "/authorize", "/signin", "/oauth2/signin",
                    "/verifier", "/consent", "/code", "/callback",
                    "/anyshare/oauth2/login/refreshToken", "/api/efast/v1/owned-doc-lib",
                    "/api/efast/v1/quota/user", "/api/efast/v1/dir/list",
                }
            )
        )

    def test_401_then_500_has_two_http_error_terminals(self):
        client, requests_module = _live_client()
        requests_module.dir_list_unauthorized_once = True
        requests_module.dir_list_status = 500
        client._session = requests_module.Session()
        with self.assertRaises(RuntimeError):
            client._request_json(
                "POST", "/api/efast/v1/dir/list", {"docid": "gns://root"}
            )
        records = client.physical_audit_records
        self.assertEqual(
            [(record["endpoint_category"], record["result"], record["status_code"]) for record in records],
            [
                ("directory_list", "http_error", 401),
                ("refresh", "ok", 200),
                ("directory_list", "http_error", 500),
            ],
        )

    @unittest.skipUnless(importlib.util.find_spec("rfc8785"), "rfc8785 is required for JCS gate tests")
    def test_route_specific_create_upload_and_owned_routes_are_normal(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            service, client, _requests_module, _value, _snapshot = _live_service(
                Path(temp_dir) / "state"
            )
            service.ensure_layout()

            self.assertEqual(
                client._request_json(
                    "POST", "/api/efast/v1/dir/create",
                    {"docid": "gns://root", "name": "probe", "ondup": 2},
                ),
                # Public startup created the four required directories before
                # this route-specific operation.
                {"id": "gns://created-5"},
            )
            self.assertEqual(
                client._request_json(
                    "POST", "/api/efast/v1/file/predupload",
                    {"slice_md5": "a" * 32, "length": 4},
                ),
                {"match": False},
            )
            self.assertEqual(
                client._request_json(
                    "POST", "/api/efast/v1/file/dupload",
                    {
                        "client_mtime": 1, "docid": "gns://root", "length": 4,
                        "name": "probe", "ondup": 1, "crc32": "1", "md5": "b" * 32,
                        "csflevel": 5,
                    },
                ),
                {"id": "gns://uploaded"},
            )
            self.assertEqual(
                client._request_json("GET", "/api/efast/v1/owned-doc-lib"),
                {"result": {}},
            )
            self.assertEqual(
                [record["endpoint_category"] for record in client.physical_audit_records[-4:]],
                ["directory_create", "preupload", "dupload", "owned"],
            )

    @unittest.skipUnless(importlib.util.find_spec("rfc8785"), "rfc8785 is required for JCS gate tests")
    def test_fingerprint_comparison_uses_format_and_constant_time(self):
        value = _manifest()
        snapshot = manifest.snapshot_contract_manifest(value)
        with mock.patch.object(manifest.hmac, "compare_digest", wraps=manifest.hmac.compare_digest) as compare:
            gate = manifest.ManifestGate(snapshot.fingerprint)
            gate.start(value)
            self.assertTrue(compare.called)

    def test_runtime_lock_fingerprint_comes_from_exact_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            lock = Path(tmp) / "requirements.lock"
            lock.write_bytes(b"demo==1.0 --hash=sha256:" + b"a" * 64 + b"\n")
            expected = manifest.dependency_lock_fingerprint(lock)
            self.assertEqual(expected, manifest.dependency_lock_fingerprint(lock.read_bytes()))
            with self.assertRaises(manifest.ManifestValidationError):
                manifest.validate_dependency_lock(lock.read_bytes(), expected_fingerprint="0" * 64)

    @unittest.skipUnless(importlib.util.find_spec("rfc8785"), "rfc8785 is required for JCS gate tests")
    def test_runtime_binding_requires_actual_head_lock_and_runtime_strategy(self):
        with tempfile.TemporaryDirectory() as tmp:
            lock = Path(tmp) / "requirements.lock"
            lock.write_bytes(b"demo==1.0 --hash=sha256:" + b"a" * 64 + b"\n")
            value = _manifest()
            value["dependency_lock_fingerprint"] = manifest.dependency_lock_fingerprint(lock)
            config = SimpleNamespace(verify=False, max_direct_upload_bytes=64 * 1024, retry_policy=None)
            with mock.patch.object(manifest, "resolve_trusted_code_commit", return_value="a" * 40):
                binding = manifest.prepare_evidence_binding(
                    value,
                    approved_fingerprint=manifest.contract_manifest_fingerprint(value, evidence_mode=True),
                    resolved_lock=lock,
                    repo_root=tmp,
                    runtime_config=config,
                    check_installed=False,
                )
            self.assertEqual(binding.dependency_lock_fingerprint, manifest.dependency_lock_fingerprint(lock))

    def test_regular_phase1_summary_is_never_phase2_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            service = ProbeService("node_a", LocalDirectoryTransport(Path(tmp) / "transport"), Path(tmp) / "state")
            result = service.summary()
            self.assertFalse(result["phase2_evidence_eligible"])
            self.assertFalse(cli._evidence_pass(result))

    @unittest.skipUnless(importlib.util.find_spec("rfc8785"), "rfc8785 is required for JCS gate tests")
    def test_evidence_service_requires_live_probe_and_summary_does_not_finish(self):
        value = _manifest()
        snapshot = manifest.snapshot_contract_manifest(value, evidence_mode=True)
        client, _requests = _live_client()
        transport = AnyShareWebTransport(client)
        with tempfile.TemporaryDirectory() as tmp:
            service = ProbeService(
                "node_a",
                transport,
                Path(tmp) / "state",
                evidence_mode=True,
                evidence_manifest=value,
                evidence_gate=manifest.ManifestGate(snapshot.fingerprint, evidence_mode=True),
                evidence_client=client,
            )
            service.ensure_layout()
            self.assertEqual(service.evidence_gate.state, "started")
            result = service.summary()
            self.assertEqual(service.evidence_gate.state, "started")
            self.assertEqual(result["evidence_end_status"], "blocked")
            self.assertFalse(result["phase2_evidence_eligible"])
            service.finish_evidence()
            self.assertEqual(service.evidence_gate.state, "finished")

    @unittest.skipUnless(importlib.util.find_spec("rfc8785"), "rfc8785 is required for JCS gate tests")
    def test_live_manifest_change_at_end_fails_closed(self):
        value = _manifest()
        snapshot = manifest.snapshot_contract_manifest(value, evidence_mode=True)
        client, requests_module = _live_client()
        transport = AnyShareWebTransport(client)
        with tempfile.TemporaryDirectory() as tmp:
            service = ProbeService(
                "node_a",
                transport,
                Path(tmp) / "state",
                evidence_mode=True,
                evidence_manifest=value,
                evidence_gate=manifest.ManifestGate(snapshot.fingerprint, evidence_mode=True),
                evidence_client=client,
            )
            service.ensure_layout()
            # The second live observation has an extra quota field.  It is
            # rebuilt from the actual fake response and therefore changes the
            # end fingerprint; no static provider can hide the drift.
            requests_module.quota_payload = {"result": {}, "extra": "drift"}
            with self.assertRaises(manifest.ManifestGateError):
                service.finish_evidence()
            self.assertEqual(service.evidence_gate.state, "fail_closed")
            self.assertFalse(service.summary()["phase2_evidence_eligible"])

    def test_gate_does_not_write_remote_layout_when_start_fails(self):
        value = _manifest()
        client, requests_module = _live_client()
        transport = AnyShareWebTransport(client)
        with tempfile.TemporaryDirectory() as tmp:
            service = ProbeService(
                "node_a", transport, Path(tmp) / "state", evidence_mode=True,
                evidence_manifest=value, evidence_gate=manifest.ManifestGate(None),
                evidence_client=client,
            )
            with self.assertRaises(manifest.ManifestGateError):
                service.ensure_layout()
            self.assertFalse(any(url.endswith("/dir/create") for _method, url, _kwargs in requests_module.calls))

    @unittest.skipUnless(importlib.util.find_spec("rfc8785"), "rfc8785 is required for JCS gate tests")
    def test_web_client_validates_contract_response_before_returning_business_value(self):
        class Response:
            status_code = 200
            headers = {"Content-Type": "application/json"}

            def __init__(self, value):
                self.value = value

            def json(self):
                return self.value

        class Session:
            def __init__(self):
                self.response = Response({"result": {}})

            def request(self, *args, **kwargs):
                return self.response

        with tempfile.TemporaryDirectory() as tmp:
            config = AnyShareWebConfig(
                server_url="https://anyshare.example",
                root_docid="gns://root",
                username="u",
                password="p",
                signin_public_key=Path(tmp) / "signin.pem",
                verify=False,
            )
            client = AnyShareWebClient(config)
            snapshot = manifest.snapshot_contract_manifest(_manifest())
            gate = manifest.ManifestGate(snapshot.fingerprint)
            gate.start(_manifest())
            client._session = Session()
            client.set_manifest_gate(gate)
            value = client._request_json("POST", "/api/efast/v1/dir/list", {"docid": "gns://root"})
            self.assertEqual(value, {"result": {}})
            client._session.response = Response({"result": []})
            with self.assertRaises(manifest.ManifestGateError):
                client._request_json("POST", "/api/efast/v1/dir/list", {"docid": "gns://root"})




@unittest.skipUnless(
    importlib.util.find_spec("rfc8785"),
    "rfc8785 is required for the ProbeService startup/handshake fixture",
)
class RunningProtocolFailureTestCase(unittest.TestCase):
    @staticmethod
    def _bind_test_physical_sink(client):
        """Use the shared ProbeService-owned evidence sink fixture."""
        return _bind_test_physical_sink(client)

    def test_running_json_decode_failure_closes_gate_and_stops_following_route(self):
        for failure, expected_result, expected_exception in (
            (ValueError("bad json"), "protocol_error", manifest.ManifestGateError),
            (TypeError("bad json"), "protocol_error", manifest.ManifestGateError),
            (OSError("body read failed"), "error", OSError),
        ):
            with self.subTest(failure=type(failure).__name__):
                value = _manifest()
                client, requests_module = _live_client()
                sink_context = self._bind_test_physical_sink(client)
                self.addCleanup(sink_context.cleanup)
                service = _start_test_probe_service(client)
                gate = service.evidence_gate
                baseline_records = len(client.physical_audit_records)
                session = requests_module.Session()
                session.cookies["client.oauth2_token"] = "token"
                session.headers["Authorization"] = "Bearer token"
                client._session = session
                requests_module.quota_payload = failure

                with self.assertRaises(expected_exception):
                    client._request_json("GET", "/api/efast/v1/quota/user")

                self.assertEqual(gate.state, "fail_closed")
                self.assertFalse(gate.can_probe_write)
                quota_records = [
                    record
                    for record in client.physical_audit_records[baseline_records:]
                    if record["endpoint_category"] == "quota"
                ]
                self.assertEqual(len(quota_records), 1)
                self.assertEqual(quota_records[0]["result"], expected_result)
                calls_before = len(requests_module.calls)
                with self.assertRaises(manifest.ManifestGateError):
                    client._request_json("GET", "/api/efast/v1/owned-doc-lib")
                self.assertEqual(len(requests_module.calls), calls_before)

    def test_running_response_schema_failure_closes_gate_before_audit(self):
        value = _manifest()
        client, requests_module = _live_client()
        sink_context = self._bind_test_physical_sink(client)
        self.addCleanup(sink_context.cleanup)
        service = _start_test_probe_service(client)
        gate = service.evidence_gate
        baseline_records = len(client.physical_audit_records)
        session = requests_module.Session()
        session.cookies["client.oauth2_token"] = "token"
        session.headers["Authorization"] = "Bearer token"
        client._session = session
        requests_module.quota_payload = {"result": []}

        with self.assertRaises(manifest.ManifestGateError):
            client._request_json("GET", "/api/efast/v1/quota/user")

        self.assertEqual(gate.state, "fail_closed")
        self.assertEqual(
            [record["result"] for record in client.physical_audit_records[baseline_records:]],
            ["protocol_error"],
        )

    def test_running_signin_json_and_page_parse_failures_close_gate_without_followup(self):
        cases = ("json", "page")
        for case in cases:
            with self.subTest(case=case):
                value = _manifest()
                client, requests_module = _live_client()
                sink_context = self._bind_test_physical_sink(client)
                self.addCleanup(sink_context.cleanup)
                service = _start_test_probe_service(client)
                gate = service.evidence_gate
                baseline_records = len(client.physical_audit_records)

                original_request = _ProbeSession.request

                def request(session, method, url, **kwargs):
                    path = urlparse(url).path
                    if case == "json" and path == "/oauth2/signin":
                        session.calls.append((method, url, kwargs))
                        session.owner.calls.append((method, url, kwargs))
                        return _ProbeResponse(url, value=ValueError("bad signin json"))
                    return original_request(session, method, url, **kwargs)

                if case == "page":
                    requests_module.signin_page_text = (
                        '<script id="__NEXT_DATA__">{not-json}</script>'
                    )
                with mock.patch.object(_ProbeSession, "request", request):
                    with self.assertRaises(manifest.ManifestGateError):
                        client.authenticate()

                self.assertEqual(gate.state, "fail_closed")
                self.assertFalse(gate.can_probe_write)
                calls_before = len(requests_module.calls)
                with self.assertRaises(manifest.ManifestGateError):
                    client._request_json("GET", "/api/efast/v1/owned-doc-lib")
                self.assertEqual(len(requests_module.calls), calls_before)
                signin_records = [
                    record
                    for record in client.physical_audit_records[baseline_records:]
                    if record["endpoint_category"]
                    in {"auth.signin", "auth.signin_submit"}
                ]
                self.assertEqual(len(signin_records), 2 if case == "json" else 1)
                self.assertEqual(
                    [record["result"] for record in signin_records],
                    ["ok", "protocol_error"] if case == "json" else ["protocol_error"],
                )


class TrustedRuntimeCacheTestCase(unittest.TestCase):
    @staticmethod
    def _repo():
        context = tempfile.TemporaryDirectory()
        root = Path(context.name)
        package = root / "anyshare_sync_probe"
        package.mkdir()
        (package / "__init__.py").write_bytes(b"# package\n")
        (package / "module.py").write_bytes(b"value = 1\n")
        (root / ".gitignore").write_bytes(b"__pycache__/\n")
        subprocess.run(["git", "init", "-q"], cwd=root, check=True)
        subprocess.run(["git", "config", "user.email", "test@example.invalid"], cwd=root, check=True)
        subprocess.run(["git", "config", "user.name", "Test"], cwd=root, check=True)
        subprocess.run(["git", "add", ".gitignore", "anyshare_sync_probe"], cwd=root, check=True)
        subprocess.run(["git", "commit", "-qm", "initial"], cwd=root, check=True)
        return context, root, package

    def test_compileall_and_nested_generated_caches_are_accepted(self):
        context, root, package = self._repo()
        try:
            subprocess.run(
                [
                    sys.executable,
                    "-c",
                    (
                        "import compileall, sys; sys.pycache_prefix = None; "
                        f"raise SystemExit(not compileall.compile_dir({str(package)!r}, quiet=1))"
                    ),
                ],
                check=True,
            )
            nested = package / "nested" / "child" / "__pycache__"
            nested.mkdir(parents=True)
            (nested / "generated.cpython-312.pyc").write_bytes(b"cache")
            self.assertEqual(len(manifest.resolve_trusted_code_commit(root)), 40)
        finally:
            context.cleanup()

    def test_cache_directories_only_allow_pyc_and_never_symlinks(self):
        for filename in ("evil.py", "source", "evil"):
            context, root, package = self._repo()
            try:
                cache = package / "nested" / "__pycache__"
                cache.mkdir(parents=True)
                (cache / filename).write_bytes(b"not bytecode")
                with self.assertRaises(manifest.ManifestValidationError):
                    manifest.resolve_trusted_code_commit(root)
            finally:
                context.cleanup()

        context, root, package = self._repo()
        try:
            outside = root / "outside-cache"
            outside.mkdir()
            (outside / "module.pyc").write_bytes(b"cache")
            (package / "nested").mkdir()
            (package / "nested" / "__pycache__").symlink_to(outside, target_is_directory=True)
            with self.assertRaises(manifest.ManifestValidationError):
                manifest.resolve_trusted_code_commit(root)
        finally:
            context.cleanup()

    def test_cache_name_prefix_outside_exact_directory_is_not_exempt(self):
        context, root, package = self._repo()
        try:
            cache = package / "nested__pycache__"
            cache.mkdir()
            (cache / "module.pyc").write_bytes(b"cache")
            with self.assertRaises(manifest.ManifestValidationError):
                manifest.resolve_trusted_code_commit(root)
        finally:
            context.cleanup()


class ManifestTrustBoundaryContractsTestCase(unittest.TestCase):
    def test_manifest_legacy_map_replacement_fails_before_resolution(self):
        replacement = dict(manifest._LEGACY_TO_ROUTE_ENDPOINT)
        replacement["quota"] = "dupload"
        with mock.patch.object(manifest, "_LEGACY_TO_ROUTE_ENDPOINT", replacement):
            with self.assertRaises(manifest.ManifestValidationError):
                manifest.route_contract_bindings()

    def test_manifest_digest_alias_replacement_fails_closed(self):
        with mock.patch.object(manifest, "_ROUTE_CONTRACT_SOURCE_DIGEST", lambda *_: "0"):
            with self.assertRaises(manifest.ManifestValidationError):
                manifest.route_contract_bindings()

    def test_manifest_validator_registry_is_not_a_runtime_trust_root(self):
        replacement = dict(manifest._MANIFEST_ROUTE_VALIDATOR_REFS)
        with mock.patch.object(manifest, "_MANIFEST_ROUTE_VALIDATOR_REFS", replacement):
            with mock.patch.object(manifest, "_validate_path_template", lambda *_a, **_k: None):
                with self.assertRaises(manifest.ManifestValidationError):
                    manifest.validate_contract_manifest({"evil": "path"})

    def test_every_route_requires_exact_status_from_immutable_route_source(self):
        value = _manifest()
        for binding in manifest.route_contract_bindings():
            endpoint = value["endpoints"][binding.contract_category]
            self.assertEqual(
                endpoint["allowed_statuses"], list(binding.allowed_statuses), binding
            )
            drifted = copy.deepcopy(value)
            drifted["endpoints"][binding.contract_category]["allowed_statuses"] = [201]
            with self.assertRaises(manifest.ManifestValidationError):
                manifest.validate_contract_manifest(drifted, evidence_mode=True)

    def test_auth_login_requires_302_location_response_contract(self):
        value = _manifest()
        value["endpoints"]["auth_login"]["response_field_types"] = {}
        with self.assertRaises(manifest.ManifestValidationError):
            manifest.validate_contract_manifest(value, evidence_mode=True)


class ManifestRuntimeAndProbeContractsTestCase(unittest.TestCase):
    def test_code_binding_checks_bytes_and_rejects_package_symlinks_and_untracked_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            package = root / "anyshare_sync_probe"
            package.mkdir()
            (package / "__init__.py").write_bytes(b"# package\n")
            (package / "entrypoint").write_bytes(b"trusted\n")
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.email", "test@example.invalid"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=root, check=True)
            subprocess.run(["git", "add", "anyshare_sync_probe"], cwd=root, check=True)
            subprocess.run(["git", "commit", "-qm", "initial"], cwd=root, check=True)
            self.assertEqual(len(resolve_trusted_code_commit(root)), 40)

            (package / "entrypoint").write_bytes(b"tampered\n")
            with self.assertRaises(ManifestValidationError):
                resolve_trusted_code_commit(root)
            (package / "entrypoint").write_bytes(b"trusted\n")

            (package / "evil").write_bytes(b"untracked without suffix\n")
            with self.assertRaises(ManifestValidationError):
                resolve_trusted_code_commit(root)
            (package / "evil").unlink()
            (package / "__pycache__").mkdir()
            (package / "__pycache__" / "entrypoint.cpython-312.pyc").write_bytes(b"cache")
            self.assertEqual(len(resolve_trusted_code_commit(root)), 40)

            (package / "bad-link").symlink_to(root / "outside")
            with self.assertRaises(ManifestValidationError):
                resolve_trusted_code_commit(root)

    def test_physical_route_wrapper_records_safe_metadata_for_every_api_route(self):
        class Response:
            status_code = 200
            headers = {"Content-Type": "application/json"}

            def json(self):
                return {"result": {}}

        class Session:
            def __init__(self):
                self.calls = []

            def request(self, method, url, **kwargs):
                self.calls.append((method, url, kwargs))
                return Response()

        class Hook:
            def __init__(self):
                self.records = []

            def begin(self, **metadata):
                return metadata

            def finish(self, handle, **metadata):
                self.records.append({**handle, **metadata})

        config = AnyShareWebConfig(
            server_url="https://api.example",
            root_docid="gns://root",
            username="u",
            password="p",
            signin_public_key=Path(tempfile.gettempdir()) / "unused.pem",
        )
        client = AnyShareWebClient(config)
        session = Session()
        hook = Hook()
        client._session = session
        client.set_contract_gate_hook(hook)
        routes = (
            ("GET", "/api/efast/v1/owned-doc-lib"),
            ("GET", "/api/efast/v1/quota/user"),
            ("POST", "/api/efast/v1/dir/list"),
            ("POST", "/api/efast/v1/dir/create"),
            ("POST", "/api/efast/v1/file/predupload"),
            ("POST", "/api/efast/v1/file/dupload"),
            ("POST", "/api/efast/v1/file/osbeginupload"),
            ("POST", "/api/efast/v1/file/osendupload"),
            ("POST", "/api/efast/v1/file/osdownload"),
        )
        for method, path in routes:
            client._request_json(method, path, {"input": {}})
        self.assertEqual(len(hook.records), len(routes))
        self.assertEqual(
            [(record["method"], record["path_template"]) for record in hook.records],
            list(routes),
        )
        encoded = repr(hook.records + list(client.physical_audit_records))
        for secret in ("api.example", "gns://", "Authorization", "Bearer"):
            self.assertNotIn(secret, encoded)

    @unittest.skipUnless(RFC8785_AVAILABLE, "rfc8785 is required for JCS gate tests")
    def test_signed_multipart_upload_uses_isolated_form_data_and_opaque_audit(self):
        class Response:
            status_code = 204
            headers = {"Content-Type": "application/json"}
            content = b""

        class Session:
            def __init__(self, *, api):
                self.headers = {"Authorization": "Bearer api-token"} if api else {}
                self.cookies = {"session": "api-cookie"} if api else {}
                self.auth = "api-auth" if api else None
                self.verify = True
                self.calls = []

            def request(self, method, url, **kwargs):
                self.calls.append((method, url, kwargs))
                return Response()

        class Requests:
            def __init__(self):
                self.sessions = []

            def __call__(self):
                return self

            def Session(self):
                session = Session(api=not self.sessions)
                self.sessions.append(session)
                return session

        requests_module = Requests()
        config = AnyShareWebConfig(
            server_url="https://api.example",
            root_docid="gns://root",
            username="u",
            password="p",
            signin_public_key=Path(tempfile.gettempdir()) / "unused.pem",
            storage_origin_allowlist=("https://storage.example",),
            signed_form_field_name_allowlist=(
                "AWSAccessKeyId", "Content-Type", "Policy", "Signature", "key"
            ),
            storage_allowlist_approved=True,
        )
        client = AnyShareWebClient(config)
        client._requests = requests_module
        approved_manifest = _manifest()
        approved_manifest["endpoints"]["signed_upload"]["request_field_types"] = {
            "AWSAccessKeyId": "string",
            "Content-Type": "string",
            "Policy": "string",
            "Signature": "string",
            "file": "bytes",
            "key": "string",
        }
        snapshot = manifest.snapshot_contract_manifest(approved_manifest)
        gate = ManifestGate(snapshot.fingerprint)
        gate.start(approved_manifest)
        client.set_manifest_gate(gate)
        api_session = requests_module.Session()
        client._session = api_session

        client._curl_multipart_upload(
            [
                "POST",
                "https://storage.example/upload/opaque-signature",
                "AWSAccessKeyId: opaque-access-key",
                "Content-Type: application/octet-stream",
                "Policy: opaque-policy",
                "Signature: opaque-signature",
                "key: opaque-name",
            ],
            "probe.bin",
            b"probe-data",
        )

        storage_session = requests_module.sessions[-1]
        self.assertIsNot(storage_session, api_session)
        self.assertEqual(storage_session.headers, {})
        self.assertEqual(storage_session.cookies, {})
        self.assertIsNone(storage_session.auth)
        self.assertEqual(len(storage_session.calls), 1)
        method, url, kwargs = storage_session.calls[0]
        self.assertEqual(method, "POST")
        self.assertEqual(url, "https://storage.example/upload/opaque-signature")
        self.assertFalse(kwargs["allow_redirects"])
        self.assertNotIn("headers", kwargs)
        self.assertEqual(
            kwargs["data"],
            {
                "AWSAccessKeyId": "opaque-access-key",
                "Content-Type": "application/octet-stream",
                "Policy": "opaque-policy",
                "Signature": "opaque-signature",
                "key": "opaque-name",
            },
        )
        self.assertEqual(
            kwargs["files"],
            {"file": ("probe.bin", b"probe-data", "application/octet-stream")},
        )
        prepared_upload = requests.Request(
            method,
            url,
            data=kwargs["data"],
            files=kwargs["files"],
        ).prepare()
        outer_content_type = prepared_upload.headers["Content-Type"]
        boundary = outer_content_type.split("boundary=", 1)[1]
        body = prepared_upload.body.decode("latin1")
        file_part = next(
            part
            for part in body.split(boundary)
            if 'name="file"' in part and 'filename="probe.bin"' in part
        )
        file_part_headers = file_part.split("\r\n\r\n", 1)[0]
        self.assertIn("Content-Type: application/octet-stream", file_part_headers)

        audit = client.physical_audit_records[-1]
        self.assertEqual(audit["endpoint_category"], "storage_upload")
        self.assertEqual(audit["contract_category"], "signed_upload")
        self.assertEqual(audit["method"], "POST")
        self.assertEqual(audit["path_template"], "<opaque-signed-storage-path>")
        self.assertEqual(audit["status_code"], 204)
        self.assertEqual(audit["media_type"], "application/json")
        self.assertEqual(
            audit["request_field_types"],
            {
                "AWSAccessKeyId": "string",
                "Content-Type": "string",
                "Policy": "string",
                "Signature": "string",
                "file": "bytes",
                "key": "string",
            },
        )
        encoded = repr(audit)
        for secret in (
            "opaque-access-key", "application/octet-stream", "opaque-policy",
            "opaque-signature", "opaque-name", "storage.example", "probe.bin"
        ):
            self.assertNotIn(secret, encoded)

    def test_signed_multipart_rejects_unknown_form_field_before_storage_request(self):
        class Requests:
            def __init__(self):
                self.sessions = []

            def __call__(self):
                return self

            def Session(self):
                self.sessions.append(object())
                return self.sessions[-1]

        config = AnyShareWebConfig(
            server_url="https://api.example",
            root_docid="gns://root",
            username="u",
            password="p",
            signin_public_key=Path(tempfile.gettempdir()) / "unused.pem",
            storage_origin_allowlist=("https://storage.example",),
            signed_form_field_name_allowlist=("Policy", "Signature"),
            storage_allowlist_approved=True,
        )
        client = AnyShareWebClient(config)
        requests_module = Requests()
        client._requests = requests_module
        client._manifest_gate = SimpleNamespace(state="new")
        with self.assertRaises(ManifestGateError):
            client._curl_multipart_upload(
                [
                    "POST",
                    "https://storage.example/upload",
                    ["Policy: opaque", "Unexpected: opaque"],
                ],
                "probe.bin",
                b"probe-data",
            )
        self.assertEqual(requests_module.sessions, [])

    def test_live_manifest_probe_runs_auth_refresh_quota_and_root_listing(self):
        approved = _manifest()

        class Response:
            def __init__(self, url, status_code, media_type, *, value=None, text="", location=None):
                self.url = url
                self.status_code = status_code
                self.headers = {"Content-Type": media_type}
                if location is not None:
                    self.headers["Location"] = location
                self._value = value
                self.text = text

            def json(self):
                return self._value

        class Session:
            def __init__(self):
                self.headers = {}
                self.cookies = {}
                self.auth = None
                self.verify = True
                self.calls = []

            def request(self, method, url, **kwargs):
                self.calls.append((method, url, kwargs))
                path = urlparse(url).path
                if path == "/anyshare/oauth2/login":
                    return Response(url, 302, "text/html", location="https://api.example/authorize")
                if path == "/authorize":
                    return Response(url, 302, "text/html", location="/signin")
                if path == "/signin":
                    page = '<script id="__NEXT_DATA__">{"props":{"pageProps":{"challenge":"c","csrftoken":"csrf"}}}</script>'
                    return Response(url, 200, "text/html", text=page)
                if path == "/oauth2/signin":
                    return Response(url, 200, "application/json", value={"redirect": "https://api.example/verifier"})
                if path == "/verifier":
                    return Response(url, 302, "text/html", location="/consent")
                if path == "/consent":
                    return Response(url, 302, "text/html", location="/code")
                if path == "/code":
                    return Response(url, 302, "text/html", location="/callback")
                if path == "/callback":
                    self.cookies["client.oauth2_token"] = "opaque-token"
                    return Response(url, 200, "text/html")
                if path == "/anyshare/oauth2/login/refreshToken":
                    return Response(
                        url,
                        200,
                        "application/json",
                        value={"code": 200, "message": "active"},
                    )
                if path == "/api/efast/v1/owned-doc-lib":
                    return Response(url, 200, "application/json", value={"result": {}})
                if path == "/api/efast/v1/quota/user":
                    return Response(url, 200, "application/json", value={"result": {}})
                if path == "/api/efast/v1/dir/list":
                    return Response(url, 200, "application/json", value={"result": {}})
                raise AssertionError(f"unexpected URL: {url}")

        class Requests:
            def __init__(self):
                self.sessions = []

            def __call__(self):
                return self

            def Session(self):
                session = Session()
                self.sessions.append(session)
                return session

        requests_module = Requests()
        config = AnyShareWebConfig(
            server_url="https://api.example",
            root_docid="gns://root",
            username="u",
            password="p",
            signin_public_key=Path(tempfile.gettempdir()) / "unused.pem",
        )
        client = AnyShareWebClient(config)
        client._requests = requests_module
        client._encrypt_password = _fake_encrypt_password
        details = client.live_manifest_probe(approved, return_details=True)

        self.assertEqual(set(details), {"observations", "audit_run_token"})
        self.assertIsInstance(details["audit_run_token"], str)
        categories = {item["contract_category"] for item in details["observations"]}
        self.assertTrue(
            {
                "auth_login", "auth_authorize", "auth_signin_page", "auth_signin_submit",
                "auth_verifier", "auth_consent", "auth_code", "auth_callback",
                "refresh", "owned", "quota", "dir_list",
            }.issubset(categories)
        )
        for record in details["observations"]:
            self.assertIn(record["method"], {"GET", "POST"})
            self.assertIsInstance(record["path_template"], str)
            self.assertIsInstance(record["request_field_types"], dict)
            self.assertIsInstance(record["response_field_types"], dict)
            self.assertIsInstance(record["status_code"], int)
            self.assertIsInstance(record["media_type"], str)
        encoded = json.dumps(details, ensure_ascii=False)
        for secret in ("api.example", "gns://root", "opaque-token", "encrypted"):
            self.assertNotIn(secret, encoded)

    def test_static_manifest_provider_cannot_be_injected(self):
        # The evidence service has no provider callback seam.  Passing one is
        # rejected by the dataclass constructor before any transport exists.
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(TypeError):
                ProbeService(
                    "node_a",
                    mock.Mock(),
                    Path(tmp) / "state",
                    evidence_mode=True,
                    evidence_manifest={},
                    evidence_gate=ManifestGate("0" * 64),
                    evidence_manifest_provider=object(),
                )


if __name__ == "__main__":
    unittest.main()
