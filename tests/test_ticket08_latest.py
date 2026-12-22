import json
import importlib.util
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
import subprocess
from urllib.parse import urlparse

import requests

from anyshare_sync_probe import cli
from anyshare_sync_probe import manifest
from anyshare_sync_probe.evidence import aggregate_phase2_matrix, EvidenceValidationError
from anyshare_sync_probe.service import ProbeService
from anyshare_sync_probe.transport import LocalDirectoryTransport
from anyshare_sync_probe.manifest import (
    ManifestGate,
    ManifestGateError,
    ManifestValidationError,
    resolve_trusted_code_commit,
)
from anyshare_sync_probe.anyshare_web import AnyShareWebClient, AnyShareWebConfig


RFC8785_AVAILABLE = importlib.util.find_spec("rfc8785") is not None


def _fake_encrypt_password():
    return "encrypted"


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


def _matrix():
    from tests.test_evidence_reviewer import _v2_matrix

    return _v2_matrix()


class LatestTicket08EvidenceTestCase(unittest.TestCase):
    def test_explicit_complete_matrix_is_required(self):
        result = aggregate_phase2_matrix(_matrix())
        self.assertEqual(result["matrix_validation_status"], "complete")
        self.assertEqual(result["phase2_matrix_status"], "blocked")
        self.assertFalse(result["phase2_evidence_eligible"])
        with self.assertRaises(EvidenceValidationError):
            aggregate_phase2_matrix({})

    def test_zero_rtt_is_valid_and_is_reported_as_zero(self):
        value = _matrix()
        observations = value["scenarios"]["dual_baseline_1"]["nodes"]["external"][
            "normal_rtt_observations"
        ]
        for observation in observations:
            observation["T_upload_success"] = observation["T_ack_first"]
        ack_by_probe = {
            item["logical_probe_id"]: item["T_ack_first"] for item in observations
        }
        for record in value["scenarios"]["dual_baseline_1"]["nodes"]["external"][
            "http_physical"
        ]["request_records"]:
            if record.get("logical_probe_id") and record.get("T_u_success") is not None:
                record["T_u_success"] = ack_by_probe[record["logical_probe_id"]]
                record["T_u_status_confirm"] = ack_by_probe[record["logical_probe_id"]]
            elif record.get("logical_probe_id"):
                record["T_u_start"] = ack_by_probe[record["logical_probe_id"]]
                record["T_u_deadline"] = record["T_u_start"] + 600.0
        result = aggregate_phase2_matrix(value)
        self.assertEqual(result["matrix_validation_status"], "complete")
        self.assertEqual(
            result["scenarios"]["dual_baseline_1"]["nodes"]["external"]["normal_rtt"][
                "max_seconds"
            ],
            0.0,
        )
        self.assertFalse(result["phase2_evidence_eligible"])

    def test_matrix_rejects_precomputed_summaries_and_missing_physical_records(self):
        value = _matrix()
        value["scenarios"]["dual_baseline_1"]["nodes"]["external"][
            "http_physical"
        ].pop("request_records")
        with self.assertRaises(EvidenceValidationError):
            aggregate_phase2_matrix(value)

        value = _matrix()
        value["per_endpoint_normal_rtt"] = {}
        with self.assertRaises(EvidenceValidationError):
            aggregate_phase2_matrix(value)

        value = _matrix()
        value["scenarios"]["dual_baseline_1"]["nodes"]["external"][
            "http_physical"
        ].pop("declared_d_u")
        with self.assertRaises(EvidenceValidationError):
            aggregate_phase2_matrix(value)
        value = _matrix()
        value["scenarios"]["dual_baseline_1"]["status"] = "pass"
        with self.assertRaises(EvidenceValidationError):
            aggregate_phase2_matrix(value)

        value = _matrix()
        value["scenarios"]["dual_fault_recovery"]["nodes"]["external"][
            "http_physical"
        ]["controlled_events"][0]["event_status"] = "pass"
        with self.assertRaises(EvidenceValidationError):
            aggregate_phase2_matrix(value)

    def test_matrix_only_accepts_nested_raw_physical_schema(self):
        value = _matrix()
        value["request_records"] = []
        with self.assertRaises(EvidenceValidationError):
            aggregate_phase2_matrix(value)

        value = _matrix()
        value["scenarios"]["dual_baseline_1"]["request_records"] = []
        with self.assertRaises(EvidenceValidationError):
            aggregate_phase2_matrix(value)

        value = _matrix()
        value["scenarios"]["dual_baseline_1"]["nodes"]["external"][
            "http_physical"
        ]["request_summary"] = {}
        with self.assertRaises(EvidenceValidationError):
            aggregate_phase2_matrix(value)

        value = _matrix()
        value["scenarios"]["dual_baseline_1"]["nodes"]["external"][
            "http_physical"
        ]["request_records"][0]["request_class"] = "success"
        with self.assertRaises(EvidenceValidationError):
            aggregate_phase2_matrix(value)

    def test_dual_fault_event_coverage_is_exact_and_endpoint_bound(self):
        value = _matrix()
        events = value["scenarios"]["dual_fault_recovery"]["nodes"]["external"][
            "http_physical"
        ]["controlled_events"]
        events.pop(0)
        with self.assertRaises(EvidenceValidationError):
            aggregate_phase2_matrix(value)

        value = _matrix()
        events = value["scenarios"]["dual_fault_recovery"]["nodes"]["external"][
            "http_physical"
        ]["controlled_events"]
        events[4]["crash_phase"] = events[5]["crash_phase"]
        with self.assertRaises(EvidenceValidationError):
            aggregate_phase2_matrix(value)

        value = _matrix()
        for event in value["scenarios"]["dual_fault_recovery"]["nodes"]["external"][
            "http_physical"
        ]["controlled_events"][:3]:
            event["duration_seconds"] = 90.0
        with self.assertRaises(EvidenceValidationError):
            aggregate_phase2_matrix(value)

        value = _matrix()
        event = value["scenarios"]["dual_fault_recovery"]["nodes"]["external"][
            "http_physical"
        ]["controlled_events"][0]
        event["endpoint_category"] = "quota"
        with self.assertRaises(EvidenceValidationError):
            aggregate_phase2_matrix(value)

    def test_service_without_aggregated_matrix_is_not_eligible(self):
        with tempfile.TemporaryDirectory() as tmp:
            service = ProbeService(
                "node_a", LocalDirectoryTransport(Path(tmp) / "transport"), Path(tmp) / "state"
            )
            self.assertFalse(service.summary()["phase2_evidence_eligible"])

    def test_evidence_non_run_handlers_reject_before_service_creation(self):
        for handler in (cli.handle_doctor, cli.handle_send_probe, cli.handle_process_once, cli.handle_summary):
            with self.subTest(handler=handler.__name__):
                with mock.patch.object(cli, "make_service") as make_service:
                    with self.assertRaises(ValueError):
                        handler(SimpleNamespace(evidence_mode=True))
                    make_service.assert_not_called()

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

    def test_cli_run_exception_keeps_end_blocked_and_always_summarizes(self):
        args = SimpleNamespace(
            max_probes=1,
            retry_pending_after=None,
            evidence_mode=True,
            peer_node="node_b",
            payload_size=1024,
            probe_interval=30.0,
            sleep_interval=1.0,
            ack_wait_timeout=300.0,
        )
        with mock.patch.object(cli, "make_service") as make_service:
            service = make_service.return_value
            service.doctor.return_value = {
                "run_status": "open",
                "transport_probe": {"quota_ok": True},
                "state_probe": {"writable": True},
            }
            service.run_loop.side_effect = RuntimeError("early failure")
            service.summary.return_value = {"run_status": "fail_closed", "budget_status": "fail"}
            with mock.patch("builtins.print") as output:
                with self.assertRaisesRegex(RuntimeError, "early failure"):
                    cli.handle_run(args)
            service.finish_evidence.assert_not_called()
            service.summary.assert_called_once_with()
            printed = json.loads(output.call_args.args[0])
            self.assertFalse(printed["end_pass"])
            self.assertEqual(printed["evidence_end_status"], "blocked")
            self.assertFalse(printed["phase2_evidence_eligible"])


if __name__ == "__main__":
    unittest.main()
