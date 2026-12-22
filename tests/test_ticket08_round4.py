import tempfile
import unittest
import subprocess
import sys
from pathlib import Path
from unittest import mock
from urllib.parse import urlparse

from anyshare_sync_probe import anyshare_web, manifest, physical_audit, service
from anyshare_sync_probe.anyshare_web import (
    AnyShareWebClient,
    AnyShareWebConfig,
    ManifestGateError,
)
from anyshare_sync_probe.evidence import summarize_request_records
from tests.test_ticket08_manifest_reviewer import (
    _bind_test_physical_sink,
    _live_client,
    _manifest,
)
from tests.test_ticket08_physical_audit import _Response, _Session, _client


class _UploadResponse:
    def __init__(self, url, *, status_code=200, value=None, content=b""):
        self.url = url
        self.status_code = status_code
        self.headers = {"Content-Type": "application/json"}
        self._value = value
        self.content = content

    def json(self):
        return self._value


class _UploadSession:
    def __init__(self, owner):
        self.owner = owner
        self.calls = []

    def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        path = urlparse(url).path
        if urlparse(url).netloc == "storage.example":
            return _UploadResponse(url, status_code=204, content=b"")
        values = {
            "/api/efast/v1/file/predupload": {"match": False},
            "/api/efast/v1/file/osbeginupload": {
                "id": "gns://uploaded",
                "rev": "rev-1",
                "authrequest": [
                    "POST",
                    "https://storage.example/signed/object",
                    ["Key: key", "Policy: policy", "Signature: signature"],
                ],
            },
            "/api/efast/v1/file/osendupload": {},
        }
        try:
            value = values[path]
        except KeyError as exc:
            raise AssertionError(f"unexpected upload route: {path}") from exc
        return _UploadResponse(url, value=value)


class _UploadRequests:
    def __init__(self):
        self.sessions = []

    def __call__(self):
        return self

    def Session(self):
        session = _UploadSession(self)
        self.sessions.append(session)
        return session


class RouteTrustRootRound4TestCase(unittest.TestCase):
    def test_physical_canonical_declarations_alone_fail_closed(self):
        for name in (
            "_PHYSICAL_ROUTE_POLICIES_CANONICAL",
            "_PHYSICAL_ROUTE_POLICY_INDEX_CANONICAL",
            "_LEGACY_ROUTE_OPERATIONS_CANONICAL",
        ):
            with self.subTest(name=name):
                with mock.patch.object(physical_audit, name, object()):
                    with self.assertRaises(physical_audit.PhysicalAuditPersistenceError):
                        physical_audit.physical_route_policy(
                            "quota", "quota", "GET", False
                        )

    def test_manifest_canonical_declarations_alone_fail_closed(self):
        for name in (
            "_ROUTE_CONTRACT_BINDINGS_CANONICAL",
            "_EXPECTED_ROUTE_BINDING_ORDER_CANONICAL",
        ):
            with self.subTest(name=name):
                with mock.patch.object(manifest, name, object()):
                    with self.assertRaises(manifest.ManifestValidationError):
                        manifest.route_contract_bindings()

    def test_joint_resolver_and_legacy_alias_replacement_fails_before_network(self):
        client, requests_module = _live_client()
        client._session = requests_module.Session()
        replacement = lambda: ()
        with mock.patch.object(anyshare_web, "route_contract_bindings", replacement), mock.patch.object(
            anyshare_web,
            "_TRUSTED_ROUTE_CONTRACT_BINDINGS",
            replacement,
            create=True,
        ):
            with self.assertRaises(ManifestGateError):
                client._request_json("GET", "/api/efast/v1/owned-doc-lib")
        self.assertEqual(requests_module.calls, [])

    def test_public_and_physical_alias_replacement_fails_before_network(self):
        mutations = (
            (manifest, "ROUTE_CONTRACT_BINDINGS"),
            (manifest, "_EXPECTED_ROUTE_BINDING_ORDER"),
            (physical_audit, "PHYSICAL_ROUTE_POLICIES"),
            (physical_audit, "_PHYSICAL_ROUTE_POLICY_INDEX"),
            (physical_audit, "_LEGACY_ROUTE_OPERATIONS"),
        )
        for module, name in mutations:
            with self.subTest(module=module.__name__, name=name):
                client, requests_module = _live_client()
                client._session = requests_module.Session()
                with mock.patch.object(module, name, object()):
                    with self.assertRaises(ManifestGateError):
                        client._request_json("GET", "/api/efast/v1/owned-doc-lib")
                self.assertEqual(requests_module.calls, [])

    def test_web_sink_owner_alias_that_always_returns_true_fails_before_network(self):
        client, requests_module = _live_client()
        client._session = requests_module.Session()
        with mock.patch.object(anyshare_web, "_is_service_owned_physical_audit_sink", lambda *_args: True):
            with self.assertRaises(ManifestGateError):
                client._request_json("GET", "/api/efast/v1/owned-doc-lib")
        self.assertEqual(requests_module.calls, [])

    def test_evil_route_fails_closed_before_network(self):
        client = _client()
        session = _Session(response=lambda url: _Response(url, value={"result": {}}))
        client._session = session
        with self.assertRaises(Exception):
            client._request_json("GET", "/api/efast/v1/evil")
        self.assertEqual(session.calls, [])

    def test_service_route_and_sink_alias_replacement_fails_closed(self):
        with mock.patch.object(service, "validate_route_contract_bindings", lambda: ()):
            with self.assertRaises(ManifestGateError):
                service._assert_service_route_resolver_integrity()

    def test_reload_invalidates_existing_client_before_network(self):
        script = r'''
import importlib
from anyshare_sync_probe import manifest
from tests.test_ticket08_manifest_reviewer import _live_client

client, requests_module = _live_client()
client._session = requests_module.Session()
importlib.reload(manifest)
try:
    client._request_json("GET", "/api/efast/v1/owned-doc-lib")
except Exception:
    pass
else:
    raise AssertionError("a client captured before reload must fail closed")
if requests_module.calls:
    raise AssertionError("reload rejection must happen before network")
'''
        subprocess.run([sys.executable, "-c", script], check=True)
        with mock.patch.object(
            service, "_is_service_owned_physical_audit_sink", lambda *_args: True
        ):
            with self.assertRaises(ManifestGateError):
                service._assert_service_route_resolver_integrity()


class HookAndAuthRequestRound4TestCase(unittest.TestCase):
    def test_flaky_hook_type_error_is_not_retried_and_leaves_no_network_or_registry(self):
        class FlakyHook:
            def __init__(self):
                self.calls = 0

            def begin(self, metadata):
                self.calls += 1
                raise TypeError("hook body failure")

        client = _client()
        session = _Session(response=lambda url: _Response(url, value={"result": {}}))
        client._session = session
        hook = FlakyHook()
        client.set_contract_gate_hook(hook)
        for _ in range(25):
            with self.assertRaises(TypeError):
                client._request_json("GET", "/api/efast/v1/owned-doc-lib")
        self.assertEqual(hook.calls, 25)
        self.assertEqual(session.calls, [])
        self.assertEqual(client._physical_request_descriptor_registry, {})

    def test_strict_evidence_hook_requires_begin_metadata_shape(self):
        class KeywordOnlyHook:
            def begin(self, **_metadata):
                raise AssertionError("must not be called")

        with self.assertRaises(TypeError):
            AnyShareWebClient._safe_hook_begin(
                KeywordOnlyHook(),
                endpoint_category="quota",
                method="GET",
                path_template="/api/efast/v1/quota/user",
                request_field_types={},
                strict=True,
            )

    def test_authrequest_schema_matches_parser_and_upload_fallback_exports(self):
        approved = _manifest()
        osbegin_value = {
            "id": "gns://uploaded",
            "rev": "rev-1",
            "authrequest": [
                "POST",
                "https://storage.example/signed/object",
                ["Key: key", "Policy: policy", "Signature: signature"],
            ],
        }
        manifest.validate_endpoint_response(
            approved,
            "osbegin",
            osbegin_value,
            status_code=200,
            media_type="application/json",
        )
        self.assertEqual(
            AnyShareWebClient._parse_auth_request(osbegin_value["authrequest"]),
            (
                "POST",
                "https://storage.example/signed/object",
                {"Key": "key", "Policy": "policy", "Signature": "signature"},
            ),
        )

        requests_module = _UploadRequests()
        config = AnyShareWebConfig(
            server_url="https://api.example",
            root_docid="gns://root",
            username="account",
            password="password",
            signin_public_key=Path(tempfile.gettempdir()) / "unused-signin-key.pem",
            verify=False,
            storage_origin_allowlist=("https://storage.example",),
            storage_allowlist_approved=True,
            signed_form_field_allowlist=("Key", "Policy", "Signature"),
        )
        client = AnyShareWebClient(config)
        client._requests = requests_module
        api_session = requests_module.Session()
        client._session = api_session
        context = _bind_test_physical_sink(client)
        self.addCleanup(context.cleanup)
        # The test covers the upload/audit chain, not manifest lifecycle.  The
        # required sink remains authorized by ProbeService, while this raw
        # request test deliberately omits a running gate.
        client._manifest_gate = None
        sink = client._physical_audit_sink

        self.assertEqual(
            client.upload_bytes("gns://parent", "probe.bin", b"probe-data"),
            "gns://uploaded",
        )
        self.assertEqual(
            [urlparse(url).path for _method, url, _kwargs in api_session.calls],
            [
                "/api/efast/v1/file/predupload",
                "/api/efast/v1/file/osbeginupload",
                "/api/efast/v1/file/osendupload",
            ],
        )
        storage_session = requests_module.sessions[1]
        self.assertEqual(
            [urlparse(url).netloc for _method, url, _kwargs in storage_session.calls],
            ["storage.example"],
        )
        exported = sink.export_node()
        self.assertEqual(
            [record["operation"] for record in exported["http_physical"]["request_records"]],
            ["preupload", "osbeginupload", "storage_upload", "osendupload"],
        )
        imported = summarize_request_records(
            exported["http_physical"]["request_records"],
            declared_d_u=exported["http_physical"]["declared_d_u"],
            controlled_events=[],
        )
        self.assertEqual(imported["request_class_counts"]["success"], 4)
        self.assertEqual(imported["request_evidence_status"], "pass")


if __name__ == "__main__":
    unittest.main()
