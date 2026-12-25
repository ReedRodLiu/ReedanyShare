import tempfile
import unittest
import subprocess
import sys
import os
from pathlib import Path
from unittest import mock
from urllib.parse import urlparse

from anyshare_sync_probe import anyshare_web, manifest, physical_audit, service
from anyshare_sync_probe.anyshare_web import (
    AnyShareWebClient,
    AnyShareWebConfig,
    ManifestGateError,
)
from audit_tools.evidence import EvidenceValidationError, summarize_request_records
from tests.test_manifest_reviewer import (
    _bind_test_physical_sink,
    _live_client,
    _manifest,
)
from tests.test_physical_audit import _Response, _Session, _client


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


def _physical_record(
    attempt_id="attempt-contract",
    *,
    endpoint_category="directory_list",
    operation="directory_list",
    method="POST",
    side_effecting=False,
    status_code=200,
    result="ok",
    error_kind=None,
):
    return {
        "attempt_id": attempt_id,
        "network_sent": True,
        "endpoint_category": endpoint_category,
        "operation": operation,
        "method": method,
        "side_effecting": side_effecting,
        "result": result,
        "status_code": status_code,
        "error_kind": error_kind,
        "T_u_start": 0.0,
        "T_u_deadline": 600.0,
        "T_u_status_confirm": 1.0,
        "status_confirm_result": "confirmed",
    }


class RouteTrustBoundaryContractsTestCase(unittest.TestCase):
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

    def test_service_guard_rechecks_source_modules_aliases_and_entries(self):
        mutations = (
            (manifest, "validate_route_contract_bindings", lambda: ()),
            (manifest, "_assert_manifest_resolver_integrity", lambda: None),
            (physical_audit, "_assert_physical_route_policy_resolver_integrity", lambda: None),
            (physical_audit, "_is_service_owned_physical_audit_sink", lambda *_a, **_k: True),
            (manifest, "_MANIFEST_SERVICE_CAPABILITY_CHECKER", lambda *_a, **_k: True),
            (service, "_SERVICE_ROUTE_GUARD", lambda: None),
            (service, "_service_route_guard_entry", lambda: None),
        )
        for module, name, replacement in mutations:
            with self.subTest(module=module.__name__, name=name):
                with mock.patch.object(module, name, replacement):
                    with self.assertRaises(ManifestGateError):
                        service._assert_service_route_resolver_integrity()

    def test_web_runtime_hooks_and_functions_replacement_fails_closed(self):
        from anyshare_sync_probe.web import AnyShareWebClient
        from anyshare_sync_probe.web import runtime as web_runtime

        mutations = (
            "_web_capability_guard",
            "_web_route_specs_entry",
            "_web_validate_route_binding_entry",
            "_web_physical_route_policy_entry",
            "_web_sink_owner_entry",
            "capability_guard",
            "route_specs_entry",
            "validate_route_binding_entry",
            "physical_route_policy_entry",
            "sink_owner_entry",
        )
        for name in mutations:
            with self.subTest(name=name):
                with mock.patch.object(web_runtime, name, lambda *_a, **_k: None):
                    with self.assertRaises(ManifestGateError):
                        AnyShareWebClient._route_spec(
                            None, "owned", "/api/efast/v1/owned-doc-lib", "GET"
                        )

    def test_direct_web_package_import_initializes_route_capabilities(self):
        root = Path(__file__).resolve().parents[1]
        env = dict(os.environ)
        env["PYTHONPATH"] = str(root) + (
            os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else ""
        )
        script = (
            "from anyshare_sync_probe.web import AnyShareWebClient\n"
            "result = AnyShareWebClient._route_spec("
            "None, 'owned', '/api/efast/v1/owned-doc-lib', 'GET')\n"
            "assert result[0] == 'owned', result\n"
        )
        result = subprocess.run(
            [sys.executable, "-c", script],
            cwd=str(root),
            env=env,
            text=True,
            capture_output=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_reload_invalidates_existing_client_before_network(self):
        script = r'''
import importlib
from anyshare_sync_probe import manifest
from tests.test_manifest_reviewer import _live_client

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


class HookAndAuthRequestContractsTestCase(unittest.TestCase):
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


class WebClientGuardContractsTestCase(unittest.TestCase):
    def test_evidence_hook_does_not_read_evil_signature_or_reach_network(self):
        class EvilHook:
            @property
            def __signature__(self):
                raise AssertionError("__signature__ must not be inspected")

            def begin(self, metadata):
                del metadata
                raise AssertionError("external hook must not run")

        client = _client()
        session = _Session(response=lambda url: _Response(url, value={"result": {}}))
        client._session = session
        context = _bind_test_physical_sink(client)
        self.addCleanup(context.cleanup)
        # Exercise the runtime guard even though the public setter rejects a
        # hook once the ProbeService-owned required sink is active.
        client._manifest_gate = None
        client._contract_gate_hook = EvilHook()
        with self.assertRaises(ManifestGateError):
            client._request_json("GET", "/api/efast/v1/owned-doc-lib")
        self.assertEqual(session.calls, [])

    def test_required_sink_cannot_be_authorized_without_probe_service(self):
        from anyshare_sync_probe.physical_audit import StateDBPhysicalAuditSink

        client = _client()
        session = _Session(response=lambda url: _Response(url, value={"result": {}}))
        client._session = session
        with tempfile.TemporaryDirectory() as temp_dir:
            sink = StateDBPhysicalAuditSink(
                Path(temp_dir) / "audit.sqlite3",
                scenario_id="scenario",
                run_id="run",
                node_id="node",
            )
            with self.assertRaises(ManifestGateError):
                client.set_physical_audit_sink(sink, required=True)
        self.assertEqual(session.calls, [])

    def test_required_duck_sink_cannot_be_authorized_without_probe_service(self):
        class Sink:
            def begin(self, **_kwargs):
                raise AssertionError("must not run")

            def finish(self, *_args, **_kwargs):
                raise AssertionError("must not run")

        client = _client()
        with self.assertRaises(ManifestGateError):
            client.set_physical_audit_sink(Sink(), required=True)

    def test_phase1_without_required_sink_remains_unchanged(self):
        client = _client()
        session = _Session(response=lambda url: _Response(url, value={"result": {}}))
        client._session = session
        self.assertEqual(
            client._request_json("GET", "/api/efast/v1/owned-doc-lib"),
            {"result": {}},
        )
        self.assertEqual(len(session.calls), 1)


class AuthTransportResponseContractsTestCase(unittest.TestCase):
    def test_missing_auth_location_keeps_302_fact_but_records_protocol_error(self):
        from tests.test_manifest_reviewer import _ProbeResponse, _ProbeSession

        client, requests_module = _live_client()
        original_request = _ProbeSession.request

        def request(session, method, url, **kwargs):
            if url.endswith("/anyshare/oauth2/login"):
                session.calls.append((method, url, kwargs))
                session.owner.calls.append((method, url, kwargs))
                return _ProbeResponse(url, status_code=302, media_type="text/html")
            return original_request(session, method, url, **kwargs)

        with mock.patch.object(_ProbeSession, "request", request):
            with self.assertRaises(Exception):
                client.authenticate()
        record = client.physical_audit_records[-1]
        self.assertEqual(record["status_code"], 302)
        self.assertEqual(record["result"], "protocol_error")
        self.assertEqual(record["error_kind"], "protocol_error")

    def test_2xx_bad_json_and_body_read_keep_the_received_status(self):
        for failure, expected_result, expected_error in (
            (ValueError("bad json"), "protocol_error", "protocol_error"),
            (OSError("body read"), "error", "body_read"),
        ):
            with self.subTest(failure=type(failure).__name__):
                client, requests_module = _live_client()
                client._session = requests_module.Session()
                requests_module.quota_payload = failure
                with self.assertRaises(Exception):
                    client._request_json("GET", "/api/efast/v1/quota/user")
                record = client.physical_audit_records[-1]
                self.assertEqual(record["status_code"], 200)
                self.assertEqual(record["result"], expected_result)
                self.assertEqual(record["error_kind"], expected_error)

    def test_canonical_statuses_are_exact_for_oauth_api_and_signed_upload(self):
        cases = (
            ("auth", "auth.login", "GET", False, 302, "success"),
            ("auth", "auth.login", "GET", False, 301, "other_zero"),
            ("auth", "auth.login", "GET", False, 200, "other_zero"),
            ("directory_list", "directory_list", "POST", False, 201, "other_zero"),
            ("storage_upload", "storage_upload", "POST", True, 204, "success"),
            ("storage_upload", "storage_upload", "POST", True, 200, "other_zero"),
        )
        for endpoint, operation, method, side_effecting, status, expected in cases:
            with self.subTest(endpoint=endpoint, operation=operation, status=status):
                record = _physical_record(
                    endpoint_category=endpoint,
                    operation=operation,
                    method=method,
                    side_effecting=side_effecting,
                    status_code=status,
                    result="ok" if expected == "success" else "http_error",
                    error_kind=None if expected == "success" else "http_error",
                )
                result = summarize_request_records(
                    [record], declared_d_u=1, controlled_events=[]
                )
                self.assertEqual(result["request_class_counts"][expected], 1)


@unittest.skipUnless(__import__('importlib').util.find_spec("rfc8785"), "rfc8785 is required for JCS gate tests")
class OAuthTerminalContractTestCase(unittest.TestCase):
    def test_deferred_oauth_redirect_statuses_are_non_success_terminals(self):
        from anyshare_sync_probe.anyshare_web import AnyShareWebTransport
        from anyshare_sync_probe.service import ProbeService
        from tests.test_manifest_reviewer import _ProbeResponse

        for status_code in (301, 303, 307):
            with self.subTest(status_code=status_code), tempfile.TemporaryDirectory() as temp_dir:
                value = _manifest()
                snapshot = manifest.snapshot_contract_manifest(value, evidence_mode=True)
                client, _requests_module = _live_client()
                transport = AnyShareWebTransport(client)
                service = ProbeService(
                    "node_a",
                    transport,
                    Path(temp_dir) / "state",
                    evidence_mode=True,
                    evidence_manifest=value,
                    evidence_gate=manifest.ManifestGate(snapshot.fingerprint, evidence_mode=True),
                    evidence_client=client,
                )
                service.ensure_layout()

                class RedirectSession:
                    headers = {}
                    cookies = {}
                    auth = None
                    verify = False

                    def request(self, method, url, **kwargs):
                        del method, kwargs
                        return _ProbeResponse(
                            url,
                            status_code=status_code,
                            media_type="text/html",
                            location="https://api.example/redirect-target",
                        )

                response, finish = client._audited_request(
                    RedirectSession(),
                    "GET",
                    client._url("/anyshare/oauth2/login"),
                    endpoint_category="auth.login",
                    operation="auth",
                    params={"lang": "zh-cn", "redirect": "/anyshare/zh-cn/homepage"},
                )
                self.assertEqual(response.status_code, status_code)
                finish("ok")

                # The non-contract response intentionally closes the gate;
                # inspect the durable sink directly after that terminal.
                exported = client._physical_audit_sink.export_node()
                records = exported["http_physical"]["request_records"]
                self.assertEqual(exported["http_physical"]["audit_level"], "complete")
                self.assertEqual(records[-1]["status_code"], status_code)
                self.assertEqual(records[-1]["result"], "http_error")
                self.assertEqual(records[-1]["error_kind"], "http_error")
                summary = summarize_request_records(
                    records,
                    declared_d_u=len(records),
                    controlled_events=[],
                )
                # All handshake records are canonical successes; the redirected
                # OAuth terminal is classified as a non-success other_zero.
                self.assertEqual(summary["request_class_counts"]["other_zero"], 1)
                self.assertEqual(summary["request_class_counts"]["success"], len(records) - 1)


class WebConfigCompatibilityContractsTestCase(unittest.TestCase):
    def _config(self, **kwargs):
        return AnyShareWebConfig(
            server_url="https://api.example",
            root_docid="gns://root",
            username="account",
            password="password",
            signin_public_key=Path(tempfile.gettempdir()) / "unused-signin-key.pem",
            verify=False,
            **kwargs,
        )

    def test_public_config_aliases_are_accepted_and_normalized(self) -> None:
        baseline = self._config()
        expected = baseline.run_root_fingerprint
        self.assertEqual(
            baseline.signed_form_field_names,
            baseline.signed_form_field_allowlist,
        )
        self.assertEqual(baseline.remote_root_fingerprint, expected)
        self.assertEqual(baseline.root_fingerprint, expected)

        config = self._config(
            signed_form_field_names=("Policy", "Key", "Policy"),
            remote_root_fingerprint=expected,
            root_fingerprint=expected,
        )
        self.assertEqual(config.signed_form_field_names, ("Policy", "Key"))
        self.assertEqual(config.signed_form_field_allowlist, ("Policy", "Key"))
        self.assertEqual(config.signed_form_field_name_allowlist, ("Policy", "Key"))
        self.assertEqual(config.remote_root_fingerprint, expected)
        self.assertEqual(config.root_fingerprint, expected)

        with self.assertRaises(ValueError):
            self._config(remote_root_fingerprint="0" * 64)
        with self.assertRaises(ValueError):
            self._config(root_fingerprint="not-a-digest")


if __name__ == "__main__":
    unittest.main()
