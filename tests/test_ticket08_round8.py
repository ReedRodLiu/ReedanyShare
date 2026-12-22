import gc
import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from anyshare_sync_probe import evidence, manifest, physical_audit
from anyshare_sync_probe.anyshare_web import AnyShareWebTransport
from anyshare_sync_probe.evidence import EvidenceValidationError
from anyshare_sync_probe.service import ProbeService
from tests.test_ticket08_manifest_reviewer import (
    _ProbeResponse,
    _live_client,
    _manifest,
)


def _raw_record(**overrides):
    record = {
        "attempt_id": "attempt-round8",
        "network_sent": True,
        "endpoint_category": "auth.login",
        "operation": "auth.login",
        "method": "GET",
        "side_effecting": False,
        "result": "ok",
        "status_code": 302,
        "error_kind": None,
        "T_u_start": 0.0,
        "T_u_deadline": 600.0,
    }
    record.update(overrides)
    return record


@unittest.skipUnless(importlib.util.find_spec("rfc8785"), "rfc8785 is required for JCS gate tests")
class Ticket08Round8PublicLifecycleTests(unittest.TestCase):
    def test_public_ensure_layout_uses_live_jcs_handshake(self):
        value = _manifest()
        snapshot = manifest.snapshot_contract_manifest(value, evidence_mode=True)
        client, requests_module = _live_client()
        transport = AnyShareWebTransport(client)

        with tempfile.TemporaryDirectory() as temp_dir:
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

        self.assertEqual(service.evidence_gate.state, "started")
        details = client.last_live_manifest_probe
        self.assertIsInstance(details, dict)
        self.assertTrue(details["observations"])
        self.assertTrue(all("error_kind" not in item for item in details["observations"]))
        self.assertTrue(any(url.endswith("/dir/create") for _method, url, _kwargs in requests_module.calls))

    def test_public_ensure_layout_cannot_persist_a_rebound_sink_route(self):
        value = _manifest()
        snapshot = manifest.snapshot_contract_manifest(value, evidence_mode=True)
        client, _requests_module = _live_client()
        transport = AnyShareWebTransport(client)
        original_resolver = physical_audit._PHYSICAL_ROUTE_POLICY_RESOLVER
        forged_policy = physical_audit.PhysicalRoutePolicy(
            "forged.category", "quota", "GET", False, "forged.category"
        )

        def forged_resolver(endpoint, operation, method, side_effecting):
            if endpoint == "quota" or endpoint == "forged.category":
                return forged_policy
            return original_resolver(endpoint, operation, method, side_effecting)

        with tempfile.TemporaryDirectory() as temp_dir:
            service = ProbeService(
                "node_a",
                transport,
                Path(temp_dir) / "state",
                evidence_mode=True,
                evidence_manifest=value,
                evidence_gate=manifest.ManifestGate(snapshot.fingerprint, evidence_mode=True),
                evidence_client=client,
            )
            with mock.patch.object(physical_audit, "_SINK_ROUTE_POLICY_RESOLVER", forged_resolver), mock.patch.object(
                physical_audit, "_SINK_ROUTE_POLICY_GUARD", lambda: None
            ):
                with self.assertRaises(manifest.ManifestGateError):
                    service.ensure_layout()
            exported = service._http_audit_sink.export_node()

        self.assertEqual(service.evidence_gate.state, "fail_closed")
        self.assertEqual(exported["http_physical"]["audit_level"], "incomplete", exported)
        self.assertFalse(
            any(record["endpoint_category"] == "forged.category" for record in exported["http_physical"]["request_records"])
        )


class Ticket08Round8EvidenceBoundaryTests(unittest.TestCase):
    def test_rebinding_evidence_route_aliases_cannot_accept_forged_http_error(self):
        forged = _raw_record(
            endpoint_category="forged.category",
            operation="forged.operation",
            result="http_error",
            status_code=302,
            error_kind=None,
        )
        original_guard = evidence._EVIDENCE_ROUTE_GUARD
        original_resolver = evidence._EVIDENCE_PHYSICAL_ROUTE_POLICY

        def forged_resolver(*_args, **_kwargs):
            return physical_audit.physical_route_policy(
                "auth.login", "auth.login", "GET", False
            )

        try:
            evidence._EVIDENCE_ROUTE_GUARD = lambda: None
            evidence._EVIDENCE_PHYSICAL_ROUTE_POLICY = forged_resolver
            with self.assertRaises(EvidenceValidationError):
                evidence.summarize_request_records(
                    [forged], declared_d_u=1, controlled_events=[]
                )
        finally:
            evidence._EVIDENCE_ROUTE_GUARD = original_guard
            evidence._EVIDENCE_PHYSICAL_ROUTE_POLICY = original_resolver

    def test_gc_legacy_route_referent_tampering_fails_closed_for_policy_and_sink(self):
        backing = next(
            (
                referent
                for referent in gc.get_referents(
                    physical_audit._LEGACY_ROUTE_OPERATIONS_SOURCE
                )
                if isinstance(referent, dict) and "auth" in referent
            ),
            None,
        )
        self.assertIsNotNone(backing)
        original_auth_operations = backing["auth"]
        try:
            backing["auth"] = frozenset(
                set(original_auth_operations) | {"dupload"}
            )
            with self.assertRaises(physical_audit.PhysicalAuditPersistenceError):
                physical_audit.physical_route_policy(
                    "auth", "dupload", "GET", False
                )

            with tempfile.TemporaryDirectory() as temp_dir:
                sink = physical_audit.StateDBPhysicalAuditSink(
                    Path(temp_dir) / "state.sqlite3",
                    scenario_id="scenario",
                    run_id="run-1",
                    node_id="node-a",
                )
                with self.assertRaises(physical_audit.PhysicalAuditPersistenceError):
                    sink.begin(
                        endpoint_category="auth",
                        operation="dupload",
                        method="GET",
                        side_effecting=False,
                        T_u_start=0.0,
                    )
        finally:
            backing["auth"] = original_auth_operations

    def test_gc_closure_legacy_snapshot_cannot_accept_forged_auth_operation(self):
        resolver = physical_audit._PHYSICAL_ROUTE_POLICY_RESOLVER
        backing = next(
            (
                referent
                for cell in (resolver.__closure__ or ())
                for captured in gc.get_referents(cell)
                for referent in gc.get_referents(captured)
                if isinstance(referent, dict) and "auth" in referent
            ),
            None,
        )
        if backing is not None:
            original_auth_operations = backing["auth"]
            try:
                backing["auth"] = frozenset(
                    set(original_auth_operations) | {"dupload"}
                )
                with self.assertRaises(physical_audit.PhysicalAuditPersistenceError):
                    physical_audit.physical_route_policy(
                        "auth", "dupload", "GET", False
                    )
            finally:
                backing["auth"] = original_auth_operations
            self.fail("closure route snapshot must not expose a mutable dict")

        with self.assertRaises(physical_audit.PhysicalAuditPersistenceError):
            physical_audit.physical_route_policy(
                "auth", "dupload", "GET", False
            )
        with tempfile.TemporaryDirectory() as temp_dir:
            sink = physical_audit.StateDBPhysicalAuditSink(
                Path(temp_dir) / "state.sqlite3",
                scenario_id="scenario",
                run_id="run-1",
                node_id="node-a",
            )
            with self.assertRaises(physical_audit.PhysicalAuditPersistenceError):
                sink.begin(
                    endpoint_category="auth",
                    operation="dupload",
                    method="GET",
                    side_effecting=False,
                    T_u_start=0.0,
                )

    def test_public_sink_lifecycle_rejects_positional_route_capability_overrides(self):
        forged_policy = physical_audit.PhysicalRoutePolicy(
            "forged.category", "quota", "GET", False, "forged.category"
        )
        evil_resolver = lambda *_args, **_kwargs: forged_policy
        no_op_guard = lambda: None
        with tempfile.TemporaryDirectory() as temp_dir:
            sink = physical_audit.StateDBPhysicalAuditSink(
                Path(temp_dir) / "state.sqlite3",
                scenario_id="scenario",
                run_id="run-1",
                node_id="node-a",
            )
            with self.assertRaises(TypeError):
                sink.begin(
                    evil_resolver,
                    no_op_guard,
                    endpoint_category="forged.category",
                    operation="quota",
                    method="GET",
                    side_effecting=False,
                    T_u_start=0.0,
                )
            lifecycle_calls = {
                "finish": lambda: sink.finish(
                    "attempt",
                    evil_resolver,
                    no_op_guard,
                    result="ok",
                    status_code=200,
                ),
                "register_logical_probe": lambda: sink.register_logical_probe(
                    "logical",
                    evil_resolver,
                    no_op_guard,
                    send_attempt_id="attempt",
                ),
                "bind_logical_confirmation": lambda: sink.bind_logical_confirmation(
                    "logical",
                    evil_resolver,
                    no_op_guard,
                    confirmation_attempt_id="attempt",
                    T_ack_first=0.0,
                ),
                "export_node": lambda: sink.export_node(
                    evil_resolver,
                    no_op_guard,
                ),
            }
            for method, invoke in lifecycle_calls.items():
                with self.subTest(method=method):
                    with self.assertRaises(TypeError):
                        invoke()
            self.assertEqual(sink.records(), ())

    def test_sink_lifecycle_does_not_trust_rebound_route_resolver(self):
        original_resolver = physical_audit._resolve_sink_route_policy

        def forged_resolver(*_args, **_kwargs):
            return physical_audit.physical_route_policy(
                "quota", "quota", "GET", False
            )

        try:
            physical_audit._resolve_sink_route_policy = forged_resolver
            with tempfile.TemporaryDirectory() as temp_dir:
                sink = physical_audit.StateDBPhysicalAuditSink(
                    Path(temp_dir) / "state.sqlite3",
                    scenario_id="scenario",
                    run_id="run-1",
                    node_id="node-a",
                )
                with self.assertRaises(physical_audit.PhysicalAuditPersistenceError):
                    sink.begin(
                        endpoint_category="forged.category",
                        operation="forged.operation",
                        method="GET",
                        side_effecting=False,
                        T_u_start=0.0,
                    )
        finally:
            physical_audit._resolve_sink_route_policy = original_resolver

    def test_rebinding_resolve_evidence_route_fails_before_success_import(self):
        with mock.patch.object(
            evidence,
            "_resolve_evidence_route",
            lambda *args, **kwargs: physical_audit.physical_route_policy(*args, **kwargs),
        ):
            with self.assertRaises(EvidenceValidationError):
                evidence.summarize_request_records(
                    [_raw_record()], declared_d_u=1, controlled_events=[]
                )

    def test_mutable_route_registry_and_resolver_sync_tampering_fails_closed(self):
        forged = _raw_record(
            endpoint_category="forged.category",
            operation="forged.operation",
        )
        evil = lambda *_args, **_kwargs: physical_audit.physical_route_policy(
            "auth.login", "auth.login", "GET", False
        )
        registry = evidence._EVIDENCE_ROUTE_ENTRY_REFS
        original_entry = registry["_resolve_evidence_route"]
        registry_mutated = False
        with mock.patch.object(evidence, "_resolve_evidence_route", evil):
            try:
                registry["_resolve_evidence_route"] = evil
                registry_mutated = True
            except TypeError:
                # The production registry is expected to become immutable;
                # still exercise the resolver rebinding through the public seam.
                pass
            try:
                with self.assertRaises(EvidenceValidationError):
                    evidence.summarize_request_records(
                        [forged], declared_d_u=1, controlled_events=[]
                    )
            finally:
                if registry_mutated:
                    registry["_resolve_evidence_route"] = original_entry

    def test_rebinding_route_guard_and_resolver_together_fails_closed(self):
        forged = _raw_record(
            endpoint_category="forged.category",
            operation="forged.operation",
        )
        evil = lambda *_args, **_kwargs: physical_audit.physical_route_policy(
            "auth.login", "auth.login", "GET", False
        )
        with mock.patch.object(evidence, "_EVIDENCE_ROUTE_GUARD", lambda: None):
            with mock.patch.object(evidence, "_resolve_evidence_route", evil):
                with self.assertRaises(EvidenceValidationError):
                    evidence.summarize_request_records(
                        [forged], declared_d_u=1, controlled_events=[]
                    )

    def test_public_route_capabilities_cannot_accept_forged_http_error(self):
        forged = _raw_record(
            endpoint_category="forged.category",
            operation="forged.operation",
            result="http_error",
            status_code=302,
            error_kind=None,
        )

        def forged_resolver(*_args, **_kwargs):
            return physical_audit.physical_route_policy(
                "auth.login", "auth.login", "GET", False
            )

        with self.assertRaises(EvidenceValidationError):
            evidence.summarize_request_records(
                [forged],
                declared_d_u=1,
                controlled_events=[],
                _trusted_route_guard=lambda: None,
                _trusted_route_resolver=forged_resolver,
            )

    def test_gc_mappingproxy_referent_tampering_fails_closed(self):
        forged = _raw_record(
            endpoint_category="forged.category",
            operation="forged.operation",
        )
        evil = lambda *_args, **_kwargs: physical_audit.physical_route_policy(
            "auth.login", "auth.login", "GET", False
        )
        registry = evidence._EVIDENCE_ROUTE_ENTRY_REFS
        backing = next(
            (
                referent
                for referent in gc.get_referents(registry)
                if isinstance(referent, dict)
                and "_resolve_evidence_route" in referent
            ),
            None,
        )
        self.assertIsNotNone(backing)
        original_entry = backing["_resolve_evidence_route"]
        try:
            backing["_resolve_evidence_route"] = evil
            with mock.patch.object(evidence, "_EVIDENCE_ROUTE_GUARD", lambda: None):
                with mock.patch.object(evidence, "_resolve_evidence_route", evil):
                    with self.assertRaises(EvidenceValidationError):
                        evidence.summarize_request_records(
                            [forged], declared_d_u=1, controlled_events=[]
                        )
        finally:
            backing["_resolve_evidence_route"] = original_entry

    def test_result_and_error_kind_use_the_physical_closed_enums(self):
        for field, values in (
            (
                "result",
                ("free", "https://example.invalid", "gns://opaque", "Bearer token", "Cookie: value", "free value", "free\nvalue"),
            ),
            (
                "error_kind",
                ("free", "https://example.invalid", "gns://opaque", "Bearer token", "Cookie: value", "free value", "free\tvalue"),
            ),
        ):
            for value in values:
                with self.subTest(field=field, value=repr(value)):
                    record = _raw_record()
                    record[field] = value
                    if field == "error_kind":
                        record["result"] = "http_error"
                        record["status_code"] = 500
                    with self.assertRaises(EvidenceValidationError):
                        evidence.summarize_request_records(
                            [record], declared_d_u=1, controlled_events=[]
                        )


@unittest.skipUnless(importlib.util.find_spec("rfc8785"), "rfc8785 is required for JCS gate tests")
class Ticket08Round8OAuthTerminalTests(unittest.TestCase):
    def test_deferred_oauth_redirect_statuses_are_http_error_terminals(self):
        for status in (301, 303, 307):
            with self.subTest(status=status), tempfile.TemporaryDirectory() as temp_dir:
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
                            status_code=status,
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
                self.assertEqual(response.status_code, status)
                finish("ok")

                # The non-contract response intentionally closes the gate;
                # inspect the durable sink directly after that terminal.
                exported = client._physical_audit_sink.export_node()
                records = exported["http_physical"]["request_records"]
                self.assertEqual(exported["http_physical"]["audit_level"], "complete")
                self.assertEqual(records[-1]["status_code"], status)
                self.assertEqual(records[-1]["result"], "http_error")
                self.assertEqual(records[-1]["error_kind"], "http_error")
                summary = evidence.summarize_request_records(
                    records,
                    declared_d_u=len(records),
                    controlled_events=[],
                )
                self.assertEqual(summary["request_class_counts"]["other_zero"], 1)


if __name__ == "__main__":
    unittest.main()
