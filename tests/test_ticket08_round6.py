import tempfile
import unittest
from pathlib import Path
from unittest import mock

from anyshare_sync_probe import evidence, manifest, physical_audit
from anyshare_sync_probe.anyshare_web import ManifestGateError
from anyshare_sync_probe.physical_audit import StateDBPhysicalAuditSink
from tests.test_evidence_reviewer import _record
from tests.test_ticket08_physical_audit import _Response, _Session, _client


def _physical_record(
    attempt_id="attempt-round6",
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


class Ticket08Round6TrustBoundaryTests(unittest.TestCase):
    def test_required_sink_cannot_be_authorized_without_probe_service(self):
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

    def test_evidence_route_entry_wrapper_replacement_fails_closed(self):
        forged = _physical_record(
            endpoint_category="quota",
            operation="dupload",
            method="POST",
            side_effecting=True,
        )
        with mock.patch.object(evidence, "_evidence_route_policy_entry", lambda *_a, **_k: None):
            with self.assertRaises(evidence.EvidenceValidationError):
                evidence.summarize_request_records(
                    [forged], declared_d_u=1, controlled_events=[]
                )

    def test_evidence_guard_entry_wrapper_replacement_fails_closed(self):
        with mock.patch.object(evidence, "_evidence_route_guard_entry", lambda: None):
            with self.assertRaises(evidence.EvidenceValidationError):
                evidence.summarize_request_records(
                    [_physical_record()], declared_d_u=1, controlled_events=[]
                )

    def test_physical_sink_entry_wrappers_replacement_fails_closed(self):
        sink = None
        with tempfile.TemporaryDirectory() as temp_dir:
            sink = StateDBPhysicalAuditSink(
                Path(temp_dir) / "audit.sqlite3",
                scenario_id="scenario",
                run_id="run",
                node_id="node",
            )
            with mock.patch.object(physical_audit, "_sink_route_policy_entry", lambda *_a, **_k: None):
                with self.assertRaises(physical_audit.PhysicalAuditPersistenceError):
                    sink.begin(
                        endpoint_category="directory_list",
                        operation="directory_list",
                        method="POST",
                        side_effecting=False,
                    )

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
                result = evidence.summarize_request_records(
                    [record], declared_d_u=1, controlled_events=[]
                )
                self.assertEqual(result["request_class_counts"][expected], 1)

    def test_manifest_validator_registry_is_not_a_runtime_trust_root(self):
        replacement = dict(manifest._MANIFEST_ROUTE_VALIDATOR_REFS)
        with mock.patch.object(manifest, "_MANIFEST_ROUTE_VALIDATOR_REFS", replacement):
            with mock.patch.object(manifest, "_validate_path_template", lambda *_a, **_k: None):
                with self.assertRaises(manifest.ManifestValidationError):
                    manifest.validate_contract_manifest({"evil": "path"})


if __name__ == "__main__":
    unittest.main()
