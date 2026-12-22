import tempfile
import unittest
from pathlib import Path
from unittest import mock

from anyshare_sync_probe import evidence, manifest, physical_audit
from anyshare_sync_probe.anyshare_web import ManifestGateError
from tests.test_ticket08_manifest_reviewer import _bind_test_physical_sink
from tests.test_ticket08_physical_audit import _Response, _Session, _client
from anyshare_sync_probe.physical_audit import StateDBPhysicalAuditSink


def _record(*, endpoint_category="quota", operation="quota", method="GET", side_effecting=False):
    return {
        "attempt_id": "attempt-round5",
        "network_sent": True,
        "endpoint_category": endpoint_category,
        "operation": operation,
        "method": method,
        "side_effecting": side_effecting,
        "result": "ok",
        "status_code": 200,
        "error_kind": None,
        "T_u_start": 0.0,
        "T_u_deadline": 600.0,
        "T_u_status_confirm": 1.0,
        "status_confirm_result": "confirmed",
    }


class Ticket08Round5TrustBoundaryTests(unittest.TestCase):
    def test_evidence_route_alias_replacement_cannot_accept_quota_dupload(self):
        forged = _record(operation="dupload", method="POST", side_effecting=True)
        with mock.patch.object(
            evidence,
            "_EVIDENCE_PHYSICAL_ROUTE_POLICY",
            lambda *_args, **_kwargs: None,
        ):
            with self.assertRaises(evidence.EvidenceValidationError):
                evidence.summarize_request_records(
                    [forged], declared_d_u=1, controlled_events=[]
                )

    def test_physical_sink_rejects_fake_capability_even_if_module_checker_is_replaced(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            with mock.patch.object(
                physical_audit, "_is_service_evidence_capability", lambda *_args: True
            ):
                with self.assertRaises(Exception):
                    StateDBPhysicalAuditSink(
                        Path(temp_dir) / "audit.sqlite3",
                        scenario_id="scenario",
                        run_id="run",
                        node_id="node",
                        _construction_token=physical_audit._SERVICE_SINK_CONSTRUCTION_TOKEN,
                        _service_capability=object(),
                    )

    def test_sink_begin_rejects_caller_route_override_without_creating_row(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            sink = StateDBPhysicalAuditSink(
                Path(temp_dir) / "audit.sqlite3",
                scenario_id="scenario",
                run_id="run",
                node_id="node",
            )
            with self.assertRaises(TypeError):
                sink.begin(
                    endpoint_category="quota",
                    operation="quota",
                    method="GET",
                    side_effecting=False,
                    _route_guard=lambda: None,
                )
            self.assertEqual(sink.records(), ())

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


if __name__ == "__main__":
    unittest.main()
