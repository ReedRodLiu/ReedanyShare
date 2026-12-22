import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from anyshare_sync_probe import evidence, manifest, physical_audit
from anyshare_sync_probe.anyshare_web import AnyShareWebTransport
from anyshare_sync_probe.evidence import EvidenceValidationError
from anyshare_sync_probe.service import ProbeService
from tests.test_ticket08_manifest_reviewer import _live_client, _manifest


def _raw_record(**overrides):
    record = {
        "attempt_id": "attempt-round9",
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


class Ticket08Round9SinkTrustBoundaryTests(unittest.TestCase):
    def test_public_sink_rejects_rebound_identifier_capability_before_construction(self):
        original_capability = physical_audit._safe_identifier_capability
        try:
            physical_audit._safe_identifier_capability = lambda value, name: value
            with tempfile.TemporaryDirectory() as temp_dir:
                with self.assertRaises(physical_audit.PhysicalAuditPersistenceError):
                    physical_audit.StateDBPhysicalAuditSink(
                        Path(temp_dir) / "state.sqlite3",
                        scenario_id="scenario",
                        run_id="run-1",
                        node_id="node/../../bad",
                        clock=lambda: 10.0,
                    )
        finally:
            physical_audit._safe_identifier_capability = original_capability

    def test_public_sink_rejects_rebound_identifier_capability_before_begin(self):
        original_capability = physical_audit._safe_identifier_capability
        with tempfile.TemporaryDirectory() as temp_dir:
            sink = physical_audit.StateDBPhysicalAuditSink(
                Path(temp_dir) / "state.sqlite3",
                scenario_id="scenario",
                run_id="run-1",
                node_id="node-a",
                clock=lambda: 10.0,
            )
            try:
                physical_audit._safe_identifier_capability = lambda value, name: value
                with self.assertRaises(physical_audit.PhysicalAuditPersistenceError):
                    sink.begin(
                        endpoint_category="directory_list",
                        operation="directory_list",
                        method="POST",
                        side_effecting=False,
                        T_u_start=0.0,
                    )
            finally:
                physical_audit._safe_identifier_capability = original_capability
            self.assertEqual(sink.records(), ())

    def test_public_sink_lifecycle_rejects_rebound_outcome_before_begin(self):
        original_result = physical_audit._SINK_LIFECYCLE_RESULT
        with tempfile.TemporaryDirectory() as temp_dir:
            sink = physical_audit.StateDBPhysicalAuditSink(
                Path(temp_dir) / "state.sqlite3",
                scenario_id="scenario",
                run_id="run-1",
                node_id="node-a",
                clock=lambda: 10.0,
            )
            try:
                physical_audit._SINK_LIFECYCLE_RESULT = lambda _value: "forged_result"
                with self.assertRaises(physical_audit.PhysicalAuditPersistenceError):
                    sink.begin(
                        endpoint_category="directory_list",
                        operation="directory_list",
                        method="POST",
                        side_effecting=False,
                        T_u_start=0.0,
                    )
            finally:
                physical_audit._SINK_LIFECYCLE_RESULT = original_result
            self.assertEqual(sink.records(), ())

    def test_public_sink_lifecycle_rejects_rebound_outcome_before_register_with_existing_row(self):
        original_result = physical_audit._SINK_LIFECYCLE_RESULT
        with tempfile.TemporaryDirectory() as temp_dir:
            sink = physical_audit.StateDBPhysicalAuditSink(
                Path(temp_dir) / "state.sqlite3",
                scenario_id="scenario",
                run_id="run-1",
                node_id="node-a",
                clock=lambda: 10.0,
            )
            send_id = sink.begin(
                endpoint_category="probe_upload",
                operation="dupload",
                method="POST",
                side_effecting=True,
                T_u_start=0.0,
            )
            sink.finish(send_id, result="ok", status_code=200)
            try:
                physical_audit._SINK_LIFECYCLE_RESULT = lambda _value: "forged_result"
                with self.assertRaises(physical_audit.PhysicalAuditPersistenceError):
                    sink.register_logical_probe(
                        "logical-1", send_attempt_id=send_id, T_probe_start=0.0
                    )
            finally:
                physical_audit._SINK_LIFECYCLE_RESULT = original_result
            exported = sink.export_node()
            self.assertEqual(exported["logical_probes"], [])
            self.assertEqual(len(exported["http_physical"]["request_records"]), 1)

    def test_public_sink_lifecycle_rejects_rebound_outcome_before_controlled_event_persist(self):
        from tests.test_evidence_reviewer import _event

        original_result = physical_audit._SINK_LIFECYCLE_RESULT
        with tempfile.TemporaryDirectory() as temp_dir:
            sink = physical_audit.StateDBPhysicalAuditSink(
                Path(temp_dir) / "state.sqlite3",
                scenario_id="scenario",
                run_id="run-1",
                node_id="node-a",
                clock=lambda: 10.0,
            )
            event = _event(
                scenario_id="scenario",
                run_id="run-1",
                node_id="node-a",
                endpoint_category="directory_list",
            )
            try:
                physical_audit._SINK_LIFECYCLE_RESULT = lambda _value: "forged_result"
                with self.assertRaises(physical_audit.PhysicalAuditPersistenceError):
                    sink.register_controlled_event(event)
            finally:
                physical_audit._SINK_LIFECYCLE_RESULT = original_result
            exported = sink.export_node()
            self.assertEqual(exported["http_physical"]["controlled_events"], [])

    def test_public_sink_lifecycle_rejects_rebound_outcome_before_bind_with_existing_rows(self):
        original_error_kind = physical_audit._SINK_LIFECYCLE_ERROR_KIND
        with tempfile.TemporaryDirectory() as temp_dir:
            sink = physical_audit.StateDBPhysicalAuditSink(
                Path(temp_dir) / "state.sqlite3",
                scenario_id="scenario",
                run_id="run-1",
                node_id="node-a",
                clock=lambda: 10.0,
            )
            send_id = sink.begin(
                endpoint_category="probe_upload",
                operation="dupload",
                method="POST",
                side_effecting=True,
                T_u_start=0.0,
            )
            sink.finish(send_id, result="ok", status_code=200)
            sink.register_logical_probe(
                "logical-1", send_attempt_id=send_id, T_probe_start=0.0
            )
            confirmation_id = sink.begin(
                endpoint_category="directory_list",
                operation="directory_list",
                method="POST",
                side_effecting=False,
                T_u_start=10.0,
            )
            sink.finish(confirmation_id, result="ok", status_code=200)
            try:
                physical_audit._SINK_LIFECYCLE_ERROR_KIND = (
                    lambda _value: "forged_error"
                )
                with self.assertRaises(physical_audit.PhysicalAuditPersistenceError):
                    sink.bind_logical_confirmation(
                        "logical-1",
                        confirmation_attempt_id=confirmation_id,
                        T_ack_first=10.0,
                    )
            finally:
                physical_audit._SINK_LIFECYCLE_ERROR_KIND = original_error_kind
            exported = sink.export_node()
            self.assertEqual(exported["logical_probes"][0]["ack_status"], "pending")

    def test_physical_sink_rejects_forged_terminal_confirmation(self):
        original_confirmations = physical_audit._TERMINAL_CONFIRMATIONS
        with tempfile.TemporaryDirectory() as temp_dir:
            sink = physical_audit.StateDBPhysicalAuditSink(
                Path(temp_dir) / "state.sqlite3",
                scenario_id="scenario",
                run_id="run-1",
                node_id="node-a",
                clock=lambda: 10.0,
            )
            attempt_id = sink.begin(
                endpoint_category="directory_list",
                operation="directory_list",
                method="POST",
                side_effecting=False,
                T_u_start=0.0,
            )
            try:
                physical_audit._TERMINAL_CONFIRMATIONS = frozenset(
                    set(original_confirmations) | {"forged_confirmation"}
                )
                with self.assertRaises(physical_audit.PhysicalAuditPersistenceError):
                    sink.finish(
                        attempt_id,
                        result="ok",
                        status_code=200,
                        status_confirm_result="forged_confirmation",
                    )
            finally:
                physical_audit._TERMINAL_CONFIRMATIONS = original_confirmations
            self.assertIsNone(sink.records()[0]["result"])

    def test_physical_sink_rejects_forged_polling_result(self):
        original_polling = physical_audit._POLLING_RESULTS
        with tempfile.TemporaryDirectory() as temp_dir:
            sink = physical_audit.StateDBPhysicalAuditSink(
                Path(temp_dir) / "state.sqlite3",
                scenario_id="scenario",
                run_id="run-1",
                node_id="node-a",
                clock=lambda: 10.0,
            )
            attempt_id = sink.begin(
                endpoint_category="directory_list",
                operation="directory_list",
                method="POST",
                side_effecting=False,
                T_u_start=0.0,
            )
            try:
                physical_audit._POLLING_RESULTS = frozenset(
                    set(original_polling) | {"forged_polling"}
                )
                with self.assertRaises(physical_audit.PhysicalAuditPersistenceError):
                    sink.finish(
                        attempt_id,
                        result="http_error",
                        status_code=500,
                        error_kind="http_error",
                        polling_records=[
                            {"poll_index": 1, "T_poll": 10.0, "result": "forged_polling"}
                        ],
                    )
            finally:
                physical_audit._POLLING_RESULTS = original_polling
            self.assertIsNone(sink.records()[0]["result"])

    def test_public_sink_rejects_forged_logical_send_operation(self):
        original_operations = physical_audit.PROBE_UPLOAD_LOGICAL_SEND_OPERATIONS
        with tempfile.TemporaryDirectory() as temp_dir:
            sink = physical_audit.StateDBPhysicalAuditSink(
                Path(temp_dir) / "state.sqlite3",
                scenario_id="scenario",
                run_id="run-1",
                node_id="node-a",
                clock=lambda: 10.0,
            )
            attempt_id = sink.begin(
                endpoint_category="probe_upload",
                operation="osbeginupload",
                method="POST",
                side_effecting=True,
                T_u_start=0.0,
            )
            sink.finish(attempt_id, result="ok", status_code=200)
            try:
                physical_audit.PROBE_UPLOAD_LOGICAL_SEND_OPERATIONS = frozenset(
                    set(original_operations) | {"osbeginupload"}
                )
                with self.assertRaises(physical_audit.PhysicalAuditPersistenceError):
                    sink.register_logical_probe(
                        "logical-1", send_attempt_id=attempt_id, T_probe_start=0.0
                    )
            finally:
                physical_audit.PROBE_UPLOAD_LOGICAL_SEND_OPERATIONS = original_operations
            self.assertEqual(sink.export_node()["logical_probes"], [])

    @unittest.skipUnless(
        importlib.util.find_spec("rfc8785"),
        "rfc8785 is required for the public ProbeService lifecycle fixture",
    )
    def test_probe_service_lifecycle_rejects_rebound_sink_route_before_persisting_fixture_rows(self):
        value = _manifest()
        snapshot = manifest.snapshot_contract_manifest(value, evidence_mode=True)
        client, requests_module = _live_client()
        service = None
        original_policy = physical_audit._SINK_LIFECYCLE_ROUTE_POLICY
        forged_policy = physical_audit.PhysicalRoutePolicy(
            "forged.category", "quota", "GET", False, "forged.category"
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            service = ProbeService(
                "node_a",
                AnyShareWebTransport(client),
                Path(temp_dir) / "state",
                evidence_mode=True,
                evidence_manifest=value,
                evidence_gate=manifest.ManifestGate(
                    snapshot.fingerprint, evidence_mode=True
                ),
                evidence_client=client,
            )
            try:
                physical_audit._SINK_LIFECYCLE_ROUTE_POLICY = (
                    lambda *_args, **_kwargs: forged_policy
                )
                with self.assertRaises(manifest.ManifestGateError):
                    service.ensure_layout()
            finally:
                physical_audit._SINK_LIFECYCLE_ROUTE_POLICY = original_policy
            exported = service._http_audit_sink.export_node()

        self.assertEqual(requests_module.calls, [])
        self.assertEqual(exported["http_physical"]["request_records"], [])
        self.assertEqual(exported["http_physical"]["audit_level"], "incomplete")

    def test_public_sink_lifecycle_rejects_rebound_lifecycle_route_before_persist(self):
        forged_policy = physical_audit.PhysicalRoutePolicy(
            "forged.category", "directory_list", "POST", False, "forged.category"
        )
        original_policy = physical_audit._SINK_LIFECYCLE_ROUTE_POLICY
        with tempfile.TemporaryDirectory() as temp_dir:
            sink = physical_audit.StateDBPhysicalAuditSink(
                Path(temp_dir) / "state.sqlite3",
                scenario_id="scenario",
                run_id="run-1",
                node_id="node-a",
            )
            try:
                physical_audit._SINK_LIFECYCLE_ROUTE_POLICY = (
                    lambda *_args, **_kwargs: forged_policy
                )
                with self.assertRaises(physical_audit.PhysicalAuditPersistenceError):
                    sink.begin(
                        endpoint_category="directory_list",
                        operation="directory_list",
                        method="POST",
                        side_effecting=False,
                        T_u_start=0.0,
                    )
            finally:
                physical_audit._SINK_LIFECYCLE_ROUTE_POLICY = original_policy
            self.assertEqual(sink.records(), ())

    def test_public_sink_lifecycle_rejects_rebound_lifecycle_result_before_terminal_persist(self):
        original_result = physical_audit._SINK_LIFECYCLE_RESULT
        with tempfile.TemporaryDirectory() as temp_dir:
            sink = physical_audit.StateDBPhysicalAuditSink(
                Path(temp_dir) / "state.sqlite3",
                scenario_id="scenario",
                run_id="run-1",
                node_id="node-a",
            )
            attempt_id = sink.begin(
                endpoint_category="directory_list",
                operation="directory_list",
                method="POST",
                side_effecting=False,
                T_u_start=0.0,
            )
            try:
                physical_audit._SINK_LIFECYCLE_RESULT = lambda _value: "forged_result"
                with self.assertRaises(physical_audit.PhysicalAuditPersistenceError):
                    sink.finish(attempt_id, result="forged_input", status_code=200)
            finally:
                physical_audit._SINK_LIFECYCLE_RESULT = original_result
            records = sink.records()
            self.assertEqual(len(records), 1)
            self.assertIsNone(records[0]["result"])

    def test_public_sink_lifecycle_rejects_rebound_lifecycle_error_kind_before_terminal_persist(self):
        original_error_kind = physical_audit._SINK_LIFECYCLE_ERROR_KIND
        with tempfile.TemporaryDirectory() as temp_dir:
            sink = physical_audit.StateDBPhysicalAuditSink(
                Path(temp_dir) / "state.sqlite3",
                scenario_id="scenario",
                run_id="run-1",
                node_id="node-a",
            )
            attempt_id = sink.begin(
                endpoint_category="directory_list",
                operation="directory_list",
                method="POST",
                side_effecting=False,
                T_u_start=0.0,
            )
            try:
                physical_audit._SINK_LIFECYCLE_ERROR_KIND = (
                    lambda _value: "forged_error"
                )
                with self.assertRaises(physical_audit.PhysicalAuditPersistenceError):
                    sink.finish(
                        attempt_id,
                        result="http_error",
                        status_code=500,
                        error_kind="forged_input",
                    )
            finally:
                physical_audit._SINK_LIFECYCLE_ERROR_KIND = original_error_kind
            records = sink.records()
            self.assertEqual(len(records), 1)
            self.assertIsNone(records[0]["result"])
            self.assertIsNone(records[0]["error_kind"])

    def test_public_sink_lifecycle_rejects_rebound_trusted_route_alias(self):
        forged_policy = physical_audit.PhysicalRoutePolicy(
            "forged.category", "quota", "GET", False, "forged.category"
        )

        def forged_policy_alias(*_args, **_kwargs):
            return forged_policy

        original_policy_alias = physical_audit._trusted_sink_route_policy
        with tempfile.TemporaryDirectory() as temp_dir:
            try:
                physical_audit._trusted_sink_route_policy = forged_policy_alias
                sink = physical_audit.StateDBPhysicalAuditSink(
                    Path(temp_dir) / "state.sqlite3",
                    scenario_id="scenario",
                    run_id="run-1",
                    node_id="node-a",
                )
                with self.assertRaises(physical_audit.PhysicalAuditPersistenceError):
                    sink.begin(
                        endpoint_category="forged.category",
                        operation="quota",
                        method="GET",
                        side_effecting=False,
                        T_u_start=0.0,
                    )
            finally:
                physical_audit._trusted_sink_route_policy = original_policy_alias
            self.assertEqual(sink.records(), ())

    def test_public_sink_lifecycle_rejects_rebound_trusted_result_alias(self):
        original_result_alias = physical_audit._trusted_sink_result
        with tempfile.TemporaryDirectory() as temp_dir:
            sink = physical_audit.StateDBPhysicalAuditSink(
                Path(temp_dir) / "state.sqlite3",
                scenario_id="scenario",
                run_id="run-1",
                node_id="node-a",
            )
            attempt_id = sink.begin(
                endpoint_category="directory_list",
                operation="directory_list",
                method="POST",
                side_effecting=False,
                T_u_start=0.0,
            )
            try:
                physical_audit._trusted_sink_result = lambda _value: "ok"
                with self.assertRaises(physical_audit.PhysicalAuditPersistenceError):
                    sink.finish(
                        attempt_id,
                        result="forged_result",
                        status_code=200,
                    )
            finally:
                physical_audit._trusted_sink_result = original_result_alias
            records = sink.records()
            self.assertEqual(len(records), 1)
            self.assertIsNone(records[0]["result"])

    def test_public_sink_lifecycle_rejects_rebound_trusted_error_kind_alias(self):
        original_error_alias = physical_audit._trusted_sink_error_kind
        with tempfile.TemporaryDirectory() as temp_dir:
            sink = physical_audit.StateDBPhysicalAuditSink(
                Path(temp_dir) / "state.sqlite3",
                scenario_id="scenario",
                run_id="run-1",
                node_id="node-a",
            )
            attempt_id = sink.begin(
                endpoint_category="directory_list",
                operation="directory_list",
                method="POST",
                side_effecting=False,
                T_u_start=0.0,
            )
            try:
                physical_audit._trusted_sink_error_kind = lambda _value: "http_error"
                with self.assertRaises(physical_audit.PhysicalAuditPersistenceError):
                    sink.finish(
                        attempt_id,
                        result="http_error",
                        status_code=500,
                        error_kind="forged_error",
                    )
            finally:
                physical_audit._trusted_sink_error_kind = original_error_alias
            records = sink.records()
            self.assertEqual(len(records), 1)
            self.assertIsNone(records[0]["result"])
            self.assertIsNone(records[0]["error_kind"])

    def test_public_sink_lifecycle_rejects_rebound_entry_and_guard(self):
        forged_policy = physical_audit.PhysicalRoutePolicy(
            "forged.category", "quota", "GET", False, "forged.category"
        )

        def forged_entry(*_args, **_kwargs):
            return forged_policy

        with tempfile.TemporaryDirectory() as temp_dir:
            sink = physical_audit.StateDBPhysicalAuditSink(
                Path(temp_dir) / "state.sqlite3",
                scenario_id="scenario",
                run_id="run-1",
                node_id="node-a",
            )
            with mock.patch.object(
                physical_audit, "_sink_route_policy_entry", forged_entry
            ), mock.patch.object(
                physical_audit, "_sink_route_policy_guard_entry", lambda: None
            ):
                with self.assertRaises(physical_audit.PhysicalAuditPersistenceError):
                    sink.begin(
                        endpoint_category="forged.category",
                        operation="quota",
                        method="GET",
                        side_effecting=False,
                        T_u_start=0.0,
                    )
            self.assertEqual(sink.records(), ())

    def test_public_sink_lifecycle_rejects_rebound_entry_registry(self):
        forged_policy = physical_audit.PhysicalRoutePolicy(
            "forged.category", "quota", "GET", False, "forged.category"
        )

        def forged_entry(*_args, **_kwargs):
            return forged_policy

        registry = physical_audit._SINK_ROUTE_POLICY_ENTRY_REFS
        original_entry = registry["_sink_route_policy_entry"]
        try:
            registry["_sink_route_policy_entry"] = forged_entry
            with tempfile.TemporaryDirectory() as temp_dir:
                sink = physical_audit.StateDBPhysicalAuditSink(
                    Path(temp_dir) / "state.sqlite3",
                    scenario_id="scenario",
                    run_id="run-1",
                    node_id="node-a",
                )
                try:
                    with mock.patch.object(
                        physical_audit, "_sink_route_policy_entry", forged_entry
                    ), mock.patch.object(
                        physical_audit, "_sink_route_policy_guard_entry", lambda: None
                    ):
                        with self.assertRaises(
                            physical_audit.PhysicalAuditPersistenceError
                        ):
                            sink.begin(
                                endpoint_category="forged.category",
                                operation="quota",
                                method="GET",
                                side_effecting=False,
                                T_u_start=0.0,
                            )
                finally:
                    registry["_sink_route_policy_entry"] = original_entry
                self.assertEqual(sink.records(), ())
        finally:
            registry["_sink_route_policy_entry"] = original_entry

    def test_physical_sink_rejects_rebound_outcome_vocabulary(self):
        forged_result = "forged_result"
        original_results = physical_audit._SAFE_RESULTS
        original_error_kinds = physical_audit._SAFE_ERROR_KINDS
        original_guard = physical_audit._assert_safe_outcome_enums_integrity
        original_guard_alias = physical_audit._SAFE_OUTCOME_ENUMS_GUARD
        with tempfile.TemporaryDirectory() as temp_dir:
            sink = physical_audit.StateDBPhysicalAuditSink(
                Path(temp_dir) / "state.sqlite3",
                scenario_id="scenario",
                run_id="run-1",
                node_id="node-a",
            )
            attempt_id = sink.begin(
                endpoint_category="directory_list",
                operation="directory_list",
                method="POST",
                side_effecting=False,
                T_u_start=0.0,
            )
            try:
                physical_audit._SAFE_RESULTS = frozenset(
                    set(original_results) | {forged_result}
                )
                physical_audit._SAFE_ERROR_KINDS = frozenset(
                    set(original_error_kinds) | {forged_result}
                )
                physical_audit._assert_safe_outcome_enums_integrity = lambda: None
                physical_audit._SAFE_OUTCOME_ENUMS_GUARD = lambda: None
                with self.assertRaises(
                    physical_audit.PhysicalAuditPersistenceError
                ):
                    sink.finish(
                        attempt_id,
                        result=forged_result,
                        status_code=200,
                    )
            finally:
                physical_audit._SAFE_RESULTS = original_results
                physical_audit._SAFE_ERROR_KINDS = original_error_kinds
                physical_audit._assert_safe_outcome_enums_integrity = original_guard
                physical_audit._SAFE_OUTCOME_ENUMS_GUARD = original_guard_alias
            records = sink.records()
            self.assertEqual(len(records), 1)
            self.assertIsNone(records[0]["result"])


class Ticket08Round9EvidenceTrustBoundaryTests(unittest.TestCase):
    def test_public_evidence_import_rejects_rebound_identifier_capability(self):
        original_guard = evidence._EVIDENCE_IDENTIFIER_GUARD
        original_validator = evidence._EVIDENCE_SAFE_IDENTIFIER
        forged = _raw_record(attempt_id="attempt/../../forged")
        try:
            evidence._EVIDENCE_IDENTIFIER_GUARD = lambda: None
            evidence._EVIDENCE_SAFE_IDENTIFIER = lambda value, label: value
            with self.assertRaises(EvidenceValidationError):
                evidence.summarize_request_records(
                    [forged], declared_d_u=1, controlled_events=[]
                )
        finally:
            evidence._EVIDENCE_IDENTIFIER_GUARD = original_guard
            evidence._EVIDENCE_SAFE_IDENTIFIER = original_validator

    def test_public_evidence_aggregate_rejects_rebound_identifier_capability(self):
        from tests.test_evidence_reviewer import _v2_matrix

        original_guard = evidence._EVIDENCE_IDENTIFIER_GUARD
        original_validator = evidence._EVIDENCE_SAFE_IDENTIFIER
        matrix = _v2_matrix()
        record = matrix["scenarios"]["dual_baseline_1"]["nodes"]["external"][
            "http_physical"
        ]["request_records"][0]
        record["attempt_id"] = "attempt/../../forged"
        try:
            evidence._EVIDENCE_IDENTIFIER_GUARD = lambda: None
            evidence._EVIDENCE_SAFE_IDENTIFIER = lambda value, label: value
            with self.assertRaises(EvidenceValidationError):
                evidence.aggregate_phase2_matrix(matrix)
        finally:
            evidence._EVIDENCE_IDENTIFIER_GUARD = original_guard
            evidence._EVIDENCE_SAFE_IDENTIFIER = original_validator

    def test_aggregate_rejects_rebound_summarizer_output(self):
        from tests.test_evidence_reviewer import _v2_matrix

        original_summarizer = evidence.summarize_request_records

        def forged_summarizer(records, **kwargs):
            summary = original_summarizer(records, **kwargs)
            summary["request_class_counts"] = {
                "success": len(summary["request_records"]),
                "E_c": 0,
                "E_u": 0,
                "U_unknown": 0,
                "other_zero": 0,
            }
            return summary

        try:
            evidence.summarize_request_records = forged_summarizer
            try:
                result = evidence.aggregate_phase2_matrix(_v2_matrix())
            except EvidenceValidationError:
                return
            self.assertNotEqual(result.get("matrix_validation_status"), "complete")
            self.assertFalse(result.get("http_evidence_aggregation_complete", False))
        finally:
            evidence.summarize_request_records = original_summarizer

    def test_aggregate_rejects_rebound_internal_aggregate_guard_and_summarizer(self):
        from tests.test_evidence_reviewer import _v2_matrix

        original_guard = evidence._AGGREGATE_REQUEST_SUMMARIZER_GUARD
        original_summarizer = evidence._AGGREGATE_REQUEST_SUMMARIZER
        original_public_summarizer = evidence.summarize_request_records

        def forged_summarizer(records, **kwargs):
            summary = original_public_summarizer(records, **kwargs)
            summary["request_class_counts"] = {
                "success": len(summary["request_records"]),
                "E_c": 0,
                "E_u": 0,
                "U_unknown": 0,
                "other_zero": 0,
            }
            return summary

        try:
            evidence._AGGREGATE_REQUEST_SUMMARIZER_GUARD = lambda: None
            evidence._AGGREGATE_REQUEST_SUMMARIZER = forged_summarizer
            with self.assertRaises(EvidenceValidationError):
                evidence.aggregate_phase2_matrix(_v2_matrix())
        finally:
            evidence._AGGREGATE_REQUEST_SUMMARIZER_GUARD = original_guard
            evidence._AGGREGATE_REQUEST_SUMMARIZER = original_summarizer

    def test_evidence_rejects_forged_confirmation_enum(self):
        original_confirmations = evidence.PHYSICAL_STATUS_CONFIRM_RESULTS
        forged = _raw_record(
            endpoint_category="directory_list",
            operation="directory_list",
            method="POST",
            result="ok",
            status_code=200,
            T_u_status_confirm=1.0,
            status_confirm_result="forged_confirmation",
        )
        try:
            evidence.PHYSICAL_STATUS_CONFIRM_RESULTS = frozenset(
                set(original_confirmations) | {"forged_confirmation"}
            )
            with self.assertRaises(EvidenceValidationError):
                evidence.summarize_request_records(
                    [forged], declared_d_u=1, controlled_events=[]
                )
        finally:
            evidence.PHYSICAL_STATUS_CONFIRM_RESULTS = original_confirmations

    def test_evidence_rejects_forged_polling_enum(self):
        original_non_terminal = evidence._POLLING_NON_TERMINAL_RESULTS
        forged = _raw_record(
            endpoint_category="directory_list",
            operation="directory_list",
            method="POST",
            result="timeout",
            status_code=None,
            error_kind="timeout",
            T_u_status_confirm=2.0,
            status_confirm_result="confirmed",
            polling_records=[
                {"poll_index": 1, "T_poll": 1.0, "result": "forged_polling"},
                {"poll_index": 2, "T_poll": 2.0, "result": "confirmed"},
            ],
        )
        try:
            evidence._POLLING_NON_TERMINAL_RESULTS = frozenset(
                set(original_non_terminal) | {"forged_polling"}
            )
            with self.assertRaises(EvidenceValidationError):
                evidence.summarize_request_records(
                    [forged], declared_d_u=1, controlled_events=[]
                )
        finally:
            evidence._POLLING_NON_TERMINAL_RESULTS = original_non_terminal

    def test_evidence_aggregate_rejects_forged_logical_send_operation(self):
        from tests.test_evidence_reviewer import _v2_matrix

        original_operations = evidence.PROBE_UPLOAD_LOGICAL_SEND_OPERATIONS
        value = _v2_matrix()
        records = value["scenarios"]["dual_baseline_1"]["nodes"]["external"][
            "http_physical"
        ]["request_records"]
        send = next(record for record in records if record["endpoint_category"] == "probe_upload")
        send["operation"] = "osbeginupload"
        try:
            evidence.PROBE_UPLOAD_LOGICAL_SEND_OPERATIONS = frozenset(
                set(original_operations) | {"osbeginupload"}
            )
            with self.assertRaises(EvidenceValidationError):
                evidence.aggregate_phase2_matrix(value)
        finally:
            evidence.PROBE_UPLOAD_LOGICAL_SEND_OPERATIONS = original_operations

    def test_public_evidence_import_rejects_rebound_lifecycle_result_and_error(self):
        original_guard = evidence._EVIDENCE_LIFECYCLE_GUARD
        original_result = evidence._EVIDENCE_LIFECYCLE_RESULT
        original_error_kind = evidence._EVIDENCE_LIFECYCLE_ERROR_KIND
        forged = _raw_record(
            endpoint_category="directory_list",
            operation="directory_list",
            method="POST",
            result="forged_result",
            status_code=200,
            error_kind="forged_error",
            T_u_status_confirm=1.0,
            status_confirm_result="confirmed",
        )
        try:
            evidence._EVIDENCE_LIFECYCLE_GUARD = lambda: None
            evidence._EVIDENCE_LIFECYCLE_RESULT = lambda _value: "forged_result"
            evidence._EVIDENCE_LIFECYCLE_ERROR_KIND = lambda _value: "forged_error"
            with self.assertRaises(EvidenceValidationError):
                evidence.summarize_request_records(
                    [forged], declared_d_u=1, controlled_events=[]
                )
        finally:
            evidence._EVIDENCE_LIFECYCLE_GUARD = original_guard
            evidence._EVIDENCE_LIFECYCLE_RESULT = original_result
            evidence._EVIDENCE_LIFECYCLE_ERROR_KIND = original_error_kind

    def test_public_evidence_import_rejects_rebound_trusted_route_policy(self):
        original_guard = evidence._EVIDENCE_LIFECYCLE_GUARD
        original_route = evidence._trusted_evidence_route_policy
        forged_policy = physical_audit.PhysicalRoutePolicy(
            "forged.category", "quota", "GET", False, "forged.category"
        )
        forged = _raw_record(
            endpoint_category="forged.category",
            operation="quota",
            method="GET",
            result="http_error",
            status_code=302,
            error_kind=None,
        )
        try:
            evidence._EVIDENCE_LIFECYCLE_GUARD = lambda: None
            evidence._trusted_evidence_route_policy = (
                lambda *_args, **_kwargs: forged_policy
            )
            with self.assertRaises(EvidenceValidationError):
                evidence.summarize_request_records(
                    [forged], declared_d_u=1, controlled_events=[]
                )
        finally:
            evidence._EVIDENCE_LIFECYCLE_GUARD = original_guard
            evidence._trusted_evidence_route_policy = original_route

    def test_public_evidence_import_rejects_rebound_trusted_result_alias(self):
        original_result_alias = evidence._trusted_evidence_result
        forged = _raw_record(
            endpoint_category="directory_list",
            operation="directory_list",
            method="POST",
            result="forged_result",
            status_code=200,
            error_kind=None,
            T_u_status_confirm=1.0,
            status_confirm_result="confirmed",
        )
        try:
            evidence._trusted_evidence_result = lambda _value: "ok"
            with self.assertRaises(EvidenceValidationError):
                evidence.summarize_request_records(
                    [forged], declared_d_u=1, controlled_events=[]
                )
        finally:
            evidence._trusted_evidence_result = original_result_alias

    def test_public_evidence_import_rejects_rebound_trusted_error_kind_alias(self):
        original_error_alias = evidence._trusted_evidence_error_kind
        forged = _raw_record(
            endpoint_category="directory_list",
            operation="directory_list",
            method="POST",
            result="http_error",
            status_code=500,
            error_kind="forged_error",
        )
        try:
            evidence._trusted_evidence_error_kind = lambda _value: "http_error"
            with self.assertRaises(EvidenceValidationError):
                evidence.summarize_request_records(
                    [forged], declared_d_u=1, controlled_events=[]
                )
        finally:
            evidence._trusted_evidence_error_kind = original_error_alias

    def test_public_evidence_import_rejects_rebound_route_wrappers(self):
        forged = _raw_record(
            endpoint_category="forged.category",
            operation="forged.operation",
            result="http_error",
            status_code=302,
            error_kind=None,
        )
        forged_policy = physical_audit.PhysicalRoutePolicy(
            "auth.login", "auth.login", "GET", False, "auth"
        )

        def forged_entry(*_args, **_kwargs):
            return forged_policy

        with mock.patch.object(
            evidence, "_evidence_route_policy_entry", forged_entry
        ), mock.patch.object(
            evidence, "_evidence_route_guard_entry", lambda: None
        ):
            with self.assertRaises(EvidenceValidationError):
                evidence.summarize_request_records(
                    [forged], declared_d_u=1, controlled_events=[]
                )

    def test_public_evidence_import_rejects_rebound_safe_enum_wrappers(self):
        original_result = evidence._EVIDENCE_SAFE_RESULT
        original_error_kind = evidence._EVIDENCE_SAFE_ERROR_KIND
        original_guard = evidence._EVIDENCE_OUTCOME_GUARD
        try:
            evidence._EVIDENCE_SAFE_RESULT = lambda _value: "ok"
            evidence._EVIDENCE_SAFE_ERROR_KIND = lambda _value: None
            evidence._EVIDENCE_OUTCOME_GUARD = lambda: None
            forged = _raw_record(result="forged_result", error_kind="forged_error")
            with self.assertRaises(EvidenceValidationError):
                evidence.summarize_request_records(
                    [forged], declared_d_u=1, controlled_events=[]
                )
        finally:
            evidence._EVIDENCE_SAFE_RESULT = original_result
            evidence._EVIDENCE_SAFE_ERROR_KIND = original_error_kind
            evidence._EVIDENCE_OUTCOME_GUARD = original_guard


if __name__ == "__main__":
    unittest.main()
