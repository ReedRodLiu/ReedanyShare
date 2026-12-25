import gc
import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from anyshare_sync_probe import manifest, physical_audit
from audit_tools import evidence
from anyshare_sync_probe.anyshare_web import AnyShareWebTransport
from audit_tools.evidence import EvidenceValidationError
from anyshare_sync_probe.service import ProbeService
from tests.test_manifest_reviewer import (
    _ProbeResponse,
    _live_client,
    _manifest,
)


def _raw_record(**overrides):
    record = {
        "attempt_id": "attempt-evidence",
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


class EvidenceRouteAndSinkBoundaryContractsTestCase(unittest.TestCase):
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


def _route_policy_record(*, endpoint_category="quota", operation="quota", method="GET", side_effecting=False):
    return {
        "attempt_id": "attempt-route-policy",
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


class EvidenceRoutePolicyTrustBoundaryTestCase(unittest.TestCase):
    def test_evidence_route_alias_replacement_cannot_accept_quota_dupload(self):
        forged = _route_policy_record(operation="dupload", method="POST", side_effecting=True)
        with mock.patch.object(
            evidence,
            "_EVIDENCE_PHYSICAL_ROUTE_POLICY",
            lambda *_args, **_kwargs: None,
        ):
            with self.assertRaises(evidence.EvidenceValidationError):
                evidence.summarize_request_records(
                    [forged], declared_d_u=1, controlled_events=[]
                )


def _route_wrapper_record(
    attempt_id="attempt-route-wrapper",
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


class EvidenceRouteWrapperTrustBoundaryTestCase(unittest.TestCase):
    def test_evidence_route_entry_wrapper_replacement_fails_closed(self):
        forged = _route_wrapper_record(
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
                    [_route_wrapper_record()], declared_d_u=1, controlled_events=[]
                )


class EvidenceImportBoundaryContractsTestCase(unittest.TestCase):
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
