import unittest
from unittest import mock

from audit_tools import evidence
from anyshare_sync_probe import physical_audit
from audit_tools.evidence import (
    EvidenceValidationError,
    evaluate_recovery_event,
    summarize_normal_rtt,
    summarize_request_classes,
    summarize_request_records,
)


def _record(
    attempt_id="attempt-1",
    *,
    endpoint_category="directory_list",
    side_effecting=False,
    result="ok",
    status_code=200,
    error_kind=None,
    start=0.0,
    status_confirm=1.0,
    **extra,
):
    value = {
        "attempt_id": attempt_id,
        "network_sent": True,
        "endpoint_category": endpoint_category,
        # v4 raw evidence uses the concrete side-effecting upload phase;
        # ``probe_upload`` is only the retired seven-bucket aggregate alias.
        "operation": (
            "dupload"
            if endpoint_category == "probe_upload" and side_effecting
            else "preupload"
            if endpoint_category == "probe_upload"
            else endpoint_category
        ),
        "method": "POST",
        "side_effecting": side_effecting,
        "result": result,
        "status_code": status_code,
        "error_kind": error_kind,
        "T_u_start": start,
        "T_u_deadline": start + 600.0,
    }
    if status_confirm is not None:
        value["T_u_status_confirm"] = status_confirm
        value["status_confirm_result"] = "confirmed"
    value.update(extra)
    return value


def _network_event(
    event_id="event-network",
    *,
    scenario_id="dual_fault_recovery",
    run_id="run-dual-fault",
    endpoint_category="directory_list",
    duration_seconds=100.0,
):
    return {
        "event_id": event_id,
        "kind": "network_interruption",
        "scenario_id": scenario_id,
        "run_id": run_id,
        "node_id": "external",
        "endpoint_category": endpoint_category,
        "pre_registered": True,
        "injection_evidence_sha256": "a" * 64,
        "T_event_start": 100.0,
        "window_start": 100.0,
        "window_end": 200.0,
        "T_event_deadline": 800.0,
        "status_confirmation_monotonic": 250.0,
        "T_event_external_deadline": 700.0,
        "T_event_external_recovery": 200.0,
        "T_event_recovery": 210.0,
        "pending_drain_start": 200.0,
        "T_event_observation_cutoff": 800.0,
        "pending_at_deadline": 0,
        "duration_seconds": duration_seconds,
    }


def _token_event(
    event_id="event-token",
    *,
    first401_attempt_ref="token-401",
    scenario_id="dual_fault_recovery",
    run_id="run-dual-fault",
    endpoint_category="directory_list",
):
    return {
        "event_id": event_id,
        "kind": "token_expiry",
        "scenario_id": scenario_id,
        "run_id": run_id,
        "node_id": "external",
        "endpoint_category": endpoint_category,
        "pre_registered": True,
        "injection_evidence_sha256": "b" * 64,
        "T_event_start": 100.0,
        "window_start": 100.0,
        "window_end": 200.0,
        "T_event_deadline": 700.0,
        "status_confirmation_monotonic": 160.0,
        "refresh_attempts": 1,
        "reauth_attempts": 0,
        "original_retries": 1,
        "recovery_succeeded": True,
        "recovery_monotonic": 160.0,
        "first401_attempt_ref": first401_attempt_ref,
    }


def _process_event(
    event_id="event-process",
    *,
    phase="before_send",
    scenario_id="dual_fault_recovery",
    run_id="run-dual-fault",
    endpoint_category="probe_upload",
):
    return {
        "event_id": event_id,
        "kind": "process_crash",
        "scenario_id": scenario_id,
        "run_id": run_id,
        "node_id": "external",
        "endpoint_category": endpoint_category,
        "pre_registered": True,
        "injection_evidence_sha256": "c" * 64,
        "T_event_start": 100.0,
        "window_start": 100.0,
        "window_end": 150.0,
        "T_event_deadline": 700.0,
        "status_confirmation_monotonic": 150.0,
        "crash_phase": phase,
        "state_db_integrity": True,
        "outbox_reconciled": True,
        "no_replay": True,
        "no_duplicate": True,
        "status_confirm": True,
        "status_confirm_result": "present_valid",
        "recovery_succeeded": True,
        "recovery_monotonic": 150.0,
        "request_attempt_ref": "crash-confirmed",
    }


def _event_ref(event):
    return {
        "event_id": event["event_id"],
        "kind": event["kind"],
        "pre_registered": True,
        "injection_evidence_sha256": event["injection_evidence_sha256"],
    }


class NormalRttEvidenceTestCase(unittest.TestCase):
    def test_summary_uses_nearest_rank_and_fixed_provisional_budgets(self):
        result = summarize_normal_rtt([float(value) for value in range(1, 101)])
        self.assertEqual(result["sample_count"], 100)
        self.assertEqual(result["p50_seconds"], 50.0)
        self.assertEqual(result["p95_seconds"], 95.0)
        self.assertEqual(result["p99_seconds"], 99.0)
        self.assertEqual(result["max_seconds"], 100.0)
        self.assertFalse(result["p99_equals_max"])
        self.assertTrue(result["sample_count_sufficient"])
        self.assertTrue(result["p99_within_budget"])
        self.assertTrue(result["max_within_budget"])
        self.assertEqual(result["budget_status"], "pass")

    def test_summary_marks_short_or_over_budget_samples_without_rewriting_them(self):
        result = summarize_normal_rtt([0.0] * 99 + [301.0])
        self.assertEqual(result["sample_count"], 100)
        self.assertEqual(result["p99_seconds"], 0.0)
        self.assertEqual(result["max_seconds"], 301.0)
        self.assertFalse(result["p99_equals_max"])
        self.assertFalse(result["max_within_budget"])
        self.assertEqual(result["budget_status"], "fail")
        short_result = summarize_normal_rtt([1.0, 2.0])
        self.assertFalse(short_result["sample_count_sufficient"])
        self.assertEqual(short_result["budget_status"], "fail")

    def test_summary_checks_p99_independently_and_handles_equal_max(self):
        result = summarize_normal_rtt([0.0] * 98 + [121.0, 300.0])
        self.assertEqual(result["p99_seconds"], 121.0)
        self.assertFalse(result["p99_within_budget"])
        self.assertTrue(result["max_within_budget"])
        self.assertEqual(result["budget_status"], "fail")
        equal = summarize_normal_rtt([0.0] * 98 + [120.0, 120.0])
        self.assertTrue(equal["p99_equals_max"])
        self.assertEqual(equal["budget_status"], "pass")

    def test_numeric_overflow_is_reported_as_evidence_validation_error(self):
        with self.assertRaises(EvidenceValidationError):
            summarize_normal_rtt([10**10_000])
        with self.assertRaises(EvidenceValidationError):
            summarize_normal_rtt([1e308])


class RequestClassEvidenceTestCase(unittest.TestCase):
    def test_preclassified_request_classes_are_rejected(self):
        with self.assertRaises(EvidenceValidationError):
            summarize_request_classes(["success", "E_u"])

    def test_classes_are_derived_from_facts_and_side_effecting_unknown_is_not_eu(self):
        records = [_record(f"success-{i}") for i in range(198)]
        records.extend(
            [
                _record(
                    "read-timeout",
                    result="timeout",
                    status_code=None,
                    error_kind="timeout",
                    polling_records=[
                        {"poll_index": 1, "T_poll": 1.0, "result": "confirmed"}
                    ],
                ),
                _record(
                    "write-timeout",
                    side_effecting=True,
                    result="timeout",
                    status_code=None,
                    error_kind="timeout",
                    status_confirm=None,
                ),
                _record("unauthorized", result="http_error", status_code=401, error_kind=None),
                _record("protocol", result="protocol_error", status_code=200, error_kind="protocol_error"),
            ]
        )
        result = summarize_request_records(records, declared_d_u=202, controlled_events=[])
        self.assertEqual(result["D_u"], 202)
        self.assertEqual(result["success"], 198)
        self.assertEqual(result["E_u"], 1)
        self.assertEqual(result["U_unknown"], 1)
        self.assertEqual(result["other_zero"], 2)
        self.assertEqual(result["B_u"], 2)
        self.assertEqual(result["budget_status"], "fail")

    def test_structured_records_require_exact_raw_keys_and_deadline(self):
        record = _record("at-deadline", start=10.0, status_confirm=610.0)
        result = summarize_request_records([record], declared_d_u=1, controlled_events=[])
        self.assertEqual(result["request_records"][0]["T_u_status_confirm"], 610.0)
        with self.assertRaises(EvidenceValidationError):
            summarize_request_records(
                [dict(record, attempt_id="late", T_u_status_confirm=610.001)],
                declared_d_u=1,
                controlled_events=[],
            )
        with self.assertRaises(EvidenceValidationError):
            summarize_request_records(
                [dict(record, attempt_id="marker", request_class="E_u")],
                declared_d_u=1,
                controlled_events=[],
            )
        with self.assertRaises(EvidenceValidationError):
            summarize_request_records(
                [dict(record, attempt_id="wrong", T_u_deadline=611.0)],
                declared_d_u=1,
                controlled_events=[],
            )

    def test_missing_success_confirmation_fails_evidence_without_forging_class(self):
        result = summarize_request_records(
            [_record("missing-confirm", status_confirm=None)],
            declared_d_u=1,
            controlled_events=[],
        )
        self.assertFalse(result["status_confirmation_complete"])
        self.assertEqual(result["request_class_counts"]["success"], 1)
        self.assertEqual(result["budget_status"], "fail")

    def test_duplicate_ids_or_nonphysical_records_fail_closed(self):
        record = _record("duplicate")
        with self.assertRaises(EvidenceValidationError):
            summarize_request_records([record, dict(record)], declared_d_u=2, controlled_events=[])
        with self.assertRaises(EvidenceValidationError):
            summarize_request_records(
                [_record("blocked", result="blocked_preflight", status_code=None, error_kind="blocked_preflight")],
                declared_d_u=1,
                controlled_events=[],
            )
        with self.assertRaises(EvidenceValidationError):
            summarize_request_records(
                [dict(record, network_sent=False)], declared_d_u=1, controlled_events=[]
            )


class ControlledEventEvidenceTestCase(unittest.TestCase):
    def test_event_ref_is_exactly_hash_bound_and_normalized_output_preserves_it(self):
        event = _network_event()
        record = _record(
            "network-attempt",
            side_effecting=True,
            result="timeout",
            status_code=None,
            error_kind="timeout",
            status_confirm=None,
            start=120.0,
            controlled_event_ref=_event_ref(event),
        )
        result = summarize_request_records([record], declared_d_u=1, controlled_events=[event])
        self.assertEqual(result["E_c"], 1)
        self.assertEqual(result["request_records"][0]["controlled_event_ref"], record["controlled_event_ref"])
        forged = dict(record, controlled_event_ref=dict(record["controlled_event_ref"], injection_evidence_sha256="d" * 64))
        with self.assertRaises(EvidenceValidationError):
            summarize_request_records([forged], declared_d_u=1, controlled_events=[event])

    def test_token_401_is_controlled_only_with_registry_and_first_attempt_ref(self):
        event = _token_event()
        record = _record(
            "token-401",
            endpoint_category="directory_list",
            result="http_error",
            status_code=401,
            error_kind=None,
            start=120.0,
            status_confirm=150.0,
            controlled_event_ref=_event_ref(event),
        )
        refresh = _record(
            "token-refresh",
            endpoint_category="token_refresh",
            start=151.0,
            status_confirm=152.0,
            controlled_event_ref=_event_ref(event),
        )
        retry = _record(
            "token-retry",
            endpoint_category="directory_list",
            start=152.0,
            status_confirm=153.0,
            controlled_event_ref=_event_ref(event),
        )
        result = summarize_request_records(
            [record, refresh, retry], declared_d_u=3, controlled_events=[event]
        )
        self.assertEqual(result["E_c"], 1)
        without_event = dict(record, attempt_id="unexpected-401")
        without_event.pop("controlled_event_ref")
        result = summarize_request_records([without_event], declared_d_u=1, controlled_events=[])
        self.assertEqual(result["other_zero"], 1)
        with self.assertRaises(EvidenceValidationError):
            summarize_request_records(
                [record, refresh, retry],
                declared_d_u=3,
                controlled_events=[dict(event, first401_attempt_ref="missing")],
            )

    def test_process_crash_requires_read_only_recovery_and_unknown_write(self):
        event = _process_event()
        record = _record(
            "crash-confirmed",
            endpoint_category="probe_upload",
            side_effecting=True,
            result="outcome_unknown",
            status_code=None,
            error_kind="outcome_unknown",
            status_confirm=150.0,
            status_confirm_result="present_valid",
            start=120.0,
            scenario_id=event["scenario_id"],
            run_id=event["run_id"],
            node_id=event["node_id"],
            controlled_event_ref=_event_ref(event),
            outcome_pending="unknown",
        )
        result = summarize_request_records([record], declared_d_u=1, controlled_events=[event])
        self.assertEqual(result["E_c"], 1)
        bad = dict(event)
        bad.pop("state_db_integrity")
        with self.assertRaises(EvidenceValidationError):
            summarize_request_records([record], declared_d_u=1, controlled_events=[bad])

    def test_registry_kind_specific_fields_and_hash_are_required(self):
        with self.assertRaises(EvidenceValidationError):
            summarize_request_records([], declared_d_u=0, controlled_events=[dict(_network_event(), injection_evidence_sha256="marker")])
        token = _token_event()
        token.pop("original_retries")
        with self.assertRaises(EvidenceValidationError):
            summarize_request_records([], declared_d_u=0, controlled_events=[token])
        process = _process_event()
        process.pop("no_duplicate")
        with self.assertRaises(EvidenceValidationError):
            summarize_request_records([], declared_d_u=0, controlled_events=[process])


class RecoveryEvidenceTestCase(unittest.TestCase):
    def test_recovery_deadlines_start_pending_drain_at_external_recovery(self):
        result = evaluate_recovery_event(
            event_start=100.0,
            external_recovery=250.0,
            recovery_time=300.0,
            pending_at_deadline=0,
        )
        self.assertEqual(result["T_event_external_deadline"], 700.0)
        self.assertEqual(result["T_event_external_recovery"], 250.0)
        self.assertEqual(result["pending_drain_start"], 250.0)
        self.assertEqual(result["T_event_deadline"], 850.0)
        self.assertTrue(result["external_recovery_within_deadline"])
        self.assertTrue(result["recovery_within_deadline"])
        self.assertTrue(result["pending_drained"])
        self.assertEqual(result["status"], "pass")

    def test_late_recovery_or_pending_at_cutoff_fails_closed(self):
        result = evaluate_recovery_event(
            event_start=100.0,
            external_recovery=701.0,
            recovery_time=800.0,
            pending_at_deadline=1,
        )
        self.assertFalse(result["external_recovery_within_deadline"])
        self.assertFalse(result["pending_drained"])
        self.assertEqual(result["status"], "fail")
        with self.assertRaises(EvidenceValidationError):
            evaluate_recovery_event(
                event_start=100.0,
                external_recovery=250.0,
                recovery_time=200.0,
                pending_at_deadline=0,
            )
        with self.assertRaises(EvidenceValidationError):
            evaluate_recovery_event(
                event_start=100.0,
                external_recovery=100.0,
                recovery_time=100.0,
                pending_at_deadline=0,
            )


def _raw_record(**overrides):
    record = {
        "attempt_id": "attempt-1",
        "network_sent": True,
        "endpoint_category": "auth.login",
        "operation": "auth.login",
        "method": "GET",
        "side_effecting": False,
        "result": "protocol_error",
        "status_code": 302,
        "error_kind": "protocol_error",
        "T_u_start": 0.0,
        "T_u_deadline": 600.0,
    }
    record.update(overrides)
    return record


class EvidenceClassificationTrustBoundaryTestCase(unittest.TestCase):
    def test_successful_http_status_with_protocol_failure_is_zero_budget(self):
        summary = evidence.summarize_request_records(
            [_raw_record()], declared_d_u=1, controlled_events=[]
        )
        self.assertEqual(summary["request_class_counts"]["other_zero"], 1)
        self.assertEqual(summary["request_class_counts"]["success"], 0)

    def test_contract_status_body_read_failure_is_importable_zero_budget(self):
        summary = evidence.summarize_request_records(
            [
                _raw_record(
                    attempt_id="attempt-body",
                    endpoint_category="directory_list",
                    operation="directory_list",
                    method="POST",
                    result="error",
                    status_code=200,
                    error_kind="body_read",
                )
            ],
            declared_d_u=1,
            controlled_events=[],
        )
        self.assertEqual(summary["request_class_counts"]["other_zero"], 1)

    def test_identifier_grammar_rejects_double_dot_and_sensitive_tokens(self):
        for value in ("a..b", "https:opaque", "Bearer:opaque", "Cookie:opaque", "gns:opaque"):
            with self.subTest(value=value):
                with self.assertRaises(EvidenceValidationError):
                    evidence.summarize_request_records(
                        [_raw_record(attempt_id=value)], declared_d_u=1, controlled_events=[]
                    )

    def test_evidence_uses_the_sink_identifier_helper_and_detects_replacement(self):
        with mock.patch.object(physical_audit, "_safe_identifier", lambda value, name: value):
            with self.assertRaises(EvidenceValidationError):
                evidence.summarize_request_records(
                    [_raw_record()], declared_d_u=1, controlled_events=[]
                )


class EvidenceValidationNormalizationTestCase(unittest.TestCase):
    def test_evidence_validation_normalizes_malformed_inputs_to_evidence_error(self):
        with self.assertRaises(EvidenceValidationError):
            summarize_request_records([{"attempt_id": "x", "T_u_start": 10.0, "deadline": 610.0}])
        with self.assertRaises(EvidenceValidationError):
            evaluate_recovery_event(
                event_start=10**309,
                external_recovery=10**309,
                recovery_time=10**309,
                pending_at_deadline=0,
            )


if __name__ == "__main__":
    unittest.main()
