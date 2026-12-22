import unittest

from anyshare_sync_probe.evidence import (
    EvidenceValidationError,
    aggregate_phase2_matrix,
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
        # v4 raw evidence uses concrete upload phase operations.  Keep the
        # retired aggregate alias available only when a test passes it
        # explicitly through ``extra``.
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


def _event(
    event_id="event-1",
    *,
    kind="network_interruption",
    scenario_id="dual_fault_recovery",
    run_id="run-dual-fault",
    endpoint_category="directory_list",
    start=100.0,
    window_start=100.0,
    window_end=200.0,
    **extra,
):
    value = {
        "event_id": event_id,
        "kind": kind,
        "scenario_id": scenario_id,
        "run_id": run_id,
        "node_id": "external",
        "endpoint_category": endpoint_category,
        "pre_registered": True,
        "injection_evidence_sha256": "a" * 64,
        "T_event_start": start,
        "window_start": window_start,
        "window_end": window_end,
        "T_event_deadline": start + 600.0,
        "status_confirmation_monotonic": start + 50.0,
    }
    if kind == "network_interruption":
        value.update(
            {
                "T_event_external_deadline": start + 600.0,
                "T_event_external_recovery": window_end,
                "T_event_recovery": window_end + 10.0,
                "pending_drain_start": window_end,
                "T_event_deadline": window_end + 600.0,
                "T_event_observation_cutoff": window_end + 600.0,
                "pending_at_deadline": 0,
                "duration_seconds": window_end - start,
            }
        )
    elif kind == "token_expiry":
        value.update(
            {
                "refresh_attempts": 1,
                "reauth_attempts": 0,
                "original_retries": 1,
                "recovery_succeeded": True,
                "recovery_monotonic": start + 50.0,
                "status_confirmation_monotonic": start + 50.0,
                "first401_attempt_ref": "attempt-token",
            }
        )
    else:
        value.update(
            {
                "crash_phase": "before_send",
                "state_db_integrity": True,
                "outbox_reconciled": True,
                "no_replay": True,
                "no_duplicate": True,
                "status_confirm": True,
                "status_confirm_result": "present_valid",
                "recovery_succeeded": True,
                "recovery_monotonic": start + 50.0,
                "status_confirmation_monotonic": start + 50.0,
                "request_attempt_ref": "attempt-process",
            }
        )
    value.update(extra)
    return value


class ReviewerEvidenceClassificationTestCase(unittest.TestCase):
    def test_classes_are_derived_from_raw_facts_and_preclassified_markers_are_rejected(self):
        records = [
            _record("success"),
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
        ]
        result = summarize_request_records(records, declared_d_u=4, controlled_events=[])
        self.assertEqual(result["request_class_counts"], {
            "success": 1,
            "E_c": 0,
            "E_u": 1,
            "U_unknown": 1,
            "other_zero": 1,
        })
        with self.assertRaises(EvidenceValidationError):
            summarize_request_records(
                [_record("forged", result="timeout", status_code=None, error_kind="timeout", request_class="success")],
                declared_d_u=1,
                controlled_events=[],
            )

    def test_blocked_preflight_is_not_a_physical_request(self):
        with self.assertRaises(EvidenceValidationError):
            summarize_request_records(
                [_record("blocked", result="blocked_preflight", status_code=None, error_kind="blocked_preflight")],
                declared_d_u=1,
                controlled_events=[],
            )

    def test_controlled_event_ref_is_an_exact_hash_bound_object(self):
        event = _event()
        record = _record(
            "network-attempt",
            side_effecting=True,
            result="timeout",
            status_code=None,
            error_kind="timeout",
            status_confirm=None,
            start=120.0,
            controlled_event_ref={
                "event_id": event["event_id"],
                "kind": event["kind"],
                "pre_registered": True,
                "injection_evidence_sha256": event["injection_evidence_sha256"],
            },
        )
        result = summarize_request_records([record], declared_d_u=1, controlled_events=[event])
        self.assertEqual(result["E_c"], 1)
        self.assertEqual(
            result["request_records"][0]["controlled_event_ref"],
            record["controlled_event_ref"],
        )
        forged = dict(record)
        forged["controlled_event_ref"] = dict(record["controlled_event_ref"], injection_evidence_sha256="b" * 64)
        with self.assertRaises(EvidenceValidationError):
            summarize_request_records([forged], declared_d_u=1, controlled_events=[event])

    def test_kind_specific_registry_fields_and_sha256_are_required(self):
        bad_hash = _event(injection_evidence_sha256="marker")
        with self.assertRaises(EvidenceValidationError):
            summarize_request_records([], declared_d_u=0, controlled_events=[bad_hash])

        token = _event("token-event", kind="token_expiry")
        token.pop("original_retries")
        with self.assertRaises(EvidenceValidationError):
            summarize_request_records([], declared_d_u=0, controlled_events=[token])

        process = _event("process-event", kind="process_crash")
        process.pop("state_db_integrity")
        with self.assertRaises(EvidenceValidationError):
            summarize_request_records([], declared_d_u=0, controlled_events=[process])

    def test_network_window_is_authoritative_and_external_recovery_is_exclusive(self):
        shifted = _event(window_start=101.0)
        with self.assertRaises(EvidenceValidationError):
            summarize_request_records([], declared_d_u=0, controlled_events=[shifted])

        event = _event("network-boundary")
        record = _record(
            "at-external-recovery",
            side_effecting=True,
            result="timeout",
            status_code=None,
            error_kind="timeout",
            status_confirm=None,
            start=event["T_event_external_recovery"],
            controlled_event_ref={
                "event_id": event["event_id"],
                "kind": event["kind"],
                "pre_registered": True,
                "injection_evidence_sha256": event["injection_evidence_sha256"],
            },
        )
        result = summarize_request_records(
            [record], declared_d_u=1, controlled_events=[event]
        )
        self.assertEqual(result["E_c"], 0)
        self.assertEqual(result["U_unknown"], 1)

    def test_network_duration_requires_positive_exact_representable_difference(self):
        event = _event("network-zero-duration", window_end=100.0)
        event["T_event_external_recovery"] = 100.0
        event["T_event_deadline"] = 700.0
        event["T_event_observation_cutoff"] = 700.0
        event["pending_drain_start"] = 100.0
        event["T_event_recovery"] = 110.0
        event["duration_seconds"] = 0.0
        with self.assertRaises(EvidenceValidationError):
            summarize_request_records([], declared_d_u=0, controlled_events=[event])

    def test_network_recovery_at_event_start_is_not_a_valid_interval(self):
        with self.assertRaises(EvidenceValidationError):
            summarize_request_records(
                [],
                declared_d_u=0,
                controlled_events=[
                    _event(
                        "network-immediate-recovery",
                        window_end=100.0,
                        T_event_external_recovery=100.0,
                        T_event_recovery=110.0,
                        pending_drain_start=100.0,
                        T_event_deadline=700.0,
                        T_event_observation_cutoff=700.0,
                        duration_seconds=0.0,
                    )
                ],
            )

        event = _event("network-duration-drift", duration_seconds=99.0)
        with self.assertRaises(EvidenceValidationError):
            summarize_request_records([], declared_d_u=0, controlled_events=[event])

    def test_process_event_binding_is_validated_even_when_request_is_not_ec(self):
        event = _event(
            "process-binding",
            kind="process_crash",
            endpoint_category="probe_upload",
            window_end=150.0,
        )
        record = _record(
            "attempt-process",
            endpoint_category="probe_upload",
            side_effecting=True,
            result="http_error",
            status_code=500,
            status_confirm=150.0,
            status_confirm_result="present_valid",
            start=120.0,
            outcome_pending="unknown",
            scenario_id=event["scenario_id"],
            run_id=event["run_id"],
            node_id=event["node_id"],
            controlled_event_ref={
                "event_id": event["event_id"],
                "kind": event["kind"],
                "pre_registered": True,
                "injection_evidence_sha256": event["injection_evidence_sha256"],
            },
        )
        event["request_attempt_ref"] = record["attempt_id"]
        result = summarize_request_records(
            [record], declared_d_u=1, controlled_events=[event]
        )
        self.assertEqual(result["other_zero"], 1)
        self.assertEqual(result["initial_unknown_controlled_count"], 1)
        self.assertEqual(result["initial_unknown_uncontrolled_count"], 0)

    def test_process_event_requires_same_owner_side_effecting_probe_upload_and_confirmation(self):
        event = _event(
            "process-binding",
            kind="process_crash",
            endpoint_category="probe_upload",
            window_end=150.0,
        )
        event["request_attempt_ref"] = "attempt-process"
        bad = _record(
            "attempt-process",
            endpoint_category="directory_list",
            side_effecting=True,
            result="outcome_unknown",
            status_code=None,
            error_kind="outcome_unknown",
            status_confirm=150.0,
            status_confirm_result="present_valid",
            start=120.0,
            outcome_pending="unknown",
            scenario_id=event["scenario_id"],
            run_id=event["run_id"],
            node_id=event["node_id"],
            controlled_event_ref={
                "event_id": event["event_id"],
                "kind": event["kind"],
                "pre_registered": True,
                "injection_evidence_sha256": event["injection_evidence_sha256"],
            },
        )
        with self.assertRaises(EvidenceValidationError):
            summarize_request_records([bad], declared_d_u=1, controlled_events=[event])

        missing_ref = dict(bad, endpoint_category="probe_upload", operation="probe_upload")
        missing_ref.pop("controlled_event_ref")
        with self.assertRaises(EvidenceValidationError):
            summarize_request_records(
                [missing_ref], declared_d_u=1, controlled_events=[event]
            )

        missing_pending = dict(
            bad,
            endpoint_category="probe_upload",
            operation="probe_upload",
            outcome_pending=None,
        )
        with self.assertRaises(EvidenceValidationError):
            summarize_request_records(
                [missing_pending], declared_d_u=1, controlled_events=[event]
            )

        missing_pending.pop("outcome_pending")
        with self.assertRaises(EvidenceValidationError):
            summarize_request_records(
                [missing_pending], declared_d_u=1, controlled_events=[event]
            )

    def test_process_rtt_window_cannot_be_shifted_away_from_real_recovery(self):
        shifted = _event(
            "process-window-drift",
            kind="process_crash",
            endpoint_category="probe_upload",
            window_end=160.0,
        )
        with self.assertRaises(EvidenceValidationError):
            summarize_request_records([], declared_d_u=0, controlled_events=[shifted])

    def test_http_status_has_priority_over_transport_labels(self):
        for status in (401, 403, 500, 302):
            result = summarize_request_records(
                [
                    _record(
                        f"http-{status}",
                        result="http_error",
                        status_code=status,
                        error_kind=None,
                    )
                ],
                declared_d_u=1,
                controlled_events=[],
            )
            self.assertEqual(result["other_zero"], 1)
            self.assertEqual(result["E_u"], 0)

        for status in (200, 401, 500):
            with self.assertRaises(EvidenceValidationError):
                summarize_request_records(
                    [
                        _record(
                            f"transport-with-http-{status}",
                            result="timeout",
                            status_code=status,
                            error_kind="timeout",
                        )
                    ],
                    declared_d_u=1,
                    controlled_events=[],
                )

        with self.assertRaises(EvidenceValidationError):
            summarize_request_records(
                [_record("http-success-mismatch", result="ok", status_code=500)],
                declared_d_u=1,
                controlled_events=[],
            )


def _v2_record(
    attempt_id,
    *,
    scenario_id="dual_baseline_1",
    run_id="run-1",
    node_id="external",
    endpoint_category="directory_list",
    side_effecting=False,
    result="ok",
    status_code=200,
    error_kind=None,
    start=0.0,
    status_confirm=1.0,
    status_confirm_result="confirmed",
    **extra,
):
    value = _record(
        attempt_id,
        endpoint_category=endpoint_category,
        side_effecting=side_effecting,
        result=result,
        status_code=status_code,
        error_kind=error_kind,
        start=start,
        status_confirm=None,
    )
    value.update(
        {
            "scenario_id": scenario_id,
            "run_id": run_id,
            "node_id": node_id,
            "T_u_status_confirm": status_confirm,
            "status_confirm_result": status_confirm_result,
        }
    )
    value.update(extra)
    return value


def _v2_event(
    event_id,
    *,
    kind="network_interruption",
    scenario_id="dual_fault_recovery",
    run_id="run-fault",
    node_id="external",
    endpoint_category="directory_list",
    start=100.0,
    window_start=100.0,
    window_end=200.0,
    **extra,
):
    value = {
        "event_id": event_id,
        "kind": kind,
        "scenario_id": scenario_id,
        "run_id": run_id,
        "node_id": node_id,
        "endpoint_category": endpoint_category,
        "pre_registered": True,
        "injection_evidence_sha256": "a" * 64,
        "T_event_start": start,
        "window_start": window_start,
        "window_end": window_end,
        "T_event_deadline": start + 600.0,
        "status_confirmation_monotonic": start + 50.0,
    }
    if kind == "network_interruption":
        value.update(
            {
                "T_event_external_deadline": start + 600.0,
                "T_event_external_recovery": window_end,
                "T_event_recovery": window_end + 10.0,
                "pending_drain_start": window_end,
                "T_event_deadline": window_end + 600.0,
                "T_event_observation_cutoff": window_end + 600.0,
                "pending_at_deadline": 0,
                "duration_seconds": window_end - start,
            }
        )
    elif kind == "token_expiry":
        value.update(
            {
                "refresh_attempts": 1,
                "reauth_attempts": 0,
                "original_retries": 1,
                "recovery_succeeded": True,
                "recovery_monotonic": start + 50.0,
                "status_confirmation_monotonic": start + 50.0,
                "first401_attempt_ref": "token-401",
            }
        )
    else:
        value.update(
            {
                "crash_phase": "before_send",
                "state_db_integrity": True,
                "outbox_reconciled": True,
                "no_replay": True,
                "no_duplicate": True,
                "status_confirm": True,
                "status_confirm_result": "present_valid",
                "recovery_succeeded": True,
                "recovery_monotonic": start + 50.0,
                "status_confirmation_monotonic": start + 50.0,
                "request_attempt_ref": "process-attempt",
            }
        )
    value.update(extra)
    return value


class ReviewerEvidenceRawFactTestCase(unittest.TestCase):
    def test_eu_requires_recovery_poll_records_and_at_most_three_cycles(self):
        record = _v2_record(
            "read-timeout",
            result="timeout",
            status_code=None,
            error_kind="timeout",
            status_confirm=12.0,
            status_confirm_result="recovered",
            polling_records=[
                {"poll_index": 1, "T_poll": 12.0, "result": "recovered"}
            ],
        )
        result = summarize_request_records(
            [record], declared_d_u=1, controlled_events=[]
        )
        self.assertEqual(result["E_u"], 1)
        too_many = dict(record, polling_records=[
            {"poll_index": index, "T_poll": 10.0 + index, "result": "pending"}
            for index in range(1, 5)
        ])
        with self.assertRaises(EvidenceValidationError):
            summarize_request_records(
                [too_many], declared_d_u=1, controlled_events=[]
            )
        bad_index = dict(record, polling_records=[
            {"poll_index": True, "T_poll": 12.0, "result": "recovered"}
        ])
        with self.assertRaises(EvidenceValidationError):
            summarize_request_records(
                [bad_index], declared_d_u=1, controlled_events=[]
            )

    def test_token_counts_and_recovery_are_recomputed_from_bound_records(self):
        event = _v2_event("token-event", kind="token_expiry")
        first = _v2_record(
            "token-401",
            scenario_id="dual_fault_recovery",
            run_id="run-fault",
            result="http_error",
            status_code=401,
            status_confirm=124.0,
            start=120.0,
            controlled_event_ref={
                "event_id": event["event_id"],
                "kind": event["kind"],
                "pre_registered": True,
                "injection_evidence_sha256": event["injection_evidence_sha256"],
            },
        )
        refresh = _v2_record(
            "token-refresh",
            scenario_id="dual_fault_recovery",
            run_id="run-fault",
            endpoint_category="token_refresh",
            start=121.0,
            status_confirm=122.0,
            controlled_event_ref={
                "event_id": event["event_id"],
                "kind": event["kind"],
                "pre_registered": True,
                "injection_evidence_sha256": event["injection_evidence_sha256"],
            },
        )
        retry = _v2_record(
            "token-retry",
            scenario_id="dual_fault_recovery",
            run_id="run-fault",
            start=122.0,
            status_confirm=123.0,
            controlled_event_ref={
                "event_id": event["event_id"],
                "kind": event["kind"],
                "pre_registered": True,
                "injection_evidence_sha256": event["injection_evidence_sha256"],
            },
        )
        result = summarize_request_records(
            [first, refresh, retry], declared_d_u=3, controlled_events=[event]
        )
        self.assertEqual(result["E_c"], 1)
        self.assertEqual(result["success"], 2)
        forged = dict(event, refresh_attempts=0)
        with self.assertRaises(EvidenceValidationError):
            summarize_request_records(
                [first, refresh, retry], declared_d_u=3, controlled_events=[forged]
            )
        late = dict(event, status_confirmation_monotonic=721.0)
        with self.assertRaises(EvidenceValidationError):
            summarize_request_records(
                [first, refresh, retry], declared_d_u=3, controlled_events=[late]
            )

    def test_token_first_401_must_be_in_injection_window_and_precede_recovery(self):
        event = _v2_event(
            "token-event",
            kind="token_expiry",
            recovery_monotonic=223.0,
            status_confirmation_monotonic=224.0,
        )
        ref = {
            "event_id": event["event_id"],
            "kind": event["kind"],
            "pre_registered": True,
            "injection_evidence_sha256": event["injection_evidence_sha256"],
        }
        first = _v2_record(
            "token-401",
            scenario_id="dual_fault_recovery",
            run_id="run-fault",
            result="http_error",
            status_code=401,
            start=220.0,
            status_confirm=221.0,
            controlled_event_ref=ref,
        )
        refresh = _v2_record(
            "token-refresh",
            scenario_id="dual_fault_recovery",
            run_id="run-fault",
            endpoint_category="token_refresh",
            start=221.0,
            status_confirm=222.0,
            controlled_event_ref=ref,
        )
        retry = _v2_record(
            "token-retry",
            scenario_id="dual_fault_recovery",
            run_id="run-fault",
            start=222.0,
            status_confirm=223.0,
            controlled_event_ref=ref,
        )
        with self.assertRaises(EvidenceValidationError):
            summarize_request_records(
                [first, refresh, retry], declared_d_u=3, controlled_events=[event]
            )

    def test_eu_polling_must_end_in_a_recovery_confirmation(self):
        record = _v2_record(
            "read-timeout",
            result="timeout",
            status_code=None,
            error_kind="timeout",
            status_confirm=12.0,
            status_confirm_result="pending",
            polling_records=[
                {"poll_index": 1, "T_poll": 12.0, "result": "pending"}
            ],
        )
        with self.assertRaises(EvidenceValidationError):
            summarize_request_records(
                [record], declared_d_u=1, controlled_events=[]
            )

    def test_polling_cannot_continue_after_a_terminal_confirmation(self):
        record = _v2_record(
            "read-timeout",
            result="timeout",
            status_code=None,
            error_kind="timeout",
            status_confirm=13.0,
            status_confirm_result="confirmed",
            polling_records=[
                {"poll_index": 1, "T_poll": 12.0, "result": "confirmed"},
                {"poll_index": 2, "T_poll": 13.0, "result": "confirmed"},
            ],
        )
        with self.assertRaises(EvidenceValidationError):
            summarize_request_records(
                [record], declared_d_u=1, controlled_events=[]
            )

    def test_one_missing_confirmation_cannot_be_overwritten_by_later_records(self):
        missing = _v2_record("missing", status_confirm=None)
        recovered = _v2_record(
            "read-timeout",
            result="timeout",
            status_code=None,
            error_kind="timeout",
            status_confirm=12.0,
            status_confirm_result="recovered",
            polling_records=[
                {"poll_index": 1, "T_poll": 12.0, "result": "recovered"}
            ],
        )
        result = summarize_request_records(
            [missing, recovered], declared_d_u=2, controlled_events=[]
        )
        self.assertFalse(result["status_confirmation_complete"])
        self.assertEqual(result["request_evidence_status"], "fail")

    def test_process_event_requires_exact_unknown_request_confirmation(self):
        event = _v2_event(
            "process-event", kind="process_crash", endpoint_category="probe_upload",
            window_end=150.0,
        )
        record = _v2_record(
            "process-attempt",
            scenario_id="dual_fault_recovery",
            run_id="run-fault",
            endpoint_category="probe_upload",
            side_effecting=True,
            result="outcome_unknown",
            status_code=None,
            error_kind="outcome_unknown",
            start=120.0,
            status_confirm=150.0,
            status_confirm_result="present_valid",
            outcome_pending="unknown",
            controlled_event_ref={
                "event_id": event["event_id"],
                "kind": event["kind"],
                "pre_registered": True,
                "injection_evidence_sha256": event["injection_evidence_sha256"],
            },
        )
        result = summarize_request_records(
            [record], declared_d_u=1, controlled_events=[event]
        )
        self.assertEqual(result["E_c"], 1)
        invalid = dict(record, status_confirm_result="confirmed")
        with self.assertRaises(EvidenceValidationError):
            summarize_request_records(
                [invalid], declared_d_u=1, controlled_events=[event]
            )

    def test_network_duration_must_equal_monotonic_timestamp_difference(self):
        event = _v2_event("network-event")
        record = _v2_record(
            "network-attempt",
            scenario_id="dual_fault_recovery",
            run_id="run-fault",
            side_effecting=True,
            result="timeout",
            status_code=None,
            error_kind="timeout",
            status_confirm=None,
            start=120.0,
            controlled_event_ref={
                "event_id": event["event_id"],
                "kind": event["kind"],
                "pre_registered": True,
                "injection_evidence_sha256": event["injection_evidence_sha256"],
            },
        )
        summarize_request_records(
            [record], declared_d_u=1, controlled_events=[event]
        )
        inconsistent = dict(event, duration_seconds=99.0)
        with self.assertRaises(EvidenceValidationError):
            summarize_request_records(
                [record], declared_d_u=1, controlled_events=[inconsistent]
            )

    def test_response_loss_is_not_a_terminal_polling_confirmation(self):
        record = _v2_record(
            "response-loss",
            result="response_loss",
            status_code=None,
            error_kind="response_loss",
            status_confirm=12.0,
            status_confirm_result="response_loss",
            polling_records=[
                {"poll_index": 1, "T_poll": 12.0, "result": "response_loss"}
            ],
        )
        with self.assertRaises(EvidenceValidationError):
            summarize_request_records(
                [record], declared_d_u=1, controlled_events=[]
            )

    def test_precision_collapsed_request_deadline_is_rejected(self):
        record = _v2_record(
            "huge-time",
            start=1e308,
            status_confirm=1e308,
        )
        with self.assertRaises(EvidenceValidationError):
            summarize_request_records(
                [record], declared_d_u=1, controlled_events=[]
            )

    def test_token_refresh_success_cannot_be_followed_by_reauthentication(self):
        event = _v2_event("token-event", kind="token_expiry")
        ref = {
            "event_id": event["event_id"],
            "kind": event["kind"],
            "pre_registered": True,
            "injection_evidence_sha256": event["injection_evidence_sha256"],
        }
        records = [
            _v2_record(
                "token-401",
                scenario_id="dual_fault_recovery",
                run_id="run-fault",
                result="http_error",
                status_code=401,
                start=120.0,
                controlled_event_ref=ref,
            ),
            _v2_record(
                "token-refresh",
                scenario_id="dual_fault_recovery",
                run_id="run-fault",
                endpoint_category="token_refresh",
                start=121.0,
                controlled_event_ref=ref,
            ),
            _v2_record(
                "reauth",
                scenario_id="dual_fault_recovery",
                run_id="run-fault",
                endpoint_category="auth",
                start=122.0,
                controlled_event_ref=ref,
            ),
            _v2_record(
                "token-retry",
                scenario_id="dual_fault_recovery",
                run_id="run-fault",
                start=123.0,
                controlled_event_ref=ref,
            ),
        ]
        invalid = dict(event, reauth_attempts=1)
        with self.assertRaises(EvidenceValidationError):
            summarize_request_records(
                records, declared_d_u=len(records), controlled_events=[invalid]
            )

    def test_token_refresh_failure_requires_one_complete_successful_reauth(self):
        event = _v2_event(
            "token-event",
            kind="token_expiry",
            reauth_attempts=1,
        )
        ref = {
            "event_id": event["event_id"],
            "kind": event["kind"],
            "pre_registered": True,
            "injection_evidence_sha256": event["injection_evidence_sha256"],
        }
        records = [
            _v2_record(
                "token-401",
                scenario_id="dual_fault_recovery",
                run_id="run-fault",
                result="http_error",
                status_code=401,
                start=120.0,
                controlled_event_ref=ref,
            ),
            _v2_record(
                "token-refresh",
                scenario_id="dual_fault_recovery",
                run_id="run-fault",
                endpoint_category="token_refresh",
                result="http_error",
                status_code=500,
                start=121.0,
                controlled_event_ref=ref,
            ),
            _v2_record(
                "reauth",
                scenario_id="dual_fault_recovery",
                run_id="run-fault",
                endpoint_category="auth",
                result="http_error",
                status_code=500,
                start=122.0,
                controlled_event_ref=ref,
            ),
            _v2_record(
                "token-retry",
                scenario_id="dual_fault_recovery",
                run_id="run-fault",
                start=123.0,
                controlled_event_ref=ref,
            ),
        ]
        with self.assertRaises(EvidenceValidationError):
            summarize_request_records(
                records, declared_d_u=len(records), controlled_events=[event]
            )

    def test_token_status_confirmation_must_finish_before_first_attempt_deadline(self):
        event = _v2_event("token-event", kind="token_expiry")
        ref = {
            "event_id": event["event_id"],
            "kind": event["kind"],
            "pre_registered": True,
            "injection_evidence_sha256": event["injection_evidence_sha256"],
        }
        records = [
            _v2_record(
                "token-401",
                scenario_id="dual_fault_recovery",
                run_id="run-fault",
                result="http_error",
                status_code=401,
                start=120.0,
                status_confirm=124.0,
                controlled_event_ref=ref,
            ),
            _v2_record(
                "token-refresh",
                scenario_id="dual_fault_recovery",
                run_id="run-fault",
                endpoint_category="token_refresh",
                start=121.0,
                status_confirm=125.0,
                controlled_event_ref=ref,
            ),
            _v2_record(
                "token-retry",
                scenario_id="dual_fault_recovery",
                run_id="run-fault",
                start=122.0,
                status_confirm=721.0,
                controlled_event_ref=ref,
            ),
        ]
        with self.assertRaises(EvidenceValidationError):
            summarize_request_records(
                records, declared_d_u=len(records), controlled_events=[event]
            )


def _v2_node(scenario_id, run_id, node_id, *, fault=False, timeout=90.0):
    logicals = []
    rtt_observations = []
    records = []
    for index in range(100):
        probe_id = f"{scenario_id}-{node_id}-probe-{index}"
        start = float(index + 1)
        send_attempt_id = f"{scenario_id}-{node_id}-probe-send-{index}"
        confirmation_attempt_id = f"{scenario_id}-{node_id}-probe-confirm-{index}"
        logicals.append(
            {
                "logical_probe_id": probe_id,
                "T_probe_start": start,
                "T_ack_first": start + 1.0,
                "ack_status": "valid",
                "send_attempt_id": send_attempt_id,
                "confirmation_attempt_id": confirmation_attempt_id,
            }
        )
        rtt_observations.append(
            {
                "logical_probe_id": probe_id,
                "T_upload_success": start + 0.1,
                "T_ack_first": start + 1.0,
            }
        )
        records.append(
            _v2_record(
                send_attempt_id,
                scenario_id=scenario_id,
                run_id=run_id,
                node_id=node_id,
                endpoint_category="probe_upload",
                side_effecting=True,
                start=start,
                status_confirm=start + 0.5,
                status_confirm_result="present_valid",
                logical_probe_id=probe_id,
                T_u_success=start + 0.1,
            )
        )
        records.append(
            _v2_record(
                confirmation_attempt_id,
                scenario_id=scenario_id,
                run_id=run_id,
                node_id=node_id,
                endpoint_category="directory_list",
                start=start + 0.6,
                status_confirm=start + 1.0,
                status_confirm_result="present_valid",
                logical_probe_id=probe_id,
            )
        )
    events = []
    if fault:
        for index in range(3):
            events.append(
                _v2_event(
                    f"{scenario_id}-{node_id}-network-{index}",
                    scenario_id=scenario_id,
                    run_id=run_id,
                    node_id=node_id,
                    start=200.0,
                    window_start=200.0,
                    window_end=300.0,
                )
            )
        token = _v2_event(
            f"{scenario_id}-{node_id}-token",
            kind="token_expiry",
            scenario_id=scenario_id,
            run_id=run_id,
            node_id=node_id,
            start=200.0,
            window_start=200.0,
            window_end=300.0,
            first401_attempt_ref=f"{scenario_id}-{node_id}-token-401",
        )
        events.append(token)
        process_events = []
        for index, phase in enumerate(
            ("before_send", "after_remote_commit_before_local_state", "ack_processing")
        ):
            process_events.append(
                _v2_event(
                    f"{scenario_id}-{node_id}-process-{index}",
                    kind="process_crash",
                    scenario_id=scenario_id,
                    run_id=run_id,
                    node_id=node_id,
                    endpoint_category="probe_upload",
                    start=200.0,
                    window_start=200.0,
                    window_end=250.0,
                    crash_phase=phase,
                    request_attempt_ref=f"{scenario_id}-{node_id}-process-{index}-attempt",
                )
            )
        events.extend(process_events)

        def ref(event):
            return {
                "event_id": event["event_id"],
                "kind": event["kind"],
                "pre_registered": True,
                "injection_evidence_sha256": event["injection_evidence_sha256"],
            }

        for index, event in enumerate(events[:3]):
            records.append(
                _v2_record(
                    f"{scenario_id}-{node_id}-network-attempt-{index}",
                    scenario_id=scenario_id,
                    run_id=run_id,
                    node_id=node_id,
                    side_effecting=True,
                    result="timeout",
                    status_code=None,
                    error_kind="timeout",
                    start=220.0 + index,
                    status_confirm=None,
                    controlled_event_ref=ref(event),
                )
            )
        token = events[3]
        records.extend(
            [
                _v2_record(
                    f"{scenario_id}-{node_id}-token-401",
                    scenario_id=scenario_id,
                    run_id=run_id,
                    node_id=node_id,
                    result="http_error",
                    status_code=401,
                    start=220.0,
                    status_confirm=224.0,
                    controlled_event_ref=ref(token),
                ),
                _v2_record(
                    f"{scenario_id}-{node_id}-token-refresh",
                    scenario_id=scenario_id,
                    run_id=run_id,
                    node_id=node_id,
                    endpoint_category="token_refresh",
                    start=221.0,
                    status_confirm=222.0,
                    controlled_event_ref=ref(token),
                ),
                _v2_record(
                    f"{scenario_id}-{node_id}-token-retry",
                    scenario_id=scenario_id,
                    run_id=run_id,
                    node_id=node_id,
                    start=222.0,
                    status_confirm=223.0,
                    controlled_event_ref=ref(token),
                ),
            ]
        )
        for index, event in enumerate(events[4:]):
            records.append(
                _v2_record(
                    f"{scenario_id}-{node_id}-process-{index}-attempt",
                    scenario_id=scenario_id,
                    run_id=run_id,
                    node_id=node_id,
                    endpoint_category="probe_upload",
                    side_effecting=True,
                    result="outcome_unknown",
                    status_code=None,
                    error_kind="outcome_unknown",
                    start=220.0,
                    status_confirm=250.0,
                    status_confirm_result="present_valid",
                    outcome_pending="unknown",
                    controlled_event_ref=ref(event),
                )
            )
    return {
        "node_id": node_id,
        "logical_probes": logicals,
        "normal_rtt_observations": rtt_observations,
        "http_physical": {
            "audit_level": "complete",
            "request_records": records,
            "controlled_events": events,
            "declared_d_u": len(records),
        },
    }


def _v2_matrix():
    scenario_nodes = {
        "dual_baseline_1": ("external", "internal"),
        "dual_baseline_2": ("external", "internal"),
        "dual_fault_recovery": ("external", "internal"),
        "single_external": ("external",),
        "single_internal": ("internal",),
        "contract_negative": ("external", "internal"),
    }
    scenarios = {}
    for scenario_id, node_ids in scenario_nodes.items():
        run_id = f"run-{scenario_id}"
        scenarios[scenario_id] = {
            "scenario_id": scenario_id,
            "run_id": run_id,
            "single_request_timeout_seconds": 90.0,
            "nodes": {
                node_id: _v2_node(
                    scenario_id,
                    run_id,
                    node_id,
                    fault=scenario_id == "dual_fault_recovery",
                )
                for node_id in node_ids
            },
        }
    return {"aggregator_version": 2, "scenarios": scenarios}


class ReviewerMatrixDimensionTestCase(unittest.TestCase):
    def test_http_aggregation_is_per_node_and_run_but_full_phase2_remains_blocked(self):
        result = aggregate_phase2_matrix(_v2_matrix())
        self.assertEqual(result["matrix_validation_status"], "complete")
        self.assertEqual(result["http_evidence_status"], "complete")
        self.assertEqual(result["phase2_matrix_status"], "blocked")
        self.assertFalse(result["phase2_evidence_eligible"])
        self.assertEqual(
            result["per_node_per_run"]["dual_baseline_1"]["external"][
                "normal_rtt"
            ]["sample_count"],
            100,
        )

    def test_old_global_or_single_side_summaries_and_endpoint_nodes_fail_closed(self):
        old = _v2_matrix()
        old["per_endpoint_normal_rtt"] = {}
        with self.assertRaises(EvidenceValidationError):
            aggregate_phase2_matrix(old)

        value = _v2_matrix()
        value["scenarios"]["dual_baseline_1"]["nodes"]["directory_list"] = value[
            "scenarios"
        ]["dual_baseline_1"]["nodes"].pop("external")
        value["scenarios"]["dual_baseline_1"]["nodes"]["directory_list"]["node_id"] = (
            "directory_list"
        )
        with self.assertRaises(EvidenceValidationError):
            aggregate_phase2_matrix(value)

        value = _v2_matrix()
        value["scenarios"]["dual_baseline_1"]["nodes"].pop("internal")
        with self.assertRaises(EvidenceValidationError):
            aggregate_phase2_matrix(value)

        value = _v2_matrix()
        value["manifest_start_match"] = True
        with self.assertRaises(EvidenceValidationError):
            aggregate_phase2_matrix(value)

        value = _v2_matrix()
        value["scenarios"]["dual_fault_recovery"]["nodes"]["external"][
            "http_physical"
        ]["controlled_events"][0]["event_status"] = "pass"
        with self.assertRaises(EvidenceValidationError):
            aggregate_phase2_matrix(value)

    def test_each_node_run_requires_independent_minimum_logical_and_rtt_facts(self):
        value = _v2_matrix()
        value["scenarios"]["dual_baseline_1"]["nodes"]["external"][
            "logical_probes"
        ].pop()
        with self.assertRaises(EvidenceValidationError):
            aggregate_phase2_matrix(value)

        value = _v2_matrix()
        value["scenarios"]["dual_baseline_1"]["nodes"]["external"][
            "normal_rtt_observations"
        ].pop()
        with self.assertRaises(EvidenceValidationError):
            aggregate_phase2_matrix(value)

    def test_dual_fault_events_are_exactly_per_node_and_owned_by_node_run(self):
        value = _v2_matrix()
        events = value["scenarios"]["dual_fault_recovery"]["nodes"]["external"][
            "http_physical"
        ]["controlled_events"]
        events.pop(0)
        with self.assertRaises(EvidenceValidationError):
            aggregate_phase2_matrix(value)

        value = _v2_matrix()
        event = value["scenarios"]["dual_fault_recovery"]["nodes"]["internal"][
            "http_physical"
        ]["controlled_events"][0]
        event["node_id"] = "external"
        with self.assertRaises(EvidenceValidationError):
            aggregate_phase2_matrix(value)

    def test_matrix_rejects_orphan_events_and_unowned_logical_attempts(self):
        value = _v2_matrix()
        value["scenarios"]["dual_baseline_1"]["nodes"]["external"][
            "http_physical"
        ]["controlled_events"].append(
            _v2_event(
                "orphan-event",
                scenario_id="dual_baseline_1",
                run_id="run-dual_baseline_1",
                node_id="external",
            )
        )
        with self.assertRaises(EvidenceValidationError):
            aggregate_phase2_matrix(value)

        value = _v2_matrix()
        value["scenarios"]["dual_baseline_1"]["nodes"]["external"][
            "http_physical"
        ]["request_records"][0]["logical_probe_id"] = "not-a-probe"
        with self.assertRaises(EvidenceValidationError):
            aggregate_phase2_matrix(value)

    def test_normal_rtt_rejects_controlled_window_overlap_without_marker_trust(self):
        value = _v2_matrix()
        node = value["scenarios"]["dual_fault_recovery"]["nodes"]["external"]
        physical = node["http_physical"]
        for index, event in enumerate(physical["controlled_events"][:3]):
            event.update(
                {
                    "T_event_start": 1.0,
                    "window_start": 1.0,
                    "window_end": 120.0,
                    "T_event_external_deadline": 601.0,
                    "T_event_external_recovery": 120.0,
                    "T_event_recovery": 130.0,
                    "pending_drain_start": 120.0,
                    "T_event_deadline": 720.0,
                    "T_event_observation_cutoff": 720.0,
                    "status_confirmation_monotonic": 150.0,
                    "pending_at_deadline": 0,
                    "duration_seconds": 119.0,
                }
            )
            for record in physical["request_records"]:
                ref = record.get("controlled_event_ref")
                if isinstance(ref, dict) and ref.get("event_id") == event["event_id"]:
                    record["T_u_start"] = 10.0 + index
                    record["T_u_deadline"] = 610.0 + index
        with self.assertRaises(EvidenceValidationError):
            aggregate_phase2_matrix(value)

    def test_logical_probe_refs_require_unique_probe_write_and_confirmation_chain(self):
        value = _v2_matrix()
        node = value["scenarios"]["dual_baseline_1"]["nodes"]["external"]
        logicals = node["logical_probes"]
        logicals[0]["send_attempt_id"] = logicals[1]["send_attempt_id"]
        with self.assertRaises(EvidenceValidationError):
            aggregate_phase2_matrix(value)

        value = _v2_matrix()
        node = value["scenarios"]["dual_baseline_1"]["nodes"]["external"]
        logicals = node["logical_probes"]
        logicals[0]["confirmation_attempt_id"] = logicals[1]["confirmation_attempt_id"]
        with self.assertRaises(EvidenceValidationError):
            aggregate_phase2_matrix(value)

        value = _v2_matrix()
        node = value["scenarios"]["dual_baseline_1"]["nodes"]["external"]
        send_id = node["logical_probes"][0]["send_attempt_id"]
        send_record = next(
            record
            for record in node["http_physical"]["request_records"]
            if record["attempt_id"] == send_id
        )
        send_record["endpoint_category"] = "auth"
        send_record["operation"] = "auth"
        with self.assertRaises(EvidenceValidationError):
            aggregate_phase2_matrix(value)

    def test_rtt_must_match_bound_upload_and_confirmation_records(self):
        value = _v2_matrix()
        node = value["scenarios"]["dual_baseline_1"]["nodes"]["external"]
        node["normal_rtt_observations"][0]["T_upload_success"] = 0.2
        with self.assertRaises(EvidenceValidationError):
            aggregate_phase2_matrix(value)

        value = _v2_matrix()
        value["scenarios"]["dual_baseline_1"]["nodes"]["external"][
            "normal_rtt_observations"
        ][0]["controlled_event_ids"] = []
        with self.assertRaises(EvidenceValidationError):
            aggregate_phase2_matrix(value)

        value = _v2_matrix()
        node = value["scenarios"]["dual_baseline_1"]["nodes"]["external"]
        node["normal_rtt_observations"][0]["T_ack_first"] = 2.5
        with self.assertRaises(EvidenceValidationError):
            aggregate_phase2_matrix(value)


if __name__ == "__main__":
    unittest.main()
