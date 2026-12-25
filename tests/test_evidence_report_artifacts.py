"""Matrix aggregation and report artifact evidence contracts.

Uses the shared complete v2 reviewer matrix fixture; no network, credentials,
or business data are involved.
"""

import tempfile
import unittest
from pathlib import Path

from anyshare_sync_probe.service import ProbeService
from anyshare_sync_probe.transport import LocalDirectoryTransport
from audit_tools.evidence import EvidenceValidationError, aggregate_phase2_matrix
from tests.test_evidence_reviewer import _v2_matrix


def _matrix():
    return _v2_matrix()


class EvidenceReportArtifactsContractTestCase(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()
