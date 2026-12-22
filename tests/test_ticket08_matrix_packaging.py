"""Local regression tests for the Phase 2 matrix packaging entry point.

The packaging layer converts durable ``export_node()``-shaped per-scenario
artifacts into the exact aggregator matrix.  These tests only use locally
constructed fixtures in the same style as the evidence tests; no real
AnyShare service, credentials, runs, or ``记录/`` data are involved.  A valid
local package still reports Phase 2 blocked/blocked/false.
"""

import copy
import math
import unittest

from anyshare_sync_probe.evidence import PHASE2_REQUIRED_SCENARIOS
from anyshare_sync_probe.matrix_packaging import (
    MatrixPackagingError,
    package_phase2_http_matrix,
)
from tests.test_evidence_reviewer import _v2_matrix


def _scenario_container():
    """Return the packaging input built from the reviewer complete matrix."""

    matrix = _v2_matrix()
    return copy.deepcopy(matrix["scenarios"])


class Ticket08MatrixPackagingTestCase(unittest.TestCase):
    def test_complete_six_scenario_package_aggregates_and_stays_blocked(self):
        result = package_phase2_http_matrix(_scenario_container())
        self.assertEqual(result["aggregator_version"], 2)
        self.assertTrue(result["http_evidence_aggregation_complete"])
        self.assertEqual(result["matrix_validation_status"], "complete")
        self.assertEqual(result["phase2_matrix_status"], "blocked")
        self.assertEqual(result["phase2_status"], "blocked")
        self.assertFalse(result["phase2_evidence_eligible"])
        self.assertEqual(len(result["scenarios"]), 6)

    def test_missing_scenario_fails_closed(self):
        scenarios = _scenario_container()
        scenarios.pop("dual_baseline_2")
        with self.assertRaises(MatrixPackagingError):
            package_phase2_http_matrix(scenarios)

    def test_extra_scenario_fails_closed(self):
        scenarios = _scenario_container()
        scenarios["unregistered_scenario"] = copy.deepcopy(
            scenarios["dual_baseline_1"]
        )
        with self.assertRaises(MatrixPackagingError):
            package_phase2_http_matrix(scenarios)

    def test_wrong_node_set_fails_closed(self):
        scenarios = _scenario_container()
        single = scenarios["single_external"]
        single["nodes"]["internal"] = copy.deepcopy(single["nodes"]["external"])
        with self.assertRaises(MatrixPackagingError):
            package_phase2_http_matrix(scenarios)

        scenarios = _scenario_container()
        scenarios["single_external"]["nodes"].pop("external")
        with self.assertRaises(MatrixPackagingError):
            package_phase2_http_matrix(scenarios)

    def test_node_key_ownership_mismatch_fails_closed(self):
        scenarios = _scenario_container()
        node = scenarios["dual_baseline_1"]["nodes"]["internal"]
        scenarios["dual_baseline_1"]["nodes"]["external"] = node
        scenarios["dual_baseline_1"]["nodes"]["external"]["node_id"] = "internal"
        scenarios["dual_baseline_1"]["nodes"].pop("internal")
        with self.assertRaises(MatrixPackagingError):
            package_phase2_http_matrix(scenarios)

    def test_record_run_id_ownership_mismatch_fails_closed(self):
        scenarios = _scenario_container()
        record = scenarios["dual_baseline_1"]["nodes"]["external"][
            "http_physical"
        ]["request_records"][0]
        record["run_id"] = "run-of-another-scenario"
        with self.assertRaises(MatrixPackagingError):
            package_phase2_http_matrix(scenarios)

    def test_record_scenario_claim_mismatch_fails_closed(self):
        scenarios = _scenario_container()
        record = scenarios["dual_baseline_1"]["nodes"]["external"][
            "http_physical"
        ]["request_records"][0]
        record["scenario_id"] = "dual_baseline_2"
        with self.assertRaises(MatrixPackagingError):
            package_phase2_http_matrix(scenarios)

    def test_record_missing_owner_claim_fails_closed(self):
        scenarios = _scenario_container()
        record = scenarios["dual_baseline_1"]["nodes"]["external"][
            "http_physical"
        ]["request_records"][0]
        record.pop("node_id")
        with self.assertRaises(MatrixPackagingError):
            package_phase2_http_matrix(scenarios)

    def test_incomplete_audit_export_fails_closed(self):
        scenarios = _scenario_container()
        scenarios["dual_baseline_1"]["nodes"]["external"]["http_physical"][
            "audit_level"
        ] = "incomplete"
        with self.assertRaises(MatrixPackagingError):
            package_phase2_http_matrix(scenarios)

    def test_injected_caller_markers_fail_closed(self):
        scenarios = _scenario_container()
        record = scenarios["dual_baseline_1"]["nodes"]["external"][
            "http_physical"
        ]["request_records"][0]
        record["request_class"] = "success"
        with self.assertRaises(MatrixPackagingError):
            package_phase2_http_matrix(scenarios)

        scenarios = _scenario_container()
        scenarios["dual_baseline_1"]["status"] = "pass"
        with self.assertRaises(MatrixPackagingError):
            package_phase2_http_matrix(scenarios)

        scenarios = _scenario_container()
        scenarios["dual_baseline_1"]["nodes"]["external"]["http_physical"][
            "request_summary"
        ] = {"budget_status": "pass"}
        with self.assertRaises(MatrixPackagingError):
            package_phase2_http_matrix(scenarios)

        scenarios = _scenario_container()
        event = scenarios["dual_fault_recovery"]["nodes"]["external"][
            "http_physical"
        ]["controlled_events"][0]
        event["event_status"] = "pass"
        with self.assertRaises(MatrixPackagingError):
            package_phase2_http_matrix(scenarios)

    def test_duplicate_attempt_id_fails_closed(self):
        scenarios = _scenario_container()
        records = scenarios["dual_baseline_1"]["nodes"]["external"][
            "http_physical"
        ]["request_records"]
        records[1]["attempt_id"] = records[0]["attempt_id"]
        with self.assertRaises(MatrixPackagingError):
            package_phase2_http_matrix(scenarios)

    def test_duplicate_event_id_fails_closed(self):
        scenarios = _scenario_container()
        events = scenarios["dual_fault_recovery"]["nodes"]["external"][
            "http_physical"
        ]["controlled_events"]
        events[1]["event_id"] = events[0]["event_id"]
        with self.assertRaises(MatrixPackagingError):
            package_phase2_http_matrix(scenarios)

    def test_duplicate_logical_probe_id_across_nodes_fails_closed(self):
        scenarios = _scenario_container()
        source_node = scenarios["dual_baseline_1"]["nodes"]["external"]
        target_node = scenarios["dual_baseline_2"]["nodes"]["internal"]
        source_probe = source_node["logical_probes"][0]
        duplicated_id = source_probe["logical_probe_id"]
        source_records = {
            record["attempt_id"]: record
            for record in source_node["http_physical"]["request_records"]
        }
        source_send = source_records[source_probe["send_attempt_id"]]
        source_confirmation = source_records[
            source_probe["confirmation_attempt_id"]
        ]
        duplicated_rtt = next(
            observation
            for observation in source_node["normal_rtt_observations"]
            if observation["logical_probe_id"] == duplicated_id
        )
        duplicated_send_id = f"duplicate-{source_send['attempt_id']}"
        duplicated_confirmation_id = (
            f"duplicate-{source_confirmation['attempt_id']}"
        )

        duplicated_probe = copy.deepcopy(source_probe)
        duplicated_probe["send_attempt_id"] = duplicated_send_id
        duplicated_probe["confirmation_attempt_id"] = duplicated_confirmation_id

        def _restamped_copy(record, attempt_id):
            value = copy.deepcopy(record)
            value["attempt_id"] = attempt_id
            value["scenario_id"] = "dual_baseline_2"
            value["run_id"] = scenarios["dual_baseline_2"]["run_id"]
            value["node_id"] = "internal"
            return value

        # Duplicate the source probe id (with its matching RTT observation and
        # bound physical records) into the target node, leaving every node at
        # >=100 logical probes and RTT samples.  Each node stays internally
        # consistent, so only the aggregator's cross-scenario global
        # all_logical_probe_ids check can reject the package.
        target_node["logical_probes"].append(duplicated_probe)
        target_node["normal_rtt_observations"].append(
            copy.deepcopy(duplicated_rtt)
        )
        target_node["http_physical"]["request_records"].extend(
            [
                _restamped_copy(source_send, duplicated_send_id),
                _restamped_copy(
                    source_confirmation, duplicated_confirmation_id
                ),
            ]
        )
        target_node["http_physical"]["declared_d_u"] = len(
            target_node["http_physical"]["request_records"]
        )
        with self.assertRaisesRegex(
            MatrixPackagingError, "duplicate logical_probe_id"
        ):
            package_phase2_http_matrix(scenarios)

    def test_duplicate_run_id_fails_closed(self):
        scenarios = _scenario_container()
        duplicated_run_id = scenarios["dual_baseline_1"]["run_id"]
        scenarios["dual_baseline_2"]["run_id"] = duplicated_run_id
        # Re-stamp every dual_baseline_2 artifact that carries run ownership so
        # the packaged matrix is internally consistent and the only remaining
        # defect is the cross-scenario duplicate run_id caught by the
        # aggregator's global run-id uniqueness check.
        for node_id in ("external", "internal"):
            physical = scenarios["dual_baseline_2"]["nodes"][node_id][
                "http_physical"
            ]
            for record in physical["request_records"]:
                record["run_id"] = duplicated_run_id
            for event in physical["controlled_events"]:
                event["run_id"] = duplicated_run_id
        with self.assertRaisesRegex(MatrixPackagingError, "duplicate run_id"):
            package_phase2_http_matrix(scenarios)

    def test_malformed_timeouts_fail_closed(self):
        for bad_value in (0, -1, math.nan, math.inf, -math.inf, "90", None):
            scenarios = _scenario_container()
            scenarios["dual_baseline_1"]["single_request_timeout_seconds"] = (
                bad_value
            )
            with self.subTest(value=bad_value):
                with self.assertRaises(MatrixPackagingError):
                    package_phase2_http_matrix(scenarios)

    def test_non_mapping_container_and_artifacts_fail_closed(self):
        with self.assertRaises(MatrixPackagingError):
            package_phase2_http_matrix([_scenario_container()])
        with self.assertRaises(MatrixPackagingError):
            package_phase2_http_matrix(None)

        scenarios = _scenario_container()
        scenarios["dual_baseline_1"]["nodes"]["external"] = "not-a-node"
        with self.assertRaises(MatrixPackagingError):
            package_phase2_http_matrix(scenarios)

        scenarios = _scenario_container()
        scenarios["dual_baseline_1"] = []
        with self.assertRaises(MatrixPackagingError):
            package_phase2_http_matrix(scenarios)

    def test_aggregator_deep_failure_is_relayed_not_reported(self):
        scenarios = _scenario_container()
        record = scenarios["dual_baseline_1"]["nodes"]["external"][
            "http_physical"
        ]["request_records"][0]
        record["T_u_start"] = record["T_u_deadline"] + 1.0
        record["T_u_deadline"] = record["T_u_start"] + 600.0
        with self.assertRaises(MatrixPackagingError):
            package_phase2_http_matrix(scenarios)

    def test_packaging_never_reports_eligibility_or_pass(self):
        scenarios = _scenario_container()
        result = package_phase2_http_matrix(scenarios)
        self.assertFalse(result["phase2_evidence_eligible"])
        self.assertNotIn("pass", {result["phase2_matrix_status"], result["phase2_status"]})
        for scenario in result["scenarios"].values():
            self.assertNotIn("status", scenario)


if __name__ == "__main__":
    unittest.main()
