import math
import unittest

from anyshare_sync_probe.quota import (
    QUOTA_MAX_PERIOD_SECONDS,
    QUOTA_RESERVE_BYTES,
    QuotaValidationError,
    quota_budget_precondition,
    validate_quota_chain,
)


MIB = 1024 * 1024
_RESERVE = QUOTA_RESERVE_BYTES


def _sample(
    role="before_send",
    *,
    time=0.0,
    used=1024 * MIB,
    free=200 * MIB,
):
    return {
        "sample_role": role,
        "sample_time_monotonic": time,
        "quota_used": used,
        "quota_free": free,
    }


def _valid_chain(*, budget=30 * MIB, start_free=200 * MIB):
    used_start = 1024 * MIB
    return [
        _sample("start", time=1000.0, used=used_start, free=start_free),
        _sample("before_send", time=1005.0, used=used_start + 8 * MIB, free=start_free - 8 * MIB),
        _sample("periodic", time=1020.0, used=used_start + 15 * MIB, free=start_free - 15 * MIB),
        _sample("before_send", time=1030.0, used=used_start + 22 * MIB, free=start_free - 22 * MIB),
        _sample("end", time=1040.0, used=used_start + budget, free=start_free - budget),
    ]


class QuotaPreconditionTests(unittest.TestCase):
    def test_start_free_at_maximum_reserve_passes(self):
        result = quota_budget_precondition(30 * MIB, 200 * MIB)
        self.assertEqual(result["declared_budget_bytes"], 30 * MIB)
        self.assertEqual(result["minimum_start_free_bytes"], _RESERVE)
        self.assertEqual(result["start_precondition_status"], "pass")

    def test_large_budget_requires_double_budget_start_free(self):
        result = quota_budget_precondition(100 * MIB, 200 * MIB)
        self.assertEqual(result["minimum_start_free_bytes"], 200 * MIB)

    def test_start_free_below_maximum_reserve_fails_closed(self):
        with self.assertRaises(QuotaValidationError):
            quota_budget_precondition(100 * MIB, 199 * MIB)
        with self.assertRaises(QuotaValidationError):
            quota_budget_precondition(10 * MIB, _RESERVE - 1)

    def test_malformed_or_negative_budget_fails_closed(self):
        for value in (-1, True, 1.5, "100", None):
            with self.assertRaises(QuotaValidationError):
                quota_budget_precondition(value, 200 * MIB)

    def test_non_numeric_or_negative_start_free_fails_closed(self):
        for value in ("200", None, -1, math.nan, math.inf):
            with self.assertRaises(QuotaValidationError):
                quota_budget_precondition(30 * MIB, value)

    def test_precondition_never_reports_phase2_eligibility(self):
        result = quota_budget_precondition(30 * MIB, 200 * MIB)
        self.assertNotIn("phase2_evidence_eligible", result)
        self.assertNotIn("phase2_status", result)


class QuotaChainTests(unittest.TestCase):
    def test_valid_start_before_send_periodic_end_chain_passes_local_validation(self):
        result = validate_quota_chain(
            _valid_chain(), declared_budget_bytes=30 * MIB
        )
        self.assertEqual(result["quota_local_validation_status"], "pass")
        self.assertEqual(result["quota_sample_count"], 5)
        self.assertEqual(result["quota_sample_role_counts"]["start"], 1)
        self.assertGreaterEqual(result["quota_sample_role_counts"]["before_send"], 1)
        self.assertEqual(result["quota_sample_role_counts"]["end"], 1)
        self.assertTrue(result["sample_cadence_within_period"])
        reconciliation = result["budget_reconciliation"]
        self.assertEqual(reconciliation["actual_growth_bytes"], 30 * MIB)
        self.assertTrue(reconciliation["growth_within_declared_budget"])
        self.assertTrue(reconciliation["end_free_above_reserve"])

    def test_missing_sample_fields_or_non_numeric_values_fail_closed(self):
        missing_field = _valid_chain()
        del missing_field[1]["quota_used"]
        with self.assertRaises(QuotaValidationError):
            validate_quota_chain(missing_field, declared_budget_bytes=30 * MIB)
        non_numeric_used = _valid_chain()
        non_numeric_used[2]["quota_used"] = "unlimited"
        with self.assertRaises(QuotaValidationError):
            validate_quota_chain(non_numeric_used, declared_budget_bytes=30 * MIB)
        non_numeric_free = _valid_chain()
        non_numeric_free[3]["quota_free"] = None
        with self.assertRaises(QuotaValidationError):
            validate_quota_chain(non_numeric_free, declared_budget_bytes=30 * MIB)

    def test_negative_or_non_finite_sample_values_fail_closed(self):
        for field in ("quota_used", "quota_free"):
            chain = _valid_chain()
            chain[1][field] = -1
            with self.assertRaises(QuotaValidationError):
                validate_quota_chain(chain, declared_budget_bytes=30 * MIB)
        for value in (math.nan, math.inf):
            chain = _valid_chain()
            chain[2]["quota_used"] = value
            with self.assertRaises(QuotaValidationError):
                validate_quota_chain(chain, declared_budget_bytes=30 * MIB)

    def test_non_finite_or_oversized_sample_times_fail_closed(self):
        for value in (math.nan, math.inf, -math.inf, 1e308):
            chain = _valid_chain()
            chain[2]["sample_time_monotonic"] = value
            with self.assertRaises(QuotaValidationError):
                validate_quota_chain(chain, declared_budget_bytes=30 * MIB)

    def test_unhashable_sample_role_fails_closed_as_validation_error(self):
        chain = _valid_chain()
        chain[1]["sample_role"] = ["before_send"]
        with self.assertRaises(QuotaValidationError):
            validate_quota_chain(chain, declared_budget_bytes=30 * MIB)

    def test_unsupported_keys_and_roles_fail_closed(self):
        chain = _valid_chain()
        chain[1]["quota_allocated"] = 1024 * MIB
        with self.assertRaises(QuotaValidationError):
            validate_quota_chain(chain, declared_budget_bytes=30 * MIB)
        clean = _valid_chain()
        clean[1]["sample_role"] = "before-send"
        with self.assertRaises(QuotaValidationError):
            validate_quota_chain(clean, declared_budget_bytes=30 * MIB)

    def test_free_below_reserve_before_send_fails_closed(self):
        chain = _valid_chain()
        chain[1]["quota_free"] = _RESERVE - 1
        with self.assertRaises(QuotaValidationError):
            validate_quota_chain(chain, declared_budget_bytes=30 * MIB)

    def test_end_free_below_64_mib_fails_closed(self):
        chain = _valid_chain()
        chain[-1]["quota_free"] = _RESERVE - 1
        with self.assertRaises(QuotaValidationError):
            validate_quota_chain(chain, declared_budget_bytes=30 * MIB)

    def test_sample_cadence_over_15_minutes_fails_closed(self):
        chain = _valid_chain()
        chain[2]["sample_time_monotonic"] = (
            chain[1]["sample_time_monotonic"] + QUOTA_MAX_PERIOD_SECONDS + 1.0
        )
        with self.assertRaises(QuotaValidationError):
            validate_quota_chain(chain, declared_budget_bytes=30 * MIB)

    def test_missing_required_sampling_points_fail_closed(self):
        # Missing the initial start sample.
        no_start = _valid_chain()[1:]
        with self.assertRaises(QuotaValidationError):
            validate_quota_chain(no_start, declared_budget_bytes=30 * MIB)
        # No before-send sampling point at all.
        no_before_send = [
            _sample("start", time=1000.0, used=1024 * MIB, free=200 * MIB),
            _sample("periodic", time=1010.0, used=1024 * MIB + 10 * MIB, free=190 * MIB),
            _sample("end", time=1020.0, used=1024 * MIB + 20 * MIB, free=180 * MIB),
        ]
        with self.assertRaises(QuotaValidationError):
            validate_quota_chain(no_before_send, declared_budget_bytes=30 * MIB)
        # Missing the final end sample.
        no_end = _valid_chain()[:-1]
        with self.assertRaises(QuotaValidationError):
            validate_quota_chain(no_end, declared_budget_bytes=30 * MIB)
        # More than one end sampling point.
        duplicate_end = [dict(sample) for sample in _valid_chain()]
        duplicate_end[1]["sample_role"] = "end"
        with self.assertRaises(QuotaValidationError):
            validate_quota_chain(duplicate_end, declared_budget_bytes=30 * MIB)
        # More than one start sampling point.
        duplicate_start = [dict(sample) for sample in _valid_chain()]
        duplicate_start[1]["sample_role"] = "start"
        with self.assertRaises(QuotaValidationError):
            validate_quota_chain(duplicate_start, declared_budget_bytes=30 * MIB)

    def test_unordered_sample_times_fail_closed(self):
        chain = _valid_chain()
        chain[2]["sample_time_monotonic"] = chain[1]["sample_time_monotonic"] - 1.0
        with self.assertRaises(QuotaValidationError):
            validate_quota_chain(chain, declared_budget_bytes=30 * MIB)

    def test_growth_exceeding_declared_budget_fails_closed(self):
        chain = _valid_chain()
        chain[-1]["quota_used"] = chain[0]["quota_used"] + 31 * MIB
        with self.assertRaises(QuotaValidationError):
            validate_quota_chain(chain, declared_budget_bytes=30 * MIB)

    def test_growth_at_declared_budget_passes_and_is_reconciled(self):
        result = validate_quota_chain(
            _valid_chain(budget=64 * MIB, start_free=192 * MIB),
            declared_budget_bytes=64 * MIB,
        )
        self.assertEqual(result["minimum_start_free_bytes"], 128 * MIB)
        reconciliation = result["budget_reconciliation"]
        self.assertEqual(reconciliation["actual_growth_bytes"], 64 * MIB)
        self.assertTrue(reconciliation["growth_within_declared_budget"])

    def test_start_free_below_round_precondition_fails_closed(self):
        chain = _valid_chain(budget=100 * MIB, start_free=199 * MIB)
        with self.assertRaises(QuotaValidationError):
            validate_quota_chain(chain, declared_budget_bytes=100 * MIB)

    def test_no_path_reports_real_phase2_eligibility_or_pass(self):
        result = validate_quota_chain(
            _valid_chain(), declared_budget_bytes=30 * MIB
        )
        self.assertEqual(result["phase2_matrix_status"], "blocked")
        self.assertEqual(result["phase2_status"], "blocked")
        self.assertFalse(result["phase2_evidence_eligible"])


if __name__ == "__main__":
    unittest.main()
