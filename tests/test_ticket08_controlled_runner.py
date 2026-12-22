"""Local deterministic controlled-fault runner regression tests (ticket 08).

These tests prove the ticket-03 controlled-event runner semantics against
the existing durable raw-fact sink and the existing evidence evaluator.
Nothing here touches a network, a real AnyShare service, credentials,
``记录/`` or any business directory: the controller advances an injected
monotonic clock and closes locally scripted physical episodes on a fresh
StateDB.  ``phase2_evidence_eligible`` remains false everywhere.
"""

import sqlite3
import tempfile
import unittest
from pathlib import Path

from anyshare_sync_probe.controlled_runner import (
    ControlledClock,
    ControlledClockError,
    ControlledLocalRun,
    ControlledRunError,
    controlled_event_ref,
    network_interruption_event,
    process_crash_event,
    reserved_attempt_id,
    token_expiry_event,
)
from anyshare_sync_probe.evidence import summarize_request_records
from anyshare_sync_probe.physical_audit import StateDBPhysicalAuditSink


def _hash64(seed: str = "a") -> str:
    if isinstance(seed, int):
        digit = hex(seed)[2:]
    else:
        digit = "0123456789abcdef"[ord(str(seed)[0]) % 16]
    return digit * 64


class ControlledRunnerTestCase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name)
        self.db_path = self.root / "state.sqlite3"

    def tearDown(self):
        self.tmpdir.cleanup()

    def _sink(self, clock, *, node="node_a", run="run-controlled", scenario="scenario-a"):
        return StateDBPhysicalAuditSink(
            self.db_path,
            scenario_id=scenario,
            run_id=run,
            node_id=node,
            clock=clock,
        )

    def _run(self, clock, sink=None):
        sink = sink or self._sink(clock)
        return ControlledLocalRun(
            clock=clock,
            sink=sink,
            scenario_id=sink.scenario_id,
            run_id=sink.run_id,
            node_id=sink.node_id,
        )


class ControlledClockTests(ControlledRunnerTestCase):
    def test_clock_is_strict_monotonic_and_rejects_nonfinite_values(self):
        clock = ControlledClock(10.0)
        self.assertEqual(clock(), 10.0)
        self.assertEqual(clock.advance(5.0), 15.0)
        with self.assertRaises(ControlledClockError):
            clock.advance(-1.0)
        with self.assertRaises(ControlledClockError):
            clock.set(14.0)
        with self.assertRaises(ControlledRunError):
            clock.advance(float("nan"))
        with self.assertRaises(ControlledRunError):
            ControlledClock(float("inf"))


class RegistryAuthorityTests(ControlledRunnerTestCase):
    def test_event_is_registered_before_start_and_read_back_exactly(self):
        clock = ControlledClock(100.0)
        run = self._run(clock)
        event = network_interruption_event(
            event_id="net-1",
            scenario_id="scenario-a",
            run_id="run-controlled",
            node_id="node_a",
            injection_evidence_sha256=_hash64("b"),
            T_event_start=100.0,
            T_event_external_recovery=110.0,
            T_event_recovery=111.0,
        )
        registered = run.pre_register([event])
        self.assertEqual(registered[0]["event_id"], "net-1")
        self.assertEqual(registered[0]["pre_registered"], True)
        self.assertEqual(
            registered[0]["T_event_deadline"],
            registered[0]["T_event_external_recovery"] + 600.0,
        )
        self.assertEqual(
            registered[0]["T_event_observation_cutoff"],
            registered[0]["T_event_deadline"],
        )
        exported = run.assert_registry_authoritative()
        self.assertEqual(
            exported["http_physical"]["controlled_events"],
            list(registered),
        )

    def test_duplicate_events_and_post_start_registration_fail_closed(self):
        clock = ControlledClock(100.0)
        run = self._run(clock)
        event = network_interruption_event(
            event_id="net-1",
            scenario_id="scenario-a",
            run_id="run-controlled",
            node_id="node_a",
            injection_evidence_sha256=_hash64("c"),
            T_event_start=100.0,
            T_event_external_recovery=110.0,
        )
        run.pre_register([event])
        with self.assertRaises(ControlledRunError):
            run.pre_register([event])
        run.start()
        other = network_interruption_event(
            event_id="net-2",
            scenario_id="scenario-a",
            run_id="run-controlled",
            node_id="node_a",
            injection_evidence_sha256=_hash64("d"),
            T_event_start=200.0,
            T_event_external_recovery=210.0,
        )
        with self.assertRaises(ControlledRunError):
            run.pre_register([other])

    def test_unowned_or_malformed_events_fail_closed_before_the_run(self):
        clock = ControlledClock(100.0)
        run = self._run(clock)
        unowned = network_interruption_event(
            event_id="net-other",
            scenario_id="scenario-a",
            run_id="run-other",
            node_id="node_a",
            injection_evidence_sha256=_hash64(),
            T_event_start=100.0,
            T_event_external_recovery=110.0,
        )
        with self.assertRaises(ControlledRunError):
            run.pre_register([unowned])
        malformed = dict(unowned, run_id="run-controlled", event_id="net-malformed")
        malformed.pop("duration_seconds")
        with self.assertRaises(ControlledRunError):
            run.pre_register([malformed])
        forged = dict(unowned, run_id="run-controlled", event_id="net-forged")
        forged["pre_registered"] = False
        with self.assertRaises(ControlledRunError):
            run.pre_register([forged])
        self.assertEqual(run.assert_registry_authoritative()["http_physical"]["controlled_events"], [])

    def test_episodes_cannot_begin_before_start_or_reference_unknown_event(self):
        clock = ControlledClock(100.0)
        run = self._run(clock)
        event = network_interruption_event(
            event_id="net-1",
            scenario_id="scenario-a",
            run_id="run-controlled",
            node_id="node_a",
            injection_evidence_sha256=_hash64("e"),
            T_event_start=100.0,
            T_event_external_recovery=110.0,
        )
        with self.assertRaises(ControlledRunError):
            run.begin(
                endpoint_category="directory_list",
                operation="directory_list",
                method="POST",
                side_effecting=False,
                T_u_start=105.0,
            )
        run.pre_register([event])
        run.start()
        with self.assertRaises(ControlledRunError):
            run.begin(
                endpoint_category="directory_list",
                operation="directory_list",
                method="POST",
                side_effecting=False,
                controlled_event_id="missing-event",
                T_u_start=105.0,
            )

    def test_controlled_episode_cannot_widen_the_event_endpoint(self):
        clock = ControlledClock(100.0)
        run = self._run(clock)
        event = network_interruption_event(
            event_id="net-1",
            scenario_id="scenario-a",
            run_id="run-controlled",
            node_id="node_a",
            injection_evidence_sha256=_hash64("w"),
            T_event_start=100.0,
            T_event_external_recovery=110.0,
        )
        run.pre_register([event])
        run.start()
        with self.assertRaises(ControlledRunError):
            run.begin(
                endpoint_category="quota",
                operation="quota",
                method="GET",
                side_effecting=False,
                controlled_event_id="net-1",
                T_u_start=105.0,
            )

    def test_extra_event_registered_directly_after_start_fails_closed(self):
        clock = ControlledClock(100.0)
        run = self._run(clock)
        event = network_interruption_event(
            event_id="net-1",
            scenario_id="scenario-a",
            run_id="run-controlled",
            node_id="node_a",
            injection_evidence_sha256=_hash64("u"),
            T_event_start=100.0,
            T_event_external_recovery=110.0,
        )
        run.pre_register([event])
        run.start()
        clock.set(105.0)
        handle = run.begin(
            endpoint_category="directory_list",
            operation="directory_list",
            method="POST",
            side_effecting=False,
            controlled_event_id="net-1",
            T_u_start=105.0,
        )
        clock.set(105.1)
        run.finish(
            handle,
            result="network_transient",
            status_code=None,
            error_kind="network_transient",
        )
        clock.set(110.0)
        run.fire_external_recovery("net-1")
        extra = network_interruption_event(
            event_id="net-extra",
            scenario_id="scenario-a",
            run_id="run-controlled",
            node_id="node_a",
            injection_evidence_sha256=_hash64("v"),
            T_event_start=200.0,
            T_event_external_recovery=210.0,
        )
        run.sink.register_controlled_event(extra)
        with self.assertRaises(ControlledRunError) as raised:
            run.verify()
        self.assertIn("unplanned controlled event", str(raised.exception))
        self.assertTrue(run.fail_closed)


class NetworkInterruptionRunnerTests(ControlledRunnerTestCase):
    def _event_and_run(self, external_recovery=110.0, start=100.0):
        clock = ControlledClock(start)
        sink = self._sink(clock)
        run = self._run(clock, sink)
        event = network_interruption_event(
            event_id="net-1",
            scenario_id="scenario-a",
            run_id="run-controlled",
            node_id="node_a",
            injection_evidence_sha256=_hash64("f"),
            T_event_start=start,
            T_event_external_recovery=external_recovery,
            T_event_recovery=external_recovery + 1.0,
            status_confirmation_monotonic=external_recovery + 1.0,
        )
        run.pre_register([event])
        run.start()
        return run, event, clock

    def _fail_episode(self, run, clock, at):
        clock.set(at)
        handle = run.begin(
            endpoint_category="directory_list",
            operation="directory_list",
            method="POST",
            side_effecting=False,
            controlled_event_id="net-1",
            T_u_start=at,
        )
        clock.set(at + 0.1)
        run.finish(
            handle,
            result="network_transient",
            status_code=None,
            error_kind="network_transient",
        )

    def test_windowed_failures_are_ec_and_post_recovery_success_is_plain(self):
        run, _event, clock = self._event_and_run()
        self._fail_episode(run, clock, 102.0)
        self._fail_episode(run, clock, 108.0)
        clock.set(110.0)
        run.fire_external_recovery("net-1")
        clock.set(110.5)
        recovered = run.begin(
            endpoint_category="directory_list",
            operation="directory_list",
            method="POST",
            side_effecting=False,
            T_u_start=110.5,
        )
        clock.set(110.6)
        run.finish(
            recovered,
            result="ok",
            status_code=200,
            status_confirm_result="confirmed",
        )
        summary = run.verify()
        self.assertEqual(summary["request_class_counts"]["E_c"], 2)
        self.assertEqual(summary["request_class_counts"]["success"], 1)
        self.assertEqual(summary["request_class_counts"]["E_u"], 0)
        self.assertEqual(summary["request_class_counts"]["U_unknown"], 0)
        self.assertEqual(summary["request_class_counts"]["other_zero"], 0)
        self.assertEqual(summary["referenced_event_ids"], ["net-1"])
        self.assertFalse(summary["phase2_evidence_eligible"])
        exported = summary["exported_node"]["http_physical"]
        self.assertEqual(exported["audit_level"], "complete")

    def test_request_starting_at_external_recovery_is_not_ec(self):
        run, event, clock = self._event_and_run()
        self._fail_episode(run, clock, 105.0)
        clock.set(110.0)
        run.fire_external_recovery("net-1")
        boundary = run.begin(
            endpoint_category="directory_list",
            operation="directory_list",
            method="POST",
            side_effecting=False,
            T_u_start=110.0,
        )
        clock.set(110.2)
        run.finish(
            boundary,
            result="http_error",
            status_code=500,
            error_kind=None,
        )
        with self.assertRaises(ControlledRunError) as raised:
            run.verify()
        self.assertTrue(run.fail_closed)
        self.assertIn("zero_budget_status='fail'", str(raised.exception))
        exported = run.sink.export_node()["http_physical"]
        summary = summarize_request_records(
            exported["request_records"],
            declared_d_u=len(exported["request_records"]),
            controlled_events=exported["controlled_events"],
        )
        self.assertEqual(summary["request_class_counts"]["E_c"], 1)
        self.assertEqual(summary["request_class_counts"]["other_zero"], 1)
        # The pre-registered half-open window must not extend to recovery.
        ec = [
            record
            for record in summary["request_records"]
            if record["request_class"] == "E_c"
        ]
        self.assertEqual(len(ec), 1)
        self.assertLess(ec[0]["T_u_start"], float(event["T_event_external_recovery"]))

    def test_refusing_a_controlled_episode_at_external_recovery_fails_closed(self):
        run, _event, clock = self._event_and_run()
        self._fail_episode(run, clock, 105.0)
        clock.set(110.0)
        run.fire_external_recovery("net-1")
        with self.assertRaises(ControlledRunError):
            run.begin(
                endpoint_category="directory_list",
                operation="directory_list",
                method="POST",
                side_effecting=False,
                controlled_event_id="net-1",
                T_u_start=110.0,
            )

    def test_network_event_without_explicit_external_recovery_fails_closed(self):
        run, _event, clock = self._event_and_run()
        self._fail_episode(run, clock, 105.0)
        clock.set(600.0)
        with self.assertRaises(ControlledRunError) as raised:
            run.verify()
        self.assertIn("explicit external recovery", str(raised.exception))
        self.assertTrue(run.fail_closed)

    def test_registered_but_never_referenced_event_fails_closed(self):
        clock = ControlledClock(100.0)
        run = self._run(clock)
        first = network_interruption_event(
            event_id="net-1",
            scenario_id="scenario-a",
            run_id="run-controlled",
            node_id="node_a",
            injection_evidence_sha256=_hash64("1"),
            T_event_start=100.0,
            T_event_external_recovery=110.0,
        )
        second = network_interruption_event(
            event_id="net-2",
            scenario_id="scenario-a",
            run_id="run-controlled",
            node_id="node_a",
            injection_evidence_sha256=_hash64("2"),
            T_event_start=200.0,
            T_event_external_recovery=210.0,
        )
        run.pre_register([first, second])
        run.start()
        clock.set(102.0)
        handle = run.begin(
            endpoint_category="directory_list",
            operation="directory_list",
            method="POST",
            side_effecting=False,
            controlled_event_id="net-1",
            T_u_start=102.0,
        )
        clock.set(102.1)
        run.finish(
            handle,
            result="network_transient",
            status_code=None,
            error_kind="network_transient",
        )
        clock.set(110.0)
        run.fire_external_recovery("net-1")
        clock.set(210.0)
        run.fire_external_recovery("net-2")
        with self.assertRaises(ControlledRunError) as raised:
            run.verify()
        self.assertIn("never referenced", str(raised.exception))

    def test_external_recovery_after_deadline_or_double_fire_is_rejected(self):
        with self.assertRaises(ControlledRunError):
            network_interruption_event(
                event_id="net-late",
                scenario_id="scenario-a",
                run_id="run-controlled",
                node_id="node_a",
                injection_evidence_sha256=_hash64("9"),
                T_event_start=100.0,
                T_event_external_recovery=100.0 + 600.0 + 0.1,
            )
        run, _event, clock = self._event_and_run()
        clock.set(110.0)
        run.fire_external_recovery("net-1")
        clock.set(110.0)
        with self.assertRaises(ControlledRunError):
            run.fire_external_recovery("net-1")

    def test_fire_must_happen_at_declared_recovery_instant(self):
        run, _event, clock = self._event_and_run()
        clock.set(109.0)
        with self.assertRaises(ControlledRunError):
            run.fire_external_recovery("net-1")
        self.assertFalse(run.fail_closed)


class TokenExpiryRunnerTests(ControlledRunnerTestCase):
    def test_first_401_exactly_once_refresh_and_one_retry_close_within_deadline(self):
        clock = ControlledClock(200.0)
        sink = self._sink(clock)
        run = self._run(clock, sink)
        first_id = reserved_attempt_id(sink)
        event = token_expiry_event(
            event_id="token-1",
            scenario_id="scenario-a",
            run_id="run-controlled",
            node_id="node_a",
            injection_evidence_sha256=_hash64("t"),
            endpoint_category="probe_upload",
            first401_attempt_ref=first_id,
            T_event_start=200.0,
            window_end=205.0,
            recovery_monotonic=206.0,
            status_confirmation_monotonic=206.0,
        )
        run.pre_register([event])
        run.start()

        first = run.begin(
            endpoint_category="probe_upload",
            operation="dupload",
            method="POST",
            side_effecting=True,
            controlled_event_id="token-1",
            T_u_start=201.0,
        )
        self.assertEqual(first, first_id)
        clock.set(201.1)
        run.finish(
            first,
            result="http_error",
            status_code=401,
            error_kind=None,
            T_u_status_confirm=201.1,
            status_confirm_result="confirmed",
        )

        refresh = run.begin(
            endpoint_category="token_refresh",
            operation="refresh",
            method="GET",
            side_effecting=False,
            controlled_event_id="token-1",
            T_u_start=202.0,
        )
        clock.set(202.1)
        run.finish(
            refresh,
            result="ok",
            status_code=200,
        )

        retry = run.begin(
            endpoint_category="probe_upload",
            operation="dupload",
            method="POST",
            side_effecting=True,
            controlled_event_id="token-1",
            T_u_start=203.0,
        )
        clock.set(203.1)
        run.finish(
            retry,
            result="ok",
            status_code=200,
        )

        summary = run.verify()
        self.assertEqual(summary["request_class_counts"]["E_c"], 1)
        self.assertEqual(summary["request_class_counts"]["success"], 2)
        self.assertEqual(summary["request_class_counts"]["other_zero"], 0)
        self.assertEqual(summary["initial_unknown_count"], 0)
        for record in summary["request_records"]:
            self.assertEqual(
                record["controlled_event_ref"],
                {
                    "event_id": "token-1",
                    "kind": "token_expiry",
                    "pre_registered": True,
                    "injection_evidence_sha256": _hash64("t"),
                },
            )

    def test_unexpected_401_without_event_is_other_zero_not_ec(self):
        clock = ControlledClock(300.0)
        run = self._run(clock)
        run.start()
        handle = run.begin(
            endpoint_category="probe_upload",
            operation="dupload",
            method="POST",
            side_effecting=True,
            T_u_start=301.0,
        )
        clock.set(301.1)
        run.finish(
            handle,
            result="http_error",
            status_code=401,
            error_kind=None,
            T_u_status_confirm=301.1,
            status_confirm_result="confirmed",
        )
        with self.assertRaises(ControlledRunError) as raised:
            run.verify()
        self.assertTrue(run.fail_closed)
        self.assertIn("zero_budget_status='fail'", str(raised.exception))
        exported = run.sink.export_node()["http_physical"]
        summary = summarize_request_records(
            exported["request_records"],
            declared_d_u=len(exported["request_records"]),
            controlled_events=exported["controlled_events"],
        )
        self.assertEqual(summary["request_class_counts"]["other_zero"], 1)
        self.assertEqual(summary["request_class_counts"]["E_c"], 0)
        self.assertEqual(summary["zero_budget_status"], "fail")

    def test_second_refresh_or_recovery_after_deadline_fails_closed(self):
        clock = ControlledClock(400.0)
        sink = self._sink(clock)
        run = self._run(clock, sink)
        first_id = reserved_attempt_id(sink)
        event = token_expiry_event(
            event_id="token-overrun",
            scenario_id="scenario-a",
            run_id="run-controlled",
            node_id="node_a",
            injection_evidence_sha256=_hash64("o"),
            endpoint_category="probe_upload",
            first401_attempt_ref=first_id,
            T_event_start=400.0,
            window_end=405.0,
            recovery_monotonic=406.0,
            status_confirmation_monotonic=406.0,
        )
        run.pre_register([event])
        run.start()

        first = run.begin(
            endpoint_category="probe_upload",
            operation="dupload",
            method="POST",
            side_effecting=True,
            controlled_event_id="token-overrun",
            T_u_start=401.0,
        )
        clock.set(401.1)
        run.finish(
            first,
            result="http_error",
            status_code=401,
            error_kind=None,
            T_u_status_confirm=401.1,
            status_confirm_result="confirmed",
        )
        refresh_1 = run.begin(
            endpoint_category="token_refresh",
            operation="refresh",
            method="GET",
            side_effecting=False,
            controlled_event_id="token-overrun",
            T_u_start=402.0,
        )
        clock.set(402.1)
        run.finish(refresh_1, result="ok", status_code=200)
        refresh_2 = run.begin(
            endpoint_category="token_refresh",
            operation="refresh",
            method="GET",
            side_effecting=False,
            controlled_event_id="token-overrun",
            T_u_start=403.0,
        )
        clock.set(403.1)
        run.finish(refresh_2, result="ok", status_code=200)
        with self.assertRaises(ControlledRunError):
            run.verify()
        self.assertTrue(run.fail_closed)


class ProcessCrashRunnerTests(ControlledRunnerTestCase):
    def test_crash_unknown_kept_and_ec_only_with_bounded_present_confirmation(self):
        clock = ControlledClock(500.0)
        sink = self._sink(clock)
        run = self._run(clock, sink)
        attempt_id = reserved_attempt_id(sink)
        event = process_crash_event(
            event_id="crash-1",
            scenario_id="scenario-a",
            run_id="run-controlled",
            node_id="node_a",
            injection_evidence_sha256=_hash64("p"),
            crash_phase="after_remote_commit_before_local_state",
            request_attempt_ref=attempt_id,
            T_event_start=500.0,
            recovery_monotonic=502.0,
            status_confirmation_monotonic=502.0,
            status_confirm_result="present_valid",
        )
        run.pre_register([event])
        run.start()
        handle = run.begin(
            endpoint_category="probe_upload",
            operation="dupload",
            method="POST",
            side_effecting=True,
            controlled_event_id="crash-1",
            T_u_start=500.0,
        )
        self.assertEqual(handle, attempt_id)
        clock.set(502.0)
        run.finish(
            handle,
            result="unknown",
            status_code=None,
            error_kind="unknown",
            outcome_pending="unknown",
            T_u_status_confirm=502.0,
            status_confirm_result="present_valid",
        )
        summary = run.verify()
        self.assertEqual(summary["request_class_counts"]["E_c"], 1)
        self.assertEqual(summary["request_class_counts"]["U_unknown"], 0)
        self.assertEqual(summary["initial_unknown_controlled_count"], 1)
        self.assertEqual(summary["initial_unknown_uncontrolled_count"], 0)
        record = summary["request_records"][0]
        self.assertEqual(record["outcome_pending"], "unknown")
        self.assertEqual(record["controlled_event_ref"]["event_id"], "crash-1")

    def test_crash_without_bounded_confirmation_fails_closed(self):
        clock = ControlledClock(600.0)
        sink = self._sink(clock)
        run = self._run(clock, sink)
        attempt_id = reserved_attempt_id(sink)
        event = process_crash_event(
            event_id="crash-noconfirm",
            scenario_id="scenario-a",
            run_id="run-controlled",
            node_id="node_a",
            injection_evidence_sha256=_hash64("n"),
            crash_phase="before_send",
            request_attempt_ref=attempt_id,
            T_event_start=600.0,
            recovery_monotonic=602.0,
            status_confirmation_monotonic=602.0,
            status_confirm_result="absent_confirmed",
        )
        run.pre_register([event])
        run.start()
        handle = run.begin(
            endpoint_category="probe_upload",
            operation="dupload",
            method="POST",
            side_effecting=True,
            controlled_event_id="crash-noconfirm",
            T_u_start=600.0,
        )
        clock.set(602.0)
        run.finish(
            handle,
            result="unknown",
            status_code=None,
            error_kind="unknown",
            outcome_pending="unknown",
        )
        with self.assertRaises(ControlledRunError):
            run.verify()
        self.assertTrue(run.fail_closed)

    def test_event_cannot_fabricate_crash_phase_or_correctness_flags(self):
        clock = ControlledClock(700.0)
        run = self._run(clock)
        with self.assertRaises(ControlledRunError):
            process_crash_event(
                event_id="crash-bad-phase",
                scenario_id="scenario-a",
                run_id="run-controlled",
                node_id="node_a",
                injection_evidence_sha256=_hash64("q"),
                crash_phase="during_replay",
                request_attempt_ref="node_a-http-attempt-00000001",
                T_event_start=700.0,
                recovery_monotonic=702.0,
                status_confirmation_monotonic=702.0,
            )
        bad = process_crash_event(
            event_id="crash-flags",
            scenario_id="scenario-a",
            run_id="run-controlled",
            node_id="node_a",
            injection_evidence_sha256=_hash64("r"),
            crash_phase="ack_processing",
            request_attempt_ref="node_a-http-attempt-00000001",
            T_event_start=700.0,
            recovery_monotonic=702.0,
            status_confirmation_monotonic=702.0,
        )
        bad["no_duplicate"] = False
        with self.assertRaises(ControlledRunError):
            run.pre_register([bad])


class ExportAndReferenceTests(ControlledRunnerTestCase):
    def test_export_is_raw_and_never_emits_phase2_eligibility(self):
        clock = ControlledClock(100.0)
        sink = self._sink(clock)
        run = self._run(clock, sink)
        event = network_interruption_event(
            event_id="net-export",
            scenario_id="scenario-a",
            run_id="run-controlled",
            node_id="node_a",
            injection_evidence_sha256=_hash64("x"),
            T_event_start=100.0,
            T_event_external_recovery=110.0,
        )
        run.pre_register([event])
        run.start()
        clock.set(105.0)
        handle = run.begin(
            endpoint_category="directory_list",
            operation="directory_list",
            method="POST",
            side_effecting=False,
            controlled_event_id="net-export",
            T_u_start=105.0,
        )
        clock.set(105.1)
        run.finish(
            handle,
            result="network_transient",
            status_code=None,
            error_kind="network_transient",
        )
        clock.set(110.0)
        run.fire_external_recovery("net-export")
        exported = run.assert_registry_authoritative()["http_physical"]
        raw = exported["request_records"][0]
        self.assertEqual(raw["network_sent"], True)
        self.assertNotIn("request_class", raw)
        self.assertEqual(raw["controlled_event_ref"], controlled_event_ref(event))
        self.assertEqual(exported["audit_level"], "complete")
        summary = run.verify()
        self.assertEqual(summary["phase2_matrix_status"], "blocked")
        self.assertEqual(summary["phase2_status"], "blocked")
        self.assertFalse(summary["phase2_evidence_eligible"])
        self.assertFalse(any(
            record.get("phase2_evidence_eligible") is True
            for record in exported["request_records"]
        ))


if __name__ == "__main__":
    unittest.main()
