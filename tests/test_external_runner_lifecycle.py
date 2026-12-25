import unittest
import tempfile
import importlib.util
import json
import sqlite3
import struct
import ctypes
from contextlib import closing
from pathlib import Path
from unittest import mock

from anyshare_sync_probe import phase2_runner
from anyshare_sync_probe.phase2_runner import (
    ExternalOnlyRunConfig,
    ExternalOnlyRunError,
    MIN_RUN_SECONDS,
    MAX_PROBE_INTERVAL_SECONDS,
    prepare_external_only_run,
    record_external_recovery_event,
    recover_external_only,
    run_external_only,
)
from anyshare_sync_probe.service import ProbeService
from anyshare_sync_probe.transport import LocalDirectoryTransport


RFC8785_AVAILABLE = importlib.util.find_spec("rfc8785") is not None


class _GuardedLocalTransport(LocalDirectoryTransport):
    """Local test double with the same empty-root boundary as web transport."""

    def assert_empty_root(self):
        entries = tuple(self.root.iterdir()) if self.root.exists() else ()
        if entries:
            raise RuntimeError("remote run root is not empty")
        return {"root_dirs": 0, "root_files": 0, "root_empty": True}


class _RecordingGuardedLocalTransport(_GuardedLocalTransport):
    """Local transport that records the first-write safety boundary."""

    def __init__(self, root):
        super().__init__(root)
        self.events = []

    def assert_empty_root(self):
        self.events.append("assert_empty_root")
        return super().assert_empty_root()

    def assert_layout(self):
        self.events.append("assert_layout")
        root_listing = tuple(self.root.iterdir()) if self.root.exists() else ()
        if not root_listing:
            raise RuntimeError("remote probe layout is missing")
        return {"layout_verified": True}

    def ensure_layout(self):
        self.events.append("ensure_layout")
        return super().ensure_layout()

    def exists(self, relative_path):
        self.events.append("exists")
        return super().exists(relative_path)

    def read_bytes(self, relative_path):
        self.events.append("read_bytes")
        return super().read_bytes(relative_path)

    def write_bytes(self, relative_path, data):
        self.events.append("write_bytes")
        return super().write_bytes(relative_path, data)


class _FakeDarwinSysctl:
    def __init__(self, boot_time):
        self.boot_time = boot_time

    def __call__(self, name, output, size, _old_value, _old_length):
        name = name.decode("ascii")
        if name == "kern.bootsessionuuid":
            return -1
        if name != "kern.boottime":
            return -1
        size_pointer = ctypes.cast(size, ctypes.POINTER(ctypes.c_size_t))
        if output is None:
            size_pointer[0] = len(self.boot_time)
            return 0
        ctypes_size = int(size_pointer[0])
        if ctypes_size != len(self.boot_time):
            return -1
        ctypes.memmove(output, self.boot_time, len(self.boot_time))
        size_pointer[0] = len(self.boot_time)
        return 0


class _FakeDarwinLibC:
    def __init__(self, boot_time):
        self.sysctlbyname = _FakeDarwinSysctl(boot_time)


class _FakeNtQuery:
    def __init__(self, payload, *, status=0, return_length=32):
        self.payload = payload
        self.status = status
        self.return_length = return_length

    def __call__(self, _system_information_class, output, _length, returned):
        returned_pointer = ctypes.cast(returned, ctypes.POINTER(ctypes.c_uint32))
        returned_pointer[0] = self.return_length
        ctypes.memmove(output, self.payload, min(len(self.payload), 32))
        return self.status


class _FakeNtDll:
    def __init__(self, query):
        self.NtQuerySystemInformation = query


class _Service:
    evidence_mode = True
    evidence_scenario_id = "single_external"
    evidence_run_id = "run-20260910-001"
    node_id = "external"

    def __init__(self, *, root_empty=True):
        self.calls = []
        self.root_empty = root_empty
        self._context = tempfile.TemporaryDirectory()
        self.db_path = Path(self._context.name) / "probe_state.sqlite3"
        self.clock = 0.0
        self.boot_id = "fixture-boot"
        self.wall_origin = 1_700_000_000.0

    def monotonic_now(self):
        return self.clock

    def now_utc_iso(self):
        return "2026-09-10T00:00:00Z"

    def wall_time_now(self):
        return self.wall_origin + self.clock

    def prepare_local_layout(self):
        self.calls.append("local")

    def prepare_remote_layout_after_empty_root(self):
        self.calls.append("remote")
        return {"root_empty": self.root_empty, "remote_layout_created": self.root_empty}


class _ScheduledService(_Service):
    def __init__(self, *, db_path, phase="new"):
        super().__init__()
        self.db_path = Path(db_path)
        self.send_calls = []
        self.process_calls = 0
        self.phase = phase
        self.finished = False
        self.clock_generation = "g1"
        self._run_root_fingerprint = "a" * 64

    def prepare_local_layout(self):
        self.calls.append("local")

    def prepare_remote_layout_after_empty_root(self):
        self.calls.append("remote")
        return {"root_empty": True, "remote_layout_created": True}

    def prepare_existing_remote_layout_for_resume(self):
        self.calls.append("resume-remote")
        return {"layout_verified": True}

    def send_probe(self, *, peer_node, payload_size):
        self.send_calls.append((peer_node, payload_size))
        return {"ok": True}

    def process_once(self):
        self.process_calls += 1
        return {"acks_seen": 1 if self.phase == "recover" and self.process_calls == 1 else 0}

    def summary(self):
        return {
            "run_status": "open",
            "logical_pending_total": 0,
            "duplicate_acked_total": 0,
        }

    def finish_evidence(self):
        self.finished = True


class _StrictScheduledService(_ScheduledService):
    """Deterministic strict runner fixture with service-owned boundaries."""

    strict_external_runner = True

    def __init__(self, *, db_path, phase="active", duplicate=False):
        super().__init__(db_path=db_path, phase=phase)
        self._run_root_fingerprint = "a" * 64
        self._logical_ids = []
        self._recovery_fact_batches = []
        self._duplicate = duplicate
        self.recovery_context = None

    def send_probe(self, *, peer_node, payload_size):
        result = super().send_probe(peer_node=peer_node, payload_size=payload_size)
        self._logical_ids.append(f"logical-{len(self._logical_ids) + 1}")
        return result

    def freeze_external_pending(self, boundary_monotonic):
        return {
            "boundary_monotonic": boundary_monotonic,
            "logical_message_ids": tuple(self._logical_ids),
            "run_root_fingerprint": self._run_root_fingerprint,
        }

    def prepare_existing_remote_layout_for_resume(self):
        self.calls.append("resume-remote")
        return {"layout_verified": True}

    def quota_sample(self, sample_role, sample_time_monotonic):
        return {
            "sample_role": sample_role,
            "sample_time_monotonic": sample_time_monotonic,
            "quota_used": 1024 * 1024,
            "quota_free": 200 * 1024 * 1024,
        }

    def begin_external_recovery_observation(
        self, frozen_pending, *, boundary_monotonic, deadline_monotonic
    ):
        self.recovery_context = (
            tuple(frozen_pending), boundary_monotonic, deadline_monotonic
        )

    def process_once(self):
        self.process_calls += 1
        if self.phase != "recover":
            return {}
        if self._recovery_fact_batches:
            return {"ack_facts": self._recovery_fact_batches.pop(0)}
        return {"ack_facts": []}

    def external_recovery_summary(self, frozen_pending):
        return {
            "logical_pending_total": 0,
            "duplicate_acked_total": 1 if self._duplicate else 0,
            "U_unknown": 0,
            "run_status": "open",
        }


class _ContinuityScheduledService(_StrictScheduledService):
    """Strict fixture with a deterministic wall/monotonic origin."""

    def __init__(
        self,
        *,
        db_path,
        phase="active",
        wall_origin=1_700_000_000.0,
        boot_id="boot-A",
    ):
        super().__init__(db_path=db_path, phase=phase)
        self.wall_origin = float(wall_origin)
        self.boot_id = boot_id

    def wall_time_now(self):
        return self.wall_origin + self.clock


class ExternalRunnerScheduleContractsTestCase(unittest.TestCase):
    def test_production_defaults_meet_baseline_schedule(self):
        config = ExternalOnlyRunConfig(run_id="run-20260910-001")
        self.assertEqual(config.logical_probe_count, 100)
        self.assertGreaterEqual(config.duration_seconds, 8 * 60 * 60)
        self.assertLessEqual(config.probe_interval_seconds, 300)
        self.assertFalse(config.redacted_metadata()["retry_new_name"])

    def test_short_or_sparse_production_plan_is_rejected(self):
        with self.assertRaises(ExternalOnlyRunError):
            ExternalOnlyRunConfig(run_id="run", duration_seconds=60)
        with self.assertRaises(ExternalOnlyRunError):
            ExternalOnlyRunConfig(run_id="run", probe_interval_seconds=301)
        with self.assertRaises(ExternalOnlyRunError):
            ExternalOnlyRunConfig(run_id="run", logical_probe_count=99)
        with self.assertRaises(ExternalOnlyRunError):
            ExternalOnlyRunConfig(run_id="run", poll_interval_seconds=301)

    def test_send_schedule_is_strictly_inside_the_half_open_window(self):
        interval = MIN_RUN_SECONDS / 99
        with self.assertRaises(ExternalOnlyRunError):
            ExternalOnlyRunConfig(
                run_id="run",
                duration_seconds=MIN_RUN_SECONDS,
                probe_interval_seconds=interval,
            )
        # The configured polling limit is independent from the send cadence.
        self.assertLessEqual(MAX_PROBE_INTERVAL_SECONDS, 300)

    def test_strict_scheduler_missed_tick_fails_closed_without_catch_up_send(self):
        with tempfile.TemporaryDirectory() as tmp:
            service = _StrictScheduledService(db_path=Path(tmp) / "state.sqlite3")
            config = ExternalOnlyRunConfig(
                run_id="run-20260910-001", run_root_fingerprint="a" * 64
            )

            def skip_tick(_seconds):
                service.clock += 301.0

            with self.assertRaises(ExternalOnlyRunError):
                run_external_only(service, config, sleep_fn=skip_tick)
            self.assertEqual(len(service.send_calls), 1)
            with closing(sqlite3.connect(str(service.db_path))) as conn, conn:
                phase = conn.execute(
                    "SELECT phase FROM phase2_external_run WHERE run_id = ?",
                    (config.run_id,),
                ).fetchone()[0]
            self.assertEqual(phase, "fail_closed")

    def test_strict_scheduler_rejects_post_window_send(self):
        with tempfile.TemporaryDirectory() as tmp:
            service = _StrictScheduledService(db_path=Path(tmp) / "state.sqlite3")
            config = ExternalOnlyRunConfig(
                run_id="run-20260910-001", run_root_fingerprint="a" * 64
            )

            def jump_past_window(_seconds):
                service.clock = MIN_RUN_SECONDS + 1.0

            with self.assertRaises(ExternalOnlyRunError):
                run_external_only(service, config, sleep_fn=jump_past_window)
            self.assertEqual(len(service.send_calls), 1)
            self.assertEqual(service.calls[:2], ["local", "remote"])

    def test_physical_request_deadline_cannot_be_shortened(self):
        with self.assertRaises(ExternalOnlyRunError):
            ExternalOnlyRunConfig(run_id="run", ack_wait_timeout_seconds=599)

    def test_strict_run_requires_quota_roles_and_rejects_stale_cadence(self):
        with tempfile.TemporaryDirectory() as tmp:
            service = _StrictScheduledService(db_path=Path(tmp) / "state.sqlite3")
            config = ExternalOnlyRunConfig(
                run_id="run-20260910-001", run_root_fingerprint="a" * 64
            )

            def advance_on_schedule(_seconds):
                service.clock += config.probe_interval_seconds

            result = run_external_only(service, config, sleep_fn=advance_on_schedule)
            self.assertEqual(result["stage_status"], "awaiting_internal_peer_recovery")
            with closing(sqlite3.connect(str(service.db_path))) as conn, conn:
                roles = {
                    row[0]
                    for row in conn.execute(
                        "SELECT DISTINCT sample_role FROM phase2_external_quota_sample "
                        "WHERE run_id = ?",
                        (config.run_id,),
                    )
                }
            self.assertTrue({"start", "before_send", "periodic"} <= roles)

            from anyshare_sync_probe.phase2_runner import _append_quota_sample

            with self.assertRaises(ExternalOnlyRunError):
                _append_quota_sample(
                    service,
                    config,
                    {
                        "sample_role": "periodic",
                        "sample_time_monotonic": service.clock + 901.0,
                        "quota_used": 1024 * 1024,
                        "quota_free": 200 * 1024 * 1024,
                    },
                )

    def test_scheduler_runs_full_monotonic_window_then_persists_peer_boundary(self):
        from anyshare_sync_probe.phase2_runner import run_external_only

        with tempfile.TemporaryDirectory() as tmp:
            config = ExternalOnlyRunConfig(run_id="run-20260910-001")
            service = _ScheduledService(db_path=Path(tmp) / "state.sqlite3")

            def advance(_seconds):
                # Deterministic clock acceleration; the scheduler still uses
                # its requested cadence and never observes wall-clock time.
                service.clock += 300.0

            result = run_external_only(service, config, sleep_fn=advance)
            self.assertEqual(result["stage_status"], "awaiting_internal_peer_recovery")
            self.assertEqual(result["sent_count"], 100)
            self.assertTrue(result["minimum_external_window_satisfied"])
            self.assertEqual(len(service.send_calls), 100)
            with closing(sqlite3.connect(str(Path(tmp) / "state.sqlite3"))) as conn, conn:
                phase, sent_count = conn.execute(
                    "SELECT phase, sent_count FROM phase2_external_run WHERE run_id = ?",
                    (config.run_id,),
                ).fetchone()
            self.assertEqual(phase, "awaiting_internal_peer_recovery")
            self.assertEqual(sent_count, 100)

            record_external_recovery_event(
                service, config, event_id="external-recovery-1",
                recovery_monotonic=service.clock,
            )

            resumed = _ScheduledService(db_path=Path(tmp) / "state.sqlite3", phase="recover")
            resumed.clock = service.clock

            def recover_advance(_seconds):
                resumed.clock += 600.0

            recovered = recover_external_only(
                resumed, config, sleep_fn=recover_advance, max_iterations=10
            )
            self.assertEqual(recovered["stage_status"], "closed_blocked")
            self.assertTrue(recovered["external_recovery_observed"])
            self.assertTrue(resumed.finished)
            self.assertEqual(resumed.send_calls, [])
            with closing(sqlite3.connect(str(Path(tmp) / "state.sqlite3"))) as conn, conn:
                phase, recovery, deadline = conn.execute(
                    "SELECT phase, external_recovery_monotonic, recovery_deadline_monotonic "
                    "FROM phase2_external_run WHERE run_id = ?",
                    (config.run_id,),
                ).fetchone()
            self.assertEqual(phase, "closed_blocked")
            self.assertIsNotNone(recovery)
            self.assertEqual(deadline, recovery + 600.0)

class ExternalRunnerContinuityAndIdentityContractsTestCase(unittest.TestCase):
    @unittest.skipUnless(RFC8785_AVAILABLE, "rfc8785 is required for evidence-mode web fixture")
    def test_strict_run_persists_and_rechecks_remote_root_fingerprint(self):
        with tempfile.TemporaryDirectory() as tmp:
            service = _StrictScheduledService(db_path=Path(tmp) / "state.sqlite3")
            config = ExternalOnlyRunConfig(
                run_id="run-20260910-001",
                run_root_fingerprint=service._run_root_fingerprint,
            )
            prepare_external_only_run(service, config)
            with closing(sqlite3.connect(str(service.db_path))) as conn, conn:
                persisted = conn.execute(
                    "SELECT run_root_fingerprint FROM phase2_external_run WHERE run_id = ?",
                    (config.run_id,),
                ).fetchone()[0]
            self.assertEqual(persisted, service._run_root_fingerprint)

            service._run_root_fingerprint = "b" * 64
            with self.assertRaises(ExternalOnlyRunError):
                prepare_external_only_run(service, config, resume=True)
            self.assertNotIn("resume-remote", service.calls)

    def test_runner_continuity_allows_cross_cli_resume_on_same_origin(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "state.sqlite3"
            config = ExternalOnlyRunConfig(
                run_id="run-20260910-001", run_root_fingerprint="a" * 64
            )
            first = _ContinuityScheduledService(db_path=db_path)

            def advance(_seconds):
                first.clock += config.probe_interval_seconds

            external = run_external_only(first, config, sleep_fn=advance)
            boundary = external["external_recovery_boundary_monotonic"]
            resumed = _ContinuityScheduledService(db_path=db_path)
            resumed.clock = boundary
            result = run_external_only(resumed, config, resume=True)
            self.assertEqual(result["stage_status"], "awaiting_internal_peer_recovery")
            self.assertEqual(resumed.clock_generation, "g1")
            with closing(sqlite3.connect(str(db_path))) as conn, conn:
                row = conn.execute(
                    "SELECT clock_origin_wall_seconds, "
                    "clock_origin_monotonic_seconds, "
                    "clock_origin_wall_minus_monotonic "
                    "FROM phase2_external_run WHERE run_id = ?",
                    (config.run_id,),
                ).fetchone()
                marker_json = conn.execute(
                    "SELECT value FROM state_meta WHERE key = ?",
                    ("phase2_external_runner_continuity",),
                ).fetchone()[0]
            self.assertEqual(row[0] - row[1], row[2])
            marker = json.loads(marker_json)
            self.assertEqual(marker["boot_id"], "boot-A")
            self.assertNotIn("session_id", marker)

    def test_runner_continuity_rejects_boot_identity_change_even_after_boundary(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "state.sqlite3"
            config = ExternalOnlyRunConfig(
                run_id="run-20260910-001", run_root_fingerprint="a" * 64
            )
            first = _ContinuityScheduledService(db_path=db_path)

            def advance(_seconds):
                first.clock += config.probe_interval_seconds

            external = run_external_only(first, config, sleep_fn=advance)
            boundary = external["external_recovery_boundary_monotonic"]
            # The numeric monotonic value is ahead of the old boundary, but a
            # different OS boot identity must still fail closed.
            resumed = _ContinuityScheduledService(
                db_path=db_path, wall_origin=1_700_000_100.0, boot_id="boot-B"
            )
            resumed.clock = boundary + 1.0
            with self.assertRaises(ExternalOnlyRunError):
                run_external_only(resumed, config, resume=True)
            self.assertNotIn("resume-remote", resumed.calls)
            with closing(sqlite3.connect(str(db_path))) as conn, conn:
                phase = conn.execute(
                    "SELECT phase FROM phase2_external_run WHERE run_id = ?",
                    (config.run_id,),
                ).fetchone()[0]
            self.assertEqual(phase, "fail_closed")

    def test_runner_continuity_rejects_monotonic_reset(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "state.sqlite3"
            config = ExternalOnlyRunConfig(
                run_id="run-20260910-001", run_root_fingerprint="a" * 64
            )
            first = _ContinuityScheduledService(db_path=db_path)

            def advance(_seconds):
                first.clock += config.probe_interval_seconds

            run_external_only(first, config, sleep_fn=advance)
            resumed = _ContinuityScheduledService(db_path=db_path)
            resumed.clock = 0.0
            with self.assertRaises(ExternalOnlyRunError):
                run_external_only(resumed, config, resume=True)
            with closing(sqlite3.connect(str(db_path))) as conn, conn:
                phase = conn.execute(
                    "SELECT phase FROM phase2_external_run WHERE run_id = ?",
                    (config.run_id,),
                ).fetchone()[0]
            self.assertEqual(phase, "fail_closed")

    def test_runner_continuity_rejects_wall_origin_drift_before_resume_remote_call(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "state.sqlite3"
            config = ExternalOnlyRunConfig(
                run_id="run-20260910-001", run_root_fingerprint="a" * 64
            )
            first = _ContinuityScheduledService(db_path=db_path)

            def advance(_seconds):
                first.clock += config.probe_interval_seconds

            external = run_external_only(first, config, sleep_fn=advance)
            boundary = external["external_recovery_boundary_monotonic"]
            resumed = _ContinuityScheduledService(
                db_path=db_path, wall_origin=1_700_000_100.0, boot_id="boot-A"
            )
            resumed.clock = boundary
            with self.assertRaises(ExternalOnlyRunError):
                run_external_only(resumed, config, resume=True)
            self.assertEqual(resumed.calls, [])
            self.assertEqual(resumed.process_calls, 0)
            with closing(sqlite3.connect(str(db_path))) as conn, conn:
                phase = conn.execute(
                    "SELECT phase FROM phase2_external_run WHERE run_id = ?",
                    (config.run_id,),
                ).fetchone()[0]
            self.assertEqual(phase, "fail_closed")

    def test_runner_continuity_rejects_short_uptime_reboot_collision(self):
        """A new boot must not resume when monotonic values look continuous."""

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "state.sqlite3"
            config = ExternalOnlyRunConfig(
                run_id="run-20260910-001", run_root_fingerprint="a" * 64
            )
            first = _ContinuityScheduledService(db_path=db_path, boot_id="boot-A")

            def advance(_seconds):
                first.clock += config.probe_interval_seconds

            external = run_external_only(first, config, sleep_fn=advance)
            boundary = external["external_recovery_boundary_monotonic"]

            # Simulate a reboot whose short uptime happens to remain ahead of
            # the persisted boundary.  Origin and monotonic comparisons alone
            # would accept this as a resume; only the OS boot identity closes
            # the collision.
            resumed = _ContinuityScheduledService(
                db_path=db_path,
                boot_id="boot-B",
                wall_origin=1_700_000_000.0,
            )
            resumed.clock = boundary + 1.0
            with self.assertRaises(ExternalOnlyRunError):
                run_external_only(resumed, config, resume=True)
            self.assertNotIn("resume-remote", resumed.calls)
            self.assertEqual(resumed.process_calls, 0)
            with closing(sqlite3.connect(str(db_path))) as conn, conn:
                phase = conn.execute(
                    "SELECT phase FROM phase2_external_run WHERE run_id = ?",
                    (config.run_id,),
                ).fetchone()[0]
            self.assertEqual(phase, "fail_closed")

    def test_runner_boot_identity_unavailable_fails_before_remote_calls(self):
        with tempfile.TemporaryDirectory() as tmp:
            service = _ContinuityScheduledService(
                db_path=Path(tmp) / "state.sqlite3", boot_id=None
            )
            config = ExternalOnlyRunConfig(
                run_id="run-20260910-001", run_root_fingerprint="a" * 64
            )
            with self.assertRaises(ExternalOnlyRunError):
                prepare_external_only_run(service, config)
            self.assertNotIn("remote", service.calls)
            self.assertEqual(service.send_calls, [])

    def test_runner_boot_identity_invalid_fails_before_remote_calls(self):
        with tempfile.TemporaryDirectory() as tmp:
            service = _ContinuityScheduledService(
                db_path=Path(tmp) / "state.sqlite3", boot_id="unknown"
            )
            config = ExternalOnlyRunConfig(
                run_id="run-20260910-001", run_root_fingerprint="a" * 64
            )
            with self.assertRaises(ExternalOnlyRunError):
                prepare_external_only_run(service, config)
            self.assertNotIn("remote", service.calls)
            self.assertEqual(service.send_calls, [])

    def test_darwin_boottime_fallback_preserves_abi_padding(self):
        timeval = phase2_runner._DarwinTimeval()
        timeval.tv_sec = 1_700_000_000
        timeval.tv_usec = 123456
        boot_time = ctypes.string_at(
            ctypes.byref(timeval), ctypes.sizeof(timeval)
        )
        self.assertEqual(len(boot_time), ctypes.sizeof(timeval))
        self.assertTrue(boot_time.endswith(b"\x00"))
        fake_libc = _FakeDarwinLibC(boot_time)
        with mock.patch.object(
            phase2_runner.ctypes.util, "find_library", return_value="fake-libc"
        ), mock.patch.object(
            phase2_runner.ctypes, "CDLL", return_value=fake_libc
        ):
            self.assertEqual(
                phase2_runner._darwin_boot_id(),
                "darwin-boottime:1700000000:123456",
            )

    def test_windows_boot_environment_uses_native_layout_and_guid(self):
        guid = struct.pack(
            "<IHH8s",
            0x12345678,
            0x9ABC,
            0xDEF0,
            bytes.fromhex("1122334455667788"),
        )
        payload = guid + struct.pack("<I", 2) + b"\x00" * 4 + struct.pack("<Q", 0)
        self.assertEqual(
            ctypes.sizeof(phase2_runner._SystemBootEnvironmentInformation), 32
        )
        query = _FakeNtQuery(payload)
        with mock.patch.object(
            phase2_runner.ctypes, "WinDLL",
            return_value=_FakeNtDll(query),
            create=True,
        ):
            self.assertEqual(
                phase2_runner._windows_boot_id(),
                "windows-boot:12345678-9abc-def0-1122-334455667788",
            )

    def test_windows_boot_environment_rejects_status_and_return_length_errors(self):
        guid = struct.pack(
            "<IHH8s",
            0x12345678,
            0x9ABC,
            0xDEF0,
            bytes.fromhex("1122334455667788"),
        )
        payload = guid + struct.pack("<I", 2) + b"\x00" * 4 + struct.pack("<Q", 0)
        for status, return_length in ((0, 0), (0, 31), (0, 33), (-1, 32)):
            with self.subTest(status=status, return_length=return_length):
                query = _FakeNtQuery(
                    payload, status=status, return_length=return_length
                )
                with mock.patch.object(
                    phase2_runner.ctypes, "WinDLL",
                    return_value=_FakeNtDll(query),
                    create=True,
                ):
                    with self.assertRaises(ExternalOnlyRunError):
                        phase2_runner._windows_boot_id()

    def test_legacy_continuity_marker_is_rejected_before_prepare_layout(self):
        with tempfile.TemporaryDirectory() as tmp:
            service = _StrictScheduledService(db_path=Path(tmp) / "state.sqlite3")
            config = ExternalOnlyRunConfig(
                run_id="run-20260910-001", run_root_fingerprint="a" * 64
            )
            with closing(sqlite3.connect(str(service.db_path))) as conn, conn:
                conn.execute(
                    "CREATE TABLE state_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
                )
                conn.execute(
                    "INSERT INTO state_meta(key, value) VALUES (?, ?)",
                    (
                        "phase2_external_runner_continuity",
                        json.dumps(
                            {
                                "schema_version": 1,
                                "session_id": "legacy-session",
                                "wall_seconds": 1_700_000_000.0,
                                "monotonic_seconds": 0.0,
                                "wall_minus_monotonic": 1_700_000_000.0,
                            }
                        ),
                    ),
                )
            with self.assertRaises(ExternalOnlyRunError):
                prepare_external_only_run(service, config)
            self.assertEqual(service.calls, [])
            self.assertEqual(service.send_calls, [])

    def test_missing_continuity_marker_is_rejected_for_existing_runner_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            service = _StrictScheduledService(db_path=Path(tmp) / "state.sqlite3")
            config = ExternalOnlyRunConfig(
                run_id="run-20260910-001", run_root_fingerprint="a" * 64
            )
            phase2_runner._init_run_table(service)
            with self.assertRaises(ExternalOnlyRunError):
                prepare_external_only_run(service, config)
            self.assertEqual(service.calls, [])
            self.assertEqual(service.send_calls, [])

    def test_legacy_marker_is_rejected_before_record_and_recovery_paths(self):
        config = ExternalOnlyRunConfig(
            run_id="run-20260910-001", run_root_fingerprint="a" * 64
        )
        for entrypoint in (record_external_recovery_event, recover_external_only):
            with self.subTest(entrypoint=entrypoint.__name__):
                with tempfile.TemporaryDirectory() as tmp:
                    service = _StrictScheduledService(
                        db_path=Path(tmp) / "state.sqlite3", phase="recover"
                    )
                    with closing(sqlite3.connect(str(service.db_path))) as conn, conn:
                        conn.execute(
                            "CREATE TABLE state_meta "
                            "(key TEXT PRIMARY KEY, value TEXT NOT NULL)"
                        )
                        conn.execute(
                            "INSERT INTO state_meta(key, value) VALUES (?, ?)",
                            (
                                "phase2_external_runner_continuity",
                                json.dumps({"schema_version": 1}),
                            ),
                        )
                    with self.assertRaises(ExternalOnlyRunError):
                        if entrypoint is record_external_recovery_event:
                            entrypoint(
                                service,
                                config,
                                event_id="external-recovery-1",
                            )
                        else:
                            entrypoint(service, config, max_iterations=2)
                    self.assertEqual(service.calls, [])
                    self.assertEqual(service.process_calls, 0)

    def test_missing_state_db_failures_do_not_create_runner_artifacts(self):
        config = ExternalOnlyRunConfig(
            run_id="run-20260910-001", run_root_fingerprint="a" * 64
        )
        entrypoints = ("run", "recover", "record")
        for entrypoint in entrypoints:
            with self.subTest(entrypoint=entrypoint):
                with tempfile.TemporaryDirectory() as tmp:
                    db_path = Path(tmp) / "state.sqlite3"
                    service = _StrictScheduledService(db_path=db_path, phase="recover")
                    with self.assertRaises(ExternalOnlyRunError):
                        if entrypoint == "run":
                            run_external_only(service, config, resume=True)
                        elif entrypoint == "recover":
                            recover_external_only(service, config, max_iterations=2)
                        else:
                            record_external_recovery_event(
                                service, config, event_id="external-recovery-1"
                            )
                    self.assertFalse(db_path.exists())
                    self.assertEqual(tuple(Path(tmp).iterdir()), ())
                    self.assertEqual(service.calls, [])
                    self.assertEqual(service.process_calls, 0)

    def test_state_db_integrity_non_ok_fails_closed_before_resume(self):
        from anyshare_sync_probe import phase2_runner

        with tempfile.TemporaryDirectory() as tmp:
            service = _StrictScheduledService(db_path=Path(tmp) / "state.sqlite3")
            service.db_path.touch()
            connection = mock.MagicMock()
            connection.__enter__.return_value = connection
            connection.execute.return_value.fetchall.return_value = [("not ok",)]
            with mock.patch.object(phase2_runner.sqlite3, "connect", return_value=connection):
                with self.assertRaises(ExternalOnlyRunError):
                    phase2_runner._assert_state_db_integrity(service, required=True)


class ExternalRunnerRecoveryAndIdempotencyContractsTestCase(unittest.TestCase):
    def test_strict_bootstrap_can_read_transport_root_before_local_persistence(self):
        with tempfile.TemporaryDirectory() as tmp:
            service = _StrictScheduledService(db_path=Path(tmp) / "state.sqlite3")
            root = service._run_root_fingerprint
            service._run_root_fingerprint = None
            service._transport_run_root_fingerprint = lambda: root
            config = ExternalOnlyRunConfig(
                run_id="run-20260910-001", run_root_fingerprint=root
            )
            result = prepare_external_only_run(service, config)
            self.assertEqual(result["bootstrap_status"], "ready_for_external_scheduler")
            self.assertEqual(service.calls[:2], ["local", "remote"])

    def test_recovery_uses_frozen_ack_identity_and_persists_late_count(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "state.sqlite3"
            config = ExternalOnlyRunConfig(
                run_id="run-20260910-001", run_root_fingerprint="a" * 64
            )
            service = _StrictScheduledService(db_path=db_path)

            def advance_external(_seconds):
                service.clock += config.probe_interval_seconds

            external = run_external_only(
                service, config, sleep_fn=advance_external
            )
            frozen_id = external["frozen_pending_logical_message_ids"][0]
            boundary = external["external_recovery_boundary_monotonic"]
            record_external_recovery_event(
                service, config, event_id="external-recovery-1",
                recovery_monotonic=boundary,
            )

            resumed = _StrictScheduledService(db_path=db_path, phase="recover")
            resumed.clock = boundary
            resumed._recovery_fact_batches = [
                [
                    {
                        "accepted": True,
                        "run_identity_valid": True,
                        "physical_confirmation": True,
                        "logical_message_id": "not-in-frozen-set",
                        "observed_monotonic": boundary,
                    }
                ],
                [
                    {
                        "accepted": True,
                        "run_identity_valid": True,
                        "physical_confirmation": True,
                        "logical_message_id": frozen_id,
                        "observed_monotonic": boundary + 1.0,
                    }
                ],
                [{"late": True, "logical_message_id": frozen_id}],
                [],
            ]

            def advance_recovery(_seconds):
                if resumed.process_calls < 3:
                    resumed.clock += 1.0
                else:
                    # End the deterministic drain exactly at its persisted
                    # deadline; the production sleeper is bounded by the
                    # runner-owned remaining duration.
                    resumed.clock = boundary + 601.0

            recovered = recover_external_only(
                resumed, config, sleep_fn=advance_recovery, max_iterations=10
            )
            self.assertEqual(
                recovered["frozen_pending_logical_message_ids"],
                external["frozen_pending_logical_message_ids"],
            )
            self.assertEqual(recovered["late_ack_count"], 1)
            self.assertTrue(resumed.finished)
            with closing(sqlite3.connect(str(db_path))) as conn, conn:
                phase, late_count = conn.execute(
                    "SELECT phase, late_ack_count FROM phase2_external_run WHERE run_id = ?",
                    (config.run_id,),
                ).fetchone()
            self.assertEqual(phase, "closed_blocked")
            self.assertEqual(late_count, 1)

    def test_recovery_duplicate_ack_is_zero_budget_and_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "state.sqlite3"
            config = ExternalOnlyRunConfig(
                run_id="run-20260910-001", run_root_fingerprint="a" * 64
            )
            service = _StrictScheduledService(db_path=db_path)

            def advance_external(_seconds):
                service.clock += config.probe_interval_seconds

            external = run_external_only(service, config, sleep_fn=advance_external)
            frozen_id = external["frozen_pending_logical_message_ids"][0]
            boundary = external["external_recovery_boundary_monotonic"]
            record_external_recovery_event(
                service, config, event_id="external-recovery-1",
                recovery_monotonic=boundary,
            )
            resumed = _StrictScheduledService(
                db_path=db_path, phase="recover", duplicate=True
            )
            resumed.clock = boundary
            resumed._recovery_fact_batches = [
                [
                    {
                        "accepted": True,
                        "run_identity_valid": True,
                        "physical_confirmation": True,
                        "logical_message_id": frozen_id,
                        "observed_monotonic": boundary,
                        "duplicate": True,
                    }
                ],
                [],
            ]

            def advance_recovery(_seconds):
                resumed.clock += 600.0

            with self.assertRaises(ExternalOnlyRunError):
                recover_external_only(
                    resumed, config, sleep_fn=advance_recovery, max_iterations=10
                )
            self.assertFalse(resumed.finished)
            with closing(sqlite3.connect(str(db_path))) as conn, conn:
                phase = conn.execute(
                    "SELECT phase FROM phase2_external_run WHERE run_id = ?",
                    (config.run_id,),
                ).fetchone()[0]
            self.assertEqual(phase, "fail_closed")

    def test_recovery_missing_external_event_makes_zero_remote_requests(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "state.sqlite3"
            config = ExternalOnlyRunConfig(
                run_id="run-20260910-001", run_root_fingerprint="a" * 64
            )
            service = _StrictScheduledService(db_path=db_path)

            def advance_external(_seconds):
                service.clock += config.probe_interval_seconds

            external = run_external_only(service, config, sleep_fn=advance_external)
            resumed = _StrictScheduledService(db_path=db_path, phase="recover")
            resumed.clock = external["external_recovery_boundary_monotonic"]
            with self.assertRaises(ExternalOnlyRunError):
                recover_external_only(resumed, config, max_iterations=2)
            self.assertEqual(resumed.calls, [])
            self.assertEqual(resumed.process_calls, 0)
            with closing(sqlite3.connect(str(db_path))) as conn, conn:
                phase = conn.execute(
                    "SELECT phase FROM phase2_external_run WHERE run_id = ?",
                    (config.run_id,),
                ).fetchone()[0]
            self.assertEqual(phase, "fail_closed")

    def test_recovery_generation_mismatch_makes_zero_remote_requests(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "state.sqlite3"
            config = ExternalOnlyRunConfig(
                run_id="run-20260910-001", run_root_fingerprint="a" * 64
            )
            service = _StrictScheduledService(db_path=db_path)

            def advance_external(_seconds):
                service.clock += config.probe_interval_seconds

            external = run_external_only(service, config, sleep_fn=advance_external)
            boundary = external["external_recovery_boundary_monotonic"]
            record_external_recovery_event(
                service, config, event_id="external-recovery-1", recovery_monotonic=boundary
            )
            resumed = _StrictScheduledService(db_path=db_path, phase="recover")
            resumed.clock_generation = "g2"
            resumed.clock = boundary
            with self.assertRaises(ExternalOnlyRunError):
                recover_external_only(resumed, config, max_iterations=2)
            self.assertEqual(resumed.calls, [])
            self.assertEqual(resumed.process_calls, 0)
            with closing(sqlite3.connect(str(db_path))) as conn, conn:
                phase = conn.execute(
                    "SELECT phase FROM phase2_external_run WHERE run_id = ?",
                    (config.run_id,),
                ).fetchone()[0]
            self.assertEqual(phase, "fail_closed")

    def test_late_fact_is_idempotent_and_survives_recovery_timeout(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "state.sqlite3"
            config = ExternalOnlyRunConfig(
                run_id="run-20260910-001", run_root_fingerprint="a" * 64
            )
            service = _StrictScheduledService(db_path=db_path)

            def advance_external(_seconds):
                service.clock += config.probe_interval_seconds

            external = run_external_only(service, config, sleep_fn=advance_external)
            boundary = external["external_recovery_boundary_monotonic"]
            record_external_recovery_event(
                service, config, event_id="external-recovery-1", recovery_monotonic=boundary
            )
            resumed = _StrictScheduledService(db_path=db_path, phase="recover")
            resumed.clock = boundary
            resumed._recovery_fact_batches = [
                [{"late": True, "ack_id": "ack-late-1", "logical_message_id": "outside"}],
                [{"late": True, "ack_id": "ack-late-1", "logical_message_id": "outside"}],
            ]

            def advance_recovery(_seconds):
                if resumed.process_calls < 2:
                    resumed.clock += 1.0
                else:
                    resumed.clock = boundary + 601.0

            with self.assertRaises(ExternalOnlyRunError):
                recover_external_only(
                    resumed, config, sleep_fn=advance_recovery, max_iterations=10
                )
            with closing(sqlite3.connect(str(db_path))) as conn, conn:
                phase, late_count, durable_count = conn.execute(
                    "SELECT r.phase, r.late_ack_count, "
                    "(SELECT COUNT(*) FROM phase2_external_late_ack_fact f "
                    "WHERE f.run_id = r.run_id) "
                    "FROM phase2_external_run r WHERE r.run_id = ?",
                    (config.run_id,),
                ).fetchone()
            self.assertEqual(phase, "fail_closed")
            self.assertEqual(late_count, 1)
            self.assertEqual(durable_count, 1)

    def test_late_fact_and_count_rollback_together_on_update_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "state.sqlite3"
            config = ExternalOnlyRunConfig(
                run_id="run-20260910-001", run_root_fingerprint="a" * 64
            )
            service = _StrictScheduledService(db_path=db_path)

            def advance_external(_seconds):
                service.clock += config.probe_interval_seconds

            run_external_only(service, config, sleep_fn=advance_external)
            fact = {"late": True, "ack_id": "ack-transaction-1"}
            with closing(sqlite3.connect(str(db_path))) as conn, conn:
                conn.execute(
                    """
                    CREATE TRIGGER fail_late_ack_count_update
                    BEFORE UPDATE OF late_ack_count ON phase2_external_run
                    BEGIN
                        SELECT RAISE(ABORT, 'injected late ACK count failure');
                    END
                    """
                )
            with self.assertRaises(ExternalOnlyRunError):
                phase2_runner._persist_late_ack_fact(service, config, fact)
            with closing(sqlite3.connect(str(db_path))) as conn, conn:
                late_count, durable_count = conn.execute(
                    "SELECT late_ack_count, "
                    "(SELECT COUNT(*) FROM phase2_external_late_ack_fact "
                    "WHERE run_id = ?) FROM phase2_external_run WHERE run_id = ?",
                    (config.run_id, config.run_id),
                ).fetchone()
            self.assertEqual(late_count, 0)
            self.assertEqual(durable_count, 0)

            with closing(sqlite3.connect(str(db_path))) as conn, conn:
                conn.execute("DROP TRIGGER fail_late_ack_count_update")
            self.assertEqual(
                phase2_runner._persist_late_ack_fact(service, config, fact), 1
            )
            # Re-observation is idempotent and leaves the same absolute count.
            self.assertEqual(
                phase2_runner._persist_late_ack_fact(service, config, fact), 1
            )
            with closing(sqlite3.connect(str(db_path))) as conn, conn:
                late_count, durable_count = conn.execute(
                    "SELECT late_ack_count, "
                    "(SELECT COUNT(*) FROM phase2_external_late_ack_fact "
                    "WHERE run_id = ?) FROM phase2_external_run WHERE run_id = ?",
                    (config.run_id, config.run_id),
                ).fetchone()
            self.assertEqual(late_count, 1)
            self.assertEqual(durable_count, 1)


class ExternalRunnerBootstrapAndEvidenceContractsTestCase(unittest.TestCase):
    def test_cli_main_does_not_treat_generic_run_as_evidence_entrypoint(self):
        from anyshare_sync_probe import cli

        argv = [
            "probe",
            "run",
            "--node-id", "external",
            "--state-root", "/tmp/state",
            "--server-url", "https://example.invalid",
            "--root-docid", "gns://root",
            "--signin-public-key", "/tmp/key.pem",
            "--peer-node", "internal",
            "--max-probes", "1",
            "--evidence-mode",
        ]
        with mock.patch("sys.argv", argv), mock.patch.object(cli, "make_service") as make_service:
            with self.assertRaises(SystemExit) as raised:
                cli.main()
            self.assertEqual(raised.exception.code, 2)
            make_service.assert_not_called()

    def test_bootstrap_checks_empty_root_before_reporting_ready(self):
        service = _Service()
        result = prepare_external_only_run(
            service, ExternalOnlyRunConfig(run_id="run-20260910-001")
        )
        self.assertEqual(service.calls, ["local", "remote"])
        self.assertEqual(result["bootstrap_status"], "ready_for_external_scheduler")
        self.assertNotIn("server_url", result)
        self.assertNotIn("root_docid", result)

    def test_nonempty_root_never_opens_scheduler(self):
        service = _Service(root_empty=False)
        with self.assertRaises(ExternalOnlyRunError):
            prepare_external_only_run(
                service, ExternalOnlyRunConfig(run_id="run-20260910-001")
            )
        self.assertEqual(service.calls, ["local", "remote"])

    def test_service_identity_and_evidence_mode_are_required(self):
        config = ExternalOnlyRunConfig(run_id="run-20260910-001")
        service = _Service()
        service.evidence_mode = False
        with self.assertRaises(ExternalOnlyRunError):
            prepare_external_only_run(service, config)
        service.evidence_mode = True
        service.evidence_run_id = "different"
        with self.assertRaises(ExternalOnlyRunError):
            prepare_external_only_run(service, config)

    def test_service_creates_remote_layout_only_after_empty_root_check(self):
        with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryDirectory() as state:
            transport = _GuardedLocalTransport(Path(directory))
            service = ProbeService("external", transport, Path(state))
            service.prepare_local_layout()
            result = service.prepare_remote_layout_after_empty_root()
            self.assertEqual(result["root_empty"], True)
            self.assertEqual(
                sorted(
                    path.relative_to(Path(directory)).as_posix()
                    for path in Path(directory).rglob("*")
                ),
                ["protocol_v1", "protocol_v1/acks", "protocol_v1/messages", "protocol_v1/objects"],
            )

        with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryDirectory() as state:
            root = Path(directory)
            (root / "preexisting.txt").write_text("do not touch", encoding="utf-8")
            service = ProbeService("external", _GuardedLocalTransport(root), Path(state))
            service.prepare_local_layout()
            with self.assertRaises(RuntimeError):
                service.prepare_remote_layout_after_empty_root()
            self.assertEqual((root / "preexisting.txt").read_text(encoding="utf-8"), "do not touch")
            self.assertEqual(service.summary()["run_status"], "fail_closed")

    def test_pending_outbox_reconciliation_stays_behind_start_and_resume_gates(self):
        def add_pending_intent(service, message_id):
            with service._closing_connection(immediate=True) as conn:
                service._insert_probe_intent_locked(
                    conn,
                    peer_node="internal",
                    payload=b"pending-payload",
                    message_id=message_id,
                    logical_message_id=message_id,
                    attempt=1,
                    retry_of_message_id=None,
                    created_at=service.now_utc_iso(),
                )

        with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryDirectory() as state:
            remote_root = Path(directory)
            state_root = Path(state) / "state"
            transport = _RecordingGuardedLocalTransport(remote_root)
            service = ProbeService("external", transport, state_root)
            service.prepare_local_layout()
            add_pending_intent(service, "pending-gate-check-start")

            service.prepare_remote_layout_after_empty_root()
            first_gate = transport.events.index("assert_empty_root")
            first_pending_remote = next(
                index
                for index, event in enumerate(transport.events)
                if event in {"exists", "read_bytes", "write_bytes"}
            )
            self.assertLess(first_gate, first_pending_remote)

            # Rebuild the service against the existing layout and add another
            # unresolved intent.  Resume must verify the layout before it can
            # reconcile that pending outbox.
            resumed_transport = _RecordingGuardedLocalTransport(remote_root)
            resumed = ProbeService("external", resumed_transport, state_root)
            add_pending_intent(resumed, "pending-gate-check-resume")
            resumed.prepare_existing_remote_layout_for_resume()
            resume_gate = resumed_transport.events.index("assert_layout")
            first_resume_pending_remote = next(
                index
                for index, event in enumerate(resumed_transport.events)
                if event in {"exists", "read_bytes", "write_bytes"}
            )
            self.assertLess(resume_gate, first_resume_pending_remote)

    def test_real_evidence_binding_missing_fails_before_any_remote_request(self):
        from tests.test_manifest_reviewer import _live_client, _manifest
        from anyshare_sync_probe import manifest
        from anyshare_sync_probe.anyshare_web import AnyShareWebTransport
        from anyshare_sync_probe.service import ProbeService

        value = _manifest()
        snapshot = manifest.snapshot_contract_manifest(value, evidence_mode=True)
        client, requests_module = _live_client()
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(TypeError):
                ProbeService(
                    "external", AnyShareWebTransport(client), Path(tmp) / "state",
                    evidence_mode=True, evidence_manifest=value,
                    evidence_gate=manifest.ManifestGate(snapshot.fingerprint, evidence_mode=True),
                    evidence_client=None, evidence_scenario_id="single_external",
                    evidence_run_id="run-20260910-001",
                )
        self.assertEqual(requests_module.calls, [])

    @unittest.skipUnless(RFC8785_AVAILABLE, "rfc8785 is required for evidence-mode web fixture")
    def test_real_evidence_service_empty_root_gate_has_zero_write_on_nonempty_root(self):
        # Use the repository's real evidence-mode ProbeService constructor and
        # ManifestGate.  Only requests.Session is replaced with a deterministic
        # fixture; no credentials or network are used.
        from tests.test_manifest_reviewer import _live_client, _manifest
        from anyshare_sync_probe import manifest
        from anyshare_sync_probe.anyshare_web import AnyShareWebTransport
        from anyshare_sync_probe.service import ProbeService

        value = _manifest()
        snapshot = manifest.snapshot_contract_manifest(value, evidence_mode=True)
        client, requests_module = _live_client()
        with tempfile.TemporaryDirectory() as tmp:
            service = ProbeService(
                "external", AnyShareWebTransport(client), Path(tmp) / "state",
                evidence_mode=True, evidence_manifest=value,
                evidence_gate=manifest.ManifestGate(snapshot.fingerprint, evidence_mode=True),
                evidence_client=client, evidence_scenario_id="single_external",
                evidence_run_id="run-20260910-001",
            )
            # Let the real live start probe complete against an empty root;
            # change only the later read-only preflight response.
            service.prepare_local_layout()
            requests_module.dir_list_payload = {
                "result": {"dirs": [{"name": "old"}], "files": []}
            }
            config = ExternalOnlyRunConfig(
                run_id="run-20260910-001",
                run_root_fingerprint=service.transport.run_root_fingerprint(),
            )
            with mock.patch(
                "anyshare_sync_probe.phase2_runner._os_boot_id",
                return_value="darwin-test-boot",
            ):
                with self.assertRaises(Exception):
                    prepare_external_only_run(service, config)
            self.assertEqual(requests_module.created_directories, 0)
            self.assertFalse(
                any(
                    url.endswith("/dir/create")
                    for _method, url, _kwargs in requests_module.calls
                )
            )
            self.assertEqual(service.evidence_gate.state, "fail_closed")

    @unittest.skipUnless(RFC8785_AVAILABLE, "rfc8785 is required for evidence-mode web fixture")
    def test_real_service_private_root_helper_cannot_forge_approved_root(self):
        from tests.test_manifest_reviewer import _live_client, _manifest
        from anyshare_sync_probe import manifest
        from anyshare_sync_probe.anyshare_web import AnyShareWebTransport

        value = _manifest()
        snapshot = manifest.snapshot_contract_manifest(value, evidence_mode=True)
        client, requests_module = _live_client()
        with tempfile.TemporaryDirectory() as tmp:
            service = ProbeService(
                "external", AnyShareWebTransport(client), Path(tmp) / "state",
                evidence_mode=True, evidence_manifest=value,
                evidence_gate=manifest.ManifestGate(snapshot.fingerprint, evidence_mode=True),
                evidence_client=client, evidence_scenario_id="single_external",
                evidence_run_id="run-20260910-001",
            )
            fake = "f" * 64
            service._transport_run_root_fingerprint = lambda: fake
            config = ExternalOnlyRunConfig(
                run_id="run-20260910-001", run_root_fingerprint=fake
            )
            with self.assertRaises(ExternalOnlyRunError):
                prepare_external_only_run(service, config)
            self.assertEqual(requests_module.created_directories, 0)
            self.assertFalse(
                any(url.endswith("/dir/create") for _method, url, _kwargs in requests_module.calls)
            )

    @unittest.skipUnless(RFC8785_AVAILABLE, "rfc8785 is required for evidence-mode web fixture")
    def test_real_evidence_service_empty_root_then_layout_write_order(self):
        from tests.test_manifest_reviewer import _live_client, _manifest
        from anyshare_sync_probe import manifest
        from anyshare_sync_probe.anyshare_web import AnyShareWebTransport
        from anyshare_sync_probe.service import ProbeService

        value = _manifest()
        snapshot = manifest.snapshot_contract_manifest(value, evidence_mode=True)
        client, requests_module = _live_client()
        with tempfile.TemporaryDirectory() as tmp:
            service = ProbeService(
                "external", AnyShareWebTransport(client), Path(tmp) / "state",
                evidence_mode=True, evidence_manifest=value,
                evidence_gate=manifest.ManifestGate(snapshot.fingerprint, evidence_mode=True),
                evidence_client=client, evidence_scenario_id="single_external",
                evidence_run_id="run-20260910-001",
            )
            service.prepare_local_layout()
            before = len(requests_module.calls)
            config = ExternalOnlyRunConfig(
                run_id="run-20260910-001",
                run_root_fingerprint=service.transport.run_root_fingerprint(),
            )
            with mock.patch(
                "anyshare_sync_probe.phase2_runner._os_boot_id",
                return_value="darwin-test-boot",
            ):
                result = prepare_external_only_run(service, config)
            self.assertEqual(result["bootstrap_status"], "ready_for_external_scheduler")
            # The protocol layout consists of the root ``protocol_v1``
            # directory plus its three required children.
            self.assertEqual(requests_module.created_directories, 4)
            after = requests_module.calls[before:]
            self.assertTrue(
                any(url.endswith("/dir/list") for _method, url, _kwargs in after)
            )
            first_create = next(
                i
                for i, (_method, url, _kwargs) in enumerate(after)
                if url.endswith("/dir/create")
            )
            self.assertTrue(
                all(
                    url.endswith("/dir/list")
                    for _method, url, _kwargs in after[:first_create]
                )
            )

    def test_external_cli_entry_requires_evidence_mode_before_service_creation(self):
        from anyshare_sync_probe import cli
        from unittest import mock

        args = type("Args", (), {"evidence_mode": False})()
        with mock.patch.object(cli, "make_service") as make_service:
            with self.assertRaises(ValueError):
                cli.handle_external_only(args)
            make_service.assert_not_called()


if __name__ == "__main__":
    unittest.main()
