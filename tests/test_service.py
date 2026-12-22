import ast
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest import mock

from anyshare_sync_probe.service import PROTOCOL_NAME, ProbeService
from anyshare_sync_probe.transport import LocalDirectoryTransport


class FakeMonotonicClock:
    def __init__(self, value: float = 0.0) -> None:
        self.value = value

    def __call__(self) -> float:
        return self.value

    def advance(self, seconds: float) -> None:
        self.value += seconds


class ProbeServiceTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        root = Path(self.tmpdir.name)
        self.transport_root = root / "transport"
        self.a_state = root / "state-a"
        self.b_state = root / "state-b"
        self.transport = LocalDirectoryTransport(self.transport_root)
        self.a = ProbeService("node_a", self.transport, self.a_state)
        self.b = ProbeService("node_b", self.transport, self.b_state)
        self.a.ensure_layout()
        self.b.ensure_layout()

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_probe_round_trip(self) -> None:
        self.a.send_probe("node_b", payload_size=1024)
        self.b.process_once()
        self.a.process_once()

        a_summary = self.a.summary()
        b_summary = self.b.summary()
        self.assertEqual(a_summary["sent_total"], 1)
        self.assertEqual(a_summary["acked_total"], 1)
        self.assertEqual(a_summary["pending_total"], 0)
        self.assertEqual(a_summary["observed_messages"], 0)
        self.assertGreaterEqual(a_summary["avg_rtt_ms"], 0.0)
        self.assertEqual(b_summary["observed_messages"], 1)
        self.assertEqual(b_summary["processed_messages"], 1)

    def test_missing_object_delays_ack(self) -> None:
        result = self.a.send_probe("node_b", payload_size=1024)
        object_path = self.transport_root.joinpath(*Path(result["object_path"]).parts)
        object_path.unlink()

        self.b.process_once()
        self.a.process_once()
        summary = self.a.summary()
        self.assertEqual(summary["acked_total"], 0)

        object_path.write_text("replacement object", encoding="utf-8")
        self.b.process_once()
        self.a.process_once()
        summary = self.a.summary()
        self.assertEqual(summary["acked_total"], 0)

    def test_sender_ignores_its_own_ack_files(self) -> None:
        self.a.send_probe("node_b", payload_size=1024)
        self.b.process_once()

        a_before = self.a.summary()
        self.assertEqual(a_before["acked_total"], 0)

        self.a.process_once()
        a_after = self.a.summary()
        self.assertEqual(a_after["acked_total"], 1)
        self.assertEqual(a_after["pending_total"], 0)

    def test_pending_probe_can_be_retried_once_with_new_immutable_names(self) -> None:
        original = self.a.send_probe("node_b", payload_size=1024)

        retry = self.a.retry_probe(original["message_id"])

        self.assertNotEqual(retry["message_id"], original["message_id"])
        self.assertNotEqual(retry["message_path"], original["message_path"])
        self.assertNotEqual(retry["object_path"], original["object_path"])
        self.assertEqual(
            self.transport.read_bytes(retry["object_path"]),
            self.transport.read_bytes(original["object_path"]),
        )
        retry_message = json.loads(self.transport.read_bytes(retry["message_path"]))
        self.assertEqual(retry_message["retry_of_message_id"], original["message_id"])
        self.assertEqual(retry_message["logical_message_id"], original["message_id"])
        self.assertEqual(retry_message["attempt"], 2)

        same_retry = self.a.retry_probe(original["message_id"])
        self.assertEqual(same_retry["message_id"], retry["message_id"])
        self.assertFalse(same_retry["created"])

    def test_summary_distinguishes_retry_rescue_from_physical_pending(self) -> None:
        original = self.a.send_probe("node_b", payload_size=1024)
        original_message_path = self.transport_root.joinpath(*Path(original["message_path"]).parts)
        original_message_path.unlink()
        self.a.retry_probe(original["message_id"])

        self.b.process_once()
        self.a.process_once()

        summary = self.a.summary()
        self.assertEqual(summary["original_sent_total"], 1)
        self.assertEqual(summary["retry_sent_total"], 1)
        self.assertEqual(summary["logical_sent_total"], 1)
        self.assertEqual(summary["logical_acked_total"], 1)
        self.assertEqual(summary["logical_pending_total"], 0)
        self.assertEqual(summary["retry_only_acked_total"], 1)
        self.assertEqual(summary["duplicate_acked_total"], 0)
        self.assertEqual(summary["pending_total"], 1)

    def test_retry_pending_probes_retries_each_due_original_only_once(self) -> None:
        self.a.send_probe("node_b", payload_size=1024)
        self.a.send_probe("node_b", payload_size=1024)

        first = self.a.retry_pending_probes(older_than_seconds=0)
        second = self.a.retry_pending_probes(older_than_seconds=0)

        self.assertEqual(len(first), 2)
        self.assertTrue(all(item["created"] for item in first))
        self.assertEqual(second, [])
        self.assertEqual(self.a.summary()["retry_sent_total"], 2)

    def test_run_loop_retries_pending_and_keeps_the_full_observation_window(self) -> None:
        monotonic_clock = FakeMonotonicClock()

        def advance(seconds: float) -> None:
            self.b.process_once()
            monotonic_clock.advance(seconds)

        service = ProbeService("node_a", self.transport, self.a_state, clock=monotonic_clock)
        with mock.patch("anyshare_sync_probe.service.time.sleep", side_effect=advance):
            completed = service.run_loop(
                peer_node="node_b",
                probe_interval=30,
                payload_size=1024,
                max_probes=1,
                sleep_interval=1,
                ack_wait_timeout=4,
                retry_pending_after=0,
            )

        self.assertTrue(completed)
        self.assertGreaterEqual(monotonic_clock.value, 4)
        summary = service.summary()
        self.assertEqual(summary["original_sent_total"], 1)
        self.assertEqual(summary["retry_sent_total"], 1)

    def test_run_loop_retries_due_probe_before_all_originals_are_sent(self) -> None:
        monotonic_clock = FakeMonotonicClock()
        writes = []

        class RecordingTransport(LocalDirectoryTransport):
            def write_bytes(inner_self, relative_path, data):
                writes.append((relative_path, monotonic_clock.value))
                super().write_bytes(relative_path, data)

        root = Path(self.tmpdir.name)
        service = ProbeService(
            "node_a",
            RecordingTransport(root / "recording"),
            root / "recording-state",
            clock=monotonic_clock,
        )

        def advance(seconds: float) -> None:
            monotonic_clock.advance(seconds)

        with mock.patch("anyshare_sync_probe.service.time.sleep", side_effect=advance):
            service.run_loop(
                peer_node="node_b",
                probe_interval=10,
                payload_size=1024,
                max_probes=2,
                sleep_interval=1,
                ack_wait_timeout=0,
                retry_pending_after=0,
            )

        retry_write_times = [written_at for path, written_at in writes if "-retry2-" in path]
        self.assertIn(0.0, retry_write_times)

    def test_run_loop_uses_injected_monotonic_clock_when_wall_clock_jumps(self) -> None:
        monotonic_clock = FakeMonotonicClock()

        def advance(seconds: float) -> None:
            self.b.process_once()
            monotonic_clock.advance(seconds)

        service = ProbeService("node_a", self.transport, self.a_state, clock=monotonic_clock)
        with mock.patch(
            "anyshare_sync_probe.service.time.time",
            side_effect=[10_000.0, -10_000.0, 10_000.0, -10_000.0],
        ), mock.patch("anyshare_sync_probe.service.time.sleep", side_effect=advance):
            completed = service.run_loop(
                peer_node="node_b",
                probe_interval=30,
                payload_size=1024,
                max_probes=1,
                sleep_interval=1,
                ack_wait_timeout=4,
            )

        self.assertTrue(completed)
        self.assertGreaterEqual(monotonic_clock.value, 4)

    def test_rtt_uses_local_monotonic_observations_across_wall_clock_jump(self) -> None:
        monotonic_clock = FakeMonotonicClock(10.0)
        service = ProbeService("node_a", self.transport, self.a_state, clock=monotonic_clock)

        result = service.send_probe("node_b", payload_size=1024)
        monotonic_clock.advance(2.0)
        self.b.process_once()
        service.clock_offset_ms = 24 * 60 * 60 * 1000
        service.process_once()

        self.assertEqual(result["monotonic_sent_at"], 10.0)
        self.assertEqual(service.summary()["avg_rtt_ms"], 2000.0)
        with closing(sqlite3.connect(service.db_path)) as conn, conn:
            sent = conn.execute(
                "SELECT sent_monotonic, ack_observed_monotonic FROM sent_messages"
            ).fetchone()
            observed = conn.execute(
                "SELECT observed_monotonic FROM observed_acks"
            ).fetchone()
        self.assertEqual(sent, (10.0, 12.0))
        self.assertEqual(observed, (12.0,))

    def test_monotonic_clock_regression_fails_closed(self) -> None:
        values = iter((10.0, 9.0))
        service = ProbeService(
            "node_a",
            self.transport,
            self.a_state,
            clock=lambda: next(values),
        )

        with self.assertRaises(RuntimeError):
            service.send_probe("node_b", payload_size=1024)

    def test_retry_age_uses_monotonic_observation_not_wall_clock(self) -> None:
        monotonic_clock = FakeMonotonicClock(10.0)
        service = ProbeService("node_a", self.transport, self.a_state, clock=monotonic_clock)
        service.send_probe("node_b", payload_size=1024)

        monotonic_clock.advance(5.0)
        service.clock_offset_ms = -24 * 60 * 60 * 1000
        retries = service.retry_pending_probes(older_than_seconds=5.0)

        self.assertEqual(len(retries), 1)

    def test_ack_rtt_uses_local_observation_time(self) -> None:
        result = self.a.send_probe("node_b", payload_size=1024)
        message_id = result["message_id"]
        ack_path = self.transport_root / "protocol_v1" / "acks" / "ack-manual.json"
        payload = {
            "protocol": PROTOCOL_NAME,
            "ack_type": "probe_ack",
            "ack_id": "ack-manual",
            "for_message_id": message_id,
            "from_node": "node_b",
            "to_node": "node_a",
            "created_at": "2000-01-01T00:00:00Z",
            "received_at": "2000-01-01T00:00:00Z",
            "object_present": True,
            "object_sha256_ok": True,
        }
        ack_path.write_text(json.dumps(payload), encoding="utf-8")

        self.a.process_once()
        summary = self.a.summary()
        self.assertEqual(summary["acked_total"], 1)
        self.assertGreaterEqual(summary["avg_rtt_ms"], 0.0)

    def test_local_test_transport_reset_removes_old_files(self) -> None:
        stale_message = self.transport_root / "stale.txt"
        stale_message.parent.mkdir(parents=True, exist_ok=True)
        stale_message.write_text("stale", encoding="utf-8")

        self.transport.reset()

        self.assertFalse(stale_message.exists())
        self.assertTrue((self.transport_root / "protocol_v1" / "messages").exists())

    def test_state_db_connections_are_closed_after_reuse(self) -> None:
        created = []
        real_connect = sqlite3.connect

        def recording_connect(*args, **kwargs):
            connection = real_connect(*args, **kwargs)
            created.append(connection)
            return connection

        with mock.patch("sqlite3.connect", side_effect=recording_connect):
            reused = ProbeService("node_a", self.transport, self.a_state)
            reused.ensure_layout()
            self.a.send_probe("node_b", payload_size=1024)
            self.b.process_once()
            self.a.process_once()
            reused.summary()

        self.assertTrue(created)
        for connection in created:
            with self.assertRaises(sqlite3.ProgrammingError):
                connection.execute("SELECT 1")

    def test_repository_avoids_unclosed_sqlite_connection_contexts(self) -> None:
        root = Path(__file__).resolve().parent.parent
        offenders = []
        for directory in ("anyshare_sync_probe", "tests"):
            for path in sorted((root / directory).rglob("*.py")):
                tree = ast.parse(path.read_text(encoding="utf-8"))
                for node in ast.walk(tree):
                    if not isinstance(node, ast.With):
                        continue
                    for item in node.items:
                        expression = item.context_expr
                        if (
                            isinstance(expression, ast.Call)
                            and isinstance(expression.func, ast.Attribute)
                            and expression.func.attr == "connect"
                            and isinstance(expression.func.value, ast.Name)
                            and expression.func.value.id == "sqlite3"
                        ):
                            offenders.append("%s:%d" % (path.name, node.lineno))
        self.assertEqual(offenders, [])


if __name__ == "__main__":
    unittest.main()
