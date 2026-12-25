import importlib.util
import json
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from audit_tools.evidence import (
    EvidenceValidationError,
    evaluate_recovery_event,
    summarize_request_records,
)
from anyshare_sync_probe import cli, manifest, physical_audit
from anyshare_sync_probe.anyshare_web import AnyShareWebTransport
from anyshare_sync_probe.service import PROTOCOL_NAME, ProbeService, StateMigrationError
from anyshare_sync_probe.transport import LocalDirectoryTransport
from tests.helpers import FakeMonotonicClock
from tests.test_manifest_reviewer import _live_client, _manifest


class WriteThenRaiseTransport(LocalDirectoryTransport):
    def __init__(self, root, suffix):
        super().__init__(root)
        self.suffix = suffix
        self.failed = False

    def write_bytes(self, relative_path, data):
        super().write_bytes(relative_path, data)
        if not self.failed and relative_path.endswith(self.suffix):
            self.failed = True
            raise RuntimeError("injected crash after remote write")


class TimeoutAfterWriteTransport(LocalDirectoryTransport):
    def __init__(self, root):
        super().__init__(root)
        self.failed = False

    def write_bytes(self, relative_path, data):
        super().write_bytes(relative_path, data)
        if not self.failed and relative_path.endswith(".json"):
            self.failed = True
            raise TimeoutError("response lost after remote write")


class TimeoutBeforeWriteTransport(LocalDirectoryTransport):
    def __init__(self, root):
        super().__init__(root)
        self.failed = False

    def write_bytes(self, relative_path, data):
        if not self.failed and relative_path.endswith(".json"):
            self.failed = True
            raise TimeoutError("response lost before remote write")
        super().write_bytes(relative_path, data)


class RecordingTransport(LocalDirectoryTransport):
    def __init__(self, root):
        super().__init__(root)
        self.ensure_layout_calls = 0
        self.write_paths = []
        self.exists_paths = []
        self.read_paths = []

    def ensure_layout(self):
        self.ensure_layout_calls += 1
        super().ensure_layout()

    def write_bytes(self, relative_path, data):
        self.write_paths.append(relative_path)
        super().write_bytes(relative_path, data)

    def exists(self, relative_path):
        self.exists_paths.append(relative_path)
        return super().exists(relative_path)

    def read_bytes(self, relative_path):
        self.read_paths.append(relative_path)
        return super().read_bytes(relative_path)


class SameContentRaceTransport(LocalDirectoryTransport):
    def __init__(self, root):
        super().__init__(root)
        self.raised = False

    def write_bytes(self, relative_path, data):
        super().write_bytes(relative_path, data)
        if not self.raised and relative_path.endswith(".json"):
            self.raised = True
            raise FileExistsError(relative_path)


class ServiceStateDbAndClockGenerationContractsTestCase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name)

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_generation_is_persisted_and_old_pending_is_reanchored_without_cross_generation_rtt(self):
        transport = LocalDirectoryTransport(self.root / "transport")
        first_clock = FakeMonotonicClock(10.0)
        first = ProbeService(
            "node_a", transport, self.root / "state", clock=first_clock, clock_generation="g1"
        )
        result = first.send_probe("node_b", 1024)

        second_clock = FakeMonotonicClock(0.0)
        second = ProbeService(
            "node_a", transport, self.root / "state", clock=second_clock, clock_generation="g2"
        )
        second.ensure_layout()
        with closing(sqlite3.connect(second.db_path)) as conn, conn:
            sent = conn.execute(
                "SELECT clock_generation, reanchor_generation, reanchor_monotonic, rtt_basis "
                "FROM sent_messages WHERE message_id = ?",
                (result["message_id"],),
            ).fetchone()
        self.assertEqual(sent, ("g1", "g2", 0.0, None))

        ack = {
            "protocol": PROTOCOL_NAME,
            "ack_type": "probe_ack",
            "ack_id": "ack-old-generation",
            "for_message_id": result["message_id"],
            "from_node": "node_b",
            "to_node": "node_a",
            "created_at": "2000-01-01T00:00:00Z",
            "received_at": "2000-01-01T00:00:00Z",
            "object_present": True,
            "object_sha256_ok": True,
        }
        ack_path = self.root / "transport" / "protocol_v1" / "acks" / "ack-old-generation.json"
        ack_path.parent.mkdir(parents=True, exist_ok=True)
        ack_path.write_text(json.dumps(ack), encoding="utf-8")
        second.process_once()

        with closing(sqlite3.connect(second.db_path)) as conn, conn:
            row = conn.execute(
                "SELECT acked, rtt_ms, rtt_basis, ack_clock_generation "
                "FROM sent_messages WHERE message_id = ?",
                (result["message_id"],),
            ).fetchone()
        self.assertEqual(row, (1, None, "generation_mismatch", "g2"))
        self.assertIsNone(second.summary()["avg_rtt_ms"])

        self.assertEqual(second.retry_pending_probes(older_than_seconds=0), [])
        second_clock.advance(599.0)
        self.assertEqual(second.retry_pending_probes(older_than_seconds=0), [])
        second_clock.advance(1.0)
        self.assertEqual(second.retry_pending_probes(older_than_seconds=0), [])

    def test_old_wall_clock_rtt_is_legacy_but_completed_monotonic_rtt_survives_restart(self):
        transport = LocalDirectoryTransport(self.root / "transport")
        service = ProbeService("node_a", transport, self.root / "state", clock_generation="g1")
        service.ensure_layout()
        with closing(sqlite3.connect(service.db_path)) as conn, conn:
            conn.execute(
                "INSERT INTO sent_messages "
                "(message_id,to_node,created_at,object_relpath,object_sha256,object_size,acked,rtt_ms) "
                "VALUES ('legacy','node_b','2000-01-01T00:00:00Z','objects/legacy','x',1,1,42.0)"
            )
            conn.execute(
                "INSERT INTO sent_messages "
                "(message_id,to_node,created_at,object_relpath,object_sha256,object_size,acked,rtt_ms, "
                "sent_monotonic,ack_observed_monotonic,rtt_basis,clock_generation) "
                "VALUES ('mono','node_b','2000-01-01T00:00:00Z','objects/mono','x',1,1,7.0,1.0,8.0,'monotonic','g1')"
            )
        restarted = ProbeService("node_a", transport, self.root / "state", clock_generation="g2")
        summary = restarted.summary()
        self.assertEqual(summary["legacy_rtt_count"], 1)
        self.assertEqual(summary["rtt_sample_count"], 1)
        self.assertEqual(summary["avg_rtt_ms"], 7.0)

    def test_schema_migration_rolls_back_when_existing_table_is_malformed(self):
        state_root = self.root / "malformed-state"
        state_root.mkdir()
        db_path = state_root / "probe_state.sqlite3"
        with closing(sqlite3.connect(db_path)) as conn, conn:
            conn.execute("CREATE TABLE state_meta (wrong INTEGER)")
        service = ProbeService(
            "node_a", LocalDirectoryTransport(self.root / "transport"), state_root, clock_generation="g1"
        )
        with self.assertRaises(StateMigrationError):
            service.ensure_layout()
        with closing(sqlite3.connect(db_path)) as conn, conn:
            self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'sent_messages'").fetchone(), None)

    def test_transport_operations_have_unique_terminal_request_attempts_and_state_db_denominator(self):
        transport = LocalDirectoryTransport(self.root / "transport")
        a = ProbeService("node_a", transport, self.root / "state-a", clock_generation="g1")
        b = ProbeService("node_b", transport, self.root / "state-b", clock_generation="g2")
        a.send_probe("node_b", 1024)
        b.process_once()
        a.process_once()

        summary = a.summary()
        with closing(sqlite3.connect(a.db_path)) as conn, conn:
            rows = conn.execute(
                "SELECT attempt_id, clock_generation, T_u_start, T_u_status_confirm, T_u_deadline, "
                "request_class, result, status_confirm_result FROM request_attempts"
            ).fetchall()
        self.assertEqual(summary["D_u"], len(rows))
        self.assertTrue(rows)
        self.assertEqual(len({row[0] for row in rows}), len(rows))
        self.assertTrue(all(row[1] == "g1" and row[5] for row in rows))
        self.assertTrue(all(row[4] == row[2] + 600.0 for row in rows))
        self.assertEqual(summary["request_audit_scope"], "transport_operation")
        self.assertFalse(summary["http_physical_audit_complete"])

    def test_concurrent_sends_and_attempts_use_unique_sequences_in_one_state_db(self):
        transport = LocalDirectoryTransport(self.root / "transport")

        def send_one(index):
            service = ProbeService(
                "node_a", transport, self.root / "state", clock_generation="g1"
            )
            return service.send_probe("node_b", 1024)["message_id"]

        with ThreadPoolExecutor(max_workers=8) as executor:
            message_ids = list(executor.map(send_one, range(24)))

        self.assertEqual(len(message_ids), len(set(message_ids)))
        with closing(sqlite3.connect(self.root / "state" / "probe_state.sqlite3")) as conn, conn:
            attempts = [row[0] for row in conn.execute("SELECT attempt_id FROM request_attempts")]
            messages = [row[0] for row in conn.execute("SELECT message_id FROM sent_messages")]
        self.assertEqual(len(attempts), len(set(attempts)))
        self.assertEqual(len(messages), len(set(messages)))

    def test_first_clock_generation_key_creation_reanchors_legacy_pending_for_full_status_deadline(self):
        transport = LocalDirectoryTransport(self.root / "transport")
        first = ProbeService(
            "node_a", transport, self.root / "state", clock=FakeMonotonicClock(10.0), clock_generation="g1"
        )
        original = first.send_probe("node_b", 1024)
        with closing(sqlite3.connect(first.db_path)) as conn, conn:
            conn.execute("DELETE FROM state_meta WHERE key = 'clock_generation'")

        clock = FakeMonotonicClock(0.0)
        restarted = ProbeService(
            "node_a", transport, self.root / "state", clock=clock, clock_generation="g2"
        )
        restarted.ensure_layout()
        with closing(sqlite3.connect(restarted.db_path)) as conn, conn:
            row = conn.execute(
                "SELECT reanchor_generation, reanchor_monotonic, reanchor_deadline_monotonic "
                "FROM sent_messages WHERE message_id = ?", (original["message_id"],)
            ).fetchone()
            audit = conn.execute("SELECT COUNT(*) FROM clock_reanchor_audit").fetchone()[0]
        self.assertEqual(row, ("g2", 0.0, 600.0))
        self.assertEqual(audit, 1)
        self.assertEqual(restarted.retry_pending_probes(0), [])
        clock.advance(599.0)
        self.assertEqual(restarted.retry_pending_probes(0), [])
        clock.advance(1.0)
        self.assertEqual(len(restarted.retry_pending_probes(0)), 1)


class ServiceFaultAndRecoveryContractsTestCase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name)

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_object_and_message_intents_reconcile_after_crash_after_remote_write(self):
        transport = WriteThenRaiseTransport(self.root / "transport", "json")
        service = ProbeService("node_a", transport, self.root / "state", clock_generation="g1")
        with self.assertRaises(RuntimeError):
            service.send_probe("node_b", 1024)

        recovered = ProbeService(
            "node_a", LocalDirectoryTransport(self.root / "transport"), self.root / "state", clock_generation="g1"
        )
        recovered.ensure_layout()
        self.assertEqual(recovered.summary()["sent_total"], 1)
        self.assertEqual(recovered.summary()["pending_total"], 1)
        with closing(sqlite3.connect(recovered.db_path)) as conn, conn:
            statuses = conn.execute("SELECT kind, status FROM outbox ORDER BY kind").fetchall()
        self.assertEqual(statuses, [("message", "completed"), ("object", "completed")])
        self.assertEqual(len(list((self.root / "transport" / "protocol_v1" / "messages").glob("*.json"))), 1)

    def test_ack_intent_reconciles_after_crash_after_remote_write(self):
        transport_root = self.root / "transport"
        sender = ProbeService("node_a", LocalDirectoryTransport(transport_root), self.root / "state-a")
        sender.send_probe("node_b", 1024)
        crashing = ProbeService(
            "node_b", WriteThenRaiseTransport(transport_root, ".json"), self.root / "state-b", clock_generation="g1"
        )
        with self.assertRaises(RuntimeError):
            crashing.process_once()

        recovered = ProbeService("node_b", LocalDirectoryTransport(transport_root), self.root / "state-b", clock_generation="g1")
        recovered.ensure_layout()
        with closing(sqlite3.connect(recovered.db_path)) as conn, conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM emitted_acks").fetchone()[0], 1)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM outbox WHERE kind = 'ack'").fetchone()[0], 1)
        recovered.process_once()
        with closing(sqlite3.connect(recovered.db_path)) as conn, conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM emitted_acks").fetchone()[0], 1)

    def test_write_timeout_is_unknown_and_restart_reconciliation_preserves_fail_closed(self):
        transport = TimeoutAfterWriteTransport(self.root / "transport")
        service = ProbeService("node_a", transport, self.root / "state", clock_generation="g1")
        with self.assertRaises(TimeoutError):
            service.send_probe("node_b", 1024)

        with closing(sqlite3.connect(service.db_path)) as conn, conn:
            attempt = conn.execute(
                "SELECT request_class, intent_id, side_effecting FROM request_attempts "
                "WHERE operation = 'transport.write_bytes' AND request_class = 'U_unknown'"
            ).fetchone()
        self.assertEqual(attempt[0], "U_unknown")
        self.assertTrue(attempt[1])
        self.assertEqual(attempt[2], 1)
        self.assertEqual(service.summary()["run_status"], "fail_closed")

        recovered = ProbeService(
            "node_a", LocalDirectoryTransport(self.root / "transport"), self.root / "state",
            clock_generation="g1",
        )
        recovered.ensure_layout()
        summary = recovered.summary()
        self.assertEqual(summary["U_unknown"], 1)
        self.assertEqual(summary["run_status"], "fail_closed")
        with closing(sqlite3.connect(recovered.db_path)) as conn, conn:
            outbox = conn.execute(
                "SELECT status, observation_recovered, result, written_generation "
                "FROM outbox WHERE kind = 'message'"
            ).fetchone()
        self.assertEqual(outbox, ("completed", 1, "state_committed", "g1"))

    def test_unknown_write_present_is_read_only_on_restart_and_remains_fail_closed(self):
        transport = TimeoutAfterWriteTransport(self.root / "transport")
        service = ProbeService("node_a", transport, self.root / "state", clock_generation="g1")
        with self.assertRaises(TimeoutError):
            service.send_probe("node_b", 1024)

        readonly_transport = RecordingTransport(self.root / "transport")
        recovered = ProbeService(
            "node_a", readonly_transport, self.root / "state", clock_generation="g1"
        )
        with closing(sqlite3.connect(service.db_path)) as conn, conn:
            before = conn.execute(
                "SELECT COUNT(*) FROM request_attempts WHERE operation = 'transport.write_bytes'"
            ).fetchone()[0]

        recovered.ensure_layout()

        with closing(sqlite3.connect(service.db_path)) as conn, conn:
            after = conn.execute(
                "SELECT COUNT(*) FROM request_attempts WHERE operation = 'transport.write_bytes'"
            ).fetchone()[0]
            outbox = conn.execute(
                "SELECT status, observation_recovered, result FROM outbox WHERE kind = 'message'"
            ).fetchone()
        self.assertEqual(readonly_transport.ensure_layout_calls, 0)
        self.assertEqual(readonly_transport.write_paths, [])
        self.assertEqual(after, before)
        self.assertEqual(outbox, ("completed", 1, "state_committed"))
        self.assertEqual(recovered.summary()["run_status"], "fail_closed")

    def test_unknown_write_absent_is_read_only_on_restart_and_never_replayed(self):
        transport = TimeoutBeforeWriteTransport(self.root / "transport")
        service = ProbeService("node_a", transport, self.root / "state", clock_generation="g1")
        with self.assertRaises(TimeoutError):
            service.send_probe("node_b", 1024)

        readonly_transport = RecordingTransport(self.root / "transport")
        recovered = ProbeService(
            "node_a", readonly_transport, self.root / "state", clock_generation="g1"
        )
        with closing(sqlite3.connect(service.db_path)) as conn, conn:
            before = conn.execute(
                "SELECT COUNT(*) FROM request_attempts WHERE operation = 'transport.write_bytes'"
            ).fetchone()[0]

        recovered.ensure_layout()

        with closing(sqlite3.connect(service.db_path)) as conn, conn:
            after = conn.execute(
                "SELECT COUNT(*) FROM request_attempts WHERE operation = 'transport.write_bytes'"
            ).fetchone()[0]
            outbox = conn.execute(
                "SELECT status, observation_recovered, result FROM outbox WHERE kind = 'message'"
            ).fetchone()
        self.assertEqual(readonly_transport.ensure_layout_calls, 0)
        self.assertEqual(readonly_transport.write_paths, [])
        self.assertEqual(after, before)
        self.assertEqual(outbox[0], "pending")
        self.assertEqual(outbox[1], 0)
        self.assertEqual(outbox[2], "remote_absent_confirmed")
        self.assertEqual(recovered.summary()["run_status"], "fail_closed")

    def test_read_timeout_remains_e_u_but_does_not_open_a_budget_pass_with_incomplete_records(self):
        class ReadTimeoutTransport(LocalDirectoryTransport):
            def list_files(inner_self, relative_dir, suffix):
                raise TimeoutError("transient read timeout")

        service = ProbeService("node_a", ReadTimeoutTransport(self.root / "transport"), self.root / "state")
        with self.assertRaises(TimeoutError):
            service.process_once()
        summary = service.summary()
        self.assertEqual(summary["E_u"], 1)
        self.assertEqual(summary["u_request_budget_status"], "fail")
        self.assertEqual(summary["budget_status"], "fail")

    def test_same_content_file_exists_race_is_recovered_with_generation_and_successful_audit(self):
        service = ProbeService(
            "node_a", SameContentRaceTransport(self.root / "transport"), self.root / "state",
            clock_generation="g1",
        )
        service.send_probe("node_b", 1024)
        with closing(sqlite3.connect(service.db_path)) as conn, conn:
            row = conn.execute(
                "SELECT status, observation_recovered, result, written_generation "
                "FROM outbox WHERE kind = 'message'"
            ).fetchone()
            attempt = conn.execute(
                "SELECT request_class, result, status_confirm_result, intent_id "
                "FROM request_attempts WHERE operation = 'transport.write_bytes' "
                "AND result = 'recovered_observation'"
            ).fetchone()
        self.assertEqual(row, ("completed", 1, "state_committed", "g1"))
        self.assertEqual(attempt[0], "success")
        self.assertEqual(attempt[1], "recovered_observation")
        self.assertEqual(attempt[2], "present_valid")
        self.assertTrue(attempt[3])


class ServiceSendAckLifecycleContractsTestCase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name)

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_pending_reanchor_waits_full_window_before_explicit_unique_retry(self):
        transport = LocalDirectoryTransport(self.root / "transport")
        first = ProbeService(
            "node_a", transport, self.root / "state", clock=FakeMonotonicClock(10.0), clock_generation="g1"
        )
        original = first.send_probe("node_b", 1024)
        clock = FakeMonotonicClock(0.0)
        restarted = ProbeService(
            "node_a", transport, self.root / "state", clock=clock, clock_generation="g2"
        )
        restarted.ensure_layout()
        self.assertEqual(restarted.retry_pending_probes(0), [])
        clock.advance(599.0)
        self.assertEqual(restarted.retry_pending_probes(0), [])
        clock.advance(1.0)
        retries = restarted.retry_pending_probes(0)
        self.assertEqual(len(retries), 1)
        self.assertEqual(retries[0]["message_id"], f"{original['message_id']}-retry2")
        self.assertEqual(restarted.retry_pending_probes(0), [])

    def test_retry_probe_rejects_acknowledged_original_idempotently(self):
        transport = LocalDirectoryTransport(self.root / "transport")
        sender = ProbeService("node_a", transport, self.root / "state-a")
        receiver = ProbeService("node_b", transport, self.root / "state-b")
        original = sender.send_probe("node_b", 1024)
        receiver.process_once()
        sender.process_once()

        with self.assertRaises(ValueError):
            sender.retry_probe(original["message_id"])
        with self.assertRaises(ValueError):
            sender.retry_probe(original["message_id"])
        self.assertEqual(sender.summary()["retry_sent_total"], 0)

    def test_retry_probe_rejects_acknowledged_original_before_startup_transport_calls(self):
        transport = LocalDirectoryTransport(self.root / "transport")
        sender = ProbeService("node_a", transport, self.root / "state-a")
        receiver = ProbeService("node_b", transport, self.root / "state-b")
        original = sender.send_probe("node_b", 1024)
        receiver.process_once()
        sender.process_once()

        readonly_transport = RecordingTransport(self.root / "transport")
        restarted_sender = ProbeService(
            "node_a", readonly_transport, self.root / "state-a"
        )
        with closing(sqlite3.connect(sender.db_path)) as conn, conn:
            before = conn.execute("SELECT COUNT(*) FROM request_attempts").fetchone()[0]

        with self.assertRaises(ValueError):
            restarted_sender.retry_probe(original["message_id"])

        with closing(sqlite3.connect(sender.db_path)) as conn, conn:
            after = conn.execute("SELECT COUNT(*) FROM request_attempts").fetchone()[0]
        self.assertEqual(readonly_transport.ensure_layout_calls, 0)
        self.assertEqual(readonly_transport.write_paths, [])
        self.assertEqual(readonly_transport.exists_paths, [])
        self.assertEqual(readonly_transport.read_paths, [])
        self.assertEqual(after, before)


@unittest.skipUnless(importlib.util.find_spec("rfc8785"), "rfc8785 is required for JCS gate tests")
class ServicePublicLayoutContractsTestCase(unittest.TestCase):
    def test_public_ensure_layout_uses_live_jcs_handshake(self):
        value = _manifest()
        snapshot = manifest.snapshot_contract_manifest(value, evidence_mode=True)
        client, requests_module = _live_client()
        transport = AnyShareWebTransport(client)

        with tempfile.TemporaryDirectory() as temp_dir:
            service = ProbeService(
                "node_a",
                transport,
                Path(temp_dir) / "state",
                evidence_mode=True,
                evidence_manifest=value,
                evidence_gate=manifest.ManifestGate(snapshot.fingerprint, evidence_mode=True),
                evidence_client=client,
            )
            service.ensure_layout()

        self.assertEqual(service.evidence_gate.state, "started")
        details = client.last_live_manifest_probe
        self.assertIsInstance(details, dict)
        self.assertTrue(details["observations"])
        self.assertTrue(all("error_kind" not in item for item in details["observations"]))
        self.assertTrue(any(url.endswith("/dir/create") for _method, url, _kwargs in requests_module.calls))

    def test_public_ensure_layout_cannot_persist_a_rebound_sink_route(self):
        value = _manifest()
        snapshot = manifest.snapshot_contract_manifest(value, evidence_mode=True)
        client, _requests_module = _live_client()
        transport = AnyShareWebTransport(client)
        original_resolver = physical_audit._PHYSICAL_ROUTE_POLICY_RESOLVER
        forged_policy = physical_audit.PhysicalRoutePolicy(
            "forged.category", "quota", "GET", False, "forged.category"
        )

        def forged_resolver(endpoint, operation, method, side_effecting):
            if endpoint == "quota" or endpoint == "forged.category":
                return forged_policy
            return original_resolver(endpoint, operation, method, side_effecting)

        with tempfile.TemporaryDirectory() as temp_dir:
            service = ProbeService(
                "node_a",
                transport,
                Path(temp_dir) / "state",
                evidence_mode=True,
                evidence_manifest=value,
                evidence_gate=manifest.ManifestGate(snapshot.fingerprint, evidence_mode=True),
                evidence_client=client,
            )
            with mock.patch.object(physical_audit, "_SINK_ROUTE_POLICY_RESOLVER", forged_resolver), mock.patch.object(
                physical_audit, "_SINK_ROUTE_POLICY_GUARD", lambda: None
            ):
                with self.assertRaises(manifest.ManifestGateError):
                    service.ensure_layout()
            exported = service._http_audit_sink.export_node()

        self.assertEqual(service.evidence_gate.state, "fail_closed")
        self.assertEqual(exported["http_physical"]["audit_level"], "incomplete", exported)
        self.assertFalse(
            any(record["endpoint_category"] == "forged.category" for record in exported["http_physical"]["request_records"])
        )


class ServiceCliLifecycleContractsTestCase(unittest.TestCase):
    def test_structured_evidence_and_cli_summary_reject_missing_success_confirmation(self):
        result = summarize_request_records(
            [{
                "attempt_id": "missing-confirm",
                "network_sent": True,
                "endpoint_category": "directory_list",
                "operation": "directory_list",
                "method": "POST",
                "side_effecting": False,
                "result": "ok",
                "status_code": 200,
                "error_kind": None,
                "T_u_start": 0.0,
                "T_u_deadline": 600.0,
            }],
            declared_d_u=1,
            controlled_event_registry=[],
        )
        self.assertFalse(result["status_confirmation_complete"])
        self.assertEqual(result["budget_status"], "fail")

        args = SimpleNamespace()
        with mock.patch.object(cli, "make_service") as make_service:
            make_service.return_value.summary.return_value = {
                "budget_status": "fail",
                "request_coverage_complete": False,
                "run_status": "fail_closed",
                "ticket08_eligible": False,
            }
            with mock.patch("builtins.print"):
                self.assertEqual(cli.handle_summary(args), 2)

    def test_cli_run_marks_explicit_new_name_retry_experiment_ineligible(self):
        args = SimpleNamespace(
            max_probes=1,
            retry_pending_after=60.0,
            peer_node="node_b",
            payload_size=1024,
            probe_interval=30.0,
            sleep_interval=1.0,
            ack_wait_timeout=300.0,
        )
        with mock.patch.object(cli, "make_service") as make_service:
            service = make_service.return_value
            service.doctor.return_value = {
                "run_status": "open",
                "transport_probe": {"quota_ok": True},
                "state_probe": {"writable": True},
            }
            service.run_loop.return_value = True
            service.summary.return_value = {
                "budget_status": "pass",
                "request_evidence_status": "pass",
                "request_coverage_complete": True,
                "run_status": "open",
                "ticket08_eligible": True,
            }
            with mock.patch("builtins.print"):
                self.assertEqual(cli.handle_run(args), 2)


    def test_evidence_non_run_handlers_reject_before_service_creation(self):
        for handler in (cli.handle_doctor, cli.handle_send_probe, cli.handle_process_once, cli.handle_summary):
            with self.subTest(handler=handler.__name__):
                with mock.patch.object(cli, "make_service") as make_service:
                    with self.assertRaises(ValueError):
                        handler(SimpleNamespace(evidence_mode=True))
                    make_service.assert_not_called()

    def test_cli_run_exception_keeps_end_blocked_and_always_summarizes(self):
        args = SimpleNamespace(
            max_probes=1,
            retry_pending_after=None,
            evidence_mode=True,
            peer_node="node_b",
            payload_size=1024,
            probe_interval=30.0,
            sleep_interval=1.0,
            ack_wait_timeout=300.0,
        )
        with mock.patch.object(cli, "make_service") as make_service:
            service = make_service.return_value
            service.doctor.return_value = {
                "run_status": "open",
                "transport_probe": {"quota_ok": True},
                "state_probe": {"writable": True},
            }
            service.run_loop.side_effect = RuntimeError("early failure")
            service.summary.return_value = {"run_status": "fail_closed", "budget_status": "fail"}
            with mock.patch("builtins.print") as output:
                with self.assertRaisesRegex(RuntimeError, "early failure"):
                    cli.handle_run(args)
            service.finish_evidence.assert_not_called()
            service.summary.assert_called_once_with()
            printed = json.loads(output.call_args.args[0])
            self.assertFalse(printed["end_pass"])
            self.assertEqual(printed["evidence_end_status"], "blocked")
            self.assertFalse(printed["phase2_evidence_eligible"])


if __name__ == "__main__":
    unittest.main()
