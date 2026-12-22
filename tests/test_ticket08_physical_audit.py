import copy
import importlib.util
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from urllib.parse import urlparse
from unittest import mock

from anyshare_sync_probe.anyshare_web import (
    AnyShareWebClient,
    AnyShareWebConfig,
    AnyShareWebTransport,
    ManifestGateError,
)
from anyshare_sync_probe.evidence import EvidenceValidationError, summarize_request_records
from anyshare_sync_probe.physical_audit import (
    PHYSICAL_AUDIT_TABLE,
    PhysicalAuditPersistenceError,
    StateDBPhysicalAuditSink,
)
from anyshare_sync_probe import manifest, physical_audit
from anyshare_sync_probe.service import ProbeService, StateMigrationError
from anyshare_sync_probe.transport import LocalDirectoryTransport
from tests.test_ticket08_manifest_reviewer import (
    _ProbeRequests,
    _bind_test_physical_sink,
    _live_client,
    _manifest,
    _start_test_probe_service,
)


class _Response:
    def __init__(self, url, *, status_code=200, value=None, json_error=None):
        self.url = url
        self.status_code = status_code
        self.headers = {"Content-Type": "application/json"}
        self._value = value
        self._json_error = json_error

    def json(self):
        if self._json_error is not None:
            raise self._json_error
        return self._value


class _Session:
    def __init__(self, response=None, error=None):
        self.response = response
        self.error = error
        self.calls = []

    def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        if self.error is not None:
            raise self.error
        return self.response(url)


def _client():
    config = AnyShareWebConfig(
        server_url="https://api.example",
        root_docid="gns://root",
        username="account",
        password="password",
        signin_public_key=Path(tempfile.gettempdir()) / "not-used.pem",
        verify=False,
    )
    return AnyShareWebClient(config)


def _sink(path, *, clock=lambda: 10.0, node="node_a"):
    return StateDBPhysicalAuditSink(
        Path(path), scenario_id="scenario", run_id="run-1", node_id=node, clock=clock
    )


def _required_client_sink(client):
    """Return a real service-owned sink for low-level client tests.

    These tests use fake sessions and never touch a real network.  They
    intentionally do not exercise manifest-gate start/end semantics and are
    not lifecycle evidence, so the service-created gate is detached after the
    ownership handshake.  Required sink authorization itself still comes from
    the concrete ProbeService and exact client binding.
    """
    context = _bind_test_physical_sink(client)
    client._manifest_gate = None
    return context, client._physical_audit_sink


class PhysicalAuditPersistenceTestCase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name)
        self.db_path = self.root / "state.sqlite3"

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_one_physical_attempt_has_one_durable_terminal_and_no_dynamic_values(self):
        sink = _sink(self.db_path)
        attempt_id = sink.begin(
            endpoint_category="directory_list",
            operation="directory_list",
            method="POST",
            side_effecting=False,
            T_u_start=10.0,
        )
        sink.finish(
            attempt_id,
            result="ok",
            status_code=200,
            T_u_status_confirm=11.0,
            status_confirm_result="confirmed",
        )
        with self.assertRaises(PhysicalAuditPersistenceError):
            sink.finish(
                attempt_id,
                result="ok",
                status_code=200,
                T_u_status_confirm=11.0,
                status_confirm_result="confirmed",
            )
        records = sink.records()
        self.assertEqual(len(records), 1)
        self.assertNotIn("https://", json.dumps(records))
        with closing(sqlite3.connect(self.db_path)) as conn, conn:
            row = conn.execute(
                f"SELECT audit_state, network_sent, result, status_code FROM {PHYSICAL_AUDIT_TABLE}"
            ).fetchone()
        self.assertEqual(row, ("terminal", 1, "ok", 200))

    def test_preflight_rejection_does_not_create_a_physical_record(self):
        client = _client()
        session = _Session(response=lambda url: _Response(url, value={"result": {}}))
        client._session = session
        sink_context, sink = _required_client_sink(client)
        self.addCleanup(sink_context.cleanup)

        with self.assertRaises(Exception):
            client._request_json("POST", "/api/not-approved", {"x": "secret"})
        self.assertEqual(session.calls, [])
        self.assertEqual(sink.records(), ())
        self.assertEqual(len(client.preflight_audit_records), 1)
        self.assertFalse(client.preflight_audit_records[0]["physical"])

    def test_required_sink_begin_failure_blocks_remote_request(self):
        client = _client()
        session = _Session(response=lambda url: _Response(url, value={"result": {}}))
        client._session = session
        sink_context, sink = _required_client_sink(client)
        self.addCleanup(sink_context.cleanup)

        with mock.patch.object(
            physical_audit.sqlite3,
            "connect",
            side_effect=OSError("local audit store unavailable"),
        ):
            with self.assertRaises(ManifestGateError):
                client._request_json(
                    "POST", "/api/efast/v1/dir/list", {"docid": "gns://root"}
                )
        self.assertEqual(session.calls, [])

    def test_http_json_body_and_transport_failures_are_each_terminally_recorded(self):
        cases = (
            (
                "http",
                _Session(response=lambda url: _Response(url, status_code=500, value={})),
                "http_error",
                500,
                "http_error",
            ),
            (
                "json",
                _Session(
                    response=lambda url: _Response(
                        url, value=None, json_error=ValueError("secret body")
                    )
                ),
                "protocol_error",
                200,
                "protocol_error",
            ),
            (
                "transport",
                _Session(error=type("ReadTimeout", (Exception,), {})()),
                "timeout",
                None,
                "timeout",
            ),
        )
        for label, session, result, status, error_kind in cases:
            with self.subTest(label=label):
                client = _client()
                client._session = session
                sink_context, sink = _required_client_sink(client)
                self.addCleanup(sink_context.cleanup)
                with self.assertRaises(Exception):
                    client._request_json(
                        "POST", "/api/efast/v1/dir/list", {"docid": "gns://root"}
                    )
                records = sink.records()
                self.assertEqual(len(records), 1)
                self.assertEqual(records[0]["result"], result)
                self.assertEqual(records[0]["status_code"], status)
                self.assertEqual(records[0]["error_kind"], error_kind)

    def test_body_read_failure_closes_deferred_handle_once(self):
        class BodyReadResponse(_Response):
            @property
            def text(self):
                raise OSError("secret response body")

        client = _client()
        session = _Session(response=lambda url: BodyReadResponse(url, status_code=302))
        client._session = session
        sink_context, sink = _required_client_sink(client)
        self.addCleanup(sink_context.cleanup)
        response, finish = client._audited_request(
            session,
            "GET",
            "https://api.example/anyshare/oauth2/login",
            operation="auth",
            endpoint_category="auth.login",
        )
        with self.assertRaises(OSError):
            try:
                _ = response.text
            except OSError as exc:
                client._response_failure(
                    finish, "response body could not be read", exc, result="error"
                )
        records = sink.records()
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["result"], "error")
        self.assertEqual(records[0]["status_code"], 302)
        self.assertEqual(records[0]["error_kind"], "body_read")

    def test_concurrent_sinks_allocate_unique_attempt_ids(self):
        def write_one(index):
            sink = _sink(self.db_path)
            handle = sink.begin(
                endpoint_category="directory_list",
                operation="directory_list",
                method="POST",
                side_effecting=False,
                T_u_start=float(index),
            )
            sink.finish(
                handle,
                result="ok",
                status_code=200,
                T_u_status_confirm=float(index),
                status_confirm_result="confirmed",
            )
            return handle

        with ThreadPoolExecutor(max_workers=8) as executor:
            handles = tuple(executor.map(write_one, range(24)))
        self.assertEqual(len(handles), len(set(handles)))
        self.assertEqual(len(_sink(self.db_path).records()), 24)

    def test_incomplete_attempt_survives_restart_and_is_not_exported_as_terminal(self):
        first = _sink(self.db_path)
        handle = first.begin(
            endpoint_category="probe_upload",
            operation="dupload",
            method="POST",
            side_effecting=True,
            T_u_start=10.0,
        )
        restarted = _sink(self.db_path)
        exported = restarted.export_node()
        self.assertEqual(exported["http_physical"]["audit_level"], "incomplete")
        self.assertEqual(exported["http_physical"]["request_records"][0]["attempt_id"], handle)
        self.assertIsNone(exported["http_physical"]["request_records"][0]["result"])
        with self.assertRaises(EvidenceValidationError):
            summarize_request_records(
                exported["http_physical"]["request_records"],
                declared_d_u=1,
                controlled_events=[],
            )

    def test_event_registry_rejects_extra_sensitive_fields_and_retains_only_contract(self):
        event = {
            "event_id": "event-1",
            "kind": "network_interruption",
            "scenario_id": "scenario",
            "run_id": "run-1",
            "node_id": "node_a",
            "endpoint_category": "probe_upload",
            "pre_registered": True,
            "injection_evidence_sha256": "a" * 64,
            "T_event_start": 10.0,
            "window_start": 10.0,
            "window_end": 20.0,
            "T_event_deadline": 620.0,
            "status_confirmation_monotonic": 30.0,
            "T_event_external_deadline": 610.0,
            "T_event_external_recovery": 20.0,
            "T_event_recovery": 30.0,
            "pending_drain_start": 20.0,
            "T_event_observation_cutoff": 620.0,
            "pending_at_deadline": 0,
            "duration_seconds": 10.0,
        }
        sink = _sink(self.db_path)
        with self.assertRaises(PhysicalAuditPersistenceError):
            sink.register_controlled_event({**event, "token": "do-not-store"})
        sink.register_controlled_event(event)
        with self.assertRaises(PhysicalAuditPersistenceError):
            sink.register_controlled_event(
                {**event, "injection_evidence_sha256": "b" * 64}
            )
        with closing(sqlite3.connect(self.db_path)) as conn, conn:
            encoded = conn.execute(
                "SELECT event_json FROM http_controlled_events"
            ).fetchone()[0]
        self.assertNotIn("do-not-store", encoded)
        self.assertNotIn("token", encoded)

    def test_logical_confirmation_rtt_refs_and_auth_quota_non_substitution(self):
        clock_value = [11.0]
        sink = _sink(self.db_path, clock=lambda: clock_value[0])
        send = sink.begin(
            endpoint_category="probe_upload",
            operation="dupload",
            method="POST",
            side_effecting=True,
            T_u_start=10.0,
        )
        sink.finish(
            send,
            result="ok",
            status_code=200,
            T_u_success=11.0,
            T_u_status_confirm=11.0,
            status_confirm_result="confirmed",
        )
        clock_value[0] = 12.0
        confirmation = sink.begin(
            endpoint_category="directory_list",
            operation="directory_list",
            method="POST",
            side_effecting=False,
            T_u_start=11.5,
        )
        sink.finish(
            confirmation,
            result="ok",
            status_code=200,
            T_u_status_confirm=12.0,
            status_confirm_result="present_valid",
        )
        sink.register_logical_probe("probe-1", send_attempt_id=send, T_probe_start=10.0)
        sink.bind_logical_confirmation(
            "probe-1",
            confirmation_attempt_id=confirmation,
            T_ack_first=11.5,
        )
        self.assertEqual(sink.record_rtt("probe-1")["T_upload_success"], 11.0)
        exported = sink.export_node()
        self.assertEqual(exported["logical_probes"][0]["send_attempt_id"], send)
        self.assertEqual(exported["logical_probes"][0]["confirmation_attempt_id"], confirmation)
        self.assertEqual(
            summarize_request_records(
                exported["http_physical"]["request_records"],
                declared_d_u=2,
                controlled_events=[],
            )["request_class_counts"]["success"],
            2,
        )

        auth = sink.begin(
            endpoint_category="auth",
            operation="auth.login",
            method="GET",
            side_effecting=False,
            T_u_start=30.0,
        )
        sink.finish(
            auth,
            result="ok",
            status_code=302,
            T_u_status_confirm=30.0,
            status_confirm_result="confirmed",
        )
        with self.assertRaises(PhysicalAuditPersistenceError):
            sink.register_logical_probe("probe-2", send_attempt_id=auth, T_probe_start=30.0)

    def test_old_database_migrates_atomically_and_future_version_is_rejected(self):
        state_root = self.root / "state"
        service = ProbeService("node_a", LocalDirectoryTransport(self.root / "transport"), state_root)
        service.ensure_layout()
        with closing(sqlite3.connect(service.db_path)) as conn, conn:
            version = conn.execute("PRAGMA user_version").fetchone()[0]
            tables = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
        self.assertEqual(version, 5)
        self.assertIn(PHYSICAL_AUDIT_TABLE, tables)

        future_root = self.root / "future"
        future_root.mkdir()
        future_db = future_root / "probe_state.sqlite3"
        with closing(sqlite3.connect(future_db)) as conn, conn:
            conn.execute("PRAGMA user_version = 6")
        future_service = ProbeService(
            "node_a", LocalDirectoryTransport(self.root / "future-transport"), future_root
        )
        with self.assertRaises(StateMigrationError):
            future_service.ensure_layout()
        with closing(sqlite3.connect(future_db)) as conn, conn:
            self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], 6)

    def test_service_summary_labels_legacy_transport_rows_separately(self):
        service = ProbeService(
            "node_a", LocalDirectoryTransport(self.root / "transport"), self.root / "state"
        )
        summary = service.summary()
        self.assertEqual(summary["request_records_schema"], "transport_operation_legacy")
        self.assertEqual(summary["transport_request_records"], summary["request_records"])
        self.assertFalse(summary["phase2_evidence_eligible"])

    def test_401_refresh_chain_persists_original_refresh_and_retry_once(self):
        client, requests_module = _live_client()
        session = requests_module.Session()
        session.cookies["client.oauth2_token"] = "token"
        session.headers["Authorization"] = "Bearer token"
        client._session = session
        sink_context, sink = _required_client_sink(client)
        self.addCleanup(sink_context.cleanup)
        requests_module.dir_list_unauthorized_once = True

        self.assertEqual(
            client._request_json(
                "POST", "/api/efast/v1/dir/list", {"docid": "gns://root"}
            ),
            {"result": {}},
        )
        records = sink.records()
        self.assertEqual(len(records), 3)
        self.assertEqual(
            [record["endpoint_category"] for record in records],
            ["directory_list", "token_refresh", "directory_list"],
        )
        self.assertEqual([record["status_code"] for record in records], [401, 200, 200])
        self.assertTrue(all(record["result"] in {"ok", "http_error"} for record in records))

    def test_refresh_failure_reauth_chain_has_one_terminal_row_per_oauth_hop(self):
        client, requests_module = _live_client()
        session = requests_module.Session()
        session.cookies["client.oauth2_token"] = "token"
        session.headers["Authorization"] = "Bearer token"
        client._session = session
        sink_context, sink = _required_client_sink(client)
        self.addCleanup(sink_context.cleanup)
        requests_module.dir_list_unauthorized_once = True
        requests_module.refresh_payload = {"unexpected": True}

        self.assertEqual(
            client._request_json(
                "POST", "/api/efast/v1/dir/list", {"docid": "gns://root"}
            ),
            {"result": {}},
        )
        records = sink.records()
        self.assertEqual(
            sum(record["endpoint_category"] == "token_refresh" for record in records), 1
        )
        self.assertEqual(
            sum(record["endpoint_category"] == "directory_list" for record in records), 2
        )
        self.assertEqual(
            sum(record["endpoint_category"] == "auth" for record in records), 8
        )
        self.assertEqual(len(records), 11)
        self.assertTrue(all(record["result"] for record in records))

    def test_service_owned_sink_cannot_be_replaced_removed_or_downgraded(self):
        client = _client()
        sink = _sink(self.db_path)
        replacement = _sink(self.root / "replacement.sqlite3")
        sink_context, sink = _required_client_sink(client)
        self.addCleanup(sink_context.cleanup)
        owner_token = client._test_service_evidence_capability
        client.set_physical_audit_sink(sink, required=True, owner_token=owner_token)
        with self.assertRaises(ManifestGateError):
            client.set_physical_audit_sink(replacement, required=True, owner_token=owner_token)
        with self.assertRaises(ManifestGateError):
            client.set_physical_audit_sink(None, required=False, owner_token=owner_token)
        with self.assertRaises(ManifestGateError):
            client.set_physical_audit_sink(sink, required=False, owner_token=owner_token)

    def test_evidence_service_locks_sink_during_initialization(self):
        from anyshare_sync_probe.anyshare_web import AnyShareWebTransport
        from anyshare_sync_probe.manifest import ManifestGate

        client, _requests = _live_client()
        transport = AnyShareWebTransport(client)
        service = ProbeService(
            "node_a",
            transport,
            self.root / "service-state",
            evidence_mode=True,
            evidence_manifest=_manifest(),
            evidence_gate=ManifestGate("a" * 64, evidence_mode=True),
            evidence_client=client,
        )
        replacement = _sink(self.root / "replacement.sqlite3")
        with self.assertRaises(ManifestGateError):
            client.set_physical_audit_sink(
                replacement,
                required=True,
                owner_token=service._evidence_binding_token,
            )

    def test_sink_removal_and_physical_request_monkeypatch_fail_before_network(self):
        client = _client()
        session = _Session(response=lambda url: _Response(url, value={"result": {}}))
        client._session = session
        sink_context, sink = _required_client_sink(client)
        self.addCleanup(sink_context.cleanup)
        client._physical_audit_sink = None
        with self.assertRaises(ManifestGateError):
            client._request_json("POST", "/api/efast/v1/dir/list", {"docid": "gns://root"})
        self.assertEqual(session.calls, [])

        client = _client()
        session = _Session(response=lambda url: _Response(url, value={"result": {}}))
        client._session = session
        sink_context, sink = _required_client_sink(client)
        self.addCleanup(sink_context.cleanup)
        client._physical_request = lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("patched physical request must not run")
        )
        with self.assertRaises(ManifestGateError):
            client._request_json("POST", "/api/efast/v1/dir/list", {"docid": "gns://root"})
        self.assertEqual(session.calls, [])

    def test_reentrant_sink_begin_fails_before_network(self):
        client = _client()
        session = _Session(response=lambda url: _Response(url, value={"result": {}}))
        client._session = session

        class ReentrantSink:
            def __init__(self):
                self.client = client

            def begin(self, **kwargs):
                del kwargs
                return self.client._invoke_physical_sink("begin")

            def finish(self, *_args, **_kwargs):
                raise AssertionError("finish must not run")

        sink = ReentrantSink()
        # This is explicitly an ordinary, non-evidence optional sink test;
        # required=True authorization is covered by the service-owned cases.
        client.set_physical_audit_sink(sink, required=False)
        with self.assertRaises(ManifestGateError):
            client._invoke_physical_sink("begin")
        self.assertEqual(session.calls, [])

    def test_prepared_request_binds_origin_path_and_query_before_send(self):
        client = _client()
        session = _Session(response=lambda url: _Response(url, value={"result": {}}))
        prepared = client._prepare_physical_request(
            "GET",
            client._url("/api/efast/v1/owned-doc-lib?stable=1"),
            endpoint_category="owned",
        )
        evil_urls = (
            "https://evil.example/api/efast/v1/owned-doc-lib?stable=1",
            client._url("/api/efast/v1/quota/user?stable=1"),
            client._url("/api/efast/v1/owned-doc-lib?evil=1"),
        )
        for evil_url in evil_urls:
            with self.subTest(evil_url=evil_url):
                with self.assertRaises(ManifestGateError):
                    client._physical_request(
                        session,
                        "GET",
                        evil_url,
                        endpoint_category="owned",
                        prepared_request=prepared,
                    )
        self.assertEqual(session.calls, [])

        other = _client()
        other_session = _Session(response=lambda url: _Response(url, value={"result": {}}))
        with self.assertRaises(ManifestGateError):
            other._physical_request(
                other_session,
                "GET",
                other._url("/api/efast/v1/owned-doc-lib?stable=1"),
                endpoint_category="owned",
                prepared_request=prepared,
            )
        self.assertEqual(other_session.calls, [])

    def test_prepared_request_is_one_shot_and_copies_cannot_replay_it(self):
        client = _client()
        session = _Session(response=lambda url: _Response(url, value={"result": {}}))
        url = client._url("/api/efast/v1/owned-doc-lib")
        prepared = client._prepare_physical_request(
            "GET", url, endpoint_category="owned"
        )

        client._physical_request(
            session,
            "GET",
            url,
            endpoint_category="owned",
            prepared_request=prepared,
        )
        self.assertEqual(len(session.calls), 1)

        # A dataclass replacement, shallow copy, deep copy, and the original
        # capability after consumption all retain visible descriptor fields,
        # but none retain the private registry identity needed for a send.
        replay_candidates = (
            replace(prepared),
            copy.copy(prepared),
            copy.deepcopy(prepared),
            prepared,
        )
        for candidate in replay_candidates:
            with self.subTest(candidate=type(candidate).__name__):
                with self.assertRaises(ManifestGateError):
                    client._physical_request(
                        session,
                        "GET",
                        url,
                        endpoint_category="owned",
                        prepared_request=candidate,
                    )
        self.assertEqual(len(session.calls), 1)

        other = _client()
        other_session = _Session(response=lambda value: _Response(value, value={"result": {}}))
        with self.assertRaises(ManifestGateError):
            other._physical_request(
                other_session,
                "GET",
                url,
                endpoint_category="owned",
                prepared_request=replace(prepared),
            )
        self.assertEqual(other_session.calls, [])

    def test_route_policy_rejects_internal_index_and_public_tuple_tampering(self):
        original_index_entry = physical_audit._PHYSICAL_ROUTE_POLICY_INDEX["quota"]
        physical_audit._PHYSICAL_ROUTE_POLICY_INDEX["quota"] = physical_audit.PhysicalRoutePolicy(
            "quota", "probe_upload", "POST", True, "probe_upload"
        )
        try:
            with self.assertRaises(PhysicalAuditPersistenceError):
                physical_audit.physical_route_policy("quota", "quota", "GET", False)
        finally:
            physical_audit._PHYSICAL_ROUTE_POLICY_INDEX["quota"] = original_index_entry

        original_public_source = physical_audit.PHYSICAL_ROUTE_POLICIES
        physical_audit.PHYSICAL_ROUTE_POLICIES = tuple(original_public_source[:-1])
        try:
            with self.assertRaises(PhysicalAuditPersistenceError):
                physical_audit.physical_route_policy("quota", "quota", "GET", False)
        finally:
            physical_audit.PHYSICAL_ROUTE_POLICIES = original_public_source

        # The canonical tuple remains usable after each tamper attempt.
        policy = physical_audit.physical_route_policy("quota", "quota", "GET", False)
        self.assertEqual(policy.audit_endpoint_category, "quota")

    def test_evidence_gate_without_service_sink_rejects_before_session_request(self):
        from anyshare_sync_probe.manifest import ManifestGate

        client = _client()
        # Internal client guard test: keep the gate new and do not perform a
        # service startup or network handshake.  The request must fail closed
        # before the session adapter is touched because no service-owned sink
        # exists.
        gate = ManifestGate("a" * 64, evidence_mode=True)
        client.set_manifest_gate(gate)
        session = _Session(response=lambda url: _Response(url, value={"result": {}}))
        with self.assertRaises(ManifestGateError):
            client._physical_request(
                session,
                "GET",
                client._url("/api/efast/v1/owned-doc-lib"),
                endpoint_category="owned",
            )
        self.assertEqual(session.calls, [])

    @unittest.skipUnless(
        importlib.util.find_spec("rfc8785"),
        "rfc8785 is required for the service-owned evidence gate",
    )
    def test_upload_bytes_binds_service_logical_refs_and_imports_export(self):
        from anyshare_sync_probe import manifest

        class UploadResponse:
            def __init__(self, url, value):
                self.url = url
                self.status_code = 200
                self.headers = {"Content-Type": "application/json"}
                self._value = value

            def json(self):
                return self._value

        class UploadSession:
            def __init__(self):
                self.calls = []

            def request(self, method, url, **kwargs):
                self.calls.append((method, url, kwargs))
                path = urlparse(url).path
                values = {
                    "/api/efast/v1/file/predupload": {"match": True},
                    "/api/efast/v1/file/dupload": {"id": "gns://uploaded"},
                    "/api/efast/v1/dir/list": {"result": {}},
                }
                try:
                    return UploadResponse(url, values[path])
                except KeyError as exc:
                    raise AssertionError(f"unexpected fake upload route: {path}") from exc

        value = _manifest()
        snapshot = manifest.snapshot_contract_manifest(value, evidence_mode=True)
        clock_value = [10.0]
        config = AnyShareWebConfig(
            server_url="https://api.example",
            root_docid="gns://root",
            username="account",
            password="password",
            signin_public_key=Path(tempfile.gettempdir()) / "unused-signin-key.pem",
            verify=False,
        )
        client = AnyShareWebClient(config)
        client._encrypt_password = lambda: "encrypted"
        session = UploadSession()
        client._session = session
        transport = AnyShareWebTransport(client)
        state_root = self.root / "service-state"
        state_root.mkdir(parents=True)
        service = ProbeService(
            "node_a",
            transport,
            state_root,
            clock=lambda: clock_value[0],
            evidence_mode=True,
            evidence_manifest=value,
            evidence_gate=manifest.ManifestGate(
                snapshot.fingerprint, evidence_mode=True
            ),
            evidence_client=client,
            evidence_scenario_id="scenario",
            evidence_run_id="run-upload",
        )

        # The service startup/handshake is intentionally public.  Bootstrap
        # requests are kept outside this assertion's post-start slice; the
        # upload and confirmation below still traverse the real client
        # physical boundary and durable sink.
        requests_module = _ProbeRequests()
        client._requests = requests_module
        service.ensure_layout()
        startup_attempt_ids = set(service._http_audit_sink.attempt_ids())
        client._session = session

        before_upload = service._http_audit_sink.attempt_ids()
        self.assertEqual(client.upload_bytes("gns://parent", "probe.bin", b"probe-data"), "gns://uploaded")
        after_upload = service._http_audit_sink.attempt_ids()
        service._link_probe_upload_attempt(
            "probe:logical-1:object",
            before_upload,
            logical_probe_id="logical-1",
            candidate_attempt_ids=after_upload,
        )

        clock_value[0] = 12.0
        before_confirmation = set(after_upload)
        self.assertEqual(
            client._request_json(
                "POST",
                "/api/efast/v1/dir/list",
                {"docid": "gns://parent"},
            ),
            {"result": {}},
        )
        after_confirmation = service._http_audit_sink.attempt_ids()
        confirmation_ids = tuple(
            attempt_id for attempt_id in after_confirmation if attempt_id not in before_confirmation
        )
        self.assertEqual(len(confirmation_ids), 1)
        service._link_probe_confirmation(
            "logical-1",
            11.0,
            candidate_attempt_ids=confirmation_ids,
        )

        exported = service.export_http_physical_evidence()
        post_start_records = [
            record
            for record in exported["http_physical"]["request_records"]
            if record["attempt_id"] not in startup_attempt_ids
        ]
        self.assertEqual(
            [record["operation"] for record in post_start_records],
            ["preupload", "dupload", "directory_list"],
        )
        self.assertEqual(
            exported["logical_probes"][0]["send_attempt_id"],
            next(
                record["attempt_id"]
                for record in post_start_records
                if record["operation"] == "dupload"
            ),
        )
        imported = summarize_request_records(
            post_start_records,
            declared_d_u=len(post_start_records),
            controlled_events=[],
        )
        self.assertEqual(imported["request_class_counts"]["success"], 3)
        self.assertTrue(imported["request_evidence_status"] == "pass")

    def test_logical_confirmation_uses_physical_terminal_not_ack_arrival(self):
        clock_value = [10.0]
        sink = _sink(self.db_path, clock=lambda: clock_value[0])
        send = sink.begin(
            endpoint_category="probe_upload",
            operation="dupload",
            method="POST",
            side_effecting=True,
            T_u_start=10.0,
        )
        sink.finish(send, result="ok", status_code=200, T_u_success=10.5)
        clock_value[0] = 11.5
        confirmation = sink.begin(
            endpoint_category="directory_list",
            operation="directory_list",
            method="POST",
            side_effecting=False,
            T_u_start=11.5,
        )
        sink.finish(confirmation, result="ok", status_code=200, status_confirm_result="present_valid")
        sink.register_logical_probe("probe-owner", send_attempt_id=send, T_probe_start=10.0)
        sink.bind_logical_confirmation(
            "probe-owner",
            confirmation_attempt_id=confirmation,
            T_ack_first=11.0,
        )
        records = {item["attempt_id"]: item for item in sink.records()}
        self.assertEqual(records[confirmation]["T_u_status_confirm"], 11.5)
        self.assertEqual(sink.export_node()["logical_probes"][0]["T_ack_first"], 11.0)
        with self.assertRaises(PhysicalAuditPersistenceError):
            sink.bind_logical_confirmation(
                "probe-owner",
                confirmation_attempt_id=confirmation,
                T_ack_first=9.0,
            )

    def test_logical_confirmation_owner_mismatch_is_rejected(self):
        sink = _sink(self.db_path)
        send = sink.begin(
            endpoint_category="probe_upload",
            operation="dupload",
            method="POST",
            side_effecting=True,
            T_u_start=10.0,
        )
        sink.finish(send, result="ok", status_code=200)
        sink.register_logical_probe("probe-owner", send_attempt_id=send, T_probe_start=10.0)
        confirmation = sink.begin(
            endpoint_category="directory_list",
            operation="directory_list",
            method="POST",
            side_effecting=False,
            T_u_start=11.0,
        )
        sink.finish(confirmation, result="ok", status_code=200, status_confirm_result="present_valid")
        other = _sink(self.db_path, node="node_b")
        with self.assertRaises(PhysicalAuditPersistenceError):
            other.bind_logical_confirmation(
                "probe-owner",
                confirmation_attempt_id=confirmation,
                T_ack_first=12.0,
            )

    def test_forged_route_tuple_and_two_x_body_read_are_not_success(self):
        forged = {
            "attempt_id": "forged-route",
            "network_sent": True,
            "endpoint_category": "quota",
            "operation": "probe_upload",
            "method": "POST",
            "side_effecting": True,
            "result": "ok",
            "status_code": 200,
            "error_kind": None,
            "T_u_start": 0.0,
            "T_u_deadline": 600.0,
        }
        with self.assertRaises(EvidenceValidationError):
            summarize_request_records([forged], declared_d_u=1, controlled_events=[])
        body_read = dict(
            forged,
            attempt_id="body-read",
            endpoint_category="directory_list",
            operation="directory_list",
            method="POST",
            side_effecting=False,
            result="error",
            error_kind="body_read",
        )
        summary = summarize_request_records([body_read], declared_d_u=1, controlled_events=[])
        self.assertEqual(summary["other_zero"], 1)
        self.assertEqual(summary["request_records"][0]["request_class"], "other_zero")

    def test_evidence_physical_request_rejects_redirect_following(self):
        from anyshare_sync_probe.manifest import ManifestGate

        client = _client()
        sink_context, _sink_value = _required_client_sink(client)
        self.addCleanup(sink_context.cleanup)
        # Internal client guard test: the sink is service-bound, but the
        # replacement evidence gate remains new.  No startup handshake or
        # network request is needed to reject redirect following.
        gate = ManifestGate("a" * 64, evidence_mode=True)
        client.set_manifest_gate(gate)
        session = _Session(response=lambda url: _Response(url, value={"result": {}}))
        with self.assertRaises(ManifestGateError):
            client._physical_request(
                session,
                "GET",
                client._url("/api/efast/v1/owned-doc-lib"),
                endpoint_category="owned",
                allow_redirects=True,
            )
        self.assertEqual(session.calls, [])


if __name__ == "__main__":
    unittest.main()
