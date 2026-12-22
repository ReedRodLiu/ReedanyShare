import copy
import unittest
from pathlib import Path
from unittest import mock

from anyshare_sync_probe import evidence, manifest, physical_audit
from anyshare_sync_probe.anyshare_web import AnyShareWebClient
from anyshare_sync_probe.evidence import EvidenceValidationError
from tests.test_ticket08_manifest_reviewer import _ProbeResponse, _ProbeSession, _live_client, _manifest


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


class Ticket08Round7TestCase(unittest.TestCase):
    def test_every_route_requires_exact_status_from_immutable_route_source(self):
        value = _manifest()
        for binding in manifest.route_contract_bindings():
            endpoint = value["endpoints"][binding.contract_category]
            self.assertEqual(
                endpoint["allowed_statuses"], list(binding.allowed_statuses), binding
            )
            drifted = copy.deepcopy(value)
            drifted["endpoints"][binding.contract_category]["allowed_statuses"] = [201]
            with self.assertRaises(manifest.ManifestValidationError):
                manifest.validate_contract_manifest(drifted, evidence_mode=True)

    def test_auth_login_requires_302_location_response_contract(self):
        value = _manifest()
        value["endpoints"]["auth_login"]["response_field_types"] = {}
        with self.assertRaises(manifest.ManifestValidationError):
            manifest.validate_contract_manifest(value, evidence_mode=True)

    def test_successful_http_status_with_protocol_failure_is_zero_budget(self):
        summary = evidence.summarize_request_records(
            [_raw_record()], declared_d_u=1, controlled_events=[]
        )
        self.assertEqual(summary["request_class_counts"]["other_zero"], 1)
        self.assertEqual(summary["request_class_counts"]["success"], 0)

    def test_missing_auth_location_keeps_302_fact_but_records_protocol_error(self):
        client, requests_module = _live_client()
        original_request = _ProbeSession.request

        def request(session, method, url, **kwargs):
            if url.endswith("/anyshare/oauth2/login"):
                session.calls.append((method, url, kwargs))
                session.owner.calls.append((method, url, kwargs))
                return _ProbeResponse(url, status_code=302, media_type="text/html")
            return original_request(session, method, url, **kwargs)

        with mock.patch.object(_ProbeSession, "request", request):
            with self.assertRaises(Exception):
                client.authenticate()
        record = client.physical_audit_records[-1]
        self.assertEqual(record["status_code"], 302)
        self.assertEqual(record["result"], "protocol_error")
        self.assertEqual(record["error_kind"], "protocol_error")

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

    def test_2xx_bad_json_and_body_read_keep_the_received_status(self):
        for failure, expected_result, expected_error in (
            (ValueError("bad json"), "protocol_error", "protocol_error"),
            (OSError("body read"), "error", "body_read"),
        ):
            with self.subTest(failure=type(failure).__name__):
                client, requests_module = _live_client()
                client._session = requests_module.Session()
                requests_module.quota_payload = failure
                with self.assertRaises(Exception):
                    client._request_json("GET", "/api/efast/v1/quota/user")
                record = client.physical_audit_records[-1]
                self.assertEqual(record["status_code"], 200)
                self.assertEqual(record["result"], expected_result)
                self.assertEqual(record["error_kind"], expected_error)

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


if __name__ == "__main__":
    unittest.main()
