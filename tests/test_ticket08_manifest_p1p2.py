import importlib.util
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import urlparse

from anyshare_sync_probe import manifest
from anyshare_sync_probe.anyshare_web import AnyShareWebClient

from tests.test_ticket08_manifest_reviewer import (
    _ProbeResponse,
    _ProbeSession,
    _bind_test_physical_sink,
    _start_test_probe_service,
    _live_client,
    _manifest,
)


@unittest.skipUnless(
    importlib.util.find_spec("rfc8785"),
    "rfc8785 is required for the ProbeService startup/handshake fixture",
)
class RunningProtocolFailureTestCase(unittest.TestCase):
    @staticmethod
    def _bind_test_physical_sink(client):
        """Use the shared ProbeService-owned evidence sink fixture."""
        return _bind_test_physical_sink(client)

    def test_running_json_decode_failure_closes_gate_and_stops_following_route(self):
        for failure, expected_result, expected_exception in (
            (ValueError("bad json"), "protocol_error", manifest.ManifestGateError),
            (TypeError("bad json"), "protocol_error", manifest.ManifestGateError),
            (OSError("body read failed"), "error", OSError),
        ):
            with self.subTest(failure=type(failure).__name__):
                value = _manifest()
                client, requests_module = _live_client()
                sink_context = self._bind_test_physical_sink(client)
                self.addCleanup(sink_context.cleanup)
                service = _start_test_probe_service(client)
                gate = service.evidence_gate
                baseline_records = len(client.physical_audit_records)
                session = requests_module.Session()
                session.cookies["client.oauth2_token"] = "token"
                session.headers["Authorization"] = "Bearer token"
                client._session = session
                requests_module.quota_payload = failure

                with self.assertRaises(expected_exception):
                    client._request_json("GET", "/api/efast/v1/quota/user")

                self.assertEqual(gate.state, "fail_closed")
                self.assertFalse(gate.can_probe_write)
                quota_records = [
                    record
                    for record in client.physical_audit_records[baseline_records:]
                    if record["endpoint_category"] == "quota"
                ]
                self.assertEqual(len(quota_records), 1)
                self.assertEqual(quota_records[0]["result"], expected_result)
                calls_before = len(requests_module.calls)
                with self.assertRaises(manifest.ManifestGateError):
                    client._request_json("GET", "/api/efast/v1/owned-doc-lib")
                self.assertEqual(len(requests_module.calls), calls_before)

    def test_running_response_schema_failure_closes_gate_before_audit(self):
        value = _manifest()
        client, requests_module = _live_client()
        sink_context = self._bind_test_physical_sink(client)
        self.addCleanup(sink_context.cleanup)
        service = _start_test_probe_service(client)
        gate = service.evidence_gate
        baseline_records = len(client.physical_audit_records)
        session = requests_module.Session()
        session.cookies["client.oauth2_token"] = "token"
        session.headers["Authorization"] = "Bearer token"
        client._session = session
        requests_module.quota_payload = {"result": []}

        with self.assertRaises(manifest.ManifestGateError):
            client._request_json("GET", "/api/efast/v1/quota/user")

        self.assertEqual(gate.state, "fail_closed")
        self.assertEqual(
            [record["result"] for record in client.physical_audit_records[baseline_records:]],
            ["protocol_error"],
        )

    def test_running_signin_json_and_page_parse_failures_close_gate_without_followup(self):
        cases = ("json", "page")
        for case in cases:
            with self.subTest(case=case):
                value = _manifest()
                client, requests_module = _live_client()
                sink_context = self._bind_test_physical_sink(client)
                self.addCleanup(sink_context.cleanup)
                service = _start_test_probe_service(client)
                gate = service.evidence_gate
                baseline_records = len(client.physical_audit_records)

                original_request = _ProbeSession.request

                def request(session, method, url, **kwargs):
                    path = urlparse(url).path
                    if case == "json" and path == "/oauth2/signin":
                        session.calls.append((method, url, kwargs))
                        session.owner.calls.append((method, url, kwargs))
                        return _ProbeResponse(url, value=ValueError("bad signin json"))
                    return original_request(session, method, url, **kwargs)

                if case == "page":
                    requests_module.signin_page_text = (
                        '<script id="__NEXT_DATA__">{not-json}</script>'
                    )
                with mock.patch.object(_ProbeSession, "request", request):
                    with self.assertRaises(manifest.ManifestGateError):
                        client.authenticate()

                self.assertEqual(gate.state, "fail_closed")
                self.assertFalse(gate.can_probe_write)
                calls_before = len(requests_module.calls)
                with self.assertRaises(manifest.ManifestGateError):
                    client._request_json("GET", "/api/efast/v1/owned-doc-lib")
                self.assertEqual(len(requests_module.calls), calls_before)
                signin_records = [
                    record
                    for record in client.physical_audit_records[baseline_records:]
                    if record["endpoint_category"]
                    in {"auth.signin", "auth.signin_submit"}
                ]
                self.assertEqual(len(signin_records), 2 if case == "json" else 1)
                self.assertEqual(
                    [record["result"] for record in signin_records],
                    ["ok", "protocol_error"] if case == "json" else ["protocol_error"],
                )


class TrustedRuntimeCacheTestCase(unittest.TestCase):
    @staticmethod
    def _repo():
        context = tempfile.TemporaryDirectory()
        root = Path(context.name)
        package = root / "anyshare_sync_probe"
        package.mkdir()
        (package / "__init__.py").write_bytes(b"# package\n")
        (package / "module.py").write_bytes(b"value = 1\n")
        (root / ".gitignore").write_bytes(b"__pycache__/\n")
        subprocess.run(["git", "init", "-q"], cwd=root, check=True)
        subprocess.run(["git", "config", "user.email", "test@example.invalid"], cwd=root, check=True)
        subprocess.run(["git", "config", "user.name", "Test"], cwd=root, check=True)
        subprocess.run(["git", "add", ".gitignore", "anyshare_sync_probe"], cwd=root, check=True)
        subprocess.run(["git", "commit", "-qm", "initial"], cwd=root, check=True)
        return context, root, package

    def test_compileall_and_nested_generated_caches_are_accepted(self):
        context, root, package = self._repo()
        try:
            subprocess.run(
                [
                    sys.executable,
                    "-c",
                    (
                        "import compileall, sys; sys.pycache_prefix = None; "
                        f"raise SystemExit(not compileall.compile_dir({str(package)!r}, quiet=1))"
                    ),
                ],
                check=True,
            )
            nested = package / "nested" / "child" / "__pycache__"
            nested.mkdir(parents=True)
            (nested / "generated.cpython-312.pyc").write_bytes(b"cache")
            self.assertEqual(len(manifest.resolve_trusted_code_commit(root)), 40)
        finally:
            context.cleanup()

    def test_cache_directories_only_allow_pyc_and_never_symlinks(self):
        for filename in ("evil.py", "source", "evil"):
            context, root, package = self._repo()
            try:
                cache = package / "nested" / "__pycache__"
                cache.mkdir(parents=True)
                (cache / filename).write_bytes(b"not bytecode")
                with self.assertRaises(manifest.ManifestValidationError):
                    manifest.resolve_trusted_code_commit(root)
            finally:
                context.cleanup()

        context, root, package = self._repo()
        try:
            outside = root / "outside-cache"
            outside.mkdir()
            (outside / "module.pyc").write_bytes(b"cache")
            (package / "nested").mkdir()
            (package / "nested" / "__pycache__").symlink_to(outside, target_is_directory=True)
            with self.assertRaises(manifest.ManifestValidationError):
                manifest.resolve_trusted_code_commit(root)
        finally:
            context.cleanup()

    def test_cache_name_prefix_outside_exact_directory_is_not_exempt(self):
        context, root, package = self._repo()
        try:
            cache = package / "nested__pycache__"
            cache.mkdir()
            (cache / "module.pyc").write_bytes(b"cache")
            with self.assertRaises(manifest.ManifestValidationError):
                manifest.resolve_trusted_code_commit(root)
        finally:
            context.cleanup()


if __name__ == "__main__":
    unittest.main()
