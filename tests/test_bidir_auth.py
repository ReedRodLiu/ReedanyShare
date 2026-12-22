from __future__ import annotations

import atexit
import base64
import hashlib
import json
from pathlib import Path
import requests
import tempfile
import unittest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from unittest.mock import patch
import zlib

from anyshare_bidir_sync.anyshare_endpoint import make_anyshare_client
from anyshare_sync_probe.anyshare_web import AnyShareWebClient


class _Cookies:
    def __init__(self) -> None:
        self.cleared = False

    def clear(self) -> None:
        self.cleared = True


class _Response:
    def __init__(self, status_code: int, body: object, content: bytes = b"") -> None:
        self.status_code = status_code
        self.body = body
        self.content = content
        self.closed = False

    def json(self) -> object:
        return self.body

    def close(self) -> None:
        self.closed = True


class _Session:
    def __init__(self, response: _Response) -> None:
        self.response = response
        self.headers: dict[str, str] = {}
        self.cookies = _Cookies()
        self.calls: list[tuple[str, str, dict[str, object]]] = []
        self.closed = False

    def request(self, method: str, url: str, **kwargs: object) -> _Response:
        self.calls.append((method, url, kwargs))
        return self.response

    def close(self) -> None:
        self.closed = True


class _FailingSession(_Session):
    def request(self, method: str, url: str, **kwargs: object) -> _Response:
        self.calls.append((method, url, kwargs))
        try:
            raise TimeoutError("synthetic-private-marker")
        except TimeoutError as cause:
            raise requests.ConnectionError("synthetic-private-marker") from cause


_KEY_TMPDIR = tempfile.TemporaryDirectory()
atexit.register(_KEY_TMPDIR.cleanup)
_WEB_KEY_PATH = Path(_KEY_TMPDIR.name) / "signin-web-public.pem"
_EAC_KEY_PATH = Path(_KEY_TMPDIR.name) / "signin-public.pem"
_WEB_KEY_DER = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key().public_bytes(
    serialization.Encoding.DER,
    serialization.PublicFormat.SubjectPublicKeyInfo,
)
_WEB_KEY_PATH.write_bytes(
    serialization.load_der_public_key(_WEB_KEY_DER).public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
)
_EAC_KEY_PATH.write_bytes(
    rsa.generate_private_key(public_exponent=65537, key_size=1024).public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
)


def _client(
    *, auth_mode: str = "eac-user", safe_auth_diagnostics: bool = False
) -> object:
    key_path = _WEB_KEY_PATH if auth_mode == "web-oauth" else _EAC_KEY_PATH
    return make_anyshare_client(
        server_url="https://sync.example.invalid",
        username="synthetic-user",
        password="synthetic-password",
        auth_mode=auth_mode,
        root_docid="gns://synthetic-root",
        signin_public_key=key_path,
        safe_auth_diagnostics=safe_auth_diagnostics,
    )


class BidirAuthTests(unittest.TestCase):
    def test_web_download_preserves_signed_host_for_pinned_alias(self) -> None:
        client = _client(auth_mode="web-oauth")
        client._tls_pinned_leaf_certificate = r"C:\approved.pem"
        client._tls_pinned_leaf_sha256 = "a" * 64
        client._connect_to_host = "203.0.113.7"
        response = _Response(200, {}, b"synthetic payload")
        storage = _Session(response)
        with (patch.object(client, "_request_json", return_value={"authrequest": [
                "GET", "https://203.0.113.7/object?sig=synthetic",
                "Authorization: synthetic-signature", "x-amz-date: synthetic-date",
              ]}), patch.object(client, "_new_session", return_value=storage)):
            result = client.download_file("gns://synthetic-file", "sample.txt", "r1")
        self.assertEqual(result, b"synthetic payload")
        self.assertEqual(storage.calls[0][1], "https://sync.example.invalid/object?sig=synthetic")
        self.assertEqual(storage.calls[0][2]["headers"]["Host"], "203.0.113.7")
        self.assertEqual(storage.calls[0][2]["headers"]["Authorization"], "synthetic-signature")
        self.assertFalse(storage.calls[0][2]["allow_redirects"])

    def test_web_download_rejects_unapproved_alias_and_sensitive_headers(self) -> None:
        client = _client(auth_mode="web-oauth")
        client._tls_pinned_leaf_certificate = r"C:\approved.pem"
        client._tls_pinned_leaf_sha256 = "a" * 64
        client._connect_to_host = "203.0.113.7"
        with self.assertRaisesRegex(RuntimeError, "origin"):
            client._web_signed_download_request("https://203.0.113.8/object", {})
        with self.assertRaisesRegex(RuntimeError, "headers"):
            client._web_signed_download_request("https://203.0.113.7/object", {"Cookie": "synthetic"})

    def test_web_signed_upload_uses_pinned_alias_and_isolated_session(self) -> None:
        client = _client(auth_mode="web-oauth")
        client._tls_pinned_leaf_certificate = r"C:\approved.pem"
        client._tls_pinned_leaf_sha256 = "a" * 64
        client._connect_to_host = "203.0.113.7"
        storage = _Session(_Response(204, {}))
        with patch.object(client, "_new_session", return_value=storage):
            client._curl_multipart_upload([
                "POST", "https://203.0.113.7/object",
                "key: synthetic-key", "Policy: synthetic-policy", "Signature: synthetic-signature",
            ], "sample.txt", b"payload")
        call = storage.calls[0]
        self.assertEqual(call[1], "https://sync.example.invalid/object")
        self.assertEqual(call[2]["headers"], {"Host": "203.0.113.7"})
        self.assertEqual(call[2]["data"]["key"], "synthetic-key")
        self.assertFalse(call[2]["allow_redirects"])
        self.assertTrue(storage.closed)

    def test_web_signed_upload_rejects_unknown_form_field_without_request(self) -> None:
        client = _client(auth_mode="web-oauth")
        with patch.object(client, "_new_session") as session:
            with self.assertRaisesRegex(RuntimeError, "unsupported form"):
                client._curl_multipart_upload([
                    "POST", "https://sync.example.invalid/object", "unexpected: synthetic"
                ], "sample.txt", b"payload")
        session.assert_not_called()

    def test_web_oauth_upload_uses_efast_fields_and_duplicate_policy(self) -> None:
        client = _client(auth_mode="web-oauth")
        payload = b"synthetic web oauth upload"
        with (
            patch.object(
                client,
                "_request_json",
                side_effect=[
                    {"match": False},
                    {
                        "id": "gns://synthetic-uploaded",
                        "rev": "synthetic-revision",
                        "authrequest": ["POST", "https://sync.example.invalid/signed"],
                    },
                    {},
                ],
            ) as api_call,
            patch.object(client, "_curl_multipart_upload") as storage_upload,
        ):
            result = client.upload_bytes(
                "gns://synthetic-parent", "synthetic.txt", payload, ondup=0
            )

        self.assertEqual(result, "gns://synthetic-uploaded")
        storage_upload.assert_called_once()
        initialize = api_call.call_args_list[1].args[2]
        self.assertEqual(
            set(initialize),
            {
                "client_mtime",
                "docid",
                "length",
                "name",
                "ondup",
                "reqmethod",
            },
        )
        self.assertEqual(initialize["docid"], "gns://synthetic-parent")
        self.assertEqual(initialize["name"], "synthetic.txt")
        self.assertEqual(initialize["ondup"], 1)
        self.assertEqual(initialize["reqmethod"], "POST")

        completion = api_call.call_args_list[2].args[2]
        self.assertEqual(
            set(completion),
            {"docid", "rev", "csflevel"},
        )
        self.assertEqual(completion["docid"], "gns://synthetic-uploaded")
        self.assertEqual(completion["rev"], "synthetic-revision")
        self.assertEqual(completion["csflevel"], 5)

    def test_web_oauth_update_uses_efast_replace_policy(self) -> None:
        client = _client(auth_mode="web-oauth")
        with patch.object(client, "_request_json", side_effect=[
            {"match": True}, {"id": "gns://synthetic-uploaded"}
        ]) as api_call:
            client.upload_bytes("gns://synthetic-parent", "synthetic.txt", b"data", ondup=1)
        self.assertEqual(api_call.call_args_list[1].args[2]["ondup"], 3)

    def test_web_oauth_uses_the_public_key_used_by_the_signin_page(self) -> None:
        client = _client(auth_mode="web-oauth")
        self.assertEqual(client.config.signin_public_key.name, "signin-web-public.pem")
        public_key = serialization.load_pem_public_key(
            client.config.signin_public_key.read_bytes()
        )
        self.assertEqual(public_key.key_size, 2048)
        der = public_key.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        self.assertEqual(
            hashlib.sha256(der).hexdigest(),
            hashlib.sha256(_WEB_KEY_DER).hexdigest(),
        )

    def test_eac_user_keeps_its_shipped_public_key(self) -> None:
        client = _client()
        self.assertEqual(client.config.signin_public_key.name, "signin-public.pem")
        public_key = serialization.load_pem_public_key(
            client.config.signin_public_key.read_bytes()
        )
        self.assertEqual(public_key.key_size, 1024)

    def test_web_oauth_accepts_same_origin_redirects(self) -> None:
        client = _client(auth_mode="web-oauth")
        response = _Response(302, {})
        response.url = "https://sync.example.invalid/anyshare/oauth2/login"
        response.headers = {"Location": "/oauth2/auth?state=synthetic-state"}

        self.assertEqual(
            client._location(response),
            "https://sync.example.invalid/oauth2/auth?state=synthetic-state",
        )

    def test_web_oauth_rejects_cross_origin_redirects(self) -> None:
        client = _client(auth_mode="web-oauth")
        response = _Response(302, {})
        response.url = "https://sync.example.invalid/anyshare/oauth2/login"
        response.headers = {"Location": "https://identity.example.invalid/oauth2/auth"}

        with self.assertRaisesRegex(RuntimeError, "configured origin"):
            client._location(response)

    def test_web_oauth_maps_only_the_pinned_connect_target_alias(self) -> None:
        client = _client(auth_mode="web-oauth")
        client._tls_pinned_leaf_certificate = r"C:\approved-leaf.pem"
        client._tls_pinned_leaf_sha256 = "a" * 64
        client._connect_to_host = "203.0.113.7"

        mapped = client._canonicalize_pinned_auth_alias(
            "https://203.0.113.7/verifier?client_id=synthetic&state=private-marker",
            route="auth.verifier",
            method="GET",
        )

        self.assertEqual(
            mapped,
            "https://sync.example.invalid/verifier?client_id=synthetic&state=private-marker",
        )

    def test_web_oauth_does_not_map_an_unapproved_origin_route_or_method(self) -> None:
        client = _client(auth_mode="web-oauth")
        client._tls_pinned_leaf_certificate = r"C:\approved-leaf.pem"
        client._tls_pinned_leaf_sha256 = "a" * 64
        client._connect_to_host = "203.0.113.7"
        url = "https://203.0.113.7/verifier?state=private-marker"

        self.assertEqual(
            client._canonicalize_pinned_auth_alias(
                "https://198.51.100.9/verifier?state=private-marker",
                route="auth.verifier",
                method="GET",
            ),
            "https://198.51.100.9/verifier?state=private-marker",
        )
        self.assertEqual(
            client._canonicalize_pinned_auth_alias(
                "https://203.0.113.7:444/verifier?state=private-marker",
                route="auth.verifier",
                method="GET",
            ),
            "https://203.0.113.7:444/verifier?state=private-marker",
        )
        self.assertEqual(
            client._canonicalize_pinned_auth_alias(
                url,
                route="owned",
                method="GET",
            ),
            url,
        )
        self.assertEqual(
            client._canonicalize_pinned_auth_alias(
                url,
                route="auth.verifier",
                method="POST",
            ),
            url,
        )

    def test_web_oauth_audited_request_canonicalizes_alias_before_preflight(self) -> None:
        client = _client(auth_mode="web-oauth")
        client._tls_pinned_leaf_certificate = r"C:\approved-leaf.pem"
        client._tls_pinned_leaf_sha256 = "a" * 64
        client._connect_to_host = "203.0.113.7"
        target = "https://203.0.113.7/verifier?state=private-marker"

        with patch.object(AnyShareWebClient, "_audited_request", return_value="sentinel") as base:
            result = client._audited_request(
                object(),
                "GET",
                target,
                operation="auth",
                endpoint_category="auth.verifier",
            )

        self.assertEqual(result, "sentinel")
        self.assertEqual(
            base.call_args.args[2],
            "https://sync.example.invalid/verifier?state=private-marker",
        )

    def test_web_oauth_blocks_cross_origin_requests_before_network(self) -> None:
        client = _client(auth_mode="web-oauth", safe_auth_diagnostics=True)
        with patch.object(AnyShareWebClient, "_physical_request") as physical:
            with self.assertLogs(
                "anyshare_bidir_sync.anyshare_endpoint", level="INFO"
            ) as captured:
                with self.assertRaisesRegex(RuntimeError, "configured origin"):
                    client._physical_request(
                        object(),
                        "GET",
                        "https://identity.example.invalid/oauth2/auth?state=private-marker",
                        endpoint_category="auth.authorize",
                    )

        physical.assert_not_called()
        message = "\n".join(captured.output)
        self.assertIn("result=external_origin_blocked", message)
        self.assertNotIn("identity.example.invalid", message)
        self.assertNotIn("private-marker", message)

    def test_web_oauth_diagnostics_log_route_status_and_field_names_only(self) -> None:
        client = _client(auth_mode="web-oauth", safe_auth_diagnostics=True)
        response = _Response(
            302,
            {"redirect": "https://sync.example.invalid/verifier?code=private-marker"},
        )
        response.url = "https://sync.example.invalid/anyshare/oauth2/login"
        response.headers = {
            "Location": "https://sync.example.invalid/oauth2/auth?state=private-marker",
            "Content-Type": "application/json",
        }
        with patch.object(
            AnyShareWebClient,
            "_physical_request",
            return_value=(response, None, lambda *_args, **_kwargs: None),
        ):
            with self.assertLogs(
                "anyshare_bidir_sync.anyshare_endpoint", level="INFO"
            ) as captured:
                client._physical_request(
                    object(),
                    "GET",
                    "https://sync.example.invalid/anyshare/oauth2/login",
                    operation="auth",
                    endpoint_category="auth.login",
                    params={"lang": "zh-cn", "state": "private-marker"},
                )

        message = "\n".join(captured.output)
        self.assertIn("route=auth.login", message)
        self.assertIn("status=302", message)
        self.assertIn("redirect_route=auth.oauth2_auth", message)
        self.assertIn("request_fields=lang,state", message)
        self.assertIn("response_fields=redirect", message)
        self.assertNotIn("sync.example.invalid", message)
        self.assertNotIn("private-marker", message)

    def test_web_oauth_diagnostic_marks_normal_authentication_complete(self) -> None:
        client = _client(auth_mode="web-oauth", safe_auth_diagnostics=True)
        with patch.object(AnyShareWebClient, "authenticate", return_value=None):
            with self.assertLogs(
                "anyshare_bidir_sync.anyshare_endpoint", level="INFO"
            ) as captured:
                client.authenticate()

        self.assertIn(
            "web_oauth_authentication result=completed", "\n".join(captured.output)
        )

    def test_eac_user_login_matches_shipped_windows_request_shape(self) -> None:
        client = _client()
        response = _Response(200, {"userid": "synthetic-user-id", "tokenid": "synthetic-session-token"})
        session = _Session(response)

        with patch.object(client, "_new_session", return_value=session):
            client.authenticate()

        self.assertEqual(len(session.calls), 1)
        method, url, kwargs = session.calls[0]
        self.assertEqual(method, "POST")
        self.assertEqual(url, "https://sync.example.invalid/api/eacp/v1/auth1/getnew")
        self.assertEqual(kwargs["timeout"], 60.0)
        self.assertIs(kwargs["allow_redirects"], False)
        payload = json.loads(kwargs["data"])
        self.assertEqual(payload["account"], "synthetic-user")
        self.assertEqual(payload["deviceinfo"], {"ostype": 4})
        self.assertEqual(set(payload), {"account", "deviceinfo", "password"})
        encrypted = base64.b64decode(payload["password"], validate=True)
        self.assertEqual(len(encrypted), 128)
        self.assertNotIn("synthetic-password", kwargs["data"])
        self.assertEqual(session.headers["Authorization"], "Bearer synthetic-session-token")
        self.assertEqual(kwargs["headers"], {"Content-Type": "text/plain;charset=utf-8"})
        self.assertEqual(session.headers["User-Agent"], "AnyShareBidirSync/0.1")
        self.assertTrue(session.cookies.cleared)
        self.assertIs(client._session, session)
        self.assertEqual(client._eac_userid, "synthetic-user-id")
        self.assertTrue(response.closed)

    def test_eac_user_login_accepts_the_standard_data_envelope(self) -> None:
        client = _client()
        response = _Response(
            200,
            {"data": {"userid": "synthetic-user-id", "tokenid": "synthetic-session-token"}},
        )
        session = _Session(response)
        with patch.object(client, "_new_session", return_value=session):
            client.authenticate()
        self.assertEqual(client._session.headers["Authorization"], "Bearer synthetic-session-token")

    def test_failed_eac_login_closes_the_session_without_exposing_response_body(self) -> None:
        client = _client()
        response = _Response(200, {"issucceed": False, "message": "synthetic-private-error"})
        session = _Session(response)
        with patch.object(client, "_new_session", return_value=session):
            with self.assertLogs("anyshare_bidir_sync.anyshare_endpoint", level="WARNING") as captured:
                with self.assertRaisesRegex(RuntimeError, "was rejected") as raised:
                    client.authenticate()
        self.assertNotIn("synthetic-private-error", str(raised.exception))
        message = "\n".join(captured.output)
        self.assertIn("phase=eac.validate_session", message)
        self.assertIn("http_status=200", message)
        self.assertNotIn("synthetic-private-error", message)
        self.assertTrue(session.closed)
        self.assertTrue(response.closed)
        self.assertIsNone(client._session)
        self.assertIsNone(client._access_token)

    def test_eac_transport_failure_logs_phase_and_exception_types_only(self) -> None:
        client = _client()
        session = _FailingSession(_Response(200, {}))
        with patch.object(client, "_new_session", return_value=session):
            with self.assertLogs("anyshare_bidir_sync.anyshare_endpoint", level="WARNING") as captured:
                with self.assertRaises(requests.ConnectionError):
                    client.authenticate()

        message = "\n".join(captured.output)
        self.assertIn("phase=eac.login_request", message)
        self.assertIn("ConnectionError>TimeoutError", message)
        self.assertNotIn("synthetic-private-marker", message)
        self.assertTrue(session.closed)

    def test_auth_recovery_performs_one_fresh_eac_login(self) -> None:
        client = _client()
        first_response = _Response(200, {"userid": "synthetic-user-id", "tokenid": "old-token"})
        next_response = _Response(200, {"userid": "synthetic-user-id", "tokenid": "new-token"})
        first = _Session(first_response)
        second = _Session(next_response)
        with patch.object(client, "_new_session", side_effect=[first, second]):
            client.authenticate()
            client._issue_auth_recovery_permit()
            client._mark_original_auth_failure()
            client._refresh_or_reauthenticate()

        self.assertTrue(first.closed)
        self.assertEqual(second.headers["Authorization"], "Bearer new-token")
        self.assertEqual(len(first.calls), 1)
        self.assertEqual(len(second.calls), 1)
        self.assertEqual(client._auth_recovery_state, "ready_to_retry")
        client._discard_auth_recovery_permit()

    def test_owned_library_enumeration_uses_the_shipped_entry_doc_lib_route(self) -> None:
        from anyshare_bidir_sync.anyshare_endpoint import owned_libraries

        client = _client()
        response = _Response(
            200,
            {"data": [{"name": "Synthetic Library", "docid": "gns://synthetic-library"}]},
        )
        session = _Session(response)
        session.headers["Authorization"] = "Bearer synthetic-token"
        client._session = session

        libraries = owned_libraries(client)

        self.assertEqual(libraries, [{"name": "Synthetic Library", "docid": "gns://synthetic-library"}])
        self.assertEqual(session.calls[0][0], "GET")
        self.assertEqual(
            session.calls[0][1],
            "https://sync.example.invalid/api/efast/v1/entry-doc-lib",
        )

    def test_eac_directory_listing_uses_efshttp_and_validates_arrays(self) -> None:
        client = _client()
        response = _Response(
            200,
            {"data": {"dirs": [{"name": "child", "docid": "gns://child"}], "files": []}},
        )
        session = _Session(response)
        session.headers["Authorization"] = "Bearer synthetic-token"
        client._session = session

        listing = client.list_dir("gns://synthetic-root")

        self.assertEqual(listing["dirs"][0]["docid"], "gns://child")
        self.assertEqual(session.calls[0][1], "https://sync.example.invalid/api/efshttp/v1/dir/list")
        self.assertEqual(json.loads(session.calls[0][2]["data"]), {"docid": "gns://synthetic-root"})

    def test_eac_download_uses_same_origin_signed_get_without_auth_headers(self) -> None:
        client = _client()
        api_response = _Response(
            200,
            {"authrequest": ["GET", "https://sync.example.invalid/signed/download?sig=synthetic"]},
        )
        api_session = _Session(api_response)
        client._session = api_session
        storage_response = _Response(200, {}, b"synthetic payload")
        storage_session = _Session(storage_response)

        with patch.object(client, "_new_session", return_value=storage_session):
            content = client.download_file("gns://synthetic-file", "sample.txt", "r1")

        self.assertEqual(content, b"synthetic payload")
        self.assertEqual(
            api_session.calls[0][1],
            "https://sync.example.invalid/api/efshttp/v1/file/osdownload",
        )
        api_payload = json.loads(api_session.calls[0][2]["data"])
        self.assertEqual(api_payload["authtype"], "QUERY_STRING")
        self.assertEqual(api_payload["reqhost"], "sync.example.invalid")
        self.assertEqual(api_payload["usehttps"], True)
        self.assertNotIn("Authorization", storage_session.calls[0][2])
        self.assertTrue(storage_response.closed)

    def test_eac_download_rejects_unconfigured_external_storage_origin(self) -> None:
        client = _client()
        response = _Response(
            200,
            {"authrequest": ["GET", "https://files.example.invalid/signed/download"]},
        )
        client._session = _Session(response)
        with patch.object(client, "_new_session") as new_session:
            with self.assertRaisesRegex(RuntimeError, "origin is not the configured server"):
                client.download_file("gns://synthetic-file", "sample.txt", "r1")
        new_session.assert_not_called()

    def test_eac_upload_uses_signed_multipart_and_completes_with_checksums(self) -> None:
        client = _client()
        storage_response = _Response(200, {})
        storage_session = _Session(storage_response)
        with (
            patch.object(
                client,
                "_eac_json",
                side_effect=[
                    {"match": False},
                    {
                        "docid": "gns://synthetic-file",
                        "rev": "r1",
                        "authrequest": [
                            "POST",
                            "https://sync.example.invalid/signed/upload?sig=synthetic",
                            "key:synthetic-field",
                        ],
                    },
                    None,
                ],
            ) as api_call,
            patch.object(client, "_new_session", return_value=storage_session),
        ):
            result = client.upload_bytes("gns://synthetic-root", "sample.txt", b"synthetic payload", ondup=0)

        self.assertEqual(result, "gns://synthetic-file")
        self.assertEqual(
            api_call.call_args_list[0].args,
            (
                "POST",
                "/api/efshttp/v1/file/predupload",
                {"slice_md5": "27f55e5d078389c978374b4a47012da4", "length": 17},
            ),
        )
        self.assertEqual(api_call.call_args_list[1].args[0:2], ("POST", "/api/efshttp/v1/file/osbeginupload"))
        self.assertEqual(api_call.call_args_list[2].args[0:2], ("POST", "/api/efshttp/v1/file/osendupload"))
        initialize = api_call.call_args_list[1].args[2]
        self.assertEqual(initialize["docid"], "gns://synthetic-root")
        self.assertEqual(initialize["name"], "sample.txt")
        self.assertEqual(initialize["ondup"], 0)
        self.assertEqual(initialize["reqmethod"], "POST")
        self.assertEqual(initialize["reqhost"], "sync.example.invalid")
        self.assertIs(initialize["usehttps"], True)
        self.assertEqual(storage_session.calls[0][1], "https://sync.example.invalid/signed/upload?sig=synthetic")
        self.assertEqual(storage_session.calls[0][2]["data"], {"key": "synthetic-field"})
        self.assertNotIn("Authorization", storage_session.calls[0][2])
        completion = api_call.call_args_list[2].args[2]
        self.assertEqual(completion["docid"], "gns://synthetic-file")
        self.assertEqual(completion["rev"], "r1")
        self.assertEqual(completion["csflevel"], 5)
        self.assertEqual(completion["md5"], hashlib.md5(b"synthetic payload").hexdigest())
        self.assertEqual(completion["crc32"], str(zlib.crc32(b"synthetic payload") & 0xFFFFFFFF))

    def test_eac_deduplicated_upload_uses_dupload(self) -> None:
        client = _client()
        with patch.object(client, "_eac_json", side_effect=[{"match": True}, {"docid": "gns://file"}]) as api_call:
            docid = client.upload_bytes("gns://root", "same.txt", b"same bytes", ondup=1)
        self.assertEqual(docid, "gns://file")
        self.assertEqual(
            [call.args[1] for call in api_call.call_args_list],
            ["/api/efshttp/v1/file/predupload", "/api/efshttp/v1/file/dupload"],
        )
        direct_payload = api_call.call_args_list[1].args[2]
        self.assertEqual(direct_payload["ondup"], 1)
        self.assertEqual(direct_payload["name"], "same.txt")


if __name__ == "__main__":
    unittest.main()
