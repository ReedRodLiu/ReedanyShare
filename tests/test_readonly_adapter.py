import copy
import json
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.parse import urlparse

from anyshare_sync_probe.anyshare_web import AnyShareWebClient, AnyShareWebConfig
from anyshare_sync_probe.manifest import ManifestGateError
from anyshare_sync_probe.readonly import (
    AnyShareReadOnlyAdapter,
    ReadOnlyContentLimitError,
    ReadOnlyHTTPError,
    ReadOnlyPolicyError,
    ReadOnlyResponseError,
)


_DEFAULT_PAYLOAD = object()


def _fake_encrypt_password():
    return "encrypted"


class FakeResponse:
    def __init__(self, *, status_code=200, payload=None, content=b"", content_error=None) -> None:
        self.status_code = status_code
        self._payload = payload
        self._content = content
        self._content_error = content_error

    @property
    def content(self):
        if self._content_error is not None:
            raise self._content_error
        return self._content

    def json(self):
        if isinstance(self._payload, Exception):
            raise self._payload
        return self._payload


class FakeHTTP:
    def __init__(self) -> None:
        self.calls = []
        self.signed_method = "GET"
        self.signed_url = "https://storage.example/signed/opaque"
        self.api_status = 200
        self.api_payload = _DEFAULT_PAYLOAD
        self.storage_status = 200
        self.storage_content = b"sample bytes"
        self.raise_on = set()

    def __call__(self, method, target, *, payload=None, headers=None, allow_redirects=None):
        self.calls.append(
            {
                "method": method,
                "target": target,
                "payload": payload,
                "headers": headers,
                "allow_redirects": allow_redirects,
            }
        )
        if target in self.raise_on:
            raise OSError("injected transport failure")
        if target.endswith("/dir/list"):
            return FakeResponse(
                payload={
                    "dirs": [],
                    "files": [
                        {
                            "name": "sample.txt",
                            "id": "gns://file-1",
                            "rev": "r1",
                            "size": 11,
                            "mtime": "2026-09-01T00:00:00Z",
                        }
                    ],
                }
            )
        if target.endswith("/file/osdownload"):
            payload = (
                {
                    "authrequest": [
                        self.signed_method,
                        self.signed_url,
                        ["Authorization: Bearer opaque-token"],
                    ]
                }
                if self.api_payload is _DEFAULT_PAYLOAD
                else self.api_payload
            )
            return FakeResponse(
                payload=payload,
                status_code=self.api_status,
            )
        if target == "https://storage.example/signed/opaque":
            if isinstance(self.storage_content, Exception):
                return FakeResponse(
                    status_code=self.storage_status,
                    content_error=self.storage_content,
                )
            return FakeResponse(status_code=self.storage_status, content=self.storage_content)
        raise AssertionError(f"unexpected fake target: {target}")


class ChunkedRaw:
    def __init__(self, content: bytes) -> None:
        self._content = content
        self.read_sizes = []
        self.bytes_read = 0

    def read(self, size: int) -> bytes:
        self.read_sizes.append(size)
        chunk = self._content[self.bytes_read : self.bytes_read + size]
        self.bytes_read += len(chunk)
        return chunk


class BoundedFakeHTTP(FakeHTTP):
    def __init__(self, raw: ChunkedRaw) -> None:
        super().__init__()
        self.raw = raw

    def __call__(self, method, target, *, payload=None, headers=None, allow_redirects=None):
        response = super().__call__(
            method,
            target,
            payload=payload,
            headers=headers,
            allow_redirects=allow_redirects,
        )
        if target == self.signed_url:
            response.raw = self.raw
        return response


class ReadOnlyAdapterTestCase(unittest.TestCase):
    STORAGE_ORIGINS = ("https://storage.example",)
    SIGNED_HEADERS = ("Authorization",)

    def make_adapter(
        self,
        http,
        *,
        storage_origin_allowlist=STORAGE_ORIGINS,
        signed_header_allowlist=SIGNED_HEADERS,
    ):
        return AnyShareReadOnlyAdapter(
            http,
            storage_origin_allowlist=storage_origin_allowlist,
            signed_header_allowlist=signed_header_allowlist,
        )

    def test_write_endpoint_is_rejected_before_injected_http(self) -> None:
        http = FakeHTTP()
        adapter = self.make_adapter(http)

        with self.assertRaises(ReadOnlyPolicyError):
            adapter.policy.authorize("file_upload", "POST", "file_upload")

        self.assertEqual(http.calls, [])

    def test_list_metadata_and_download_use_only_read_calls(self) -> None:
        http = FakeHTTP()
        adapter = self.make_adapter(http)

        listing = adapter.list_directory("gns://root")
        metadata = adapter.read_metadata("gns://root", "sample.txt")
        content = adapter.download_content("gns://file-1", "sample.txt", "r1")

        self.assertEqual(listing["files"][0]["size"], 11)
        self.assertEqual(metadata["rev"], "r1")
        self.assertEqual(content, b"sample bytes")
        self.assertEqual(
            [(call["method"], call["target"]) for call in http.calls],
            [
                ("POST", "/api/efast/v1/dir/list"),
                ("POST", "/api/efast/v1/dir/list"),
                ("POST", "/api/efast/v1/file/osdownload"),
                ("GET", "https://storage.example/signed/opaque"),
            ],
        )

        audit_json = json.dumps(adapter.audit_log.records, ensure_ascii=False)
        for sensitive in (
            "gns://",
            "sample.txt",
            "storage.example",
            "Bearer",
            "sample bytes",
            "opaque-token",
        ):
            self.assertNotIn(sensitive, audit_json)
        self.assertEqual(
            [record["result"] for record in adapter.audit_log.records],
            ["ok", "ok", "ok", "ok"],
        )

    def test_signed_write_intent_is_blocked_before_storage_request(self) -> None:
        http = FakeHTTP()
        http.signed_method = "DELETE"
        adapter = self.make_adapter(http)

        with self.assertRaises(ReadOnlyPolicyError):
            adapter.download_content("gns://file-1", "sample.txt", "r1")

        self.assertEqual(len(http.calls), 1)
        self.assertEqual(http.calls[0]["target"], "/api/efast/v1/file/osdownload")
        self.assertEqual(adapter.audit_log.records[-1]["result"], "blocked")
        self.assertEqual(adapter.audit_log.records[-1]["method"], "DELETE")

    def test_missing_storage_origin_allowlist_fails_closed(self) -> None:
        http = FakeHTTP()
        adapter = self.make_adapter(http, storage_origin_allowlist=())

        with self.assertRaises(ReadOnlyResponseError):
            adapter.download_content("gns://file-1", "sample.txt", "r1")

        self.assertEqual(len(http.calls), 1)
        self.assertEqual([record["result"] for record in adapter.audit_log.records], ["protocol_error"])

    def test_signed_url_requires_matching_https_origin_without_userinfo(self) -> None:
        for signed_url in (
            "http://storage.example/signed/opaque",
            "https://other.example/signed/opaque",
            "https://user:password@storage.example/signed/opaque",
            "https://storage.example\\signed/opaque",
            "https://storage.example\n.evil/signed/opaque",
            "https://storage.example:443/signed/opaque",
            "https://storage.example:0/signed/opaque",
            "https://storage.example:65536/signed/opaque",
            "https://[2001:db8::bad/signed/opaque",
            "https://2001:db8::1/signed/opaque",
        ):
            with self.subTest(signed_url=signed_url):
                http = FakeHTTP()
                http.signed_url = signed_url
                adapter = self.make_adapter(http)

                with self.assertRaises(ReadOnlyResponseError):
                    adapter.download_content("gns://file-1", "sample.txt", "r1")

                self.assertEqual(len(http.calls), 1)
                self.assertEqual(adapter.audit_log.records[-1]["result"], "protocol_error")

    def test_storage_get_disables_redirects_and_uses_only_signed_headers(self) -> None:
        http = FakeHTTP()
        adapter = self.make_adapter(http)

        self.assertEqual(adapter.download_content("gns://file-1", "sample.txt", "r1"), b"sample bytes")

        storage_call = http.calls[-1]
        self.assertEqual(storage_call["method"], "GET")
        self.assertFalse(storage_call["allow_redirects"])
        self.assertEqual(storage_call["headers"], {"Authorization": "Bearer opaque-token"})

    def test_download_accepts_two_part_get_authrequest_as_empty_headers(self) -> None:
        http = FakeHTTP()
        http.api_payload = {"authrequest": ["GET", http.signed_url]}
        adapter = self.make_adapter(http)

        self.assertEqual(
            adapter.download_content("gns://file-1", "sample.txt", "r1"),
            b"sample bytes",
        )
        self.assertEqual(http.calls[-1]["method"], "GET")
        self.assertEqual(http.calls[-1]["headers"], {})
        self.assertEqual(
            [record["result"] for record in adapter.audit_log.records],
            ["ok", "ok"],
        )

    def test_download_accepts_flat_get_authrequest_headers(self) -> None:
        http = FakeHTTP()
        http.api_payload = {
            "authrequest": [
                "GET",
                http.signed_url,
                "Authorization: Bearer opaque-token",
                "X-Request-ID: opaque-request",
            ]
        }
        adapter = self.make_adapter(
            http,
            signed_header_allowlist=("Authorization", "X-Request-ID"),
        )

        self.assertEqual(
            adapter.download_content("gns://file-1", "sample.txt", "r1"),
            b"sample bytes",
        )
        self.assertEqual(
            http.calls[-1]["headers"],
            {
                "Authorization": "Bearer opaque-token",
                "X-Request-ID": "opaque-request",
            },
        )
        self.assertEqual(
            [record["result"] for record in adapter.audit_log.records],
            ["ok", "ok"],
        )

    def test_direct_adapter_rejects_case_insensitive_duplicate_signed_headers(self) -> None:
        http = FakeHTTP()
        http.api_payload = {
            "authrequest": [
                "GET",
                http.signed_url,
                ["Authorization: opaque", "authorization: opaque-2"],
            ]
        }
        adapter = self.make_adapter(http)

        with self.assertRaises(ReadOnlyResponseError):
            adapter.download_content("gns://file-1", "sample.txt", "r1")

        self.assertEqual(len(http.calls), 1)
        self.assertEqual(
            [record["result"] for record in adapter.audit_log.records],
            ["protocol_error"],
        )

    def test_two_part_authrequest_is_only_allowed_for_download_get(self) -> None:
        signed = ["GET", "https://storage.example/signed/opaque"]
        with self.assertRaises(RuntimeError):
            AnyShareWebClient._parse_auth_request(signed)
        self.assertEqual(
            AnyShareWebClient._parse_auth_request(signed, allow_missing_headers=True),
            ("GET", "https://storage.example/signed/opaque", {}),
        )
        with self.assertRaises(RuntimeError):
            AnyShareWebClient._parse_auth_request(
                ["POST", "https://storage.example/signed/opaque"],
                allow_missing_headers=True,
            )

        http = FakeHTTP()
        http.api_payload = {"authrequest": ["POST", http.signed_url]}
        adapter = self.make_adapter(http)
        with self.assertRaises(ReadOnlyResponseError):
            adapter.download_content("gns://file-1", "sample.txt", "r1")
        self.assertEqual(len(http.calls), 1)
        self.assertEqual(
            [record["result"] for record in adapter.audit_log.records],
            ["protocol_error"],
        )

    def test_flat_authrequest_is_only_allowed_for_download_get(self) -> None:
        signed = [
            "GET",
            "https://storage.example/signed/opaque",
            "Authorization: opaque",
            "X-Request-ID: opaque-request",
        ]
        with self.assertRaises(RuntimeError):
            AnyShareWebClient._parse_auth_request(signed)
        self.assertEqual(
            AnyShareWebClient._parse_auth_request(
                signed,
                allow_missing_headers=True,
                allow_flat_headers=True,
            ),
            (
                "GET",
                "https://storage.example/signed/opaque",
                {"Authorization": "opaque", "X-Request-ID": "opaque-request"},
            ),
        )
        with self.assertRaises(RuntimeError):
            AnyShareWebClient._parse_auth_request(
                [
                    "POST",
                    "https://storage.example/signed/opaque",
                    "Authorization: opaque",
                ],
                allow_missing_headers=True,
                allow_flat_headers=True,
            )
        self.assertEqual(
            AnyShareWebClient._parse_auth_request(
                [
                    "POST",
                    "https://storage.example/signed/opaque",
                    "Policy: opaque-policy",
                    "Signature: opaque-signature",
                ],
                allow_flat_form_fields=True,
            ),
            (
                "POST",
                "https://storage.example/signed/opaque",
                {"Policy": "opaque-policy", "Signature": "opaque-signature"},
            ),
        )

        http = FakeHTTP()
        http.api_payload = {
            "authrequest": [
                "POST",
                http.signed_url,
                "Authorization: opaque",
            ]
        }
        adapter = self.make_adapter(http)
        with self.assertRaises(ReadOnlyResponseError):
            adapter.download_content("gns://file-1", "sample.txt", "r1")
        self.assertEqual(len(http.calls), 1)
        self.assertEqual(
            [record["result"] for record in adapter.audit_log.records],
            ["protocol_error"],
        )

    def test_flat_signed_headers_keep_fail_closed_validation(self) -> None:
        cases = (
            (
                ["Authorization: opaque", "authorization: duplicate"],
                ("Authorization",),
            ),
            (["Host: opaque"], ("Host",)),
            (["X-Allowed: line\r\ninjected"], ("X-Allowed",)),
            ([": opaque"], ("Authorization",)),
        )
        for fields, allowlist in cases:
            with self.subTest(fields=fields):
                http = FakeHTTP()
                http.api_payload = {
                    "authrequest": ["GET", http.signed_url, *fields]
                }
                adapter = self.make_adapter(http, signed_header_allowlist=allowlist)
                with self.assertRaises(ReadOnlyResponseError):
                    adapter.download_content("gns://file-1", "sample.txt", "r1")
                self.assertEqual(len(http.calls), 1)
                self.assertEqual(
                    [record["result"] for record in adapter.audit_log.records],
                    ["protocol_error"],
                )

    def test_signed_headers_require_explicit_allowlist_and_reject_forbidden_names(self) -> None:
        http = FakeHTTP()
        adapter = self.make_adapter(http, signed_header_allowlist=())
        with self.assertRaises(ReadOnlyResponseError):
            adapter.download_content("gns://file-1", "sample.txt", "r1")
        self.assertEqual([record["result"] for record in adapter.audit_log.records], ["protocol_error"])

        for header_name in (
            "",
            "Host",
            "Cookie",
            "Content-Length",
            "Proxy-Authorization",
            "Connection",
            "Proxy-Connection",
            "X-Forwarded-For",
        ):
            with self.subTest(header_name=header_name):
                http = FakeHTTP()
                http.api_payload = {
                    "authrequest": [
                        "GET",
                        http.signed_url,
                        [f"{header_name}: opaque"],
                    ]
                }
                adapter = self.make_adapter(http, signed_header_allowlist=(header_name or "Host",))
                with self.assertRaises(ReadOnlyResponseError):
                    adapter.download_content("gns://file-1", "sample.txt", "r1")
                self.assertEqual(
                    [record["result"] for record in adapter.audit_log.records],
                    ["protocol_error"],
                )

    def test_signed_headers_reject_controls_and_unknown_names(self) -> None:
        for item in ("X-Unknown: opaque", "X-Allowed: line\r\ninjected"):
            with self.subTest(item=item):
                http = FakeHTTP()
                http.api_payload = {"authrequest": ["GET", http.signed_url, [item]]}
                adapter = self.make_adapter(http, signed_header_allowlist=("X-Allowed",))
                with self.assertRaises(ReadOnlyResponseError):
                    adapter.download_content("gns://file-1", "sample.txt", "r1")
                self.assertEqual(
                    [record["result"] for record in adapter.audit_log.records],
                    ["protocol_error"],
                )

    def test_authrequest_parser_removes_only_ascii_space_ows(self) -> None:
        method, url, headers = AnyShareWebClient._parse_auth_request(
            ["GET", "https://storage.example/signed/opaque", [" Authorization:  opaque "]]
        )

        self.assertEqual((method, url), ("GET", "https://storage.example/signed/opaque"))
        self.assertEqual(headers, {"Authorization": "opaque"})

        with self.assertRaises(RuntimeError):
            AnyShareWebClient._parse_auth_request(
                ["GET", "https://storage.example/signed/opaque", ["Authorization:\topaque"]]
            )

    def test_storage_redirect_is_http_error_and_not_success(self) -> None:
        http = FakeHTTP()
        http.storage_status = 302
        adapter = self.make_adapter(http)

        with self.assertRaises(ReadOnlyHTTPError):
            adapter.download_content("gns://file-1", "sample.txt", "r1")

        self.assertEqual(
            [record["result"] for record in adapter.audit_log.records],
            ["ok", "http_error"],
        )

    def test_http_error_request_exception_and_protocol_failures_have_one_terminal_record(self) -> None:
        cases = (
            ("http", {"api_status": 404}, ReadOnlyHTTPError, "http_error"),
            ("request", {"raise_on": {"/api/efast/v1/file/osdownload"}}, OSError, "error"),
            ("non_json", {"api_payload": ValueError("not json")}, ReadOnlyResponseError, "protocol_error"),
            ("bad_shape", {"api_payload": []}, ReadOnlyResponseError, "protocol_error"),
            ("bad_authrequest", {"signed_method": None}, ReadOnlyResponseError, "protocol_error"),
            ("nonbytes", {"storage_content": "not bytes"}, ReadOnlyResponseError, "protocol_error"),
        )
        for name, updates, expected_exception, expected_result in cases:
            with self.subTest(name=name):
                http = FakeHTTP()
                for key, value in updates.items():
                    setattr(http, key, value)
                adapter = self.make_adapter(http)

                with self.assertRaises(expected_exception):
                    adapter.download_content("gns://file-1", "sample.txt", "r1")

                self.assertEqual(
                    [record["result"] for record in adapter.audit_log.records],
                    ["ok", expected_result] if name == "nonbytes" else [expected_result],
                )

    def test_json_body_read_errors_are_error_but_format_errors_are_protocol(self) -> None:
        for error, expected_result in (
            (ValueError("malformed"), "protocol_error"),
            (TypeError("malformed"), "protocol_error"),
            (OSError("body read failed"), "error"),
            (RuntimeError("body read failed"), "error"),
        ):
            with self.subTest(error=type(error).__name__):
                http = FakeHTTP()
                http.api_payload = error
                adapter = self.make_adapter(http)
                expected_exception = (
                    ReadOnlyResponseError if expected_result == "protocol_error" else type(error)
                )
                with self.assertRaises(expected_exception):
                    adapter.download_content("gns://file-1", "sample.txt", "r1")
                self.assertEqual(
                    [record["result"] for record in adapter.audit_log.records],
                    [expected_result],
                )

    def test_storage_body_read_error_has_one_content_read_terminal_record(self) -> None:
        for error in (OSError("body read failed"), RuntimeError("body read failed")):
            with self.subTest(error=type(error).__name__):
                http = FakeHTTP()
                http.storage_content = error
                adapter = self.make_adapter(http)
                with self.assertRaises(type(error)):
                    adapter.download_content("gns://file-1", "sample.txt", "r1")
                content_records = [
                    record
                    for record in adapter.audit_log.records
                    if record["operation"] == "content_read"
                ]
                self.assertEqual(len(content_records), 1)
                self.assertEqual(content_records[0]["result"], "error")

    def test_bounded_storage_read_stops_at_remaining_plus_one_and_audits_overflow(self) -> None:
        raw = ChunkedRaw(b"abcdef")
        http = BoundedFakeHTTP(raw)
        adapter = self.make_adapter(http)

        with self.assertRaises(ReadOnlyContentLimitError):
            adapter.download_content("gns://file-1", "sample.txt", "r1", max_bytes=3)

        self.assertEqual(raw.read_sizes, [4])
        self.assertEqual(raw.bytes_read, 4)
        self.assertEqual(
            [record["result"] for record in adapter.audit_log.records],
            ["ok", "protocol_error"],
        )

    def test_bounded_storage_read_accepts_exact_limit_without_loading_more(self) -> None:
        raw = ChunkedRaw(b"abc")
        http = BoundedFakeHTTP(raw)
        adapter = self.make_adapter(http)

        self.assertEqual(
            adapter.download_content("gns://file-1", "sample.txt", "r1", max_bytes=3),
            b"abc",
        )
        self.assertEqual(raw.bytes_read, 3)
        self.assertEqual(raw.read_sizes, [4, 1])
        self.assertEqual(
            [record["result"] for record in adapter.audit_log.records],
            ["ok", "ok"],
        )

    def test_bounded_storage_reader_factory_failure_closes_response(self) -> None:
        class FailingIteratorResponse:
            def __init__(self):
                self.closed = False

            def iter_content(self, *, chunk_size):
                raise OSError("iterator setup failed")

            def close(self):
                self.closed = True

        response = FailingIteratorResponse()
        with self.assertRaises(OSError):
            AnyShareReadOnlyAdapter._read_content(response, max_bytes=3)
        self.assertTrue(response.closed)

    def test_item_name_controls_and_parent_paths_are_rejected_before_http(self) -> None:
        for item_name in ("a/b", r"a\b", "..", "../secret", "bad\x00name"):
            with self.subTest(item_name=repr(item_name)):
                http = FakeHTTP()
                adapter = self.make_adapter(http)
                with self.assertRaises(ValueError):
                    adapter.download_content("gns://file-1", item_name, "r1")
                self.assertEqual(http.calls, [])


class FakeWebResponse:
    def __init__(
        self,
        *,
        status_code=200,
        headers=None,
        payload=None,
        text="",
        text_error=None,
        content=b"",
        content_error=None,
        url="",
    ):
        self.status_code = status_code
        self.headers = headers or {}
        self._payload = payload
        self._text = text
        self._text_error = text_error
        self._content = content
        self._content_error = content_error
        self.url = url

    @property
    def text(self):
        if self._text_error is not None:
            raise self._text_error
        return self._text

    @property
    def content(self):
        if self._content_error is not None:
            raise self._content_error
        return self._content

    def json(self):
        if isinstance(self._payload, Exception):
            raise self._payload
        return self._payload


class BlockingJSONResponse(FakeWebResponse):
    def __init__(self, barrier, **kwargs):
        super().__init__(**kwargs)
        self._barrier = barrier

    def json(self):
        self._barrier.wait(timeout=5)
        return super().json()


class FakeWebSession:
    def __init__(self, owner, *, api=False):
        self.owner = owner
        self.api = api
        self.headers = {}
        self.cookies = {}
        self.verify = True

    def request(self, method, url, **kwargs):
        self.owner.calls.append(
            {
                "session": self,
                "method": method,
                "url": url,
                "kwargs": kwargs,
            }
        )
        if self.owner.realistic_oauth_chain:
            path = urlparse(url).path
            statuses = self.owner.realistic_oauth_statuses
            if path == "/anyshare/oauth2/login" and method == "GET":
                return FakeWebResponse(
                    status_code=statuses["login"],
                    headers={"Location": "https://api.example/oauth2/auth?client_id=fixture"},
                    url=url,
                )
            if path == "/oauth2/auth" and method == "GET":
                self.owner.realistic_oauth_auth_calls += 1
                auth_call = self.owner.realistic_oauth_auth_calls
                if auth_call == 1:
                    location = "https://api.example/oauth2/signin?state=fixture"
                    stage = "authorize"
                elif auth_call == 2:
                    location = "https://api.example/oauth2/consent?state=fixture"
                    stage = "verifier"
                elif auth_call == 3:
                    location = "https://api.example/anyshare/oauth2/login/callback?code=fixture"
                    stage = "code"
                else:
                    raise AssertionError("unexpected repeated OAuth /oauth2/auth request")
                status = statuses[stage]
                return FakeWebResponse(
                    status_code=status,
                    headers={"Location": location} if status in (302, 303) else {},
                    url=url,
                )
            if path == "/oauth2/signin" and method == "GET":
                return FakeWebResponse(
                    status_code=statuses["signin"],
                    text=(
                        '<script id="__NEXT_DATA__">'
                        '{"props":{"pageProps":{"challenge":"c","csrftoken":"csrf"}}}'
                        "</script>"
                    ),
                    url=url,
                )
            if path == "/oauth2/signin" and method == "POST":
                return FakeWebResponse(
                    status_code=statuses["signin_submit"],
                    payload={"redirect": "https://api.example/oauth2/auth?state=fixture"},
                    url=url,
                )
            if path == "/oauth2/consent" and method == "GET":
                return FakeWebResponse(
                    status_code=statuses["consent"],
                    headers={"Location": "https://api.example/oauth2/auth?state=fixture"},
                    url=url,
                )
            if path == "/anyshare/oauth2/login/callback" and method == "GET":
                self.cookies["client.oauth2_token"] = "realistic-token"
                return FakeWebResponse(
                    status_code=statuses["callback"],
                    url=url,
                )
        if self.owner.observed_oauth_routes and url == "https://api.example/anyshare/oauth2/login":
            return FakeWebResponse(
                status_code=302,
                headers={
                    "Location": "https://api.example/oauth2/auth?client_id=fixture"
                },
                url=url,
            )
        if self.owner.observed_oauth_routes and method == "GET":
            path = urlparse(url).path
            if path == "/oauth2/auth":
                status = self.owner.observed_authorize_status
                headers = (
                    {"Location": "https://api.example/oauth2/signin?state=fixture"}
                    if status == 302
                    else {}
                )
                return FakeWebResponse(status_code=status, headers=headers, url=url)
            if path == "/oauth2/signin":
                return FakeWebResponse(
                    status_code=self.owner.observed_signin_status,
                    text=(
                        '<script id="__NEXT_DATA__">'
                        '{"props":{"pageProps":{"challenge":"c","csrftoken":"csrf"}}}'
                        "</script>"
                    ),
                    url=url,
                )
        if url == "https://api.example/anyshare/oauth2/login":
            if self.owner.fail_login:
                return FakeWebResponse(status_code=500, url=url)
            return FakeWebResponse(
                status_code=302,
                headers={"Location": "https://api.example/authorize"},
                url=url,
            )
        if url == "https://api.example/authorize":
            return FakeWebResponse(
                status_code=302,
                headers={"Location": "https://api.example/signin"},
                url=url,
            )
        if url == "https://api.example/signin":
            return FakeWebResponse(
                text=(
                    '<script id="__NEXT_DATA__">'
                    '{"props":{"pageProps":{"challenge":"c","csrftoken":"csrf"}}}'
                    "</script>"
                ),
                text_error=self.owner.signin_text_error,
                url=url,
            )
        if url == "https://api.example/oauth2/signin":
            payload = (
                self.owner.signin_json_error
                if self.owner.signin_json_error is not None
                else {"redirect": "https://api.example/verifier"}
            )
            return FakeWebResponse(payload=payload, url=url)
        if url == "https://api.example/verifier":
            return FakeWebResponse(
                status_code=302,
                headers={"Location": "https://api.example/consent"},
                url=url,
            )
        if url == "https://api.example/consent":
            return FakeWebResponse(
                status_code=302,
                headers={"Location": "https://api.example/code"},
                url=url,
            )
        if url == "https://api.example/code":
            return FakeWebResponse(
                status_code=302,
                headers={"Location": "https://api.example/callback"},
                url=url,
            )
        if url == "https://api.example/callback":
            self.cookies["client.oauth2_token"] = "token-1"
            return FakeWebResponse(url=url)
        if url == "https://api.example/anyshare/oauth2/login/refreshToken":
            if self.owner.refresh_status != 200:
                return FakeWebResponse(
                    status_code=self.owner.refresh_status,
                    headers={"Location": "https://api.example/authorize"},
                    url=url,
                )
            self.cookies["client.oauth2_token"] = "token-2"
            return FakeWebResponse(
                payload=copy.deepcopy(self.owner.refresh_payload),
                url=url,
            )
        if url == "https://api.example/api/efast/v1/dir/list":
            if self.owner.data_attempts == 0:
                self.owner.data_attempts += 1
                return FakeWebResponse(status_code=401, url=url)
            if self.owner.json_barrier is not None:
                return BlockingJSONResponse(
                    self.owner.json_barrier,
                    status_code=self.owner.data_status,
                    payload=self.owner.data_payload,
                    url=url,
                )
            return FakeWebResponse(
                status_code=self.owner.data_status,
                payload=self.owner.data_payload,
                url=url,
            )
        if url == "https://api.example/api/efast/v1/file/osdownload":
            authrequest = [self.owner.signed_method, self.owner.signed_url]
            if self.owner.authrequest_flat_headers:
                authrequest.extend(self.owner.signed_headers)
            elif not self.owner.authrequest_omit_headers:
                authrequest.append(list(self.owner.signed_headers))
            return FakeWebResponse(
                payload={"authrequest": authrequest},
                url=url,
            )
        if url == "https://storage.example/signed/opaque":
            if isinstance(self.owner.storage_content, Exception):
                return FakeWebResponse(content_error=self.owner.storage_content, url=url)
            return FakeWebResponse(content=self.owner.storage_content, url=url)
        raise AssertionError(f"unexpected fake URL: {url}")


class FakeWebRequests:
    def __init__(self):
        self.sessions = []
        self.calls = []
        self.data_attempts = 0
        self.refresh_status = 200
        self.refresh_payload = {"code": 200, "message": "active"}
        self.fail_login = False
        self.data_status = 200
        self.data_payload = {"dirs": [], "files": []}
        self.signin_text_error = None
        self.signin_json_error = None
        self.storage_content = b"sample bytes"
        self.json_barrier = None
        self.signed_method = "GET"
        self.signed_url = "https://storage.example/signed/opaque"
        self.signed_headers = ("Authorization: Bearer signed-token",)
        self.authrequest_omit_headers = False
        self.authrequest_flat_headers = False
        self.observed_oauth_routes = False
        self.observed_authorize_status = 302
        self.observed_signin_status = 200
        self.realistic_oauth_chain = False
        self.realistic_oauth_auth_calls = 0
        self.realistic_oauth_statuses = {
            "login": 302,
            "authorize": 302,
            "signin": 200,
            "signin_submit": 200,
            "verifier": 302,
            "consent": 302,
            "code": 303,
            "callback": 200,
        }

    def __call__(self):
        return self

    def Session(self):
        session = FakeWebSession(self, api=not self.sessions)
        self.sessions.append(session)
        return session


class ReadOnlyWebClientTestCase(unittest.TestCase):
    def make_client(
        self,
        requests_module,
        *,
        storage_allowlist_approved=True,
        signed_header_allowlist=("Authorization",),
    ):
        config = AnyShareWebConfig(
            server_url="https://api.example",
            root_docid="gns://root",
            username="account",
            password="password",
            signin_public_key=Path(tempfile.gettempdir()) / "unused-signin-key.pem",
            storage_origin_allowlist=("https://storage.example",),
            signed_header_allowlist=signed_header_allowlist,
            storage_allowlist_approved=storage_allowlist_approved,
        )
        client = AnyShareWebClient(config)
        client._requests = requests_module
        client._encrypt_password = _fake_encrypt_password
        return client

    def make_authenticated_client(self, requests_module):
        client = self.make_client(requests_module)
        api_session = FakeWebSession(requests_module, api=True)
        api_session.cookies["client.oauth2_token"] = "api-token"
        client._session = api_session
        client._access_token = "api-token"
        return client

    def test_from_web_client_audits_auth_refresh_and_each_data_physical_request(self) -> None:
        requests_module = FakeWebRequests()
        client = self.make_client(requests_module)
        adapter = client.read_only()

        self.assertEqual(adapter.list_directory("gns://root"), {"dirs": [], "files": []})

        records = adapter.audit_log.records
        self.assertEqual(len(records), 11)
        self.assertEqual([record["operation"] for record in records[:8]], ["auth"] * 8)
        self.assertEqual([record["result"] for record in records[:8]], ["ok"] * 8)
        self.assertEqual(records[8]["operation"], "directory_list")
        self.assertEqual(records[8]["result"], "http_error")
        self.assertEqual(records[8]["status_code"], 401)
        self.assertEqual(records[9]["operation"], "refresh")
        self.assertEqual(records[9]["result"], "ok")
        self.assertEqual(records[10]["operation"], "directory_list")
        self.assertEqual(records[10]["result"], "ok")
        self.assertEqual(
            sum(record["result"] == "ok" for record in records if record["operation"] == "directory_list"),
            1,
        )

    def test_observed_oauth_redirect_aliases_are_method_bound_and_audited(self) -> None:
        requests_module = FakeWebRequests()
        requests_module.observed_oauth_routes = True
        client = self.make_client(requests_module)
        adapter = client.read_only()

        self.assertEqual(adapter.list_directory("gns://root"), {"dirs": [], "files": []})

        auth_records = client.physical_audit_records[:8]
        self.assertEqual(
            [record["endpoint_category"] for record in auth_records],
            [
                "auth.login",
                "auth.authorize",
                "auth.signin",
                "auth.signin_submit",
                "auth.verifier",
                "auth.consent",
                "auth.code",
                "auth.callback",
            ],
        )
        self.assertEqual(
            [record["status_code"] for record in auth_records],
            [302, 302, 200, 200, 302, 302, 302, 200],
        )
        self.assertFalse(any(record["endpoint_category"] == "storage_download" for record in auth_records))
        self.assertTrue(
            any(
                call["method"] == "GET"
                and call["url"].startswith("https://api.example/oauth2/auth?")
                for call in requests_module.calls
            )
        )
        self.assertTrue(
            any(
                call["method"] == "GET"
                and call["url"].startswith("https://api.example/oauth2/signin?")
                for call in requests_module.calls
            )
        )
        self.assertTrue(
            any(
                call["method"] == "POST"
                and call["url"] == "https://api.example/oauth2/signin"
                for call in requests_module.calls
            )
        )
        self.assertTrue(all("?" not in record["path_template"] for record in auth_records))

    def test_realistic_oauth_chain_binds_repeated_auth_path_to_each_explicit_stage(self) -> None:
        requests_module = FakeWebRequests()
        requests_module.realistic_oauth_chain = True
        client = self.make_client(requests_module)

        client.authenticate()

        self.assertEqual(client._access_token, "realistic-token")
        auth_records = client.physical_audit_records
        self.assertEqual(
            [record["endpoint_category"] for record in auth_records],
            [
                "auth.login",
                "auth.authorize",
                "auth.signin",
                "auth.signin_submit",
                "auth.verifier",
                "auth.consent",
                "auth.code",
                "auth.callback",
            ],
        )
        self.assertEqual(
            [record["status_code"] for record in auth_records],
            [302, 302, 200, 200, 302, 302, 303, 200],
        )
        self.assertEqual(
            [
                (call["method"], urlparse(call["url"]).path)
                for call in requests_module.calls
            ],
            [
                ("GET", "/anyshare/oauth2/login"),
                ("GET", "/oauth2/auth"),
                ("GET", "/oauth2/signin"),
                ("POST", "/oauth2/signin"),
                ("GET", "/oauth2/auth"),
                ("GET", "/oauth2/consent"),
                ("GET", "/oauth2/auth"),
                ("GET", "/anyshare/oauth2/login/callback"),
            ],
        )

    def test_oauth_stage_aliases_and_wrong_stage_paths_fail_closed(self) -> None:
        requests_module = FakeWebRequests()
        client = self.make_client(requests_module)
        session = FakeWebSession(requests_module, api=True)

        for endpoint_category, target in (
            ("auth.authorize", "https://api.example/oauth2/consent?state=fixture"),
            ("auth.verifier", "https://api.example/oauth2/consent?state=fixture"),
            ("auth.consent", "https://api.example/oauth2/auth?state=fixture"),
            ("auth.code", "https://api.example/oauth2/consent?state=fixture"),
            ("auth.callback", "https://api.example/oauth2/consent?code=fixture"),
        ):
            with self.subTest(endpoint_category=endpoint_category):
                with self.assertRaises(ManifestGateError):
                    client._audited_request(
                        session,
                        "GET",
                        target,
                        operation="auth",
                        endpoint_category=endpoint_category,
                    )
        self.assertEqual(requests_module.calls, [])

    def test_auth_code_accepts_legacy_302_and_observed_303_but_not_other_status(self) -> None:
        requests_module = FakeWebRequests()
        requests_module.realistic_oauth_chain = True
        client = self.make_client(requests_module)

        requests_module.realistic_oauth_statuses["code"] = 302
        client.authenticate()
        self.assertEqual(client._access_token, "realistic-token")

        requests_module = FakeWebRequests()
        requests_module.realistic_oauth_chain = True
        requests_module.realistic_oauth_statuses["code"] = 200
        client = self.make_client(requests_module)
        with self.assertRaises(RuntimeError):
            client.authenticate()
        code_records = [
            record
            for record in client.physical_audit_records
            if record["endpoint_category"] == "auth.code"
        ]
        self.assertEqual(len(code_records), 1)
        self.assertEqual(code_records[0]["status_code"], 200)
        self.assertEqual(code_records[0]["result"], "http_error")

    def test_unknown_or_cross_origin_oauth_url_never_falls_back_to_storage(self) -> None:
        requests_module = FakeWebRequests()
        client = self.make_client(requests_module)
        session = FakeWebSession(requests_module, api=True)

        for target in (
            "https://api.example/oauth2/authz?state=fixture",
            "https://evil.example/oauth2/auth?state=fixture",
        ):
            with self.subTest(target=target):
                with self.assertRaises(ManifestGateError):
                    client._audited_request(session, "GET", target, operation="auth")
                self.assertEqual(requests_module.calls, [])
                self.assertFalse(
                    any(
                        record.get("endpoint_category") == "storage_download"
                        for record in client.preflight_audit_records
                    )
                )

    def test_oauth_alias_method_and_status_contracts_fail_closed(self) -> None:
        requests_module = FakeWebRequests()
        client = self.make_client(requests_module)

        with self.assertRaises(ManifestGateError):
            client._prepare_physical_request(
                "POST",
                "https://api.example/oauth2/auth?state=fixture",
                endpoint_category="auth.authorize",
            )
        self.assertEqual(requests_module.calls, [])

        requests_module.observed_oauth_routes = True
        requests_module.observed_authorize_status = 200
        with self.assertRaises(RuntimeError):
            client.authenticate()
        authorize_records = [
            record
            for record in client.physical_audit_records
            if record["endpoint_category"] == "auth.authorize"
        ]
        self.assertEqual(len(authorize_records), 1)
        self.assertEqual(authorize_records[0]["status_code"], 200)
        self.assertEqual(authorize_records[0]["result"], "http_error")

    def test_from_web_client_storage_get_uses_isolated_credential_free_session(self) -> None:
        requests_module = FakeWebRequests()
        client = self.make_client(requests_module)
        api_session = FakeWebSession(requests_module, api=True)
        api_session.headers["Authorization"] = "Bearer api-token"
        api_session.cookies["session"] = "api-cookie"
        client._session = api_session
        client._access_token = "api-token"
        adapter = client.read_only()

        self.assertEqual(adapter.download_content("gns://file-1", "sample.txt", "r1"), b"sample bytes")

        storage_call = requests_module.calls[-1]
        storage_session = storage_call["session"]
        self.assertIsNot(storage_session, api_session)
        self.assertNotIn("Authorization", storage_session.headers)
        self.assertEqual(storage_session.cookies, {})
        self.assertFalse(storage_call["kwargs"]["allow_redirects"])
        self.assertEqual(
            storage_call["kwargs"]["headers"],
            {"Authorization": "Bearer signed-token"},
        )

    def test_download_file_two_part_get_reaches_isolated_storage_get_with_empty_headers(self) -> None:
        requests_module = FakeWebRequests()
        requests_module.authrequest_omit_headers = True
        client = self.make_client(requests_module, signed_header_allowlist=())
        api_session = FakeWebSession(requests_module, api=True)
        api_session.cookies["client.oauth2_token"] = "api-token"
        client._session = api_session
        client._access_token = "api-token"

        self.assertEqual(
            client.download_file("gns://file-1", "sample.txt", "r1"),
            b"sample bytes",
        )

        self.assertEqual(
            [(call["method"], call["url"]) for call in requests_module.calls],
            [
                ("POST", "https://api.example/api/efast/v1/file/osdownload"),
                ("GET", "https://storage.example/signed/opaque"),
            ],
        )
        storage_call = requests_module.calls[-1]
        self.assertIsNot(storage_call["session"], api_session)
        self.assertEqual(storage_call["session"].headers, {})
        self.assertEqual(storage_call["session"].cookies, {})
        self.assertFalse(storage_call["kwargs"]["allow_redirects"])
        self.assertEqual(storage_call["kwargs"]["headers"], {})

    def test_download_file_flat_get_reaches_isolated_storage_get_with_headers(self) -> None:
        requests_module = FakeWebRequests()
        requests_module.authrequest_flat_headers = True
        client = self.make_client(requests_module)
        api_session = FakeWebSession(requests_module, api=True)
        api_session.cookies["client.oauth2_token"] = "api-token"
        client._session = api_session
        client._access_token = "api-token"

        self.assertEqual(
            client.download_file("gns://file-1", "sample.txt", "r1"),
            b"sample bytes",
        )
        self.assertEqual(
            [(call["method"], call["url"]) for call in requests_module.calls],
            [
                ("POST", "https://api.example/api/efast/v1/file/osdownload"),
                ("GET", "https://storage.example/signed/opaque"),
            ],
        )
        storage_call = requests_module.calls[-1]
        self.assertIsNot(storage_call["session"], api_session)
        self.assertEqual(storage_call["session"].headers, {})
        self.assertEqual(storage_call["session"].cookies, {})
        self.assertFalse(storage_call["kwargs"]["allow_redirects"])
        self.assertEqual(
            storage_call["kwargs"]["headers"],
            {"Authorization": "Bearer signed-token"},
        )

    def test_empty_headers_still_require_explicit_storage_origin_approval(self) -> None:
        requests_module = FakeWebRequests()
        requests_module.authrequest_omit_headers = True
        client = self.make_client(requests_module, storage_allowlist_approved=False)
        client._session = FakeWebSession(requests_module, api=True)
        client._access_token = "api-token"

        with self.assertRaises(ManifestGateError):
            client.download_file("gns://file-1", "sample.txt", "r1")

        self.assertFalse(
            any(
                call["url"].startswith("https://storage.example/")
                for call in requests_module.calls
            )
        )

    def test_nonempty_signed_headers_still_require_matching_allowlist(self) -> None:
        for allowlist in ((), ("X-Allowed",)):
            with self.subTest(allowlist=allowlist):
                requests_module = FakeWebRequests()
                client = self.make_client(
                    requests_module,
                    signed_header_allowlist=allowlist,
                )
                client._session = FakeWebSession(requests_module, api=True)
                client._access_token = "api-token"

                with self.assertRaises(ManifestGateError):
                    client.download_file("gns://file-1", "sample.txt", "r1")

                self.assertFalse(
                    any(
                        call["url"].startswith("https://storage.example/")
                        for call in requests_module.calls
                    )
                )

    def test_production_download_rejects_case_insensitive_duplicate_signed_headers(self) -> None:
        requests_module = FakeWebRequests()
        requests_module.signed_headers = (
            "Authorization: Bearer signed-token",
            "authorization: Bearer other-token",
        )
        client = self.make_authenticated_client(requests_module)

        with self.assertRaises(RuntimeError):
            client.download_file("gns://file-1", "sample.txt", "r1")

        self.assertFalse(
            any(
                call["url"].startswith("https://storage.example/")
                for call in requests_module.calls
            )
        )

    def test_web_client_missing_storage_allowlist_fails_before_storage_request(self) -> None:
        requests_module = FakeWebRequests()
        client = self.make_client(requests_module, storage_allowlist_approved=False)
        api_session = FakeWebSession(requests_module, api=True)
        client._session = api_session
        client._access_token = "api-token"
        adapter = client.read_only()

        with self.assertRaises(ManifestGateError):
            adapter.download_content("gns://file-1", "sample.txt", "r1")

        self.assertFalse(
            any(call["url"].startswith("https://storage.example/") for call in requests_module.calls)
        )

    def test_refresh_redirect_is_not_followed_and_failed_reauth_runs_once(self) -> None:
        requests_module = FakeWebRequests()
        requests_module.refresh_status = 302
        requests_module.fail_login = True
        client = self.make_client(requests_module)
        api_session = FakeWebSession(requests_module, api=True)
        api_session.cookies["client.oauth2_token"] = "api-token"
        client._session = api_session
        client._access_token = "api-token"
        adapter = client.read_only()

        with self.assertRaises(RuntimeError):
            adapter.list_directory("gns://root")

        records = adapter.audit_log.records
        self.assertEqual(
            [(record["operation"], record["result"]) for record in records],
            [("directory_list", "http_error"), ("refresh", "http_error"), ("auth", "http_error")],
        )
        refresh_calls = [
            call
            for call in requests_module.calls
            if call["url"].endswith("/oauth2/login/refreshToken")
        ]
        self.assertEqual(len(refresh_calls), 1)
        self.assertFalse(refresh_calls[0]["kwargs"]["allow_redirects"])
        self.assertEqual(
            sum(call["url"].endswith("/anyshare/oauth2/login") for call in requests_module.calls),
            1,
        )
        self.assertFalse(any(call["url"].endswith("/authorize") for call in requests_module.calls))

    def test_bridge_json_and_storage_body_errors_have_terminal_records(self) -> None:
        for payload, expected_exception, expected_result in (
            (ValueError("malformed"), ReadOnlyResponseError, "protocol_error"),
            (TypeError("malformed"), ReadOnlyResponseError, "protocol_error"),
            (OSError("body read failed"), OSError, "error"),
        ):
            with self.subTest(payload=type(payload).__name__):
                requests_module = FakeWebRequests()
                requests_module.data_attempts = 1
                requests_module.data_payload = payload
                client = self.make_client(requests_module)
                api_session = FakeWebSession(requests_module, api=True)
                client._session = api_session
                adapter = client.read_only()
                with self.assertRaises(expected_exception):
                    adapter.list_directory("gns://root")
                self.assertEqual(
                    [record["result"] for record in adapter.audit_log.records],
                    [expected_result],
                )

        requests_module = FakeWebRequests()
        requests_module.storage_content = OSError("body read failed")
        client = self.make_client(requests_module)
        api_session = FakeWebSession(requests_module, api=True)
        client._session = api_session
        adapter = client.read_only()
        with self.assertRaises(OSError):
            adapter.download_content("gns://file-1", "sample.txt", "r1")
        content_records = [
            record
            for record in adapter.audit_log.records
            if record["operation"] == "content_read"
        ]
        self.assertEqual(len(content_records), 1)
        self.assertEqual(content_records[0]["result"], "error")

    def test_bridge_auth_body_read_errors_are_error_not_protocol(self) -> None:
        for attribute in ("signin_text_error", "signin_json_error"):
            with self.subTest(attribute=attribute):
                requests_module = FakeWebRequests()
                setattr(requests_module, attribute, OSError("body read failed"))
                client = self.make_client(requests_module)
                adapter = client.read_only()

                with self.assertRaises(OSError):
                    adapter.list_directory("gns://root")

                self.assertEqual(
                    [(record["operation"], record["result"]) for record in adapter.audit_log.records],
                    [("auth", "ok")] * (2 if attribute == "signin_text_error" else 3)
                    + [("auth", "error")],
                )

    def test_bridge_signed_header_controls_never_issue_storage_get(self) -> None:
        for signed_headers in (
            ("\r\nAuthorization: Bearer signed-token",),
            ("Authorization: Bearer signed-token\r\n",),
            ("Authorization\nInjected: value",),
            ("Authorization: Bearer signed-token\r\nInjected: value",),
        ):
            with self.subTest(signed_headers=signed_headers):
                requests_module = FakeWebRequests()
                requests_module.signed_headers = signed_headers
                client = self.make_authenticated_client(requests_module)
                adapter = client.read_only()

                with self.assertRaises(ReadOnlyResponseError):
                    adapter.download_content("gns://file-1", "sample.txt", "r1")

                self.assertEqual(
                    [record["result"] for record in adapter.audit_log.records],
                    ["protocol_error"],
                )
                self.assertFalse(
                    any(
                        call["url"].startswith("https://storage.example/")
                        for call in requests_module.calls
                    )
                )

    def test_bridge_negative_matrix_fails_closed_without_extra_physical_requests(self) -> None:
        cases = (
            ("http", {"data_status": 404}, ReadOnlyHTTPError, ["http_error"]),
            ("non_json", {"data_payload": ValueError("malformed")}, ReadOnlyResponseError, ["protocol_error"]),
            ("bad_shape", {"data_payload": []}, ReadOnlyResponseError, ["protocol_error"]),
            (
                "malicious_origin",
                {"signed_url": "https://user:secret@storage.example/signed/opaque"},
                ReadOnlyResponseError,
                ["protocol_error"],
            ),
            (
                "illegal_signed_method",
                {"signed_method": "DELETE"},
                ReadOnlyPolicyError,
                ["protocol_error", "blocked"],
            ),
            ("nonbytes", {"storage_content": "not bytes"}, ReadOnlyResponseError, ["ok", "protocol_error"]),
        )
        for name, updates, expected_exception, expected_results in cases:
            with self.subTest(name=name):
                requests_module = FakeWebRequests()
                requests_module.data_attempts = 1
                for key, value in updates.items():
                    setattr(requests_module, key, value)
                client = self.make_authenticated_client(requests_module)
                adapter = client.read_only()
                with self.assertRaises(expected_exception):
                    if name in {"http", "non_json", "bad_shape"}:
                        adapter.list_directory("gns://root")
                    else:
                        adapter.download_content("gns://file-1", "sample.txt", "r1")
                self.assertEqual(
                    [record["result"] for record in adapter.audit_log.records],
                    expected_results,
                )
                if name == "illegal_signed_method":
                    self.assertFalse(
                        any(call["url"].startswith("https://storage.example/") for call in requests_module.calls)
                    )

    def test_same_adapter_concurrent_requests_keep_independent_audit_ownership(self) -> None:
        requests_module = FakeWebRequests()
        requests_module.data_attempts = 1
        requests_module.json_barrier = threading.Barrier(2)
        client = self.make_client(requests_module)
        api_session = FakeWebSession(requests_module, api=True)
        client._session = api_session
        adapter = client.read_only()
        results = []
        errors = []

        def run() -> None:
            try:
                results.append(adapter.list_directory("gns://root"))
            except Exception as exc:  # pragma: no cover - assertion reports any thread failure
                errors.append(exc)

        threads = [threading.Thread(target=run) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=5)
        self.assertFalse(any(thread.is_alive() for thread in threads))
        self.assertEqual(errors, [])
        self.assertEqual(results, [{"dirs": [], "files": []}] * 2)
        records = adapter.audit_log.records
        self.assertEqual(len(records), 2)
        self.assertEqual(
            [(record["operation"], record["result"]) for record in records],
            [("directory_list", "ok"), ("directory_list", "ok")],
        )

    def test_shared_client_concurrent_adapters_do_not_cross_audit_hooks(self) -> None:
        requests_module = FakeWebRequests()
        requests_module.data_attempts = 1
        requests_module.json_barrier = threading.Barrier(2)
        client = self.make_client(requests_module)
        api_session = FakeWebSession(requests_module, api=True)
        client._session = api_session
        first = client.read_only()
        second = client.read_only()
        errors = []

        def run(adapter) -> None:
            try:
                adapter.list_directory("gns://root")
            except Exception as exc:  # pragma: no cover - assertion reports any thread failure
                errors.append(exc)

        threads = [threading.Thread(target=run, args=(first,)), threading.Thread(target=run, args=(second,))]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=5)
        self.assertFalse(any(thread.is_alive() for thread in threads))
        self.assertEqual(errors, [])
        self.assertEqual(
            len(first.audit_log.records),
            1,
        )
        self.assertEqual(
            len(second.audit_log.records),
            1,
        )
        self.assertEqual(first.audit_log.records[0]["result"], "ok")
        self.assertEqual(second.audit_log.records[0]["result"], "ok")


if __name__ == "__main__":
    unittest.main()
