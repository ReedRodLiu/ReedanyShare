import copy
import importlib.util
import unittest
from unittest import mock

from anyshare_sync_probe import manifest
from anyshare_sync_probe.anyshare_web import AnyShareWebClient


RFC8785_AVAILABLE = importlib.util.find_spec("rfc8785") is not None


_ROUTE_PATHS = {
    "auth_login": "/anyshare/oauth2/login",
    "auth_authorize": "/authorize",
    "auth_signin_page": "/signin",
    "auth_signin_submit": "/oauth2/signin",
    "auth_verifier": "/verifier",
    "auth_consent": "/consent",
    "auth_code": "/code",
    "auth_callback": "/callback",
    "refresh": "/anyshare/oauth2/login/refreshToken",
    "owned": "/api/efast/v1/owned-doc-lib",
    "quota": "/api/efast/v1/quota/user",
    "dir_list": "/api/efast/v1/dir/list",
    "dir_create": "/api/efast/v1/dir/create",
    "preupload": "/api/efast/v1/file/predupload",
    "dupload": "/api/efast/v1/file/dupload",
    "osbegin": "/api/efast/v1/file/osbeginupload",
    "signed_upload": "<opaque-signed-storage-path>",
    "osend": "/api/efast/v1/file/osendupload",
    "osdownload": "/api/efast/v1/file/osdownload",
    "signed_download": "<opaque-signed-storage-path>",
}


def _endpoint(
    name,
    *,
    request=None,
    response=None,
    statuses=None,
    media=None,
):
    return {
        "path_template": _ROUTE_PATHS[name],
        "method": manifest.APPROVED_ENDPOINT_METHODS[name],
        "allowed_statuses": list(statuses or [200]),
        "allowed_media_types": list(media or ["application/json"]),
        "request_field_types": {} if request is None else request,
        "response_field_types": {} if response is None else response,
        "additional_fields": False,
    }


def _manifest():
    return {
        "manifest_schema_version": 1,
        "canonicalization": {
            "algorithm": "RFC8785",
            "unicode_normalization": "NFC",
            "encoding": "UTF-8",
        },
        "code_commit": "a" * 40,
        "dependency_lock_fingerprint": "b" * 64,
        "endpoints": {
            "auth_login": _endpoint(
                "auth_login",
                request={"lang": "string", "redirect": "string"},
                response={"Location": "string"},
                statuses=[302],
                media=["text/html"],
            ),
            "auth_authorize": _endpoint(
                "auth_authorize",
                response={"Location": "string"},
                statuses=[302],
                media=["text/html"],
            ),
            "auth_signin_page": _endpoint(
                "auth_signin_page",
                response={
                    "props": {
                        "type": "object",
                        "fields": {
                            "pageProps": {
                                "type": "object",
                                "fields": {
                                    "challenge": "string",
                                    "csrftoken": "string",
                                },
                                "additional_fields": False,
                            }
                        },
                        "additional_fields": False,
                    }
                },
                media=["text/html"],
            ),
            "auth_signin_submit": _endpoint(
                "auth_signin_submit",
                request={
                    "_csrf": "string",
                    "challenge": "string",
                    "account": "string",
                    "password": "string",
                    "vcode": {
                        "type": "object",
                        "fields": {"id": "string", "content": "string"},
                        "additional_fields": False,
                    },
                    "dualfactorauthinfo": {
                        "type": "object",
                        "fields": {
                            "validcode": {
                                "type": "object",
                                "fields": {"vcode": "string"},
                                "additional_fields": False,
                            },
                            "OTP": {
                                "type": "object",
                                "fields": {"OTP": "string"},
                                "additional_fields": False,
                            },
                        },
                        "additional_fields": False,
                    },
                    "remember": "boolean",
                    "device": {
                        "type": "object",
                        "fields": {
                            "name": "string",
                            "description": "string",
                            "client_type": "string",
                            "udids": {"type": "array", "items": "string"},
                        },
                        "additional_fields": False,
                    },
                },
                response={"redirect": "string"},
            ),
            "auth_verifier": _endpoint(
                "auth_verifier",
                response={"Location": "string"},
                statuses=[302],
                media=["text/html"],
            ),
            "auth_consent": _endpoint(
                "auth_consent",
                response={"Location": "string"},
                statuses=[302],
                media=["text/html"],
            ),
            "auth_code": _endpoint(
                "auth_code",
                response={"Location": "string"},
                statuses=[302, 303],
                media=["text/html"],
            ),
            "auth_callback": _endpoint("auth_callback", media=["text/html"]),
            "refresh": _endpoint(
                "refresh",
                request={"isforced": "string"},
                response={"code": "integer", "message": "string"},
            ),
            "owned": _endpoint(
                "owned",
                response={
                    "result": {
                        "type": "object",
                        "fields": {},
                        "additional_fields": False,
                    }
                },
            ),
            "quota": _endpoint(
                "quota",
                response={
                    "result": {
                        "type": "object",
                        "fields": {},
                        "additional_fields": False,
                    }
                },
            ),
            "dir_list": _endpoint(
                "dir_list",
                request={"docid": "string"},
                response={
                    "result": {
                        "type": "object",
                        "fields": {},
                        "additional_fields": False,
                    }
                },
            ),
            "dir_create": _endpoint(
                "dir_create",
                request={"docid": "string", "name": "string", "ondup": "integer"},
                response={"id": "string"},
            ),
            "preupload": _endpoint(
                "preupload",
                request={"slice_md5": "string", "length": "integer"},
                response={"match": "boolean"},
            ),
            "dupload": _endpoint(
                "dupload",
                request={
                    "client_mtime": "integer",
                    "docid": "string",
                    "length": "integer",
                    "name": "string",
                    "ondup": "integer",
                    "crc32": "string",
                    "md5": "string",
                    "csflevel": "integer",
                },
                response={"id": "string"},
            ),
            "osbegin": _endpoint(
                "osbegin",
                request={
                    "client_mtime": "integer",
                    "docid": "string",
                    "length": "integer",
                    "name": "string",
                    "ondup": "integer",
                    "reqmethod": "string",
                },
                response={
                    "id": "string",
                    "rev": "string",
                    "authrequest": {"type": "array", "items": {"type": "array", "items": "string"}},
                },
            ),
            "signed_upload": _endpoint(
                "signed_upload",
                request={
                    "Key": "string",
                    "Policy": "string",
                    "Signature": "string",
                    "file": "bytes",
                },
                response={},
                statuses=[204],
                media=["application/json"],
            ),
            "osend": _endpoint(
                "osend",
                request={"docid": "string", "rev": "string", "csflevel": "integer"},
                response={},
            ),
            "osdownload": _endpoint(
                "osdownload",
                request={
                    "docid": "string",
                    "authtype": "string",
                    "savename": "string",
                    "usehttps": "boolean",
                    "rev": "string",
                },
                response={
                    "authrequest": {"type": "array", "items": {"type": "array", "items": "string"}},
                },
            ),
            "signed_download": _endpoint(
                "signed_download",
                response={},
                media=["application/octet-stream"],
            ),
        },
        "tls_mode": "https-unverified",
        "direct_upload_size_bytes": 64 * 1024,
        "retry_policy": {
            "max_attempts": 1,
            "retryable_statuses": [408, 429, 500, 502, 503, 504],
            "backoff_seconds": 0,
            "new_name_retry": False,
        },
    }


class RecursiveDescriptorContractTestCase(unittest.TestCase):
    def test_two_part_authrequest_is_download_get_only(self):
        value = {
            "authrequest": ["GET", "https://storage.example/signed/object"],
        }
        manifest.validate_endpoint_response(
            _manifest(),
            "osdownload",
            value,
            status_code=200,
            media_type="application/json",
        )

        with self.assertRaises(manifest.ManifestValidationError):
            manifest.validate_endpoint_response(
                _manifest(),
                "osbegin",
                value,
                status_code=200,
                media_type="application/json",
            )

        for authrequest in (
            ["POST", "https://storage.example/signed/object"],
            ["GET", "https://storage.example/signed/object", {}],
            ["GET", "https://storage.example/signed/object", None],
        ):
            with self.subTest(authrequest=authrequest):
                with self.assertRaises(manifest.ManifestValidationError):
                    manifest.validate_endpoint_response(
                        _manifest(),
                        "osdownload",
                        {"authrequest": authrequest},
                        status_code=200,
                        media_type="application/json",
                    )

        flat = {
            "authrequest": [
                "GET",
                "https://storage.example/signed/object",
                "Authorization: opaque",
                "X-Request-ID: opaque-request",
            ]
        }
        manifest.validate_endpoint_response(
            _manifest(),
            "osdownload",
            flat,
            status_code=200,
            media_type="application/json",
        )
        manifest.validate_endpoint_response(
            _manifest(),
            "osbegin",
            {
                "id": "gns://file-1",
                "rev": "r1",
                "authrequest": [
                    "POST",
                    "https://storage.example/upload/opaque",
                    "Policy: opaque-policy",
                    "Signature: opaque-signature",
                    "key: opaque-name",
                ],
            },
            status_code=200,
            media_type="application/json",
        )
        with self.assertRaises(manifest.ManifestValidationError):
            manifest.validate_endpoint_response(
                _manifest(),
                "osbegin",
                flat,
                status_code=200,
                media_type="application/json",
            )

        for authrequest in (
            ["POST", "https://storage.example/signed/object", "Authorization: opaque"],
            ["GET", "https://storage.example/signed/object", "Authorization: opaque", {}],
        ):
            with self.subTest(flat_authrequest=authrequest):
                with self.assertRaises(manifest.ManifestValidationError):
                    manifest.validate_endpoint_response(
                        _manifest(),
                        "osdownload",
                        {"authrequest": authrequest},
                        status_code=200,
                        media_type="application/json",
                    )

    def test_evidence_descriptors_require_recursive_closed_shapes(self):
        mutations = {
            "bare object": lambda value: value["endpoints"]["quota"]["response_field_types"].update(
                {"result": "object"}
            ),
            "bare array": lambda value: value["endpoints"]["osdownload"]["response_field_types"].update(
                {"authrequest": "array"}
            ),
            "object missing closure": lambda value: value["endpoints"]["quota"]["response_field_types"].update(
                {"result": {"type": "object", "fields": {}}}
            ),
            "nested object opens extras": lambda value: value["endpoints"]["auth_signin_page"]["response_field_types"]["props"]["fields"]["pageProps"].update(
                {"additional_fields": True}
            ),
            "array has irrelevant object flag": lambda value: value["endpoints"]["osdownload"]["response_field_types"]["authrequest"].update(
                {"additional_fields": False}
            ),
        }
        for name, mutate in mutations.items():
            with self.subTest(descriptor=name):
                value = _manifest()
                mutate(value)
                with self.assertRaises(manifest.ManifestValidationError):
                    manifest.validate_contract_manifest(value, evidence_mode=True)

    def test_nested_observation_drift_and_recursive_requests_fail_closed(self):
        approved = _manifest()
        approved["endpoints"]["quota"]["response_field_types"] = {
            "result": {
                "type": "object",
                "fields": {
                    "meta": {
                        "type": "object",
                        "fields": {"count": "integer"},
                        "additional_fields": False,
                    }
                },
                "additional_fields": False,
            }
        }
        expected_result = approved["endpoints"]["quota"]["response_field_types"]["result"]
        observation = {
            "endpoint_category": "quota",
            "contract_category": "quota",
            "method": "GET",
            "path_template": "/api/efast/v1/quota/user",
            "status_code": 200,
            "media_type": "application/json",
            "request_field_types": {},
            "response_field_types": {"result": copy.deepcopy(expected_result)},
            "additional_fields": False,
            "result": "ok",
        }
        for name, mutate in (
            ("extra", lambda fields: fields.update({"extra": "string"})),
            ("missing", lambda fields: fields.pop("count")),
            ("type", lambda fields: fields.update({"count": "string"})),
        ):
            with self.subTest(observation=name):
                current = copy.deepcopy(observation)
                mutate(current["response_field_types"]["result"]["fields"]["meta"]["fields"])
                with self.assertRaises(manifest.ManifestValidationError):
                    manifest.manifest_from_observations(approved, [current])

        request_schema = {
            "outer": {
                "type": "object",
                "fields": {
                    "items": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "fields": {"id": "string"},
                            "additional_fields": False,
                        },
                    }
                },
                "additional_fields": False,
            }
        }
        request_observation = {"outer": {"items": [{"id": "opaque"}]}}
        self.assertEqual(
            AnyShareWebClient._semantic_field_types(
                request_observation,
                request_schema,
                require_approved_array_schema=True,
            ),
            request_schema,
        )

    def test_empty_array_uses_approved_item_schema_or_fails(self):
        item_schema = {
            "type": "object",
            "fields": {"name": "string"},
            "additional_fields": False,
        }
        expected = {"items": {"type": "array", "items": item_schema}}
        self.assertEqual(
            AnyShareWebClient._semantic_field_types(
                {"items": []}, expected, require_approved_array_schema=True
            ),
            expected,
        )
        with self.assertRaises(manifest.ManifestGateError):
            AnyShareWebClient._semantic_field_types(
                {"items": []},
                {"items": {"type": "array"}},
                require_approved_array_schema=True,
            )


@unittest.skipUnless(RFC8785_AVAILABLE, "rfc8785 is installed in the isolated manifest test env")
class CanonicalManifestTestCase(unittest.TestCase):
    def test_observed_oauth_aliases_are_explicit_without_changing_route_contracts(self):
        self.assertEqual(
            manifest.APPROVED_ENDPOINT_PATHS["auth_authorize"],
            frozenset({"/authorize", "/oauth2/auth"}),
        )
        self.assertEqual(
            manifest.APPROVED_ENDPOINT_PATHS["auth_signin_page"],
            frozenset({"/signin", "/oauth2/signin"}),
        )
        self.assertEqual(
            manifest.APPROVED_ENDPOINT_PATHS["auth_verifier"],
            frozenset({"/verifier", "/oauth2/auth"}),
        )
        self.assertEqual(
            manifest.APPROVED_ENDPOINT_PATHS["auth_consent"],
            frozenset({"/consent", "/oauth2/consent"}),
        )
        self.assertEqual(
            manifest.APPROVED_ENDPOINT_PATHS["auth_code"],
            frozenset({"/code", "/oauth2/auth"}),
        )
        self.assertEqual(
            manifest.APPROVED_ENDPOINT_PATHS["auth_callback"],
            frozenset({"/callback", "/anyshare/oauth2/login/callback"}),
        )
        bindings = {
            binding.endpoint_category: binding
            for binding in manifest.route_contract_bindings()
        }
        self.assertEqual(
            (bindings["auth.authorize"].method, bindings["auth.authorize"].allowed_statuses),
            ("GET", (302,)),
        )
        self.assertEqual(
            (bindings["auth.code"].method, bindings["auth.code"].allowed_statuses),
            ("GET", (302, 303)),
        )
        self.assertEqual(
            (bindings["auth.signin"].method, bindings["auth.signin"].allowed_statuses),
            ("GET", (200,)),
        )
        self.assertEqual(
            (bindings["auth.signin_submit"].method, bindings["auth.signin_submit"].allowed_statuses),
            ("POST", (200,)),
        )
        # The manifest resolver remains the sole immutable route trust root.
        manifest._assert_manifest_resolver_integrity()

    def test_rfc8785_section_3_vector(self):
        value = {
            "numbers": [
                333333333.33333329,
                1e30,
                4.50,
                2e-3,
                0.000000000000000000000000001,
            ],
            "string": "€$\u000f\nA'B\"\\\\\"/",
            "literals": [None, True, False],
        }
        expected = (
            bytes.fromhex(
                "7b226c69746572616c73223a5b6e756c6c2c747275652c66616c73655d2c"
                "226e756d62657273223a5b3333333333333333332e333333333333332c"
                "31652b33302c342e352c302e3030322c31652d32375d2c22737472696e67223a22"
                "e282ac245c75303030665c6e4127425c225c5c5c5c5c222f227d"
            )
        )
        self.assertEqual(manifest.canonical_json_bytes(value), expected)

    def test_rfc8785_appendix_b_number_vectors(self):
        values = [
            0.0,
            -0.0,
            5e-324,
            -5e-324,
            1.7976931348623157e308,
            -1.7976931348623157e308,
            9007199254740992.0,
            2.9514790517935283e20,
            1e23,
        ]
        expected = (
            b"[0,0,5e-324,-5e-324,1.7976931348623157e+308,-1.7976931348623157e+308,"
            b"9007199254740992,295147905179352830000,1e+23]"
        )
        self.assertEqual(manifest.canonical_json_bytes(values), expected)

    def test_nfc_normalizes_keys_and_string_values(self):
        value = {"e\u0301": ["e\u0301", {"nested\u0301": "A\u030a"}]}
        normalized = manifest.normalize_json(value)
        self.assertEqual(normalized, {"é": ["é", {"nested́": "Å"}]})
        self.assertEqual(
            manifest.canonical_json_bytes(value),
            manifest.canonical_json_bytes(normalized),
        )

    def test_normalized_key_collision_is_rejected(self):
        with self.assertRaises(manifest.ManifestValidationError):
            manifest.normalize_json({"e\u0301": 1, "é": 2})

    def test_non_json_values_and_non_finite_numbers_are_rejected(self):
        for value in ({"x": b"bytes"}, {"x": (1, 2)}, {"x": float("nan")}, {"x": float("inf")}):
            with self.subTest(value=value):
                with self.assertRaises(manifest.ManifestValidationError):
                    manifest.canonical_json_bytes(value)

    def test_unknown_canonicalization_algorithm_is_fail_closed(self):
        with self.assertRaises(manifest.ManifestValidationError):
            manifest.canonical_json_bytes({}, algorithm="unknown-jcs")

    def test_manifest_has_required_contract_and_strategy_shape(self):
        normalized = manifest.validate_contract_manifest(_manifest())
        self.assertEqual(normalized["manifest_schema_version"], 1)
        self.assertEqual(set(normalized["endpoints"]), manifest.REQUIRED_ENDPOINTS)
        snapshot = manifest.snapshot_contract_manifest(_manifest())
        self.assertEqual(len(snapshot.fingerprint), 64)
        self.assertEqual(snapshot.canonical_bytes, manifest.canonical_json_bytes(snapshot.manifest))

    def test_missing_dependency_lock_fingerprint_is_rejected(self):
        value = _manifest()
        value["dependency_lock_fingerprint"] = ""
        with self.assertRaises(manifest.ManifestValidationError):
            manifest.snapshot_contract_manifest(value)

    def test_sensitive_fields_and_values_are_rejected(self):
        for field, value in (
            ("access_token", "opaque"),
            ("cookie", "session=opaque"),
            ("account", "operator"),
            ("server_origin", "https://server.example"),
            ("root_docid", "gns://root"),
            ("path", "/real/path"),
            ("file_name", "business.txt"),
            ("business_value", "payload"),
        ):
            candidate = _manifest()
            candidate[field] = value
            with self.subTest(field=field):
                with self.assertRaises(manifest.ManifestValidationError):
                    manifest.snapshot_contract_manifest(candidate)

    def test_gate_requires_approved_fingerprint_before_probe_write(self):
        snapshot = manifest.snapshot_contract_manifest(_manifest())
        gate = manifest.ManifestGate(snapshot.fingerprint)
        self.assertFalse(gate.can_probe_write)
        started = gate.start(_manifest())
        self.assertTrue(gate.can_probe_write)
        self.assertEqual(started.fingerprint, snapshot.fingerprint)

    def test_gate_missing_or_mismatched_approval_fails_closed(self):
        value = _manifest()
        for approved in (None, "", "c" * 64):
            with self.subTest(approved=approved):
                gate = manifest.ManifestGate(approved)
                with self.assertRaises(manifest.ManifestGateError):
                    gate.start(value)
                self.assertFalse(gate.can_probe_write)
                self.assertEqual(gate.state, "fail_closed")

    def test_gate_checks_each_response_structure_and_mid_run_drift(self):
        snapshot = manifest.snapshot_contract_manifest(_manifest())
        gate = manifest.ManifestGate(snapshot.fingerprint)
        gate.start(_manifest())
        gate.validate_response(
            "dir_list",
            {"result": {}},
            status_code=200,
            media_type="application/json",
        )
        with self.assertRaises(manifest.ManifestGateError):
            gate.validate_response(
                "dir_list",
                {"result": []},
                status_code=200,
                media_type="application/json",
            )
        self.assertFalse(gate.can_probe_write)

    def test_gate_start_mid_end_manifest_fingerprints_must_match(self):
        original = _manifest()
        snapshot = manifest.snapshot_contract_manifest(original)
        gate = manifest.ManifestGate(snapshot.fingerprint)
        gate.start(original)

        drifted_mid = copy.deepcopy(original)
        drifted_mid["retry_policy"]["max_attempts"] = 2
        with self.assertRaises(manifest.ManifestGateError):
            gate.observe_manifest(drifted_mid)
        self.assertFalse(gate.can_probe_write)

        gate = manifest.ManifestGate(snapshot.fingerprint)
        gate.start(original)
        self.assertEqual(gate.observe_manifest(original).fingerprint, snapshot.fingerprint)
        drifted_end = copy.deepcopy(original)
        drifted_end["tls_mode"] = "https-verified"
        with self.assertRaises(manifest.ManifestGateError):
            gate.finish(drifted_end)
        self.assertEqual(gate.state, "fail_closed")

    def test_gate_rejects_response_status_media_and_missing_fields(self):
        snapshot = manifest.snapshot_contract_manifest(_manifest())
        for response, status, media in (
            ({"result": {}}, 201, "application/json"),
            ({"result": {}}, 200, "text/plain"),
            ({}, 200, "application/json"),
            ({"result": [], "unexpected": True}, 200, "application/json"),
        ):
            with self.subTest(response=response, status=status, media=media):
                gate = manifest.ManifestGate(snapshot.fingerprint)
                gate.start(_manifest())
                with self.assertRaises(manifest.ManifestGateError):
                    gate.validate_response("dir_list", response, status, media)


class MissingDependencyTestCase(unittest.TestCase):
    def test_missing_rfc8785_dependency_fails_closed_without_fallback(self):
        with mock.patch.object(
            manifest.importlib,
            "import_module",
            side_effect=ModuleNotFoundError("rfc8785"),
        ):
            with self.assertRaises(manifest.ManifestValidationError):
                manifest.canonical_json_bytes({"x": 1})


if __name__ == "__main__":
    unittest.main()
