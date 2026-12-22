import importlib.util
import json
import tempfile
import unittest
from collections.abc import Mapping
from pathlib import Path

from anyshare_sync_probe import manifest
from anyshare_sync_probe.anyshare_web import AnyShareWebClient

from tests.test_ticket08_manifest_reviewer import _ProbeSession, _live_client, _manifest


class _PlainMapping(Mapping):
    """A normal Mapping subclass whose values are not plain dicts."""

    def __init__(self, value):
        self.value = dict(value)

    def __getitem__(self, key):
        return self.value[key]

    def __iter__(self):
        return iter(self.value)

    def __len__(self):
        return len(self.value)


class _ExplodingMapping(Mapping):
    def __init__(self, operation):
        self.operation = operation
        self.value = {"field": "value"}

    def __getitem__(self, key):
        if self.operation == "getitem":
            raise RuntimeError("getitem failed")
        return self.value[key]

    def __iter__(self):
        if self.operation == "iter":
            raise RuntimeError("iter failed")
        return iter(self.value)

    def __len__(self):
        return len(self.value)

    def keys(self):
        if self.operation == "keys":
            raise RuntimeError("keys failed")
        return list(self.value)

    def items(self):
        if self.operation == "items":
            raise RuntimeError("items failed")
        return list(self.value.items())


class _ItemsMapping(Mapping):
    def __init__(self, items):
        self._items = list(items)

    def __getitem__(self, key):
        for item_key, value in self._items:
            if item_key == key:
                return value
        raise KeyError(key)

    def __iter__(self):
        return (item_key for item_key, _value in self._items)

    def __len__(self):
        return len(self._items)

    def keys(self):
        return [item_key for item_key, _value in self._items]

    def items(self):
        return list(self._items)


class _MutatingMapping(Mapping):
    def __init__(self):
        self.value = {"field": "value"}

    def __getitem__(self, key):
        return self.value[key]

    def __iter__(self):
        if "late" not in self.value:
            self.value["late"] = "mutation"
        return iter(self.value)

    def __len__(self):
        return len(self.value)

    def keys(self):
        return list(self.value)

    def items(self):
        return list(self.value.items())


@unittest.skipUnless(
    importlib.util.find_spec("rfc8785"),
    "rfc8785 is required for the public ManifestGate start fixture",
)
class MappingPreflightTestCase(unittest.TestCase):
    @staticmethod
    def _started_gate(value):
        # This is a pure ManifestGate unit fixture.  It deliberately does not
        # construct ProbeService or perform a network handshake; the tests
        # exercise mapping preflight rejection before any physical request.
        snapshot = manifest.snapshot_contract_manifest(value, evidence_mode=False)
        gate = manifest.ManifestGate(snapshot.fingerprint, evidence_mode=False)
        gate.start(value)
        return gate

    def test_all_request_mappings_are_copied_before_physical_request(self):
        client, requests_module = _live_client()
        session = requests_module.Session()
        payload = _PlainMapping({"payload": _PlainMapping({"nested": ["value"]})})
        params = _PlainMapping({"query": ["one", "two"]})
        headers = _PlainMapping({"X-Test": "header"})
        data = _PlainMapping({"form": "value"})
        files = _PlainMapping({"upload": ("name.txt", b"data")})

        _response, _value = client._physical_request(
            session,
            "GET",
            client._url("/api/efast/v1/owned-doc-lib"),
            endpoint_category="owned",
            payload=payload,
            params=params,
            headers=headers,
            data=data,
            files=files,
            parse_json=True,
        )

        kwargs = requests_module.calls[-1][2]
        self.assertEqual(kwargs["json"], {"payload": {"nested": ["value"]}})
        self.assertEqual(kwargs["params"], {"query": ["one", "two"]})
        self.assertEqual(kwargs["headers"], {"X-Test": "header"})
        self.assertEqual(kwargs["data"], {"form": "value"})
        self.assertEqual(kwargs["files"], {"upload": ("name.txt", b"data")})
        self.assertIs(type(kwargs["json"]), dict)
        self.assertIs(type(kwargs["params"]), dict)
        self.assertIs(type(kwargs["headers"]), dict)
        self.assertIs(type(kwargs["data"]), dict)
        self.assertIs(type(kwargs["files"]), dict)
        self.assertIsNot(kwargs["json"], payload)
        self.assertIsNot(kwargs["params"], params)
        self.assertIsNot(kwargs["headers"], headers)
        self.assertIsNot(kwargs["data"], data)
        self.assertIsNot(kwargs["files"], files)

        payload.value["payload"].value["nested"].append("changed")
        params.value["query"].append("changed")
        self.assertEqual(kwargs["json"], {"payload": {"nested": ["value"]}})
        self.assertEqual(kwargs["params"], {"query": ["one", "two"]})

    def test_mapping_protocol_failures_are_one_blocked_preflight_without_session(self):
        for operation in ("keys", "items", "iter", "getitem"):
            with self.subTest(operation=operation):
                client, requests_module = _live_client()
                value = _manifest()
                gate = self._started_gate(value)
                client.set_manifest_gate(gate)
                with self.assertRaises(manifest.ManifestGateError):
                    client._preflight_request(
                        "GET",
                        "/api/efast/v1/owned-doc-lib",
                        endpoint_category="owned",
                        params=_ExplodingMapping(operation),
                    )
                self.assertEqual(requests_module.sessions, [])
                self.assertEqual(client.physical_audit_records, ())
                self.assertEqual(len(client.preflight_audit_records), 1)
                self.assertEqual(
                    client.preflight_audit_records[0]["result"], "blocked_preflight"
                )
                self.assertEqual(gate.state, "fail_closed")

    def test_mapping_mutation_during_preflight_is_blocked_without_a_physical_request(self):
        client, requests_module = _live_client()
        value = _manifest()
        gate = self._started_gate(value)
        client.set_manifest_gate(gate)

        with self.assertRaises(manifest.ManifestGateError):
            client._request_json_value(
                "GET",
                "/api/efast/v1/owned-doc-lib",
                endpoint_category="owned",
                payload=_MutatingMapping(),
            )

        self.assertEqual(requests_module.sessions, [])
        self.assertEqual(client.physical_audit_records, ())
        self.assertEqual(len(client.preflight_audit_records), 1)
        self.assertEqual(gate.state, "fail_closed")

    def test_invalid_headers_are_one_blocked_preflight_without_dynamic_audit_values(self):
        invalid_headers = (
            _ItemsMapping([(1, "value")]),
            _ItemsMapping([("X-Test", "one"), ("x-test", "two")]),
            _ItemsMapping([("X-Test", ["not", "scalar"])]),
            _ItemsMapping([("X-Test", "safe\r\nInjected: value")]),
        )
        for headers in invalid_headers:
            with self.subTest(headers=headers._items):
                client, requests_module = _live_client()
                value = _manifest()
                gate = self._started_gate(value)
                client.set_manifest_gate(gate)
                with self.assertRaises(manifest.ManifestGateError):
                    client._preflight_request(
                        "GET",
                        "/api/efast/v1/owned-doc-lib",
                        endpoint_category="owned",
                        headers=headers,
                    )
                self.assertEqual(requests_module.sessions, [])
                self.assertEqual(client.physical_audit_records, ())
                self.assertEqual(len(client.preflight_audit_records), 1)
                serialized = json.dumps(client.audit_records, ensure_ascii=False)
                self.assertNotIn("Injected", serialized)
                self.assertNotIn("safe", serialized)
                self.assertEqual(gate.state, "fail_closed")


if __name__ == "__main__":
    unittest.main()
