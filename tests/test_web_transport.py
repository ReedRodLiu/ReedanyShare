import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from anyshare_sync_probe.anyshare_web import AnyShareWebClient, AnyShareWebTransport
from anyshare_sync_probe.service import ProbeService


class FakeAnyShareClient:
    def __init__(self) -> None:
        self.config = SimpleNamespace(root_docid="gns://root")
        self.directories = {"gns://root": {"dirs": [], "files": []}}
        self.contents = {}
        self.next_id = 1
        self.download_calls = 0

    def status(self):
        return {
            "backend": "fake-anyshare-web-api",
            "root_docid": "gns://root",
            "quota_free": 1024 * 1024 * 1024,
            "quota_ok": True,
        }

    def list_dir(self, docid):
        directory = self.directories[docid]
        return {"dirs": list(directory["dirs"]), "files": list(directory["files"])}

    def ensure_dir(self, parent_docid, name):
        for entry in self.directories[parent_docid]["dirs"]:
            if entry["name"] == name:
                return entry["docid"]
        docid = f"gns://dir-{self.next_id}"
        self.next_id += 1
        self.directories[parent_docid]["dirs"].append({"name": name, "docid": docid})
        self.directories[docid] = {"dirs": [], "files": []}
        return docid

    def upload_bytes(self, parent_docid, name, data):
        docid = f"gns://file-{self.next_id}"
        self.next_id += 1
        self.directories[parent_docid]["files"].append(
            {"name": name, "docid": docid, "rev": "1", "size": len(data)}
        )
        self.contents[docid] = data
        return docid

    def download_file(self, docid, name, rev=""):
        self.download_calls += 1
        return self.contents[docid]


class AnyShareWebTransportTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.client = FakeAnyShareClient()
        self.transport_a = AnyShareWebTransport(self.client)
        self.transport_b = AnyShareWebTransport(self.client)

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_probe_round_trip_uses_remote_web_transport(self) -> None:
        root = Path(self.tmpdir.name)
        a = ProbeService("node_a", self.transport_a, root / "state-a")
        b = ProbeService("node_b", self.transport_b, root / "state-b")

        a.send_probe("node_b", payload_size=1024)
        b.process_once()
        a.process_once()

        self.assertEqual(a.summary()["acked_total"], 1)
        self.assertEqual(b.summary()["processed_messages"], 1)

        downloads_after_roundtrip = self.client.download_calls
        a.process_once()
        b.process_once()
        self.assertEqual(self.client.download_calls, downloads_after_roundtrip)

    def test_remote_files_are_immutable(self) -> None:
        self.transport_a.ensure_layout()
        path = "protocol_v1/messages/msg-one.json"
        self.transport_a.write_bytes(path, b"{}")
        with self.assertRaises(FileExistsError):
            self.transport_a.write_bytes(path, b'{"changed": true}')

    def test_doctor_reports_quota_without_credentials(self) -> None:
        result = self.transport_a.doctor()
        self.assertTrue(result["quota_ok"])
        self.assertNotIn("username", result)

    def test_signed_request_parser_accepts_observed_shape(self) -> None:
        method, url, fields = AnyShareWebClient._parse_auth_request(
            ["POST", "https://storage.example/upload", ["Policy: abc", "Signature: def"]]
        )
        self.assertEqual(method, "POST")
        self.assertEqual(url, "https://storage.example/upload")
        self.assertEqual(fields, {"Policy": "abc", "Signature": "def"})


if __name__ == "__main__":
    unittest.main()
