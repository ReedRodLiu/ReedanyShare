from __future__ import annotations

import datetime
import hashlib
import ipaddress
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from anyshare_bidir_sync.anyshare_endpoint import (
    AnyShareEndpoint,
    make_anyshare_client,
)
from anyshare_bidir_sync.endpoint import ConcurrentModificationError
from anyshare_bidir_sync.tls import PinnedOriginAdapter
from anyshare_bidir_sync.versioned import VersionStore


class _Response:
    def __init__(self, payload: dict[str, object]) -> None:
        self.payload = payload

    def raise_for_status(self) -> None:
        return None

    def json(self) -> dict[str, object]:
        return dict(self.payload)


class _Session:
    def __init__(self) -> None:
        self.paths: list[str] = []

    def request(self, method: str, url: str, **kwargs: object) -> _Response:
        self.paths.append(url)
        if url.endswith("/trylock"):
            return _Response({"issucceed": True})
        if url.endswith("/unlock"):
            return _Response({"code": 0})
        raise AssertionError("unexpected lock API route")


class _FakeClient:
    class Config:
        server_url = "https://sync.example.invalid"
        timeout_seconds = 5
        max_direct_upload_bytes = 64 * 1024 * 1024

    def __init__(self) -> None:
        self.config = self.Config()
        self.session = _Session()
        self.directories: dict[str, dict[str, list[dict[str, object]]]] = {
            "gns://root": {"dirs": [], "files": []},
        }
        self.files: dict[str, bytes] = {}
        self.parent_by_file: dict[str, str] = {}
        self.upload_modes: list[int] = []

    def _session_or_authenticate(self) -> _Session:
        return self.session

    def _url(self, path: str) -> str:
        return self.config.server_url + path

    def list_dir(self, docid: str) -> dict[str, list[dict[str, object]]]:
        directory = self.directories.get(docid)
        if directory is None:
            raise FileNotFoundError(docid)
        return {"dirs": list(directory["dirs"]), "files": list(directory["files"])}

    def ensure_dir(self, parent_docid: str, name: str) -> str:
        for item in self.directories[parent_docid]["dirs"]:
            if item["name"] == name:
                return str(item["docid"])
        docid = f"gns://dir-{len(self.directories)}"
        self.directories[parent_docid]["dirs"].append({"name": name, "docid": docid})
        self.directories[docid] = {"dirs": [], "files": []}
        return docid

    def upload_bytes(self, parent_docid: str, name: str, data: bytes, *, ondup: int) -> str:
        self.upload_modes.append(ondup)
        existing = next(
            (item for item in self.directories[parent_docid]["files"] if item["name"] == name),
            None,
        )
        if existing is not None and ondup == 0:
            raise FileExistsError(name)
        if existing is None:
            docid = f"gns://file-{len(self.files)}"
            entry = {"name": name, "docid": docid, "rev": "1", "size": len(data)}
            self.directories[parent_docid]["files"].append(entry)
            self.parent_by_file[docid] = parent_docid
        else:
            docid = str(existing["docid"])
            existing["rev"] = str(int(str(existing.get("rev", "0"))) + 1)
            existing["size"] = len(data)
        self.files[docid] = data
        return docid

    def download_file(self, docid: str, name: str, rev: object = "") -> bytes:
        return self.files[docid]


class AnyShareEndpointTests(unittest.TestCase):
    def setUp(self) -> None:
        self.client = _FakeClient()
        self.endpoint = AnyShareEndpoint(self.client, "gns://root")

    def test_successful_empty_unlock_is_accepted(self) -> None:
        class EmptyUnlock(_Response):
            status_code = 200
            content = b""

            def json(self) -> dict[str, object]:
                raise ValueError("empty response")

        self.client.session.request = lambda *args, **kwargs: EmptyUnlock({})
        self.assertEqual(self.endpoint._lock_request("unlock", {"docid": "gns://file"}), {})

    def test_empty_trylock_is_not_accepted(self) -> None:
        class EmptyResponse(_Response):
            status_code = 200
            content = b""

            def json(self) -> dict[str, object]:
                raise ValueError("empty response")

        self.client.session.request = lambda *args, **kwargs: EmptyResponse({})
        with self.assertRaises(ValueError):
            self.endpoint._lock_request("trylock", {"docid": "gns://file"})

    def test_lists_nested_files_and_reads_bytes(self) -> None:
        child = self.client.ensure_dir("gns://root", "nested")
        self.client.upload_bytes(child, "file.txt", b"payload", ondup=0)
        self.assertEqual(self.endpoint.list_files(), ["nested/file.txt"])
        self.assertEqual(self.endpoint.read_bytes("nested/file.txt"), b"payload")

    def test_add_uses_non_replacement_mode_and_verifies_readback(self) -> None:
        payload = b"new remote file"
        self.endpoint.write_bytes("new.txt", payload, expected_sha256=None)
        self.assertEqual(self.client.upload_modes, [0])
        self.assertEqual(self.endpoint.read_bytes("new.txt"), payload)

    def test_missing_version_files_are_added_without_requesting_a_lock(self) -> None:
        with self.assertRaises(FileNotFoundError):
            self.endpoint.read_bytes("missing.txt")

        record = VersionStore(self.endpoint).publish("logical.txt", b"version content")

        self.assertEqual(self.endpoint.read_bytes(record.content_name), b"version content")
        self.assertIn(record.record_name, self.endpoint.list_files())
        self.assertEqual(self.client.upload_modes, [0, 0])
        self.assertEqual(self.client.session.paths, [])

    def test_update_locks_rechecks_hash_and_releases_lock(self) -> None:
        self.client.upload_bytes("gns://root", "update.txt", b"old", ondup=0)
        expected = hashlib.sha256(b"old").hexdigest()
        self.endpoint.write_bytes("update.txt", b"new", expected_sha256=expected)
        self.assertEqual(self.client.upload_modes[-1], 1)
        self.assertEqual(self.endpoint.read_bytes("update.txt"), b"new")
        self.assertEqual(
            self.client.session.paths,
            [
                "https://sync.example.invalid/api/eacp/v1/autolock/trylock",
                "https://sync.example.invalid/api/eacp/v1/autolock/unlock",
            ],
        )


    def test_stale_update_preserves_remote_bytes_and_releases_lock(self) -> None:
        self.client.upload_bytes("gns://root", "update.txt", b"current", ondup=0)
        with self.assertRaises(ConcurrentModificationError):
            self.endpoint.write_bytes("update.txt", b"stale", expected_sha256=hashlib.sha256(b"old").hexdigest())
        self.assertEqual(self.endpoint.read_bytes("update.txt"), b"current")
        self.assertEqual(self.client.upload_modes, [0])
        self.assertEqual(
            self.client.session.paths,
            [
                "https://sync.example.invalid/api/eacp/v1/autolock/trylock",
                "https://sync.example.invalid/api/eacp/v1/autolock/unlock",
            ],
        )

    def test_add_refuses_existing_file_without_replacement(self) -> None:
        self.client.upload_bytes("gns://root", "same.txt", b"existing", ondup=0)
        with self.assertRaises(ConcurrentModificationError):
            self.endpoint.write_bytes("same.txt", b"other", expected_sha256=None)
        self.assertEqual(self.endpoint.read_bytes("same.txt"), b"existing")

    def test_file_size_limit_blocks_upload_before_network_write(self) -> None:
        self.endpoint.max_file_bytes = 4
        with self.assertRaisesRegex(RuntimeError, "per-file limit"):
            self.endpoint.write_bytes("large.txt", b"12345", expected_sha256=None)
        self.assertEqual(self.client.upload_modes, [])

    def test_file_size_limit_blocks_declared_remote_file_before_download(self) -> None:
        self.client.upload_bytes("gns://root", "large.txt", b"12345", ondup=0)
        self.endpoint.max_file_bytes = 4
        with self.assertRaisesRegex(RuntimeError, "per-file limit"):
            self.endpoint.list_files()


class IndependentSessionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmpdir = tempfile.TemporaryDirectory()
        tmp = Path(cls._tmpdir.name)
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls._signin_key = tmp / "signin-web-public.pem"
        cls._signin_key.write_bytes(
            key.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )
        now = datetime.datetime.now(datetime.timezone.utc)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "192.0.2.10")])
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(
                x509.SubjectAlternativeName([x509.IPAddress(ipaddress.IPv4Address("192.0.2.10"))]),
                critical=False,
            )
            .sign(key, hashes.SHA256())
        )
        cls._leaf_cert = tmp / "synthetic-leaf.pem"
        cls._leaf_cert.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        cls._leaf_sha256 = hashlib.sha256(
            cert.public_bytes(serialization.Encoding.DER)
        ).hexdigest()

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmpdir.cleanup()

    def test_oauth_redirect_resolves_relative_https_location(self) -> None:
        client = make_anyshare_client(
            server_url="https://sync.example.invalid",
            username="synthetic-user",
            password="synthetic-password",
            auth_mode="web-oauth",
            signin_public_key=self._signin_key,
        )
        response = SimpleNamespace(
            url="https://sync.example.invalid/anyshare/oauth2/login",
            headers={"Location": "/oauth2/auth?state=synthetic"},
        )
        self.assertEqual(
            client._location(response),
            "https://sync.example.invalid/oauth2/auth?state=synthetic",
        )

    def test_oauth_redirect_rejects_plain_http(self) -> None:
        client = make_anyshare_client(
            server_url="https://sync.example.invalid",
            username="synthetic-user",
            password="synthetic-password",
            auth_mode="web-oauth",
            signin_public_key=self._signin_key,
        )
        response = SimpleNamespace(
            url="https://sync.example.invalid/anyshare/oauth2/login",
            headers={"Location": "http://auth.example.invalid/signin"},
        )
        with self.assertRaisesRegex(RuntimeError, "must use HTTPS"):
            client._location(response)

    def test_oauth_redirect_rejects_url_credentials(self) -> None:
        client = make_anyshare_client(
            server_url="https://sync.example.invalid",
            username="synthetic-user",
            password="synthetic-password",
            auth_mode="web-oauth",
            signin_public_key=self._signin_key,
        )
        response = SimpleNamespace(
            url="https://sync.example.invalid/anyshare/oauth2/login",
            headers={"Location": "https://user:secret@auth.example.invalid/signin"},
        )
        with self.assertRaisesRegex(RuntimeError, "without URL credentials"):
            client._location(response)

    def test_product_session_uses_only_explicit_tls_and_credential_settings(self) -> None:
        client = make_anyshare_client(
            server_url="https://192.0.2.10",
            username="synthetic-user",
            password="synthetic-password-not-sent",
            root_docid="gns://synthetic-root",
            signin_public_key=self._signin_key,
            tls_pinned_leaf_certificate=str(self._leaf_cert),
            tls_pinned_leaf_sha256=self._leaf_sha256,
            connect_to_host="192.0.2.11",
        )
        session = client._new_session()
        try:
            self.assertFalse(session.trust_env)
            self.assertTrue(session.verify)
            self.assertIsInstance(
                session.get_adapter("https://192.0.2.10/"),
                PinnedOriginAdapter,
            )
            self.assertIsNone(session.auth)
            self.assertNotIn("Authorization", session.headers)
        finally:
            session.close()


if __name__ == "__main__":
    unittest.main()
