from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
import ssl
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from anyshare_bidir_sync.tls import mount_pinned_origin


def _write_leaf(directory: Path, serial: int) -> tuple[Path, Path, str]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "sync-fixture.invalid")])
    now = dt.datetime.now(dt.timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(now - dt.timedelta(minutes=1))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.2"))]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_path = directory / f"leaf-{serial}.pem"
    key_path = directory / f"leaf-{serial}-key.pem"
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path, certificate.fingerprint(hashes.SHA256()).hex()


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:
        self.server.observed_host = self.headers.get("Host")  # type: ignore[attr-defined]
        self.server.observed_path = self.path  # type: ignore[attr-defined]
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args: object) -> None:
        return


class PinnedTransportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.cert_a, self.key_a, self.hash_a = _write_leaf(self.root, 101)
        self.cert_b, self.key_b, self.hash_b = _write_leaf(self.root, 202)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_context.load_cert_chain(str(self.cert_a), str(self.key_a))
        self.server.socket = server_context.wrap_socket(self.server.socket, server_side=True)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.server.server_address[1]
        self.origin = f"https://127.0.0.2:{self.port}"

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.temp.cleanup()

    def _session(self, certificate: Path, fingerprint: str, *, origin: str | None = None):
        session = requests.Session()
        session.verify = True
        mount_pinned_origin(
            session,
            origin=origin or self.origin,
            certificate_path=certificate,
            certificate_sha256=fingerprint,
            connect_to_host="127.0.0.1",
        )
        return session

    def test_valid_pin_san_and_connect_mapping_preserve_http_host(self) -> None:
        with self._session(self.cert_a, self.hash_a) as session:
            response = session.get(self.origin + "/anonymous-read-only", timeout=3)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.content, b"ok")
        self.assertEqual(self.server.observed_host, f"127.0.0.2:{self.port}")  # type: ignore[attr-defined]
        self.assertEqual(self.server.observed_path, "/anonymous-read-only")  # type: ignore[attr-defined]

    def test_different_leaf_is_rejected_before_http_request(self) -> None:
        with self._session(self.cert_b, self.hash_b) as session:
            with self.assertRaises(requests.exceptions.SSLError):
                session.get(self.origin + "/must-not-arrive", timeout=3)
        self.assertFalse(hasattr(self.server, "observed_path"))

    def test_certificate_san_mismatch_is_rejected(self) -> None:
        wrong_origin = f"https://127.0.0.3:{self.port}"
        with self._session(self.cert_a, self.hash_a, origin=wrong_origin) as session:
            with self.assertRaises(requests.exceptions.SSLError):
                session.get(wrong_origin + "/must-not-arrive", timeout=3)
        self.assertFalse(hasattr(self.server, "observed_path"))

    def test_fingerprint_mismatch_is_rejected_when_adapter_is_created(self) -> None:
        with self.assertRaisesRegex(ValueError, "does not match"):
            self._session(self.cert_a, "0" * 64)

    def test_verification_cannot_be_disabled(self) -> None:
        with self._session(self.cert_a, self.hash_a) as session:
            with self.assertRaises(requests.exceptions.SSLError):
                session.get(self.origin + "/must-not-arrive", verify=False, timeout=3)
        self.assertFalse(hasattr(self.server, "observed_path"))

    def test_explicit_proxy_is_rejected_for_mapped_pinned_origin(self) -> None:
        with self._session(self.cert_a, self.hash_a) as session:
            with self.assertRaises(requests.exceptions.ProxyError):
                session.get(
                    self.origin + "/must-not-arrive",
                    proxies={"https": "http://127.0.0.1:1"},
                    timeout=3,
                )
        self.assertFalse(hasattr(self.server, "observed_path"))


if __name__ == "__main__":
    unittest.main()
