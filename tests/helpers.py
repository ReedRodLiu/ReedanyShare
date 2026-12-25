"""Shared test helpers for sync_in_anyshare test suites.

These helpers centralize repeated fixtures/builders without changing behavior.
Keep helpers deterministic and free of real network/credential access.
"""

from __future__ import annotations

import os
import stat
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from anyshare_sync_probe import manifest


def hash64(seed: str | int = "a") -> str:
    """Deterministic 64-hex-char digest-like token for synthetic fixtures."""
    if isinstance(seed, int):
        digit = hex(seed)[2:]
    else:
        digit = "0123456789abcdef"[ord(str(seed)[0]) % 16]
    return digit * 64


def _canonical_test_tmp_parent() -> Path:
    candidates: list[Path] = []
    if sys.platform == "darwin":
        candidates.append(Path("/private/tmp"))
    candidates.append(Path(tempfile.gettempdir()))
    for candidate in candidates:
        try:
            candidate = candidate.absolute()
            if not candidate.is_dir() or candidate.is_symlink():
                continue
            current = Path(candidate.anchor)
            safe = True
            for component in candidate.parts[1:]:
                current /= component
                metadata = os.lstat(current)
                if os.path.islink(current) or not stat.S_ISDIR(metadata.st_mode):
                    safe = False
                    break
            if safe and os.access(candidate, os.W_OK):
                return candidate
        except OSError:
            continue
    raise RuntimeError("no canonical writable temporary directory is available")


@contextmanager
def temporary_directory() -> Iterator[str]:
    """Temp dir rooted at a canonical writable location (matches localfs evidence tests)."""
    parent = _canonical_test_tmp_parent()
    with tempfile.TemporaryDirectory(dir=str(parent)) as temporary:
        yield temporary


ROUTE_PATHS = {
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


def manifest_endpoint(name, *, request=None, response=None, statuses=None, media=None):
    return {
        "path_template": ROUTE_PATHS[name],
        "method": manifest.APPROVED_ENDPOINT_METHODS[name],
        "allowed_statuses": list(statuses or [200]),
        "allowed_media_types": list(media or ["application/json"]),
        "request_field_types": {} if request is None else request,
        "response_field_types": {} if response is None else response,
        "additional_fields": False,
    }


def route_contract_manifest() -> dict:
    """Canonical contract manifest fixture shared by manifest/evidence contract tests."""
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
            "auth_login": manifest_endpoint(
                "auth_login",
                request={"lang": "string", "redirect": "string"},
                response={"Location": "string"},
                statuses=[302],
                media=["text/html"],
            ),
            "auth_authorize": manifest_endpoint(
                "auth_authorize",
                response={"Location": "string"},
                statuses=[302],
                media=["text/html"],
            ),
            "auth_signin_page": manifest_endpoint(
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
            "auth_signin_submit": manifest_endpoint(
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
            "auth_verifier": manifest_endpoint(
                "auth_verifier",
                response={"Location": "string"},
                statuses=[302],
                media=["text/html"],
            ),
            "auth_consent": manifest_endpoint(
                "auth_consent",
                response={"Location": "string"},
                statuses=[302],
                media=["text/html"],
            ),
            "auth_code": manifest_endpoint(
                "auth_code",
                response={"Location": "string"},
                statuses=[302, 303],
                media=["text/html"],
            ),
            "auth_callback": manifest_endpoint("auth_callback", media=["text/html"]),
            "refresh": manifest_endpoint(
                "refresh",
                request={"isforced": "string"},
                response={"code": "integer", "message": "string"},
            ),
            "owned": manifest_endpoint(
                "owned",
                response={
                    "result": {
                        "type": "object",
                        "fields": {},
                        "additional_fields": False,
                    }
                },
            ),
            "quota": manifest_endpoint(
                "quota",
                response={
                    "result": {
                        "type": "object",
                        "fields": {},
                        "additional_fields": False,
                    }
                },
            ),
            "dir_list": manifest_endpoint(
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
            "dir_create": manifest_endpoint(
                "dir_create",
                request={"docid": "string", "name": "string", "ondup": "integer"},
                response={"id": "string"},
            ),
            "preupload": manifest_endpoint(
                "preupload",
                request={"slice_md5": "string", "length": "integer"},
                response={"match": "boolean"},
            ),
            "dupload": manifest_endpoint(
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
            "osbegin": manifest_endpoint(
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
            "signed_upload": manifest_endpoint(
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
            "osend": manifest_endpoint(
                "osend",
                request={"docid": "string", "rev": "string", "csflevel": "integer"},
                response={},
            ),
            "osdownload": manifest_endpoint(
                "osdownload",
                request={
                    "docid": "string",
                    "authtype": "string",
                    "savename": "string",
                    "usehttps": "boolean",
                },
                response={
                    "authrequest": {"type": "array", "items": "string"},
                },
            ),
            "signed_download": manifest_endpoint(
                "signed_download",
                response={},
                media=["application/octet-stream"],
            ),
        },
    }

class FakeMonotonicClock:
    """Simple monotonic clock for service/runner tests."""

    def __init__(self, value: float = 0.0) -> None:
        self.value = value

    def __call__(self) -> float:
        return self.value

    def advance(self, seconds: float) -> None:
        self.value += seconds


def fake_encrypt_password() -> str:
    """Deterministic placeholder for auth/password encryption fixtures."""
    return "encrypted"
