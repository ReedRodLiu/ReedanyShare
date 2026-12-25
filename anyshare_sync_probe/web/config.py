from __future__ import annotations
import math
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Optional, Tuple, Union

from ._util import _canonical_https_origin, compute_run_root_fingerprint

run_root_fingerprint = compute_run_root_fingerprint
root_docid_fingerprint = compute_run_root_fingerprint

VerifyValue = Union[bool, str]

@dataclass(frozen=True)
class AnyShareWebConfig:
    server_url: str
    root_docid: str
    username: str = field(repr=False)
    password: str = field(repr=False)
    signin_public_key: Path
    verify: VerifyValue = True
    timeout_seconds: float = 20.0
    min_free_bytes: int = 64 * 1024 * 1024
    max_direct_upload_bytes: int = 64 * 1024
    storage_origin_allowlist: Tuple[str, ...] = ()
    signed_header_allowlist: Tuple[str, ...] = ()
    signed_form_field_allowlist: Tuple[str, ...] = ()
    signed_form_field_name_allowlist: Tuple[str, ...] = ()
    signed_form_field_names: Tuple[str, ...] = ()
    storage_allowlist_approved: bool = False
    retry_policy: Optional[Dict[str, object]] = None
    auth_refresh_max_attempts: int = 1
    run_root_fingerprint: Optional[str] = None
    remote_root_fingerprint: Optional[str] = None
    root_fingerprint: Optional[str] = None

    def __post_init__(self) -> None:
        try:
            server_origin = _canonical_https_origin(self.server_url)
        except ValueError as exc:
            raise ValueError("server_url must be a canonical absolute https URL") from exc
        object.__setattr__(self, "server_url", server_origin)
        if not self.root_docid.startswith("gns://"):
            raise ValueError("root_docid must be an AnyShare gns:// document id")
        if not self.username or not self.password:
            raise ValueError("username and password must not be empty")
        if self.timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        try:
            origins = tuple(self.storage_origin_allowlist)
        except TypeError as exc:
            raise ValueError("storage_origin_allowlist must be a sequence") from exc
        object.__setattr__(
            self,
            "storage_origin_allowlist",
            tuple(_canonical_https_origin(origin) for origin in origins),
        )
        if isinstance(self.signed_header_allowlist, str):
            raise ValueError("signed_header_allowlist must be a sequence")
        try:
            signed_headers = tuple(self.signed_header_allowlist)
        except TypeError as exc:
            raise ValueError("signed_header_allowlist must be a sequence") from exc
        object.__setattr__(self, "signed_header_allowlist", signed_headers)
        form_allowlists = (
            self.signed_form_field_allowlist,
            self.signed_form_field_name_allowlist,
            self.signed_form_field_names,
        )
        normalized_form_fields = []
        for allowlist in form_allowlists:
            if isinstance(allowlist, str):
                raise ValueError("signed form field allowlists must be sequences")
            try:
                values = tuple(allowlist)
            except TypeError as exc:
                raise ValueError("signed form field allowlists must be sequences") from exc
            for name in values:
                if not isinstance(name, str) or not re.fullmatch(
                    r"[A-Za-z][A-Za-z0-9_.-]*", name
                ):
                    raise ValueError("signed form field names are invalid")
                if name not in normalized_form_fields:
                    normalized_form_fields.append(name)
        normalized_form_fields_tuple = tuple(normalized_form_fields)
        object.__setattr__(self, "signed_form_field_allowlist", normalized_form_fields_tuple)
        object.__setattr__(self, "signed_form_field_name_allowlist", normalized_form_fields_tuple)
        object.__setattr__(self, "signed_form_field_names", normalized_form_fields_tuple)
        if not isinstance(self.storage_allowlist_approved, bool):
            raise ValueError("storage_allowlist_approved must be a boolean")
        if self.retry_policy is not None:
            if not isinstance(self.retry_policy, dict):
                raise ValueError("retry_policy must be an object")
            object.__setattr__(self, "retry_policy", dict(self.retry_policy))
        if (
            isinstance(self.auth_refresh_max_attempts, bool)
            or not isinstance(self.auth_refresh_max_attempts, int)
            or self.auth_refresh_max_attempts != 1
        ):
            raise ValueError("auth_refresh_max_attempts must be exactly one")
        derived_root_fingerprint = compute_run_root_fingerprint(
            self.server_url, self.root_docid
        )
        for field_name in (
            "run_root_fingerprint",
            "remote_root_fingerprint",
            "root_fingerprint",
        ):
            supplied = getattr(self, field_name)
            if supplied is not None:
                if (
                    not isinstance(supplied, str)
                    or len(supplied) != 64
                    or any(character not in "0123456789abcdef" for character in supplied)
                    or supplied != derived_root_fingerprint
                ):
                    raise ValueError(f"{field_name} does not match the configured run root")
            object.__setattr__(self, field_name, derived_root_fingerprint)
