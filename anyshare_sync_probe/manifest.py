"""Local contract-manifest canonicalization and approval gates.

The manifest is deliberately a structural and policy description.  It never
contains credentials, server identities, remote identifiers, paths to business
files, or dynamic response values.  Runtime code may use :class:`ManifestGate`
to check an already-approved manifest before a probe write and to validate each
response against the approved response shapes.  This module itself performs no
network, filesystem, or StateDB operations.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import importlib
import importlib.metadata
import math
import os
import re
import stat
import subprocess
import unicodedata
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from types import MappingProxyType
from typing import Dict, NamedTuple, Optional, Tuple


MANIFEST_SCHEMA_VERSION = 1
JCS_ALGORITHM = "RFC8785"
UNICODE_NORMALIZATION = "NFC"
CANONICAL_ENCODING = "UTF-8"
FINGERPRINT_ALGORITHM = "SHA-256"

# Evidence manifests describe one literal API route per endpoint contract.  A
# broad "upload" or "directory" bucket is not sufficient: a response shape
# change on ``dir/create`` must not be hidden by a ``dir/list`` contract.
REQUIRED_ENDPOINTS = frozenset(
    {
        "auth_login",
        "auth_authorize",
        "auth_signin_page",
        "auth_signin_submit",
        "auth_verifier",
        "auth_consent",
        "auth_code",
        "auth_callback",
        "refresh",
        "owned",
        "quota",
        "dir_list",
        "dir_create",
        "preupload",
        "dupload",
        "osbegin",
        "signed_upload",
        "osend",
        "osdownload",
        "signed_download",
    }
)

# The seven-bucket shape was used by the first local manifest slice.  It is
# accepted only for non-evidence compatibility with those old unit fixtures;
# evidence binding always requires ``REQUIRED_ENDPOINTS`` above.
LEGACY_ENDPOINTS = frozenset(
    {
        "auth",
        "token_refresh",
        "quota",
        "directory_list",
        "probe_upload",
        "probe_download",
        "signed_request",
    }
)

_MANIFEST_KEYS = frozenset(
    {
        "manifest_schema_version",
        "canonicalization",
        "code_commit",
        "dependency_lock_fingerprint",
        "endpoints",
        "tls_mode",
        "direct_upload_size_bytes",
        "retry_policy",
    }
)
_CANONICALIZATION_KEYS = frozenset({"algorithm", "unicode_normalization", "encoding"})
_ENDPOINT_KEYS = frozenset(
    {
        "path_template",
        "method",
        "allowed_statuses",
        "allowed_media_types",
        "request_field_types",
        "response_field_types",
        "additional_fields",
    }
)
_LEGACY_ENDPOINT_KEYS = _ENDPOINT_KEYS - {"additional_fields"}
_RETRY_POLICY_KEYS = frozenset(
    {"max_attempts", "retryable_statuses", "backoff_seconds", "new_name_retry"}
)
_TYPE_NAMES = frozenset(
    {"string", "integer", "number", "boolean", "object", "array", "null", "bytes"}
)
_DESCRIPTOR_KEYS = frozenset({"type", "items", "fields", "required", "additional_fields"})

# These names are prohibited as manifest data.  Field names inside the two
# type maps are structural API names and are checked by the type-map validator
# instead of being treated as literal data.
_SENSITIVE_KEYS = frozenset(
    {
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "cookie",
        "cookies",
        "set_cookie",
        "authorization",
        "account",
        "username",
        "password",
        "passwd",
        "secret",
        "credential",
        "credentials",
        "server",
        "server_origin",
        "server_url",
        "origin",
        "url",
        "remote_id",
        "remote_identifier",
        "root_docid",
        "docid",
        "gns",
        "path",
        "file",
        "filename",
        "file_name",
        "file_path",
        "business",
        "business_value",
        "business_data",
        "payload",
    }
)
_SENSITIVE_VALUE_RE = re.compile(
    r"(?:gns://|(?i:bearer|basic)\s+|(?i:cookie|set-cookie|authorization)\s*:|(?i:https?)://)"
)
_HEX_40_OR_64_RE = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
_HEX_64_RE = re.compile(r"[0-9a-f]{64}\Z")
_METHOD_RE = re.compile(r"[A-Z][A-Z0-9-]*\Z")
_MEDIA_TYPE_RE = re.compile(
    r"[A-Za-z0-9!#$&^_.+-]+/[A-Za-z0-9!#$&^_.+-]+\Z"
)
# API field names may use a leading underscore (for example the OAuth
# ``_csrf`` form key).  Keep the remainder deliberately token-like so field
# maps cannot carry URLs, whitespace, or dynamic values.
_FIELD_NAME_RE = re.compile(r"[_A-Za-z][A-Za-z0-9_.-]*\Z")

# Endpoint paths are contract identifiers, not caller-controlled URL input.
# Keep this allowlist deliberately small and category-specific.  The first
# entries are the paths observed by the web deployment; the short aliases are
# retained for existing local contract fixtures only.
APPROVED_ENDPOINT_PATHS = {
    "auth_login": frozenset(
        {
            "/anyshare/oauth2/login",
            "/oauth/login",
        }
    ),
    # The short paths are retained for existing fixtures.  The deployment
    # observed OAuth redirects use these explicit same-origin aliases; the
    # route resolver still binds them to the exact method/status contract
    # below rather than treating arbitrary HTTPS URLs as OAuth.
    "auth_authorize": frozenset({"/authorize", "/oauth2/auth"}),
    "auth_signin_page": frozenset({"/signin", "/oauth2/signin"}),
    "auth_signin_submit": frozenset({"/oauth2/signin"}),
    "auth_verifier": frozenset({"/verifier", "/oauth2/auth"}),
    "auth_consent": frozenset({"/consent", "/oauth2/consent"}),
    "auth_code": frozenset({"/code", "/oauth2/auth"}),
    "auth_callback": frozenset({"/callback", "/anyshare/oauth2/login/callback"}),
    "refresh": frozenset(
        {
            "/anyshare/oauth2/login/refreshToken",
            "/oauth/refresh",
        }
    ),
    "owned": frozenset({"/api/efast/v1/owned-doc-lib"}),
    "quota": frozenset(
        {
            "/api/efast/v1/quota/user",
            "/api/quota",
        }
    ),
    "dir_list": frozenset({"/api/efast/v1/dir/list", "/api/directory/list"}),
    "dir_create": frozenset({"/api/efast/v1/dir/create"}),
    "preupload": frozenset({"/api/efast/v1/file/predupload", "/api/probe/upload"}),
    "dupload": frozenset({"/api/efast/v1/file/dupload"}),
    "osbegin": frozenset({"/api/efast/v1/file/osbeginupload"}),
    "signed_upload": frozenset({"<opaque-signed-storage-path>", "/api/probe/signed"}),
    "osend": frozenset({"/api/efast/v1/file/osendupload"}),
    "osdownload": frozenset({"/api/efast/v1/file/osdownload", "/api/probe/download"}),
    "signed_download": frozenset({"<opaque-signed-storage-path>", "/api/probe/signed"}),
    # Legacy category paths are retained only for ordinary (non-evidence)
    # fixtures.  They are never accepted by evidence binding.
    "auth": frozenset(
        {
            "/anyshare/oauth2/login",
            "/oauth2/signin",
            "/oauth/login",
            "/authorize",
            "/signin",
            "/verifier",
            "/consent",
            "/code",
            "/callback",
        }
    ),
    "token_refresh": frozenset({"/anyshare/oauth2/login/refreshToken", "/oauth/refresh"}),
    "directory_list": frozenset({"/api/efast/v1/dir/list", "/api/directory/list", "/api/efast/v1/dir/create"}),
    "probe_upload": frozenset(
        {
            "/api/efast/v1/file/predupload",
            "/api/efast/v1/file/dupload",
            "/api/efast/v1/file/osbeginupload",
            "/api/efast/v1/file/osendupload",
            "/api/probe/upload",
        }
    ),
    "probe_download": frozenset({"/api/efast/v1/file/osdownload", "/api/probe/download"}),
    "signed_request": frozenset({"/api/probe/signed", "/api/efast/v1/file/osbeginupload", "/api/efast/v1/file/osdownload"}),
}
# Method is part of the route contract, not merely a syntactic HTTP token.
# Keeping this table beside the path allowlist prevents an approved manifest
# from silently binding a read route to a write verb (or vice versa).
APPROVED_ENDPOINT_METHODS = {
    "auth_login": "GET",
    "auth_authorize": "GET",
    "auth_signin_page": "GET",
    "auth_signin_submit": "POST",
    "auth_verifier": "GET",
    "auth_consent": "GET",
    "auth_code": "GET",
    "auth_callback": "GET",
    "refresh": "GET",
    "owned": "GET",
    "quota": "GET",
    "dir_list": "POST",
    "dir_create": "POST",
    "preupload": "POST",
    "dupload": "POST",
    "osbegin": "POST",
    "signed_upload": "POST",
    "osend": "POST",
    "osdownload": "POST",
    "signed_download": "GET",
}

# These aliases are retained for integrations that used the old route maps.
# They are captured together with the canonical declarations below; replacing
# either spelling must never establish a second route trust root.
_APPROVED_ENDPOINT_PATHS_CANONICAL = APPROVED_ENDPOINT_PATHS
_APPROVED_ENDPOINT_METHODS_CANONICAL = APPROVED_ENDPOINT_METHODS

# Legacy endpoint names are only a parsing compatibility layer.  They are
# deliberately defined beside the concrete route declarations so the route
# resolver can capture and integrity-check them before any manifest is read.
_LEGACY_TO_ROUTE_ENDPOINT = {
    "auth": "auth_login",
    "token_refresh": "refresh",
    "directory_list": "dir_list",
    "probe_upload": "preupload",
    "probe_download": "osdownload",
    "signed_request": "signed_download",
}
_ROUTE_TO_LEGACY_ENDPOINT = {
    "auth_login": "auth",
    "auth_authorize": "auth",
    "auth_signin_page": "auth",
    "auth_signin_submit": "auth",
    "auth_verifier": "auth",
    "auth_consent": "auth",
    "auth_code": "auth",
    "auth_callback": "auth",
    "refresh": "token_refresh",
    "owned": "quota",
    "quota": "quota",
    "dir_list": "directory_list",
    "dir_create": "directory_list",
    "preupload": "probe_upload",
    "dupload": "probe_upload",
    "osbegin": "probe_upload",
    "osend": "probe_upload",
    "osdownload": "probe_download",
    "signed_upload": "signed_request",
    "signed_download": "signed_request",
}
_LEGACY_TO_ROUTE_ENDPOINT_CANONICAL = _LEGACY_TO_ROUTE_ENDPOINT
_ROUTE_TO_LEGACY_ENDPOINT_CANONICAL = _ROUTE_TO_LEGACY_ENDPOINT

# This is the single route-to-contract binding used at the audit boundary.
# ``endpoint_category`` is the client operation label; the other fields are
# fixed contract identifiers and must never be inferred from a live URL or a
# caller-provided observation.  Signed storage paths are intentionally
# represented by the one opaque literal marker because their concrete URL is
# a dynamic response value.
#
# A tuple of NamedTuple records is used instead of a mutable dictionary.  The
# validator below still runs before every derived lookup, because a module
# consumer can replace this module-level binding with a malformed object at
# runtime (for example through an unsafe integration or a test fixture).
class RouteBinding(NamedTuple):
    endpoint_category: str
    contract_category: str
    method: str
    path_template: str
    # The route source owns the exact terminal HTTP status contract.  Keep a
    # default for old four-field inspection fixtures; every canonical binding
    # below supplies the immutable tuple explicitly.
    allowed_statuses: Tuple[int, ...] = (200,)


_EXPECTED_ROUTE_BINDING_ORDER = (
    ("auth.login", "auth_login", "GET", "/anyshare/oauth2/login", (302,)),
    ("auth.authorize", "auth_authorize", "GET", "/authorize", (302,)),
    ("auth.signin", "auth_signin_page", "GET", "/signin", (200,)),
    ("auth.signin_submit", "auth_signin_submit", "POST", "/oauth2/signin", (200,)),
    ("auth.verifier", "auth_verifier", "GET", "/verifier", (302,)),
    ("auth.consent", "auth_consent", "GET", "/consent", (302,)),
    ("auth.code", "auth_code", "GET", "/code", (302, 303)),
    ("auth.callback", "auth_callback", "GET", "/callback", (200,)),
    ("refresh", "refresh", "GET", "/anyshare/oauth2/login/refreshToken", (200,)),
    ("owned", "owned", "GET", "/api/efast/v1/owned-doc-lib", (200,)),
    ("quota", "quota", "GET", "/api/efast/v1/quota/user", (200,)),
    ("directory_list", "dir_list", "POST", "/api/efast/v1/dir/list", (200,)),
    ("directory_create", "dir_create", "POST", "/api/efast/v1/dir/create", (200,)),
    ("preupload", "preupload", "POST", "/api/efast/v1/file/predupload", (200,)),
    ("dupload", "dupload", "POST", "/api/efast/v1/file/dupload", (200,)),
    ("osbeginupload", "osbegin", "POST", "/api/efast/v1/file/osbeginupload", (200,)),
    ("storage_upload", "signed_upload", "POST", "<opaque-signed-storage-path>", (204,)),
    ("osendupload", "osend", "POST", "/api/efast/v1/file/osendupload", (200,)),
    ("osdownload", "osdownload", "POST", "/api/efast/v1/file/osdownload", (200,)),
    ("storage_download", "signed_download", "GET", "<opaque-signed-storage-path>", (200,)),
)
_EXPECTED_ROUTE_BINDING_SIGNATURES = frozenset(_EXPECTED_ROUTE_BINDING_ORDER)
_EXPECTED_ROUTE_ENDPOINTS = frozenset(item[0] for item in _EXPECTED_ROUTE_BINDING_ORDER)
_EXPECTED_ROUTE_CATEGORIES = frozenset(item[1] for item in _EXPECTED_ROUTE_BINDING_ORDER)

ROUTE_CONTRACT_BINDINGS: Tuple[RouteBinding, ...] = tuple(
    RouteBinding(*item) for item in _EXPECTED_ROUTE_BINDING_ORDER
)

# Keep the route source and its import-time digest outside the mutable module
# namespace used by integrations and tests.  The public tuple is intentionally
# still exported for read-only inspection, but every runtime resolver compares
# it with these captured values before deriving a contract map.  Defaults on
# the integrity helper below are important: replacing both a private-looking
# canonical name and the public tuple must not create a new trust root.
_ROUTE_CONTRACT_BINDINGS_CANONICAL = ROUTE_CONTRACT_BINDINGS
_EXPECTED_ROUTE_BINDING_ORDER_CANONICAL = tuple(_EXPECTED_ROUTE_BINDING_ORDER)

# These dictionaries are populated after the route helper/validator
# definitions below.  The route capability factory is intentionally created
# before those definitions so its closures are available to all later
# callers; keeping the registries as identity-checked cells lets it validate
# every helper alias once module initialization has completed.
_MANIFEST_ROUTE_ENTRY_REFS: Dict[str, object] = {}
_MANIFEST_ROUTE_VALIDATOR_REFS: Dict[str, object] = {}
_MANIFEST_ROUTE_ENTRY_REFS_DIGEST: Optional[str] = None
_MANIFEST_ROUTE_VALIDATOR_REFS_DIGEST: Optional[str] = None


def _manifest_callable_registry_snapshot(
    registry: Mapping[str, object],
) -> Tuple[Tuple[str, object, object], ...]:
    """Freeze exact helper and code-object identities for a registry."""

    return tuple(
        (name, value, getattr(value, "__code__", None))
        for name, value in sorted(registry.items())
    )


def _manifest_callable_registry_digest(
    snapshot: Tuple[Tuple[str, object, object], ...],
) -> str:
    """Digest a frozen registry without trusting function repr strings."""

    encoded = repr(
        tuple((name, id(value), id(code)) for name, value, code in snapshot)
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _route_contract_source_digest(bindings: Tuple[RouteBinding, ...]) -> str:
    encoded = repr(tuple(tuple(binding) for binding in bindings)).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


_ROUTE_CONTRACT_SOURCE_DIGEST = _route_contract_source_digest
_ROUTE_CONTRACT_SOURCE_DIGEST_CODE = getattr(
    _ROUTE_CONTRACT_SOURCE_DIGEST, "__code__", None
)
_ROUTE_CONTRACT_BINDINGS_DIGEST = _route_contract_source_digest(
    _ROUTE_CONTRACT_BINDINGS_CANONICAL
)

# The deployment's observed refresh route is a JSON response containing only
# these two fields.  Its access token is delivered through the session cookie,
# but an application/json 200 body is still part of the route contract and is
# parsed/checked on every refresh path.
REFRESH_REQUEST_FIELD_TYPES = {"isforced": "string"}
REFRESH_RESPONSE_FIELD_TYPES = {"code": "integer", "message": "string"}

APPROVED_MEDIA_TYPES = frozenset(
    {"application/json", "application/octet-stream", "text/html", "text/plain"}
)
_LOCK_REQUIREMENT_RE = re.compile(
    r"^([A-Za-z0-9](?:[A-Za-z0-9_.-]*[A-Za-z0-9])?)==([^\s\\]+)"
)
_LOCK_HASH_RE = re.compile(r"--hash=sha256:([0-9a-f]{64})(?=\s|$)")
_RUNTIME_CODE_SUFFIXES = frozenset({".py", ".pyi", ".so", ".dylib", ".dll"})
_RUNTIME_LOCK_NAMES = frozenset(
    {
        "requirements.txt",
        "requirements.lock",
        "requirements.in",
        "constraints.txt",
        "constraints.lock",
        "pyproject.toml",
        "poetry.lock",
        "pipfile",
        "pipfile.lock",
        "setup.py",
        "setup.cfg",
    }
)


class ManifestValidationError(ValueError):
    """Raised when a value cannot be safely normalized or validated."""


class ManifestGateError(ManifestValidationError):
    """Raised when the approved contract gate must fail closed."""


_SERVICE_EVIDENCE_CAPABILITY_SECRET = object()


class _ServiceEvidenceCapability:
    """Process-local capability issued only to :class:`ProbeService`.

    The class and its constructor are intentionally private.  More
    importantly, callers cannot manufacture a valid instance by merely
    matching an attribute shape: validation requires the module-private secret
    captured at construction time and the exact concrete type.
    """

    __slots__ = ("_secret", "_nonce")

    def __init__(
        self,
        secret: object,
        *,
        _expected_secret: object = _SERVICE_EVIDENCE_CAPABILITY_SECRET,
    ) -> None:
        if secret is not _expected_secret:
            raise TypeError("service evidence capability construction is private")
        self._secret = secret
        self._nonce = uuid.uuid4().hex

    def __copy__(self):
        return self

    def __deepcopy__(self, memo):
        del memo
        return self

    def __reduce__(self):
        raise TypeError("service evidence capability cannot be serialized")


def _new_service_evidence_capability(
    *, _expected_secret: object = _SERVICE_EVIDENCE_CAPABILITY_SECRET
) -> object:
    return _ServiceEvidenceCapability(_expected_secret, _expected_secret=_expected_secret)


def _is_service_evidence_capability(
    value: object, *, _expected_secret: object = _SERVICE_EVIDENCE_CAPABILITY_SECRET
) -> bool:
    return (
        type(value) is _ServiceEvidenceCapability
        and getattr(value, "_secret", None) is _expected_secret
        and isinstance(getattr(value, "_nonce", None), str)
        and bool(value._nonce)
    )


def _make_manifest_service_capability():
    """Capture the exact service-capability validator for gate ownership.

    The private class/secret and both public helper spellings are checked on
    every use.  This keeps an always-true replacement of the module-level
    checker from authorizing a forged evidence gate.
    """

    checker = _is_service_evidence_capability
    factory = _new_service_evidence_capability
    capability_type = _ServiceEvidenceCapability
    capability_secret = _SERVICE_EVIDENCE_CAPABILITY_SECRET
    checker_code = getattr(checker, "__code__", None)
    factory_code = getattr(factory, "__code__", None)
    checker_ref = None
    guard_ref = None

    def guard() -> None:
        if (
            globals().get("_is_service_evidence_capability") is not checker
            or getattr(globals().get("_is_service_evidence_capability"), "__code__", None)
            is not checker_code
            or globals().get("_new_service_evidence_capability") is not factory
            or getattr(globals().get("_new_service_evidence_capability"), "__code__", None)
            is not factory_code
            or globals().get("_ServiceEvidenceCapability") is not capability_type
            or globals().get("_SERVICE_EVIDENCE_CAPABILITY_SECRET") is not capability_secret
            or (
                checker_ref is not None
                and globals().get("_MANIFEST_SERVICE_CAPABILITY_CHECKER") is not checker_ref
            )
            or (
                guard_ref is not None
                and globals().get("_MANIFEST_SERVICE_CAPABILITY_GUARD") is not guard_ref
            )
        ):
            raise ManifestValidationError("service evidence capability validator was replaced")

    def check(value: object) -> bool:
        guard()
        try:
            return bool(checker(value))
        except Exception:
            return False

    checker_ref = check
    guard_ref = guard
    return check, guard


(
    _MANIFEST_SERVICE_CAPABILITY_CHECKER,
    _MANIFEST_SERVICE_CAPABILITY_GUARD,
) = _make_manifest_service_capability()


def _manifest_service_capability_entry(
    value: object, _checker=_MANIFEST_SERVICE_CAPABILITY_CHECKER
) -> bool:
    return bool(_checker(value))


@dataclass(frozen=True)
class ManifestSnapshot:
    """The normalized manifest and its exact JCS/SHA-256 representation."""

    manifest: Dict[str, object]
    canonical_bytes: bytes
    fingerprint: str


def _make_manifest_route_capabilities():
    """Capture immutable route declarations and the original resolver set.

    The module-level names are intentionally only compatibility/inspection
    caches.  Runtime route lookup uses these closures, so changing a public
    tuple, a canonical declaration, or an imported resolver cannot create a
    second trust root.  A reload also naturally invalidates existing clients:
    their captured resolver observes that the module now exposes a different
    route set and fails closed.
    """

    canonical_bindings = ROUTE_CONTRACT_BINDINGS
    canonical_order = _EXPECTED_ROUTE_BINDING_ORDER
    canonical_digest = _ROUTE_CONTRACT_BINDINGS_DIGEST
    digest = _route_contract_source_digest
    digest_code = getattr(digest, "__code__", None)
    digest_alias = _ROUTE_CONTRACT_SOURCE_DIGEST
    digest_alias_code = getattr(digest_alias, "__code__", None)
    digest_code_alias = _ROUTE_CONTRACT_SOURCE_DIGEST_CODE
    auxiliary_sources = (
        ("REQUIRED_ENDPOINTS", REQUIRED_ENDPOINTS, copy.deepcopy(REQUIRED_ENDPOINTS)),
        ("LEGACY_ENDPOINTS", LEGACY_ENDPOINTS, copy.deepcopy(LEGACY_ENDPOINTS)),
        ("APPROVED_ENDPOINT_PATHS", APPROVED_ENDPOINT_PATHS, copy.deepcopy(APPROVED_ENDPOINT_PATHS)),
        ("APPROVED_ENDPOINT_METHODS", APPROVED_ENDPOINT_METHODS, copy.deepcopy(APPROVED_ENDPOINT_METHODS)),
        ("APPROVED_MEDIA_TYPES", APPROVED_MEDIA_TYPES, copy.deepcopy(APPROVED_MEDIA_TYPES)),
        (
            "REFRESH_REQUEST_FIELD_TYPES",
            REFRESH_REQUEST_FIELD_TYPES,
            copy.deepcopy(REFRESH_REQUEST_FIELD_TYPES),
        ),
        (
            "REFRESH_RESPONSE_FIELD_TYPES",
            REFRESH_RESPONSE_FIELD_TYPES,
            copy.deepcopy(REFRESH_RESPONSE_FIELD_TYPES),
        ),
        (
            "_EXPECTED_ROUTE_BINDING_SIGNATURES",
            _EXPECTED_ROUTE_BINDING_SIGNATURES,
            copy.deepcopy(_EXPECTED_ROUTE_BINDING_SIGNATURES),
        ),
        ("_EXPECTED_ROUTE_ENDPOINTS", _EXPECTED_ROUTE_ENDPOINTS, copy.deepcopy(_EXPECTED_ROUTE_ENDPOINTS)),
        ("_EXPECTED_ROUTE_CATEGORIES", _EXPECTED_ROUTE_CATEGORIES, copy.deepcopy(_EXPECTED_ROUTE_CATEGORIES)),
        (
            "_APPROVED_ENDPOINT_PATHS_CANONICAL",
            _APPROVED_ENDPOINT_PATHS_CANONICAL,
            copy.deepcopy(_APPROVED_ENDPOINT_PATHS_CANONICAL),
        ),
        (
            "_APPROVED_ENDPOINT_METHODS_CANONICAL",
            _APPROVED_ENDPOINT_METHODS_CANONICAL,
            copy.deepcopy(_APPROVED_ENDPOINT_METHODS_CANONICAL),
        ),
        (
            "_LEGACY_TO_ROUTE_ENDPOINT",
            _LEGACY_TO_ROUTE_ENDPOINT,
            copy.deepcopy(_LEGACY_TO_ROUTE_ENDPOINT),
        ),
        (
            "_ROUTE_TO_LEGACY_ENDPOINT",
            _ROUTE_TO_LEGACY_ENDPOINT,
            copy.deepcopy(_ROUTE_TO_LEGACY_ENDPOINT),
        ),
        (
            "_LEGACY_TO_ROUTE_ENDPOINT_CANONICAL",
            _LEGACY_TO_ROUTE_ENDPOINT_CANONICAL,
            copy.deepcopy(_LEGACY_TO_ROUTE_ENDPOINT_CANONICAL),
        ),
        (
            "_ROUTE_TO_LEGACY_ENDPOINT_CANONICAL",
            _ROUTE_TO_LEGACY_ENDPOINT_CANONICAL,
            copy.deepcopy(_ROUTE_TO_LEGACY_ENDPOINT_CANONICAL),
        ),
    )
    resolver_refs: Dict[str, object] = {}
    route_entry_refs = _MANIFEST_ROUTE_ENTRY_REFS
    route_validator_refs = _MANIFEST_ROUTE_VALIDATOR_REFS
    registry_snapshot = _manifest_callable_registry_snapshot
    registry_snapshot_code = getattr(registry_snapshot, "__code__", None)
    registry_digest = _manifest_callable_registry_digest
    registry_digest_code = getattr(registry_digest, "__code__", None)
    entry_snapshot: Optional[Tuple[Tuple[str, object, object], ...]] = None
    validator_snapshot: Optional[Tuple[Tuple[str, object, object], ...]] = None
    entry_digest: Optional[str] = None
    validator_digest: Optional[str] = None
    source_guard_ref = None
    resolver_guard_ref = None

    def freeze_registries() -> None:
        """Capture helper registries after their module definitions exist."""

        nonlocal entry_snapshot, validator_snapshot, entry_digest, validator_digest
        if route_entry_refs:
            entry_snapshot = registry_snapshot(route_entry_refs)
            entry_digest = registry_digest(entry_snapshot)
            globals()["_MANIFEST_ROUTE_ENTRY_REFS_DIGEST"] = entry_digest
        if route_validator_refs:
            validator_snapshot = registry_snapshot(route_validator_refs)
            validator_digest = registry_digest(validator_snapshot)
            globals()["_MANIFEST_ROUTE_VALIDATOR_REFS_DIGEST"] = validator_digest

    def assert_source_integrity() -> None:
        if globals().get("ROUTE_CONTRACT_BINDINGS") is not canonical_bindings:
            raise ManifestValidationError("route contract source was replaced")
        if globals().get("_ROUTE_CONTRACT_BINDINGS_CANONICAL") is not canonical_bindings:
            raise ManifestValidationError("route contract canonical source was replaced")
        if globals().get("_EXPECTED_ROUTE_BINDING_ORDER") is not canonical_order:
            raise ManifestValidationError("route contract expected order was altered")
        if globals().get("_EXPECTED_ROUTE_BINDING_ORDER_CANONICAL") is not canonical_order:
            raise ManifestValidationError("route contract canonical order was replaced")
        current_digest = globals().get("_route_contract_source_digest")
        if current_digest is not digest or getattr(current_digest, "__code__", None) is not digest_code:
            raise ManifestValidationError("route contract digest resolver was replaced")
        if digest(canonical_bindings) != canonical_digest:
            raise ManifestValidationError("route contract source digest changed")
        if globals().get("_ROUTE_CONTRACT_BINDINGS_DIGEST") != canonical_digest:
            raise ManifestValidationError("route contract import digest was altered")
        current_digest_alias = globals().get("_ROUTE_CONTRACT_SOURCE_DIGEST")
        if (
            current_digest_alias is not digest_alias
            or getattr(current_digest_alias, "__code__", None) is not digest_alias_code
        ):
            raise ManifestValidationError("route contract digest alias was replaced")
        if globals().get("_ROUTE_CONTRACT_SOURCE_DIGEST_CODE") is not digest_code_alias:
            raise ManifestValidationError("route contract digest code alias was replaced")
        if globals().get("_MANIFEST_ROUTE_ENTRY_REFS") is not route_entry_refs:
            raise ManifestValidationError("manifest route helper registry was replaced")
        if globals().get("_MANIFEST_ROUTE_VALIDATOR_REFS") is not route_validator_refs:
            raise ManifestValidationError("manifest route validator registry was replaced")
        if (
            globals().get("_manifest_callable_registry_snapshot") is not registry_snapshot
            or getattr(
                globals().get("_manifest_callable_registry_snapshot"), "__code__", None
            )
            is not registry_snapshot_code
            or globals().get("_manifest_callable_registry_digest") is not registry_digest
            or getattr(
                globals().get("_manifest_callable_registry_digest"), "__code__", None
            )
            is not registry_digest_code
        ):
            raise ManifestValidationError("manifest route registry digest helper was replaced")
        if entry_snapshot is None or validator_snapshot is None:
            raise ManifestValidationError("manifest route helper registries are not frozen")
        if registry_snapshot(route_entry_refs) != entry_snapshot:
            raise ManifestValidationError("manifest route helper registry contents were altered")
        if registry_snapshot(route_validator_refs) != validator_snapshot:
            raise ManifestValidationError(
                "manifest route validator registry contents were altered"
            )
        if globals().get("_MANIFEST_ROUTE_ENTRY_REFS_DIGEST") != entry_digest:
            raise ManifestValidationError("manifest route helper registry digest was altered")
        if globals().get("_MANIFEST_ROUTE_VALIDATOR_REFS_DIGEST") != validator_digest:
            raise ManifestValidationError(
                "manifest route validator registry digest was altered"
            )
        for name, expected, snapshot in auxiliary_sources:
            current = globals().get(name)
            if current is not expected or current != snapshot:
                raise ManifestValidationError(f"manifest route source was replaced: {name}")
        for name, expected, expected_code in (*entry_snapshot, *validator_snapshot):
            current = globals().get(name)
            if current is not expected or getattr(current, "__code__", None) is not expected_code:
                raise ManifestValidationError(f"manifest route helper was replaced: {name}")
        if (
            source_guard_ref is not None
            and globals().get("_assert_route_contract_source_integrity") is not source_guard_ref
        ):
            raise ManifestValidationError("route contract source guard was replaced")

    def assert_resolver_integrity() -> None:
        assert_source_integrity()
        if (
            resolver_guard_ref is not None
            and globals().get("_assert_manifest_resolver_integrity") is not resolver_guard_ref
        ):
            raise ManifestValidationError("manifest route resolver guard was replaced")
        for name, expected in resolver_refs.items():
            current = globals().get(name)
            if current is not expected or getattr(current, "__code__", None) is not getattr(
                expected, "__code__", None
            ):
                raise ManifestValidationError(f"manifest route resolver was replaced: {name}")

    def validate_impl(bindings: object = None) -> Tuple[RouteBinding, ...]:
        """Validate the immutable route source before every derived lookup."""

        candidate = canonical_bindings if bindings is None else bindings
        assert_source_integrity()
        if type(candidate) is not tuple:
            raise ManifestValidationError("route contract source must be an immutable tuple")
        if len(candidate) != len(canonical_order):
            raise ManifestValidationError("route contract source is missing or has extra routes")

        endpoints = set()
        categories = set()
        method_paths = set()
        signatures = set()
        for index, binding in enumerate(candidate):
            if type(binding) is not RouteBinding:
                raise ManifestValidationError(
                    f"route contract source record {index} is not a RouteBinding"
                )
            endpoint = binding.endpoint_category
            category = binding.contract_category
            method = binding.method
            path = binding.path_template
            allowed_statuses = binding.allowed_statuses
            if not isinstance(endpoint, str) or not endpoint:
                raise ManifestValidationError("route contract endpoint category is invalid")
            if endpoint in endpoints:
                raise ManifestValidationError("route contract endpoint categories must be unique")
            endpoints.add(endpoint)
            if not isinstance(category, str) or not category:
                raise ManifestValidationError("route contract category is invalid")
            if category in categories:
                raise ManifestValidationError("route contract categories must be unique")
            categories.add(category)
            if not isinstance(method, str) or not _METHOD_RE.fullmatch(method):
                raise ManifestValidationError("route contract method is invalid")
            if not isinstance(path, str):
                raise ManifestValidationError("route contract path is invalid")
            if type(allowed_statuses) is not tuple:
                raise ManifestValidationError(
                    "route contract allowed statuses must be an immutable tuple"
                )
            combo = (method, path)
            if combo in method_paths:
                raise ManifestValidationError("route contract method/path pairs must be unique")
            method_paths.add(combo)
            signature = (endpoint, category, method, path, allowed_statuses)
            if signature in signatures:
                raise ManifestValidationError("route contract signatures must be unique")
            signatures.add(signature)
            expected_method = APPROVED_ENDPOINT_METHODS.get(category)
            if expected_method != method:
                raise ManifestValidationError("route contract method is not approved for its category")
            _validate_path_template(path, category)
            expected_binding = next(
                (
                    item
                    for item in canonical_bindings
                    if item.endpoint_category == endpoint
                    and item.contract_category == category
                    and item.method == method
                    and item.path_template == path
                ),
                None,
            )
            if expected_binding is None or allowed_statuses != expected_binding.allowed_statuses:
                raise ManifestValidationError(
                    "route contract allowed statuses do not match the approved source"
                )
            _validate_statuses(list(allowed_statuses), "route contract allowed_statuses")

        if endpoints != {item[0] for item in canonical_order}:
            raise ManifestValidationError("route contract endpoint set is incomplete or unexpected")
        if categories != {item[1] for item in canonical_order}:
            raise ManifestValidationError("route contract category set is incomplete or unexpected")
        if signatures != set(canonical_order):
            raise ManifestValidationError("route contract signatures do not match the approved set")
        return candidate

    def bindings_impl() -> Tuple[RouteBinding, ...]:
        assert_resolver_integrity()
        return validate_impl()

    def binding_impl(endpoint_category: object) -> Dict[str, str]:
        if not isinstance(endpoint_category, str):
            raise ManifestValidationError("endpoint category is invalid")
        assert_resolver_integrity()
        for binding in validate_impl():
            if binding.endpoint_category == endpoint_category:
                return {
                    "contract_category": binding.contract_category,
                    "method": binding.method,
                    "path_template": binding.path_template,
                    "allowed_statuses": tuple(binding.allowed_statuses),
                }
        raise ManifestValidationError("endpoint category is not approved")

    def binding_for_category_impl(category: object) -> RouteBinding:
        if not isinstance(category, str):
            raise ManifestValidationError("contract category is invalid")
        assert_resolver_integrity()
        for binding in validate_impl():
            if binding.contract_category == category:
                return binding
        raise ManifestValidationError("contract category is not approved")

    def validate_binding_impl(
        endpoint_category: object,
        contract_category: object,
        method: object,
        path_template: object,
        allowed_statuses: object = None,
    ) -> None:
        assert_resolver_integrity()
        expected = binding_impl(endpoint_category)
        if (
            contract_category != expected["contract_category"]
            or method != expected["method"]
            or path_template != expected["path_template"]
            or (
                allowed_statuses is not None
                and tuple(allowed_statuses) != tuple(expected["allowed_statuses"])
            )
        ):
            raise ManifestValidationError("observed endpoint route binding does not match approval")

    resolver_refs.update(
        {
            "validate_route_contract_bindings": validate_impl,
            "route_contract_bindings": bindings_impl,
            "route_contract_binding": binding_impl,
            "route_contract_binding_for_category": binding_for_category_impl,
            "validate_route_contract_binding": validate_binding_impl,
        }
    )
    source_guard_ref = assert_source_integrity
    resolver_guard_ref = assert_resolver_integrity
    return (
        validate_impl,
        bindings_impl,
        binding_impl,
        binding_for_category_impl,
        validate_binding_impl,
        assert_source_integrity,
        assert_resolver_integrity,
        freeze_registries,
    )


(
    validate_route_contract_bindings,
    route_contract_bindings,
    route_contract_binding,
    route_contract_binding_for_category,
    validate_route_contract_binding,
    _assert_route_contract_source_integrity,
    _assert_manifest_resolver_integrity,
    _MANIFEST_ROUTE_REGISTRY_FREEZE,
) = _make_manifest_route_capabilities()


def _manifest_route_bindings_entry(_resolver=route_contract_bindings):
    return _resolver()


def _manifest_route_binding_for_category_entry(
    category: object, _resolver=route_contract_binding_for_category
):
    return _resolver(category)


def _manifest_validate_route_binding_entry(
    *args, _validator=validate_route_contract_binding, **kwargs
):
    return _validator(*args, **kwargs)


def _manifest_route_bindings_capability(
    _resolver=route_contract_bindings,
    _guard=_assert_manifest_resolver_integrity,
):
    """Call the captured route resolver after checking all helper aliases."""

    _guard()
    return _resolver()


def _manifest_route_binding_for_category_capability(
    category: object,
    _resolver=route_contract_binding_for_category,
    _guard=_assert_manifest_resolver_integrity,
):
    _guard()
    return _resolver(category)


def _manifest_validate_route_binding_capability(
    *args,
    _validator=validate_route_contract_binding,
    _guard=_assert_manifest_resolver_integrity,
    **kwargs,
):
    _guard()
    return _validator(*args, **kwargs)


_MANIFEST_ROUTE_ENTRY_REFS.update(
    {
        "_manifest_route_bindings_entry": _manifest_route_bindings_entry,
        "_manifest_route_binding_for_category_entry": _manifest_route_binding_for_category_entry,
        "_manifest_validate_route_binding_entry": _manifest_validate_route_binding_entry,
        "_manifest_route_bindings_capability": _manifest_route_bindings_capability,
        "_manifest_route_binding_for_category_capability": _manifest_route_binding_for_category_capability,
        "_manifest_validate_route_binding_capability": _manifest_validate_route_binding_capability,
    }
)
_MANIFEST_ROUTE_REGISTRY_FREEZE()


def _normalization_error(message: str, path: Tuple[str, ...] = ()) -> ManifestValidationError:
    suffix = " at " + ".".join(path) if path else ""
    return ManifestValidationError(message + suffix)


def normalize_json(value: object) -> object:
    """Recursively normalize JSON values and object keys to Unicode NFC.

    Only the JSON data model is accepted: ``dict``, ``list``, strings, finite
    IEEE-754-compatible numbers, booleans, and ``None``.  In particular,
    tuples, sets, bytes, custom objects, and non-string object keys are not
    silently converted.
    """

    return _normalize_json(value, (), set())


def _normalize_json(value: object, path: Tuple[str, ...], active: set) -> object:
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, str):
        try:
            normalized = unicodedata.normalize(UNICODE_NORMALIZATION, value)
            normalized.encode("utf-8")
        except (TypeError, UnicodeError) as exc:
            raise _normalization_error("string is not valid Unicode", path) from exc
        return normalized
    if isinstance(value, int):
        try:
            if not math.isfinite(float(value)):
                raise OverflowError
        except (TypeError, ValueError, OverflowError) as exc:
            raise _normalization_error("integer is outside the JCS number domain", path) from exc
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise _normalization_error("number must be finite", path)
        return value

    if isinstance(value, dict):
        marker = id(value)
        if marker in active:
            raise _normalization_error("cyclic JSON object is not supported", path)
        active.add(marker)
        result: Dict[str, object] = {}
        try:
            try:
                items = tuple(value.items())
            except Exception as exc:
                raise _normalization_error("object cannot be read", path) from exc
            for key, child in items:
                if not isinstance(key, str):
                    raise _normalization_error("object keys must be strings", path)
                normalized_key = unicodedata.normalize(UNICODE_NORMALIZATION, key)
                try:
                    normalized_key.encode("utf-8")
                except UnicodeError as exc:
                    raise _normalization_error("object key is not valid Unicode", path) from exc
                if normalized_key in result:
                    raise _normalization_error(
                        "object keys collide after Unicode NFC normalization", path + (normalized_key,)
                    )
                result[normalized_key] = _normalize_json(child, path + (normalized_key,), active)
            return result
        finally:
            active.remove(marker)

    if isinstance(value, list):
        marker = id(value)
        if marker in active:
            raise _normalization_error("cyclic JSON array is not supported", path)
        active.add(marker)
        try:
            return [_normalize_json(child, path + (str(index),), active) for index, child in enumerate(value)]
        finally:
            active.remove(marker)

    raise _normalization_error("value is not a JSON type", path)


def _load_rfc8785():
    try:
        module = importlib.import_module("rfc8785")
    except (ImportError, ModuleNotFoundError) as exc:
        raise ManifestValidationError(
            "RFC 8785 dependency is unavailable; refusing non-JCS fallback"
        ) from exc
    dumps = getattr(module, "dumps", None)
    if not callable(dumps):
        raise ManifestValidationError("RFC 8785 dependency has no dumps API")
    return dumps


def canonical_json_bytes(value: object, *, algorithm: str = JCS_ALGORITHM) -> bytes:
    """Return RFC 8785 JCS canonical UTF-8 bytes for a JSON value."""

    if algorithm != JCS_ALGORITHM:
        raise ManifestValidationError("unknown JSON canonicalization algorithm")
    normalized = normalize_json(value)
    dumps = _load_rfc8785()
    try:
        canonical = dumps(normalized)
    except Exception as exc:
        raise ManifestValidationError("RFC 8785 could not canonicalize the value") from exc
    if not isinstance(canonical, bytes):
        raise ManifestValidationError("RFC 8785 did not return UTF-8 bytes")
    try:
        canonical.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ManifestValidationError("RFC 8785 returned invalid UTF-8") from exc
    return canonical


def _reject_sensitive_fields(value: object, path: Tuple[str, ...] = ()) -> None:
    if isinstance(value, str):
        if _SENSITIVE_VALUE_RE.search(value):
            raise ManifestValidationError("manifest contains a sensitive value")
        return
    if isinstance(value, list):
        for index, child in enumerate(value):
            _reject_sensitive_fields(child, path + (str(index),))
        return
    if not isinstance(value, dict):
        return
    for key, child in value.items():
        # The keys in a field-type map are API schema names, not values.  The
        # descriptor validator below prevents a caller from putting examples
        # or dynamic data into those maps.
        if key in ("request_field_types", "response_field_types"):
            continue
        if _is_sensitive_key(key) and key != "path_template":
            raise ManifestValidationError("manifest contains a prohibited sensitive field")
        if key != "path_template" and isinstance(child, str) and _SENSITIVE_VALUE_RE.search(child):
            raise ManifestValidationError("manifest contains a sensitive value")
        _reject_sensitive_fields(child, path + (key,))


def _is_sensitive_key(key: str) -> bool:
    normalized = re.sub(r"[^a-z0-9]+", "_", key.casefold()).strip("_")
    if normalized in _SENSITIVE_KEYS:
        return True
    return (
        normalized.endswith("_token")
        or normalized.endswith("_cookie")
        or normalized.endswith("_password")
        or normalized.endswith("_secret")
        or normalized.endswith("_credential")
        or normalized.endswith("_origin")
        or normalized.endswith("_url")
    )


def _require_exact_keys(value: object, keys: frozenset, label: str) -> Dict[str, object]:
    if not isinstance(value, dict):
        raise ManifestValidationError(f"{label} must be an object")
    actual = frozenset(value)
    if actual != keys:
        missing = sorted(keys - actual)
        extra = sorted(actual - keys)
        detail = []
        if missing:
            detail.append("missing " + ", ".join(missing))
        if extra:
            detail.append("unknown " + ", ".join(extra))
        raise ManifestValidationError(f"{label} has an invalid shape ({'; '.join(detail)})")
    return value


def _validate_hash(value: object, label: str, pattern: re.Pattern) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise ManifestValidationError(f"{label} must be a complete lowercase hexadecimal fingerprint")
    return value


def _validate_manifest_version(value: object) -> None:
    if (
        (isinstance(value, bool) or not isinstance(value, (int, str)))
        or value not in (MANIFEST_SCHEMA_VERSION, str(MANIFEST_SCHEMA_VERSION))
    ):
        raise ManifestValidationError("unknown manifest schema version")


def _validate_canonicalization(value: object) -> None:
    canonicalization = _require_exact_keys(value, _CANONICALIZATION_KEYS, "canonicalization")
    if canonicalization != {
        "algorithm": JCS_ALGORITHM,
        "unicode_normalization": UNICODE_NORMALIZATION,
        "encoding": CANONICAL_ENCODING,
    }:
        raise ManifestValidationError("unknown canonicalization algorithm or encoding")


def _validate_path_template(value: object, endpoint_name: Optional[str] = None) -> None:
    if not isinstance(value, str):
        raise ManifestValidationError("endpoint path_template must be a literal template")
    # Signed storage URLs are dynamic by design.  The marker is the only
    # non-path value admitted to a manifest; the actual origin/path remains
    # behind the explicit storage allowlist at runtime.
    if value == "<opaque-signed-storage-path>":
        if endpoint_name not in {"signed_upload", "signed_download"}:
            raise ManifestValidationError("opaque storage template is bound to a signed route")
        return
    if not value.startswith("/") or value.startswith("//"):
        raise ManifestValidationError("endpoint path_template must be a relative template")
    if (
        "://" in value
        or "?" in value
        or "#" in value
        or "\\" in value
        or ".." in value
        or any(ord(character) < 0x20 or ord(character) == 0x7F for character in value)
    ):
        raise ManifestValidationError("endpoint path_template is unsafe")
    if endpoint_name is not None:
        allowed = APPROVED_ENDPOINT_PATHS.get(endpoint_name)
        if not allowed or value not in allowed:
            raise ManifestValidationError("endpoint path_template is not approved for its category")


def _validate_statuses(value: object, label: str) -> None:
    if not isinstance(value, list) or not value:
        raise ManifestValidationError(f"{label} must be a non-empty array")
    seen = set()
    for status in value:
        if isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 599:
            raise ManifestValidationError(f"{label} must contain HTTP status integers")
        if status in seen:
            raise ManifestValidationError(f"{label} must not contain duplicates")
        seen.add(status)


def _validate_media_types(value: object, label: str) -> None:
    if not isinstance(value, list) or not value:
        raise ManifestValidationError(f"{label} must be a non-empty array")
    seen = set()
    for media_type in value:
        if (
            not isinstance(media_type, str)
            or not _MEDIA_TYPE_RE.fullmatch(media_type)
            or media_type.casefold() not in APPROVED_MEDIA_TYPES
        ):
            raise ManifestValidationError(
                f"{label} must contain approved type/subtype media types"
            )
        lowered = media_type.casefold()
        if lowered in seen:
            raise ManifestValidationError(f"{label} must not contain duplicates")
        seen.add(lowered)


def _validate_type_descriptor(
    value: object, label: str, *, strict: bool = False
) -> None:
    if isinstance(value, str):
        if value not in _TYPE_NAMES:
            raise ManifestValidationError(f"{label} has an unknown field type")
        if strict and value in {"object", "array"}:
            raise ManifestValidationError(
                f"{label} must use a recursive descriptor for {value}"
            )
        return
    if not isinstance(value, dict):
        raise ManifestValidationError(f"{label} has an invalid field descriptor")
    unknown = frozenset(value) - _DESCRIPTOR_KEYS
    if unknown or "type" not in value:
        raise ManifestValidationError(f"{label} has an invalid field descriptor")
    descriptor = value
    type_name = descriptor["type"]
    if not isinstance(type_name, str) or type_name not in _TYPE_NAMES:
        raise ManifestValidationError(f"{label} has an unknown field type")
    required = descriptor.get("required", True)
    additional_fields = descriptor.get("additional_fields", False)
    if not isinstance(required, bool) or not isinstance(additional_fields, bool):
        raise ManifestValidationError(f"{label} descriptor flags must be booleans")
    if type_name == "array":
        if "items" not in descriptor:
            raise ManifestValidationError(f"{label} array descriptor omitted items")
        if "fields" in descriptor:
            raise ManifestValidationError(f"{label} array descriptor has irrelevant fields")
        if strict and "additional_fields" in descriptor:
            raise ManifestValidationError(
                f"{label} array descriptor has irrelevant additional_fields"
            )
        _validate_type_descriptor(descriptor["items"], label + ".items", strict=strict)
    elif type_name == "object":
        if "items" in descriptor:
            raise ManifestValidationError(f"{label} object descriptor has irrelevant items")
        if strict and (
            "fields" not in descriptor
            or "additional_fields" not in descriptor
            or descriptor.get("additional_fields") is not False
        ):
            raise ManifestValidationError(
                f"{label} object descriptor must declare fields and additional_fields=false"
            )
        fields = descriptor.get("fields", {})
        _validate_field_types(fields, label + ".fields", strict=strict)
    else:
        if "items" in descriptor or "fields" in descriptor:
            raise ManifestValidationError(f"{label} has irrelevant nested type metadata")
        if strict and "additional_fields" in descriptor:
            raise ManifestValidationError(f"{label} has irrelevant additional_fields")


def _validate_field_types(value: object, label: str, *, strict: bool = False) -> None:
    if not isinstance(value, dict):
        raise ManifestValidationError(f"{label} must be an object")
    for name, descriptor in value.items():
        if not isinstance(name, str) or not _FIELD_NAME_RE.fullmatch(name):
            raise ManifestValidationError(f"{label} contains an invalid field name")
        _validate_type_descriptor(descriptor, label + "." + name, strict=strict)


def _validate_endpoint(
    value: object,
    label: str,
    endpoint_name: Optional[str] = None,
    *,
    route_specific: bool = True,
    strict_descriptors: bool = False,
) -> None:
    expected_keys = _ENDPOINT_KEYS if route_specific else _LEGACY_ENDPOINT_KEYS
    endpoint = _require_exact_keys(value, expected_keys, label)
    _validate_path_template(endpoint["path_template"], endpoint_name)
    method = endpoint["method"]
    if not isinstance(method, str) or not _METHOD_RE.fullmatch(method):
        raise ManifestValidationError(f"{label}.method must be an uppercase HTTP method")
    if route_specific:
        try:
            expected_binding = _manifest_route_binding_for_category_capability(endpoint_name)
        except ManifestValidationError as exc:
            raise ManifestValidationError(f"{label} is not bound to an approved route") from exc
        if method != expected_binding.method:
            raise ManifestValidationError(f"{label}.method is not approved for its route")
        if endpoint["path_template"] != expected_binding.path_template:
            raise ManifestValidationError(f"{label}.path_template is not approved for its route")
        if endpoint["allowed_statuses"] != list(expected_binding.allowed_statuses):
            raise ManifestValidationError(
                f"{label}.allowed_statuses do not match the approved route source"
            )
        if endpoint_name in {
            "auth_login",
            "auth_authorize",
            "auth_verifier",
            "auth_consent",
            "auth_code",
        } and endpoint["response_field_types"] != {"Location": "string"}:
            raise ManifestValidationError(
                f"{label}.response_field_types must require the Location header"
            )
        if endpoint_name == "refresh":
            if endpoint["request_field_types"] != REFRESH_REQUEST_FIELD_TYPES:
                raise ManifestValidationError(
                    "endpoints.refresh.request_field_types do not match the refresh contract"
                )
            if endpoint["response_field_types"] != REFRESH_RESPONSE_FIELD_TYPES:
                raise ManifestValidationError(
                    "endpoints.refresh.response_field_types do not match the refresh contract"
                )
            if endpoint["allowed_statuses"] != [200]:
                raise ManifestValidationError(
                    "endpoints.refresh.allowed_statuses do not match the refresh contract"
                )
            if endpoint["allowed_media_types"] != ["application/json"]:
                raise ManifestValidationError(
                    "endpoints.refresh.allowed_media_types do not match the refresh contract"
                )
    _validate_statuses(endpoint["allowed_statuses"], label + ".allowed_statuses")
    _validate_media_types(endpoint["allowed_media_types"], label + ".allowed_media_types")
    _validate_field_types(
        endpoint["request_field_types"],
        label + ".request_field_types",
        strict=strict_descriptors,
    )
    _validate_field_types(
        endpoint["response_field_types"],
        label + ".response_field_types",
        strict=strict_descriptors,
    )
    if route_specific and not isinstance(endpoint["additional_fields"], bool):
        raise ManifestValidationError(f"{label}.additional_fields must be a boolean")
    if route_specific and strict_descriptors and endpoint["additional_fields"] is not False:
        raise ManifestValidationError(f"{label}.additional_fields must be false")


def _validate_retry_policy(value: object, *, evidence_mode: bool = False) -> None:
    policy = _require_exact_keys(value, _RETRY_POLICY_KEYS, "retry_policy")
    max_attempts = policy["max_attempts"]
    if isinstance(max_attempts, bool) or not isinstance(max_attempts, int) or max_attempts < 1:
        raise ManifestValidationError("retry_policy.max_attempts must be a positive integer")
    _validate_statuses(policy["retryable_statuses"], "retry_policy.retryable_statuses")
    backoff = policy["backoff_seconds"]
    if isinstance(backoff, bool) or not isinstance(backoff, (int, float)):
        raise ManifestValidationError("retry_policy.backoff_seconds must be a finite number")
    if not math.isfinite(float(backoff)) or backoff < 0:
        raise ManifestValidationError("retry_policy.backoff_seconds must be a finite number")
    if not isinstance(policy["new_name_retry"], bool):
        raise ManifestValidationError("retry_policy.new_name_retry must be a boolean")
    if evidence_mode and (max_attempts != 1 or policy["new_name_retry"] is not False):
        raise ManifestValidationError(
            "evidence retry policy must use max_attempts=1 and new_name_retry=false"
        )


_MANIFEST_ROUTE_VALIDATOR_REFS.update(
    {
        "_normalization_error": _normalization_error,
        "normalize_json": normalize_json,
        "_normalize_json": _normalize_json,
        "_reject_sensitive_fields": _reject_sensitive_fields,
        "_require_exact_keys": _require_exact_keys,
        "_validate_hash": _validate_hash,
        "_validate_manifest_version": _validate_manifest_version,
        "_validate_canonicalization": _validate_canonicalization,
        "_validate_path_template": _validate_path_template,
        "_validate_statuses": _validate_statuses,
        "_validate_media_types": _validate_media_types,
        "_validate_type_descriptor": _validate_type_descriptor,
        "_validate_field_types": _validate_field_types,
        "_validate_endpoint": _validate_endpoint,
        "_validate_retry_policy": _validate_retry_policy,
    }
)
_MANIFEST_ROUTE_REGISTRY_FREEZE()


def validate_contract_manifest(
    manifest: object, *, evidence_mode: bool = False
) -> Dict[str, object]:
    """Normalize and validate the complete ticket-03 contract manifest."""

    # Validate the normative route source even for legacy-compatible
    # manifests.  No caller should be able to rebuild or fingerprint a
    # manifest while the runtime route table has been replaced, truncated, or
    # made ambiguous.
    # The closure-backed resolver validates the route source before the
    # manifest is accepted.  It does not use a module-level trusted alias.
    _manifest_route_bindings_capability()
    normalized = normalize_json(manifest)
    if not isinstance(normalized, dict):
        raise ManifestValidationError("contract manifest must be an object")
    _reject_sensitive_fields(normalized)
    result = _require_exact_keys(normalized, _MANIFEST_KEYS, "contract manifest")
    _validate_manifest_version(result["manifest_schema_version"])
    _validate_canonicalization(result["canonicalization"])
    _validate_hash(result["code_commit"], "code_commit", _HEX_40_OR_64_RE)
    _validate_hash(result["dependency_lock_fingerprint"], "dependency_lock_fingerprint", _HEX_64_RE)

    endpoints = result["endpoints"]
    if not isinstance(endpoints, dict):
        raise ManifestValidationError("endpoints must contain the complete approved endpoint set")
    endpoint_keys = frozenset(endpoints)
    route_specific = endpoint_keys == REQUIRED_ENDPOINTS
    if not route_specific and not (not evidence_mode and endpoint_keys == LEGACY_ENDPOINTS):
        raise ManifestValidationError("endpoints must contain the complete approved endpoint set")
    for name in sorted(endpoint_keys):
        _validate_endpoint(
            endpoints[name],
            "endpoints." + name,
            name,
            route_specific=route_specific,
            strict_descriptors=evidence_mode,
        )

    tls_mode = result["tls_mode"]
    if tls_mode not in {"https-verified", "https-unverified"}:
        raise ManifestValidationError("tls_mode is not an approved mode")
    upload_size = result["direct_upload_size_bytes"]
    if isinstance(upload_size, bool) or not isinstance(upload_size, int) or upload_size <= 0:
        raise ManifestValidationError("direct_upload_size_bytes must be a positive integer")
    _validate_retry_policy(result["retry_policy"], evidence_mode=evidence_mode)
    return result


def _merge_observation_field_maps(
    current: Dict[str, object], observed: Dict[str, object], label: str
) -> Dict[str, object]:
    """Merge semantic field descriptors from repeated observations.

    A route can be observed more than once (for example an auth failure then a
    successful retry).  The field set is the deterministic union while a
    type disagreement is a contract failure.  We never infer an open object:
    ``additional_fields`` stays false in every generated endpoint.
    """

    # A repeated physical observation is not an invitation to widen the
    # contract.  Unioning maps would hide both an extra field and a missing
    # field on the second response.  Exact equality is required at every
    # nested level (the recursive descriptor validator has already checked
    # the shape of each descriptor).
    if current != observed:
        raise ManifestValidationError(f"{label} field descriptor changed")
    return copy.deepcopy(current)


def _assert_observed_fields_match_expected(
    observed: object, expected: object, label: str
) -> None:
    """Require a live route's recursive descriptor to match its approval.

    The live manifest is rebuilt from observations, but an observed route is
    still required to match the approved shape.  In particular this catches
    nested extra/missing fields and prevents an empty array from silently
    acquiring a made-up item type.  ``manifest_from_observations`` is also a
    public pure seam used by the service, so this check must not depend on the
    client-side implementation that produced the observation.
    """

    if not isinstance(observed, dict) or not isinstance(expected, dict):
        raise ManifestValidationError(f"{label} field descriptors are invalid")
    if set(observed) != set(expected):
        raise ManifestValidationError(f"{label} field set changed")
    for name, observed_descriptor in observed.items():
        expected_descriptor = expected[name]
        if isinstance(observed_descriptor, dict) and observed_descriptor.get("type") == "array":
            # Every empty array must carry the approved item descriptor.  A
            # bare approved ``array`` has no item schema and therefore fails
            # closed even if the observed array happens to be empty.
            if not isinstance(expected_descriptor, dict) or expected_descriptor.get("type") != "array":
                raise ManifestValidationError(
                    f"{label}.{name} empty/array observation has no approved item schema"
                )
            items = observed_descriptor.get("items")
            expected_items = expected_descriptor.get("items")
            if items is None or expected_items is None:
                raise ManifestValidationError(
                    f"{label}.{name} array descriptor omitted approved items"
                )
        if observed_descriptor != expected_descriptor:
            raise ManifestValidationError(f"{label}.{name} descriptor changed")


def manifest_from_observations(
    approved_manifest: object, observations: object
) -> Dict[str, object]:
    """Rebuild observed route contracts into an approved manifest copy.

    Only routes represented by observations are replaced.  Approved routes
    that the live read-only probe does not exercise (notably write routes) are
    retained verbatim.  Every observed route is reconstructed from its
    method, literal template, request/response semantic field descriptors,
    status and media type; no expected contract value is copied into it.
    """

    try:
        expected = validate_contract_manifest(approved_manifest, evidence_mode=True)
    except ManifestValidationError:
        raise
    if not isinstance(observations, (list, tuple)) or not observations:
        raise ManifestValidationError("live observations must be a non-empty array")

    grouped: Dict[str, Dict[str, object]] = {}
    seen_endpoint_categories = set()
    for index, raw in enumerate(observations):
        if not isinstance(raw, dict):
            raise ManifestValidationError(f"live observation {index} is not an object")
        endpoint_category = raw.get("endpoint_category")
        category = raw.get("contract_category")
        if not isinstance(category, str) or category not in REQUIRED_ENDPOINTS:
            raise ManifestValidationError(f"live observation {index} has an unknown route")
        method = raw.get("method")
        path = raw.get("path_template")
        status = raw.get("status_code")
        media = raw.get("media_type")
        request_types = raw.get("request_field_types")
        response_types = raw.get("response_field_types")
        additional_fields = raw.get("additional_fields")
        if not isinstance(method, str) or not _METHOD_RE.fullmatch(method):
            raise ManifestValidationError(f"live observation {index} method is invalid")
        _validate_path_template(path, category)
        try:
            _manifest_validate_route_binding_entry(
                endpoint_category, category, method, path
            )
        except ManifestValidationError as exc:
            raise ManifestValidationError(
                f"live observation {index} route binding is invalid"
            ) from exc
        if endpoint_category in seen_endpoint_categories:
            raise ManifestValidationError(
                f"live route {endpoint_category} was observed more than once"
            )
        seen_endpoint_categories.add(endpoint_category)
        if isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 599:
            raise ManifestValidationError(f"live observation {index} status is invalid")
        _validate_media_types([media], f"live observation {index}.media_type")
        if not isinstance(request_types, dict) or not isinstance(response_types, dict):
            raise ManifestValidationError(f"live observation {index} fields are invalid")
        if additional_fields is not False:
            raise ManifestValidationError(
                f"live observation {index} must set additional_fields=false"
            )
        _validate_field_types(
            request_types,
            f"live observation {index}.request_field_types",
            strict=True,
        )
        _validate_field_types(
            response_types,
            f"live observation {index}.response_field_types",
            strict=True,
        )
        result = raw.get("result")
        if result not in {"ok", "http_error", "protocol_error", "error"}:
            raise ManifestValidationError(f"live observation {index} result is invalid")
        if result != "ok":
            raise ManifestValidationError(
                f"live observation {index} is not a successful terminal observation"
            )

        existing = grouped.get(category)
        if existing is None:
            grouped[category] = {
                "path_template": path,
                "method": method,
                "allowed_statuses": [status],
                "allowed_media_types": [media],
                "request_field_types": copy.deepcopy(request_types),
                "response_field_types": copy.deepcopy(response_types),
                "additional_fields": False,
            }
            continue
        # A live bootstrap route is expected exactly once.  A second physical
        # attempt (including an error followed by a retry) is not a complete
        # immutable observation and must fail closed rather than widening the
        # status/media/field contract.
        raise ManifestValidationError(f"live route {category} was observed more than once")

    # Rebuild only from the approved static routes and the descriptors that
    # were actually observed.  Comparing the recursive maps here catches a
    # nested extra/missing/type drift before a caller can use the rebuilt
    # value as a start or end gate.
    expected_endpoints = expected["endpoints"]
    for category, observed_endpoint in grouped.items():
        expected_endpoint = expected_endpoints[category]
        if observed_endpoint["method"] != expected_endpoint["method"]:
            raise ManifestValidationError(f"live route {category} method changed")
        if observed_endpoint["path_template"] != expected_endpoint["path_template"]:
            raise ManifestValidationError(f"live route {category} path changed")
        # Most routes have one exact successful status.  OAuth authorization
        # code issuance is the observed exception: the deployment may return
        # either the legacy 302 or the observed 303.  The observation must
        # still be one of the approved statuses, while the rebuilt contract
        # retains the complete immutable approved set instead of narrowing it
        # to whichever alternative happened on this run.
        observed_statuses = observed_endpoint["allowed_statuses"]
        expected_statuses = expected_endpoint["allowed_statuses"]
        if (
            not isinstance(observed_statuses, list)
            or len(observed_statuses) != 1
            or observed_statuses[0] not in expected_statuses
        ):
            raise ManifestValidationError(f"live route {category} status changed")
        observed_endpoint["allowed_statuses"] = copy.deepcopy(expected_statuses)
        if (
            observed_endpoint["allowed_media_types"][0].casefold()
            not in {value.casefold() for value in expected_endpoint["allowed_media_types"]}
        ):
            raise ManifestValidationError(f"live route {category} media type changed")
        _assert_observed_fields_match_expected(
            observed_endpoint["request_field_types"],
            expected_endpoint["request_field_types"],
            f"live route {category} request",
        )
        _assert_observed_fields_match_expected(
            observed_endpoint["response_field_types"],
            expected_endpoint["response_field_types"],
            f"live route {category} response",
        )

    rebuilt = copy.deepcopy(expected)
    rebuilt_endpoints = rebuilt["endpoints"]
    for category, endpoint in grouped.items():
        rebuilt_endpoints[category] = endpoint
    # Validate the reconstructed value to ensure the observation descriptor is
    # itself a complete canonical contract before it reaches a ManifestGate.
    return validate_contract_manifest(rebuilt, evidence_mode=True)


def snapshot_contract_manifest(
    manifest: object, *, algorithm: str = JCS_ALGORITHM, evidence_mode: bool = False
) -> ManifestSnapshot:
    """Validate, canonicalize, and fingerprint a complete manifest."""

    normalized = validate_contract_manifest(manifest, evidence_mode=evidence_mode)
    canonical = canonical_json_bytes(normalized, algorithm=algorithm)
    return ManifestSnapshot(
        manifest=copy.deepcopy(normalized),
        canonical_bytes=canonical,
        fingerprint=hashlib.sha256(canonical).hexdigest(),
    )


def canonical_manifest_bytes(
    manifest: object, *, algorithm: str = JCS_ALGORITHM, evidence_mode: bool = False
) -> bytes:
    """Return canonical bytes for a complete validated contract manifest."""

    return snapshot_contract_manifest(
        manifest, algorithm=algorithm, evidence_mode=evidence_mode
    ).canonical_bytes


def contract_manifest_fingerprint(
    manifest: object, *, algorithm: str = JCS_ALGORITHM, evidence_mode: bool = False
) -> str:
    """Return the SHA-256 of a complete manifest's JCS bytes."""

    return snapshot_contract_manifest(
        manifest, algorithm=algorithm, evidence_mode=evidence_mode
    ).fingerprint


# Explicit aliases make the public seam easy to discover without introducing
# a second implementation or a permissive serialization path.
normalize_manifest = normalize_json
canonicalize_manifest = canonical_manifest_bytes
fingerprint_manifest = contract_manifest_fingerprint
manifest_fingerprint = contract_manifest_fingerprint


def _read_lock_bytes(resolved_lock: object) -> bytes:
    """Read the exact resolved lock bytes from a path or accept immutable bytes."""

    if isinstance(resolved_lock, bytes):
        lock_bytes = resolved_lock
    elif isinstance(resolved_lock, bytearray):
        lock_bytes = bytes(resolved_lock)
    else:
        try:
            lock_path = Path(resolved_lock).expanduser().resolve()
        except (TypeError, ValueError, OSError) as exc:
            raise ManifestValidationError("resolved dependency lock is invalid") from exc
        try:
            if not lock_path.is_file():
                raise ManifestValidationError("resolved dependency lock is not a regular file")
            lock_bytes = lock_path.read_bytes()
        except (OSError, ValueError) as exc:
            raise ManifestValidationError("resolved dependency lock could not be read") from exc
    if not lock_bytes:
        raise ManifestValidationError("resolved dependency lock is empty")
    try:
        lock_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ManifestValidationError("resolved dependency lock is not UTF-8") from exc
    return lock_bytes


def dependency_lock_fingerprint(resolved_lock: object) -> str:
    """Return SHA-256 over the exact bytes of a resolved dependency lock."""

    return hashlib.sha256(_read_lock_bytes(resolved_lock)).hexdigest()


def _joined_lock_lines(lock_text: str):
    current = ""
    for raw_line in lock_text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if not current and line.startswith("#"):
            continue
        if line.endswith("\\"):
            current += (" " if current else "") + line[:-1].rstrip()
            continue
        current += (" " if current else "") + line
        yield current
        current = ""
    if current:
        raise ManifestValidationError("resolved dependency lock has an incomplete continuation")


def _normalize_distribution_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).casefold()


def _parse_resolved_lock(lock_bytes: bytes):
    """Parse a self-contained pip-style lock and return exact package pins.

    A package line must be pinned with ``==`` and carry one or more SHA-256
    artifact hashes.  Resolver options are intentionally rejected: the lock
    is an input to the evidence binding, not an instruction to contact an
    arbitrary index at runtime.
    """

    try:
        lock_text = lock_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ManifestValidationError("resolved dependency lock is not UTF-8") from exc
    packages = {}
    for line in _joined_lock_lines(lock_text):
        if line.startswith("#"):
            continue
        if line.startswith("--") or line.startswith("-"):
            raise ManifestValidationError("resolved dependency lock contains an unsupported option")
        line_without_comment = line.split(" #", 1)[0].rstrip()
        match = _LOCK_REQUIREMENT_RE.match(line_without_comment)
        if match is None:
            raise ManifestValidationError("resolved dependency lock contains an unpinned requirement")
        name, version = match.groups()
        if not version:
            raise ManifestValidationError("resolved dependency lock contains an empty version")
        hashes = _LOCK_HASH_RE.findall(line_without_comment)
        if not hashes:
            raise ManifestValidationError("every locked requirement needs an artifact hash")
        remainder = line_without_comment[match.end():]
        # Only hashes and optional PEP 508 environment markers are allowed
        # after the exact version.  Markers preserve a portable lock without
        # introducing a runtime-selected dependency source.
        remainder_without_hashes = _LOCK_HASH_RE.sub("", remainder)
        remainder_without_hashes = remainder_without_hashes.replace("\\", " ").strip()
        if remainder_without_hashes and not remainder_without_hashes.startswith(";"):
            raise ManifestValidationError("resolved dependency lock has unsupported requirement metadata")
        normalized_name = _normalize_distribution_name(name)
        if normalized_name in packages:
            raise ManifestValidationError("resolved dependency lock contains duplicate packages")
        packages[normalized_name] = (name, version, tuple(hashes))
    if not packages:
        raise ManifestValidationError("resolved dependency lock contains no requirements")
    return packages


def validate_dependency_lock(
    resolved_lock: object,
    *,
    expected_fingerprint: object = None,
    installed_versions: Optional[Mapping[str, str]] = None,
    check_installed: bool = False,
) -> str:
    """Validate a resolved lock and optionally bind it to installed packages.

    ``expected_fingerprint`` is checked against the bytes read here.  It is
    never used to manufacture a fingerprint, and all comparisons use the
    same strict format and constant-time comparison as contract approval.
    """

    lock_bytes = _read_lock_bytes(resolved_lock)
    packages = _parse_resolved_lock(lock_bytes)
    actual = hashlib.sha256(lock_bytes).hexdigest()
    if expected_fingerprint is not None:
        if not isinstance(expected_fingerprint, str) or not _HEX_64_RE.fullmatch(expected_fingerprint):
            raise ManifestValidationError("expected dependency lock fingerprint is invalid")
        if not hmac.compare_digest(actual, expected_fingerprint):
            raise ManifestValidationError("resolved dependency lock fingerprint does not match")
    if check_installed:
        for normalized_name, (name, version, _hashes) in packages.items():
            if installed_versions is not None:
                available = {
                    _normalize_distribution_name(str(key)): str(value)
                    for key, value in installed_versions.items()
                }
                installed = available.get(normalized_name)
            else:
                try:
                    installed = importlib.metadata.version(name)
                except importlib.metadata.PackageNotFoundError as exc:
                    raise ManifestValidationError(
                        "a locked dependency is not installed at the required version"
                    ) from exc
                except Exception as exc:
                    raise ManifestValidationError(
                        "installed dependency versions could not be inspected"
                    ) from exc
            if installed != version:
                raise ManifestValidationError(
                    "installed dependency versions do not match the resolved lock"
                )
    return actual


def _git_command(repo_root: Path, *arguments: str) -> str:
    try:
        completed = subprocess.run(
            ["git", "-C", str(repo_root), *arguments],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            check=False,
        )
    except (OSError, ValueError) as exc:
        raise ManifestValidationError("trusted repository inspection failed") from exc
    if completed.returncode != 0:
        raise ManifestValidationError("trusted repository inspection failed")
    return completed.stdout


def _git_bytes_command(repo_root: Path, *arguments: str) -> bytes:
    """Run a read-only Git query while preserving exact file bytes."""

    try:
        completed = subprocess.run(
            ["git", "-C", str(repo_root), *arguments],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=False,
        )
    except (OSError, ValueError) as exc:
        raise ManifestValidationError("trusted repository inspection failed") from exc
    if completed.returncode != 0:
        raise ManifestValidationError("trusted repository inspection failed")
    return completed.stdout


def _default_trusted_runtime_roots(repo_root: Path) -> Tuple[str, ...]:
    """Return explicit runtime roots, including only existing lock files."""

    if not (repo_root / "anyshare_sync_probe").exists():
        raise ManifestValidationError("trusted runtime package is missing")
    roots = ["anyshare_sync_probe"]
    for name in (
        "requirements.txt",
        "requirements.lock",
        "requirements.in",
        "constraints.txt",
        "constraints.lock",
        "pyproject.toml",
        "poetry.lock",
        "Pipfile",
        "Pipfile.lock",
        "setup.py",
        "setup.cfg",
    ):
        candidate = repo_root / name
        if candidate.exists() or candidate.is_symlink():
            roots.append(name)
    return tuple(roots)


def _runtime_relative_path(root: Path, candidate: object, repo_root: Path) -> str:
    """Validate a runtime root lexically without resolving symlinks."""

    if not isinstance(candidate, (str, Path)):
        raise ManifestValidationError("trusted runtime root is invalid")
    raw = Path(candidate).expanduser()
    path = raw if raw.is_absolute() else repo_root / raw
    try:
        relative = path.absolute().relative_to(repo_root.absolute())
    except (ValueError, OSError) as exc:
        raise ManifestValidationError("trusted runtime root is outside the repository") from exc
    if not relative.parts or any(part in ("", ".", "..") for part in relative.parts):
        raise ManifestValidationError("trusted runtime root is invalid")
    return PurePosixPath(*relative.parts).as_posix()


def _is_generated_cache_path(path: str) -> bool:
    """Return whether *path* is a regular bytecode entry in an exact cache dir.

    The caller separately checks that the path is under an approved runtime
    root and that every component was ``lstat``-ed.  Keeping this predicate
    lexical and narrow means a similarly named directory (for example
    ``nested__pycache__``) or a source file in ``__pycache__`` never receives
    the generated-file exemption.
    """

    parts = PurePosixPath(path).parts
    return (
        len(parts) >= 2
        and parts[-2] == "__pycache__"
        and parts[-1].endswith(".pyc")
    )


def _is_generated_cache_directory(path: str) -> bool:
    """Return whether *path* names an exact Python bytecode cache directory."""

    parts = PurePosixPath(path).parts
    return bool(parts) and parts[-1] == "__pycache__"


def _generated_cache_path_kind(path: str) -> Optional[str]:
    """Classify an exact cache path without treating its contents as trusted."""

    parts = PurePosixPath(path).parts
    if "__pycache__" not in parts:
        return None
    if _is_generated_cache_directory(path):
        return "directory"
    if _is_generated_cache_path(path):
        return "file"
    return "invalid"


def _assert_generated_cache_tree(root: Path, relative_root: str) -> None:
    """Allow only regular direct ``.pyc`` files in a real cache directory."""

    try:
        entries = sorted(os.scandir(root), key=lambda entry: entry.name)
    except OSError as exc:
        raise ManifestValidationError("trusted runtime tree could not be inspected") from exc
    for entry in entries:
        entry_relative = f"{relative_root}/{entry.name}"
        try:
            entry_stat = entry.stat(follow_symlinks=False)
        except OSError as exc:
            raise ManifestValidationError("trusted runtime tree could not be inspected") from exc
        if stat.S_ISLNK(entry_stat.st_mode):
            raise ManifestValidationError("trusted runtime tree contains a symlink")
        if not stat.S_ISREG(entry_stat.st_mode) or not _is_generated_cache_path(entry_relative):
            raise ManifestValidationError(
                "trusted __pycache__ contains a non-bytecode entry"
            )


def _runtime_actual_path(repo_root: Path, relative: str) -> Path:
    """Map a Git-relative runtime path without allowing lexical escapes."""

    pure = PurePosixPath(relative)
    if pure.is_absolute() or not pure.parts or any(
        part in ("", ".", "..") for part in pure.parts
    ):
        raise ManifestValidationError("trusted repository status contains an unsafe path")
    actual = repo_root
    for part in pure.parts:
        actual = actual / part
        try:
            node = os.lstat(actual)
        except OSError as exc:
            raise ManifestValidationError("trusted runtime file is missing") from exc
        if stat.S_ISLNK(node.st_mode):
            raise ManifestValidationError("trusted runtime tree contains a symlink")
    return actual


def _assert_generated_cache_entry(repo_root: Path, relative: str) -> None:
    """Verify a generated entry and its exact, real cache directory."""

    if not _is_generated_cache_path(relative):
        raise ManifestValidationError("trusted __pycache__ contains a non-bytecode entry")
    actual_path = _runtime_actual_path(repo_root, relative)
    try:
        entry_stat = os.lstat(actual_path)
    except OSError as exc:
        raise ManifestValidationError("trusted runtime file is missing") from exc
    if stat.S_ISLNK(entry_stat.st_mode) or not stat.S_ISREG(entry_stat.st_mode):
        raise ManifestValidationError("trusted runtime file is not a regular file")

    parent_relative = str(PurePosixPath(relative).parent)
    parent_path = _runtime_actual_path(repo_root, parent_relative)
    try:
        parent_stat = os.lstat(parent_path)
    except OSError as exc:
        raise ManifestValidationError("trusted __pycache__ directory is missing") from exc
    if stat.S_ISLNK(parent_stat.st_mode) or not stat.S_ISDIR(parent_stat.st_mode):
        raise ManifestValidationError("trusted __pycache__ must be a real directory")
    _assert_generated_cache_tree(parent_path, parent_relative)


def _assert_runtime_tree(root: Path, relative_root: str) -> None:
    """Recursively lstat a trusted root and reject links/non-regular nodes."""

    try:
        root_stat = os.lstat(root)
    except OSError as exc:
        raise ManifestValidationError("trusted runtime root could not be inspected") from exc
    if stat.S_ISLNK(root_stat.st_mode):
        raise ManifestValidationError("trusted runtime root must not be a symlink")
    if stat.S_ISREG(root_stat.st_mode):
        cache_kind = _generated_cache_path_kind(relative_root)
        if cache_kind in {"directory", "invalid"}:
            raise ManifestValidationError("trusted __pycache__ contains a non-bytecode entry")
        return
    if not stat.S_ISDIR(root_stat.st_mode):
        raise ManifestValidationError("trusted runtime root is not a regular file or directory")
    if _is_generated_cache_directory(relative_root):
        _assert_generated_cache_tree(root, relative_root)
        return
    try:
        entries = sorted(os.scandir(root), key=lambda entry: entry.name)
    except OSError as exc:
        raise ManifestValidationError("trusted runtime root could not be inspected") from exc
    for entry in entries:
        entry_relative = f"{relative_root}/{entry.name}"
        try:
            entry_stat = entry.stat(follow_symlinks=False)
        except OSError as exc:
            raise ManifestValidationError("trusted runtime tree could not be inspected") from exc
        if stat.S_ISLNK(entry_stat.st_mode):
            raise ManifestValidationError("trusted runtime tree contains a symlink")
        entry_path = Path(entry.path)
        if stat.S_ISDIR(entry_stat.st_mode):
            if _is_generated_cache_directory(entry_relative):
                _assert_generated_cache_tree(entry_path, entry_relative)
            else:
                _assert_runtime_tree(entry_path, entry_relative)
        elif not stat.S_ISREG(entry_stat.st_mode):
            raise ManifestValidationError("trusted runtime tree contains a non-regular file")
        elif _generated_cache_path_kind(entry_relative) == "invalid":
            raise ManifestValidationError("trusted __pycache__ contains a non-bytecode entry")


def _path_is_under(path: str, root: str) -> bool:
    return path == root or path.startswith(root.rstrip("/") + "/")


def _runtime_path_allowed(path: str, runtime_roots: Tuple[str, ...]) -> bool:
    return any(_path_is_under(path, root) for root in runtime_roots)


def _status_paths(status_bytes: bytes):
    """Yield paths from porcelain-v1 NUL records without trusting extensions."""

    records = status_bytes.split(b"\0")
    index = 0
    while index < len(records):
        record = records[index]
        index += 1
        if not record:
            continue
        if len(record) < 3:
            raise ManifestValidationError("trusted repository status is malformed")
        path_bytes = record[3:] if record[2:3] == b" " else record[2:]
        try:
            path = path_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ManifestValidationError("trusted repository status contains invalid UTF-8") from exc
        if record[:2] in (b"R ", b"C ", b"RM", b"CM") and index < len(records):
            # With -z rename/copy records carry the destination as the next
            # NUL item.  Both names are runtime-affecting.
            yield path
            try:
                yield records[index].decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ManifestValidationError("trusted repository status contains invalid UTF-8") from exc
            index += 1
        else:
            yield path


def _compare_runtime_files_to_head(repo_root: Path, runtime_roots: Tuple[str, ...]) -> None:
    roots = tuple(runtime_roots)
    tracked_bytes = _git_bytes_command(repo_root, "ls-files", "-z", "--", *roots)
    for raw_path in tracked_bytes.split(b"\0"):
        if not raw_path:
            continue
        try:
            relative = raw_path.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ManifestValidationError("trusted repository contains an invalid path") from exc
        if not _runtime_path_allowed(relative, roots):
            raise ManifestValidationError("trusted runtime file escaped its root")
        if _is_generated_cache_path(relative):
            # Even ignored/tracked bytecode must be checked against the
            # filesystem.  A filename under ``__pycache__`` is not an
            # exemption for a symlink, FIFO, or a cache path whose parent is
            # not a real directory.
            _assert_generated_cache_entry(repo_root, relative)
            continue
        actual_path = _runtime_actual_path(repo_root, relative)
        try:
            actual_stat = os.lstat(actual_path)
        except OSError as exc:
            raise ManifestValidationError("trusted runtime file is missing") from exc
        if stat.S_ISLNK(actual_stat.st_mode) or not stat.S_ISREG(actual_stat.st_mode):
            raise ManifestValidationError("trusted runtime file is not a regular file")
        try:
            actual_bytes = actual_path.read_bytes()
        except OSError as exc:
            raise ManifestValidationError("trusted runtime file could not be read") from exc
        expected_bytes = _git_bytes_command(repo_root, "show", f"HEAD:{relative}")
        if actual_bytes != expected_bytes:
            raise ManifestValidationError("trusted runtime file differs from HEAD")


def resolve_trusted_code_commit(
    repo_root: object, *, runtime_roots: Optional[Tuple[object, ...]] = None
) -> str:
    """Resolve HEAD after binding explicit runtime trees to exact Git bytes."""

    try:
        requested = Path(repo_root).expanduser()
        requested_stat = os.lstat(requested)
    except (TypeError, ValueError, OSError) as exc:
        raise ManifestValidationError("trusted repository root is invalid") from exc
    if stat.S_ISLNK(requested_stat.st_mode) or not stat.S_ISDIR(requested_stat.st_mode):
        raise ManifestValidationError("trusted repository root is not a real directory")
    # The root itself was lstat'ed above, so resolving here only canonicalizes
    # symlinked parent directories such as /tmp; a symlink supplied as the
    # repository root has already been rejected.
    requested_root = requested.resolve()
    actual_root_text = _git_command(requested_root, "rev-parse", "--show-toplevel").strip()
    try:
        actual_root = Path(actual_root_text).resolve()
    except (TypeError, ValueError, OSError) as exc:
        raise ManifestValidationError("trusted repository root could not be resolved") from exc
    if actual_root != requested_root:
        raise ManifestValidationError("trusted repository root does not match Git root")
    head = _git_command(requested_root, "rev-parse", "HEAD").strip()
    if not _HEX_40_OR_64_RE.fullmatch(head):
        raise ManifestValidationError("trusted repository HEAD is not a valid commit fingerprint")

    if runtime_roots is None:
        roots = _default_trusted_runtime_roots(requested_root)
    else:
        if isinstance(runtime_roots, (str, bytes)):
            raise ManifestValidationError("trusted runtime roots must be a sequence")
        try:
            raw_roots = tuple(runtime_roots)
        except (TypeError, ValueError, OverflowError) as exc:
            raise ManifestValidationError("trusted runtime roots must be a sequence") from exc
        if not raw_roots:
            raise ManifestValidationError("trusted runtime roots must not be empty")
        roots = tuple(_runtime_relative_path(requested_root, root, requested_root) for root in raw_roots)
    # De-duplicate after lexical normalization without changing caller order.
    roots = tuple(dict.fromkeys(roots))
    for relative_root in roots:
        root = _runtime_actual_path(requested_root, relative_root)
        _assert_runtime_tree(root, relative_root)

    status = _git_bytes_command(
        requested_root,
        "status",
        "--porcelain=v1",
        "-z",
        "--untracked-files=all",
        "--ignored=matching",
        "--",
        *roots,
    )
    for path in _status_paths(status):
        if not _runtime_path_allowed(path, roots):
            continue
        cache_kind = _generated_cache_path_kind(path)
        if cache_kind == "directory":
            actual_path = _runtime_actual_path(requested_root, path)
            try:
                actual_stat = os.lstat(actual_path)
            except OSError as exc:
                raise ManifestValidationError("trusted __pycache__ directory is missing") from exc
            if stat.S_ISLNK(actual_stat.st_mode) or not stat.S_ISDIR(actual_stat.st_mode):
                raise ManifestValidationError("trusted __pycache__ must be a real directory")
            _assert_generated_cache_tree(actual_path, path)
            continue
        if cache_kind == "file":
            _assert_generated_cache_entry(requested_root, path)
            continue
        raise ManifestValidationError("trusted runtime tree has tracked, untracked, or ignored changes")
    _compare_runtime_files_to_head(requested_root, roots)
    return head


def runtime_contract_binding(config: object) -> Dict[str, object]:
    """Derive policy fields from the actual AnyShare web configuration."""

    if config is None:
        raise ManifestValidationError("evidence mode requires a runtime web configuration")
    verify = getattr(config, "verify", None)
    if verify is False:
        tls_mode = "https-unverified"
    elif verify is True or isinstance(verify, str):
        tls_mode = "https-verified"
    else:
        raise ManifestValidationError("runtime TLS verification mode is invalid")
    upload_size = getattr(config, "max_direct_upload_bytes", None)
    if isinstance(upload_size, bool) or not isinstance(upload_size, int) or upload_size <= 0:
        raise ManifestValidationError("runtime direct-upload limit is invalid")
    retry_policy = getattr(config, "retry_policy", None)
    if retry_policy is None:
        retry_policy = {
            "max_attempts": 1,
            "retryable_statuses": [408, 429, 500, 502, 503, 504],
            "backoff_seconds": 0,
            "new_name_retry": False,
        }
    if not isinstance(retry_policy, Mapping):
        raise ManifestValidationError("runtime retry policy is invalid")
    return {
        "tls_mode": tls_mode,
        "direct_upload_size_bytes": upload_size,
        "retry_policy": copy.deepcopy(dict(retry_policy)),
    }


@dataclass(frozen=True)
class EvidenceBinding:
    """Validated local inputs for one Phase 2 evidence run."""

    manifest: Dict[str, object]
    snapshot: ManifestSnapshot
    approved_fingerprint: str
    code_commit: str
    dependency_lock_fingerprint: str
    resolved_lock_bytes: bytes
    repo_root: Path
    gate: "ManifestGate"

    def current_manifest(self) -> Dict[str, object]:
        return copy.deepcopy(self.manifest)


def prepare_evidence_binding(
    manifest: object,
    *,
    approved_fingerprint: object,
    resolved_lock: object,
    repo_root: object,
    runtime_config: object,
    installed_versions: Optional[Mapping[str, str]] = None,
    check_installed: bool = True,
    runtime_roots: Optional[Tuple[object, ...]] = None,
) -> EvidenceBinding:
    """Validate all non-network evidence inputs without starting the gate."""

    normalized = validate_contract_manifest(manifest, evidence_mode=True)
    snapshot = snapshot_contract_manifest(normalized, evidence_mode=True)
    if not isinstance(approved_fingerprint, str) or not _HEX_64_RE.fullmatch(approved_fingerprint):
        raise ManifestValidationError("approved contract fingerprint is missing or invalid")
    if not hmac.compare_digest(snapshot.fingerprint, approved_fingerprint):
        raise ManifestValidationError("manifest does not match approved contract fingerprint")
    code_commit = resolve_trusted_code_commit(repo_root, runtime_roots=runtime_roots)
    if not hmac.compare_digest(str(normalized["code_commit"]), code_commit):
        raise ManifestValidationError("manifest code commit does not match trusted HEAD")
    lock_bytes = _read_lock_bytes(resolved_lock)
    lock_fingerprint = validate_dependency_lock(
        lock_bytes,
        expected_fingerprint=normalized["dependency_lock_fingerprint"],
        installed_versions=installed_versions,
        check_installed=check_installed,
    )
    actual_policy = runtime_contract_binding(runtime_config)
    for key, actual in actual_policy.items():
        if normalized[key] != actual:
            raise ManifestValidationError("runtime policy does not match the approved manifest")
    gate = ManifestGate(
        approved_fingerprint,
        approved_manifest=normalized,
        evidence_mode=True,
    )
    return EvidenceBinding(
        manifest=copy.deepcopy(normalized),
        snapshot=snapshot,
        approved_fingerprint=approved_fingerprint,
        code_commit=code_commit,
        dependency_lock_fingerprint=lock_fingerprint,
        resolved_lock_bytes=lock_bytes,
        repo_root=Path(repo_root).expanduser().resolve(),
        gate=gate,
    )


def load_manifest_source(source: object) -> Dict[str, object]:
    """Load a controlled JSON manifest source without exposing its contents."""

    if isinstance(source, Mapping):
        return dict(source)
    try:
        path = Path(source).expanduser().resolve()
        if not path.is_file():
            raise ManifestValidationError("contract manifest source is not a regular file")
        value = __import__("json").loads(path.read_text(encoding="utf-8"))
    except ManifestValidationError:
        raise
    except (OSError, UnicodeError, ValueError, TypeError) as exc:
        raise ManifestValidationError("contract manifest source could not be read") from exc
    if not isinstance(value, dict):
        raise ManifestValidationError("contract manifest source must contain an object")
    return value


def _descriptor_parts(descriptor: object) -> Tuple[str, bool, Optional[Dict[str, object]]]:
    if isinstance(descriptor, str):
        return descriptor, True, None
    if not isinstance(descriptor, dict):
        raise ManifestValidationError("field descriptor is invalid")
    return str(descriptor["type"]), bool(descriptor.get("required", True)), descriptor


def _is_authrequest_descriptor(descriptor: object) -> bool:
    """Identify the fixture-derived signed-request response descriptor."""

    return descriptor == {
        "type": "array",
        "items": {"type": "array", "items": "string"},
    }


def _matches_authrequest_value(
    value: object,
    *,
    allow_missing_headers: bool = False,
    allow_flat_headers: bool = False,
    allow_flat_form_fields: bool = False,
) -> bool:
    """Match an approved signed-request wire shape.

    ``osdownload`` may omit its headers list or return headers as trailing
    strings. ``osbegin`` may return signed multipart fields as trailing
    strings. These compatibilities are route-scoped by the caller; syntax
    and origin/allowlist checks remain the client's responsibility.
    """

    if type(value) is not list or len(value) < 2 or not isinstance(value[0], str) or not isinstance(value[1], str):
        return False
    if len(value) == 2:
        return allow_missing_headers and str.upper(value[0]) == "GET"
    if type(value[2]) is list:
        return len(value) == 3 and all(isinstance(item, str) for item in value[2])
    return (
        (allow_flat_headers and str.upper(value[0]) == "GET")
        or (allow_flat_form_fields and str.upper(value[0]) == "POST")
    ) and all(isinstance(item, str) for item in value[2:])


def _matches_descriptor(
    value: object,
    descriptor: object,
    *,
    allow_missing_authrequest_headers: bool = False,
    allow_flat_authrequest_headers: bool = False,
    allow_flat_authrequest_form_fields: bool = False,
) -> bool:
    type_name, _required, details = _descriptor_parts(descriptor)
    if type_name == "null":
        return value is None
    if type_name == "string":
        return isinstance(value, str)
    if type_name == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if type_name == "number":
        if not isinstance(value, (int, float)) or isinstance(value, bool):
            return False
        try:
            return math.isfinite(float(value))
        except (TypeError, ValueError, OverflowError):
            return False
    if type_name == "boolean":
        return isinstance(value, bool)
    if type_name == "bytes":
        return isinstance(value, bytes)
    if type_name == "array":
        if details is None:
            return isinstance(value, list)
        if _is_authrequest_descriptor(descriptor):
            return _matches_authrequest_value(
                value,
                allow_missing_headers=allow_missing_authrequest_headers,
                allow_flat_headers=allow_flat_authrequest_headers,
                allow_flat_form_fields=allow_flat_authrequest_form_fields,
            )
        return isinstance(value, list) and all(
            _matches_descriptor(
                child,
                details["items"],
                allow_missing_authrequest_headers=allow_missing_authrequest_headers,
                allow_flat_authrequest_headers=allow_flat_authrequest_headers,
                allow_flat_authrequest_form_fields=allow_flat_authrequest_form_fields,
            )
            for child in value
        )
    if type_name == "object":
        if details is None:
            return isinstance(value, dict)
        return _matches_field_types(
            value,
            details.get("fields", {}),
            details.get("additional_fields", False),
            allow_missing_authrequest_headers=allow_missing_authrequest_headers,
            allow_flat_authrequest_headers=allow_flat_authrequest_headers,
            allow_flat_authrequest_form_fields=allow_flat_authrequest_form_fields,
        )
    return False


def _matches_field_types(
    value: object,
    fields: Dict[str, object],
    additional_fields: bool = False,
    *,
    allow_missing_authrequest_headers: bool = False,
    allow_flat_authrequest_headers: bool = False,
    allow_flat_authrequest_form_fields: bool = False,
) -> bool:
    if not isinstance(value, dict):
        return False
    if not additional_fields and any(key not in fields for key in value):
        return False
    for name, descriptor in fields.items():
        _type_name, required, _details = _descriptor_parts(descriptor)
        if name not in value:
            if required:
                return False
            continue
        if not _matches_descriptor(
            value[name],
            descriptor,
            allow_missing_authrequest_headers=allow_missing_authrequest_headers,
            allow_flat_authrequest_headers=allow_flat_authrequest_headers,
            allow_flat_authrequest_form_fields=allow_flat_authrequest_form_fields,
        ):
            return False
    return True


def _endpoint_from_manifest(manifest: Dict[str, object], endpoint_name: str) -> Dict[str, object]:
    _manifest_route_bindings_capability()
    if not isinstance(endpoint_name, str):
        raise ManifestValidationError("unknown endpoint category")
    endpoints = manifest["endpoints"]
    actual_name = endpoint_name
    if actual_name not in endpoints:
        actual_name = _LEGACY_TO_ROUTE_ENDPOINT.get(endpoint_name, endpoint_name)
    if actual_name not in endpoints:
        actual_name = _ROUTE_TO_LEGACY_ENDPOINT.get(endpoint_name, endpoint_name)
    if actual_name not in endpoints:
        raise ManifestValidationError("unknown endpoint category")
    endpoint = endpoints[actual_name]
    if not isinstance(endpoint, dict):
        raise ManifestValidationError("endpoint category is invalid")
    return endpoint


def validate_endpoint_request(
    manifest: object,
    endpoint_name: str,
    request: object,
) -> None:
    """Validate one request body against the manifest's static field types."""

    normalized = validate_contract_manifest(manifest)
    endpoint = _endpoint_from_manifest(normalized, endpoint_name)
    if not _matches_field_types(
        request,
        endpoint["request_field_types"],
        bool(endpoint.get("additional_fields", False)),
    ):
        raise ManifestValidationError("request does not match the approved endpoint shape")


def validate_endpoint_response(
    manifest: object,
    endpoint_name: str,
    response: object,
    *,
    status_code: object,
    media_type: object,
    validate_body: bool = True,
) -> None:
    """Validate one response's status/media and optionally its field shape.

    Authentication redirects and other non-JSON protocol responses still have
    a contract (status and media type), but their bodies are intentionally not
    interpreted as business JSON.  JSON API callers leave ``validate_body`` at
    its strict default.
    """

    normalized = validate_contract_manifest(manifest)
    endpoint = _endpoint_from_manifest(normalized, endpoint_name)
    if isinstance(status_code, bool) or not isinstance(status_code, int):
        raise ManifestValidationError("response status is invalid")
    # 401/403 are the one explicitly controlled auth-refresh signal.  They
    # are admitted for the status-only preflight even when the successful
    # route contract lists only its 2xx statuses; their bodies are never
    # interpreted as business values.
    if status_code not in endpoint["allowed_statuses"] and not (
        not validate_body and status_code in (401, 403)
    ):
        raise ManifestValidationError("response status is outside the approved set")
    if not isinstance(media_type, str):
        raise ManifestValidationError("response media type is invalid")
    media_parts = media_type.split(";")
    actual_media_type = media_parts[0].strip().casefold()
    if not _MEDIA_TYPE_RE.fullmatch(media_parts[0].strip()):
        raise ManifestValidationError("response media type has an invalid type/subtype")
    for parameter in media_parts[1:]:
        parameter = parameter.strip()
        if not parameter or not re.fullmatch(
            r"[A-Za-z0-9!#$&^_.+-]+=[A-Za-z0-9!#$&^_.+\-*/]+", parameter
        ):
            raise ManifestValidationError("response media type has invalid parameters")
    allowed_media_types = {value.casefold() for value in endpoint["allowed_media_types"]}
    if actual_media_type not in allowed_media_types:
        raise ManifestValidationError("response media type is outside the approved set")
    if not validate_body:
        return
    # Error statuses are contract-visible, but their bodies are intentionally
    # not treated as business data.  A caller may pass ``None`` for a 401/403
    # before its single refresh/reauth path; a 2xx response still requires the
    # complete approved response shape below.
    if response is None and not 200 <= status_code < 300:
        return
    allow_missing_authrequest_headers = endpoint_name in {"osdownload", "probe_download"}
    allow_flat_authrequest_headers = endpoint_name in {"osdownload", "probe_download"}
    allow_flat_authrequest_form_fields = endpoint_name == "osbegin"
    if not _matches_field_types(
        response,
        endpoint["response_field_types"],
        bool(endpoint.get("additional_fields", False)),
        allow_missing_authrequest_headers=allow_missing_authrequest_headers,
        allow_flat_authrequest_headers=allow_flat_authrequest_headers,
        allow_flat_authrequest_form_fields=allow_flat_authrequest_form_fields,
    ):
        raise ManifestValidationError("response does not match the approved endpoint shape")


class ManifestGate:
    """Fail-closed start/mid/end gate for an approved contract manifest.

    ``approved_contract_fingerprint`` may be supplied directly for a control
    plane record.  For stronger local checks, pass ``approved_manifest`` or an
    ``approved_baseline`` mapping containing the non-sensitive binding fields.
    No value is generated here as an approval substitute.
    """

    def __init__(
        self,
        approved_contract_fingerprint: object = None,
        *,
        approved_fingerprint: object = None,
        approved_baseline: object = None,
        approved_manifest: object = None,
        algorithm: str = JCS_ALGORITHM,
        evidence_mode: bool = False,
    ) -> None:
        if approved_contract_fingerprint is not None and approved_fingerprint is not None:
            if (
                not isinstance(approved_contract_fingerprint, str)
                or not isinstance(approved_fingerprint, str)
                or not _HEX_64_RE.fullmatch(approved_contract_fingerprint)
                or not _HEX_64_RE.fullmatch(approved_fingerprint)
                or not hmac.compare_digest(
                    approved_contract_fingerprint, approved_fingerprint
                )
            ):
                raise ValueError("approved fingerprint arguments disagree")
        if approved_contract_fingerprint is None:
            approved_contract_fingerprint = approved_fingerprint
        if approved_baseline is not None:
            if approved_contract_fingerprint is not None:
                raise ValueError("pass one approved baseline source")
            if isinstance(approved_baseline, str):
                approved_contract_fingerprint = approved_baseline
            elif isinstance(approved_baseline, Mapping):
                approved_contract_fingerprint = approved_baseline.get(
                    "approved_contract_fingerprint",
                    approved_baseline.get("fingerprint"),
                )
                if approved_manifest is None:
                    approved_manifest = approved_baseline.get("manifest")
                self._binding = {
                    key: approved_baseline[key]
                    for key in (
                        "code_commit",
                        "dependency_lock_fingerprint",
                        "tls_mode",
                        "direct_upload_size_bytes",
                        "retry_policy",
                    )
                    if key in approved_baseline
                }
            else:
                raise ValueError("approved_baseline must be a fingerprint or mapping")
        else:
            self._binding = {}
        self._approved_fingerprint = approved_contract_fingerprint
        self._algorithm = algorithm
        self._evidence_mode = bool(evidence_mode)
        self._approved_manifest_snapshot: Optional[ManifestSnapshot] = None
        self._approved_manifest_error = None
        if approved_manifest is not None:
            try:
                self._approved_manifest_snapshot = snapshot_contract_manifest(
                    approved_manifest, algorithm=algorithm, evidence_mode=self._evidence_mode
                )
            except ManifestValidationError as exc:
                # Preserve the missing/invalid approval as a gate failure at
                # start rather than silently deriving an approved value.
                self._approved_manifest_error = exc
        else:
            self._approved_manifest_error = None
        self._state = "new"
        self._reason: Optional[str] = None
        self._start_snapshot: Optional[ManifestSnapshot] = None
        # The evidence service passes a private, process-local token when it
        # starts the gate.  A plain ``started`` state is not enough to prove
        # that the service which is about to perform a remote operation owns
        # the lifecycle; an external caller may otherwise call ``start`` on
        # the same gate first.
        self._owner_token: object = None

    @property
    def state(self) -> str:
        return self._state

    @property
    def reason(self) -> Optional[str]:
        return self._reason

    @property
    def can_probe_write(self) -> bool:
        return self._state == "started"

    @property
    def approved_contract_fingerprint(self) -> object:
        return self._approved_fingerprint

    @property
    def start_snapshot(self) -> Optional[ManifestSnapshot]:
        return self._start_snapshot

    def _fail_closed(self, message: str, exc: Optional[BaseException] = None) -> None:
        self._state = "fail_closed"
        self._reason = message
        if exc is None:
            raise ManifestGateError(message)
        raise ManifestGateError(message) from exc

    def fail_closed(self, message: str) -> None:
        """Seal the gate after a probe failed before ``start``/``finish``.

        The normal start/mid/end methods raise through ``_fail_closed``.  A
        live probe can fail while it is still collecting observations, before
        it has a manifest snapshot for one of those methods.  The service
        uses this narrow, non-raising transition to ensure that a failed
        bootstrap or end probe cannot leave a started gate writable.
        """
        if self._state == "finished":
            return
        self._state = "fail_closed"
        self._reason = str(message)

    def _snapshot_or_fail(self, manifest: object, phase: str) -> ManifestSnapshot:
        try:
            return snapshot_contract_manifest(
                manifest, algorithm=self._algorithm, evidence_mode=self._evidence_mode
            )
        except ManifestValidationError as exc:
            self._fail_closed(f"{phase} manifest is invalid; gate fail-closed", exc)
        raise AssertionError("unreachable")

    def _compare_approved(self, snapshot: ManifestSnapshot) -> None:
        fingerprint = self._approved_fingerprint
        if not isinstance(fingerprint, str) or not _HEX_64_RE.fullmatch(fingerprint):
            self._fail_closed("approved contract fingerprint is missing or invalid")
        if not hmac.compare_digest(snapshot.fingerprint, fingerprint):
            self._fail_closed("manifest does not match approved contract fingerprint")
        if self._approved_manifest_error is not None:
            self._fail_closed("approved manifest is invalid", self._approved_manifest_error)
        if self._approved_manifest_snapshot is not None:
            if not hmac.compare_digest(
                snapshot.fingerprint, self._approved_manifest_snapshot.fingerprint
            ):
                self._fail_closed("manifest does not match approved manifest")
        for key, expected in self._binding.items():
            actual = snapshot.manifest.get(key)
            if key in {"code_commit", "dependency_lock_fingerprint"}:
                expected_pattern = _HEX_64_RE if key == "dependency_lock_fingerprint" else _HEX_40_OR_64_RE
                if (
                    not isinstance(actual, str)
                    or not isinstance(expected, str)
                    or not expected_pattern.fullmatch(expected)
                    or not hmac.compare_digest(actual, expected)
                ):
                    self._fail_closed("manifest binding does not match approval")
            elif actual != expected:
                self._fail_closed("manifest binding does not match approval")

    def start(
        self, manifest: object, *, owner_token: object = None
    ) -> ManifestSnapshot:
        """Validate the approved baseline before any probe write is allowed."""

        if self._state != "new":
            raise ManifestGateError("manifest gate cannot start from its current state")
        if self._evidence_mode and not _manifest_service_capability_entry(owner_token):
            self._fail_closed(
                "evidence manifest gate requires a service-owned capability"
            )
        snapshot = self._snapshot_or_fail(manifest, "start")
        self._compare_approved(snapshot)
        self._start_snapshot = snapshot
        self._owner_token = owner_token
        self._state = "started"
        return snapshot

    def _is_owned_by(self, owner_token: object) -> bool:
        """Return whether ``owner_token`` started this gate instance."""

        return self._owner_token is owner_token

    begin = start

    def observe_manifest(self, manifest: object) -> ManifestSnapshot:
        """Recompute and compare the full manifest during a run."""

        if self._state != "started" or self._start_snapshot is None:
            raise ManifestGateError("manifest gate is not running")
        snapshot = self._snapshot_or_fail(manifest, "mid-run")
        if not hmac.compare_digest(snapshot.fingerprint, self._start_snapshot.fingerprint):
            self._fail_closed("mid-run manifest drift detected")
        self._compare_approved(snapshot)
        return snapshot

    check_mid_run = observe_manifest

    def validate_request(self, endpoint_name: str, request: object) -> None:
        if self._state != "started" or self._start_snapshot is None:
            raise ManifestGateError("manifest gate is not running")
        try:
            validate_endpoint_request(self._start_snapshot.manifest, endpoint_name, request)
        except ManifestValidationError as exc:
            self._fail_closed("request contract validation failed", exc)

    def validate_response(
        self,
        endpoint_name: str,
        response: object,
        status_code: object,
        media_type: object,
        *,
        validate_body: bool = True,
    ) -> None:
        """Validate one runtime response and fail closed on the first drift."""

        if self._state != "started" or self._start_snapshot is None:
            raise ManifestGateError("manifest gate is not running")
        try:
            validate_endpoint_response(
                self._start_snapshot.manifest,
                endpoint_name,
                response,
                status_code=status_code,
                media_type=media_type,
                validate_body=validate_body,
            )
        except ManifestValidationError as exc:
            self._fail_closed("response contract validation failed", exc)

    check_response = validate_response

    def validate_http_response(
        self,
        endpoint_name: str,
        status_code: object,
        media_type: object,
    ) -> None:
        """Validate status/media before a caller can inspect response data."""

        self.validate_response(
            endpoint_name,
            None,
            status_code,
            media_type,
            validate_body=False,
        )

    def finish(self, manifest: object) -> ManifestSnapshot:
        """Regenerate the end manifest and require approved/start equality."""

        if self._state != "started" or self._start_snapshot is None:
            raise ManifestGateError("manifest gate is not running")
        snapshot = self._snapshot_or_fail(manifest, "end")
        if not hmac.compare_digest(snapshot.fingerprint, self._start_snapshot.fingerprint):
            self._fail_closed("end manifest drift detected")
        self._compare_approved(snapshot)
        self._state = "finished"
        return snapshot

    end = finish


ContractManifestGate = ManifestGate
ApprovedManifestGate = ManifestGate


__all__ = [
    "APPROVED_ENDPOINT_PATHS",
    "APPROVED_ENDPOINT_METHODS",
    "APPROVED_MEDIA_TYPES",
    "ApprovedManifestGate",
    "CANONICAL_ENCODING",
    "ContractManifestGate",
    "FINGERPRINT_ALGORITHM",
    "JCS_ALGORITHM",
    "MANIFEST_SCHEMA_VERSION",
    "ManifestGate",
    "ManifestGateError",
    "ManifestSnapshot",
    "ManifestValidationError",
    "RouteBinding",
    "LEGACY_ENDPOINTS",
    "REFRESH_REQUEST_FIELD_TYPES",
    "REFRESH_RESPONSE_FIELD_TYPES",
    "REQUIRED_ENDPOINTS",
    "ROUTE_CONTRACT_BINDINGS",
    "canonical_json_bytes",
    "canonical_manifest_bytes",
    "canonicalize_manifest",
    "contract_manifest_fingerprint",
    "dependency_lock_fingerprint",
    "EvidenceBinding",
    "fingerprint_manifest",
    "load_manifest_source",
    "manifest_fingerprint",
    "manifest_from_observations",
    "normalize_json",
    "normalize_manifest",
    "snapshot_contract_manifest",
    "prepare_evidence_binding",
    "resolve_trusted_code_commit",
    "runtime_contract_binding",
    "route_contract_binding",
    "route_contract_binding_for_category",
    "route_contract_bindings",
    "validate_route_contract_bindings",
    "validate_route_contract_binding",
    "validate_contract_manifest",
    "validate_dependency_lock",
    "validate_endpoint_request",
    "validate_endpoint_response",
]
