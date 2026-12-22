from __future__ import annotations

import base64
import copy
import html
import ipaddress
import json
import math
import re
import time
import unicodedata
import uuid
import zlib
from collections.abc import Mapping
from dataclasses import dataclass, field
from hashlib import md5, sha256
from pathlib import Path, PurePosixPath
from threading import RLock, local
from types import MappingProxyType
from typing import Any, Callable, Dict, List, Optional, Tuple, Union
from urllib.parse import parse_qsl, urljoin, urlparse

from . import manifest as _manifest_module
from . import physical_audit as _physical_audit_module
from .manifest import (
    APPROVED_ENDPOINT_PATHS,
    ManifestGate,
    ManifestGateError,
    REFRESH_RESPONSE_FIELD_TYPES,
    _assert_manifest_resolver_integrity,
    manifest_from_observations,
    route_contract_bindings,
    validate_contract_manifest,
    validate_endpoint_request,
    validate_endpoint_response,
    validate_route_contract_binding,
)
from .transport import Transport, validate_relative_path
from .physical_audit import (
    _assert_physical_route_policy_resolver_integrity,
    _is_service_owned_physical_audit_sink,
    physical_route_policy,
)


VerifyValue = Union[bool, str]


class _ProtocolResponseError(RuntimeError):
    """A response body/shape failure with a protocol-error audit outcome."""


class _HTTPStatusError(RuntimeError):
    """A response status outside the route contract with an HTTP-error audit."""


# Signed storage URLs are deliberately opaque at the audit boundary.  The
# concrete path is a dynamic value returned by the service and is never a
# contract identifier or an evidence field.
OPAQUE_STORAGE_PATH_TEMPLATE = "<opaque-signed-storage-path>"


def _is_authrequest_descriptor(descriptor: object) -> bool:
    """Identify the approved signed-request response descriptor."""

    return descriptor == {
        "type": "array",
        "items": {"type": "array", "items": "string"},
    }


def _is_authrequest_value(
    value: object,
    *,
    allow_missing_headers: bool = False,
    allow_flat_headers: bool = False,
    allow_flat_form_fields: bool = False,
) -> bool:
    """Match an approved signed-request JSON shape.

    The service's download route may omit the headers list when the signed
    GET needs no headers or return its headers as trailing strings. Upload
    begin may likewise return its multipart fields as trailing strings.
    Each compatibility is opt-in and method-scoped.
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


def _make_web_route_capabilities(
    route_resolver: Callable[[], Tuple[object, ...]],
    route_validator: Callable[..., None],
    physical_resolver: Callable[..., object],
    manifest_guard: Callable[[], None],
    physical_guard: Callable[[], None],
    sink_owner_checker: Callable[..., bool],
):
    """Capture exact route and sink capabilities for the web boundary.

    The imported names below remain available for compatibility, but all
    network-path helpers use the values captured by this factory.  The guard
    still checks every module/public alias and source module identity, so a
    monkeypatch cannot silently establish a second trust root.
    """

    captured = {
        "route_resolver": route_resolver,
        "route_validator": route_validator,
        "physical_resolver": physical_resolver,
        "manifest_guard": manifest_guard,
        "physical_guard": physical_guard,
        "sink_owner_checker": sink_owner_checker,
    }
    captured_codes = {
        name: getattr(value, "__code__", None)
        for name, value in captured.items()
    }
    specs_ref = None
    validate_ref = None
    physical_ref = None
    sink_checker_ref = None
    guard_ref = None
    entry_refs: Dict[str, object] = {}

    def guard() -> None:
        if (
            globals().get("route_contract_bindings") is not route_resolver
            or globals().get("validate_route_contract_binding") is not route_validator
            or globals().get("physical_route_policy") is not physical_resolver
            or globals().get("_assert_manifest_resolver_integrity") is not manifest_guard
            or globals().get("_assert_physical_route_policy_resolver_integrity")
            is not physical_guard
            or globals().get("_is_service_owned_physical_audit_sink")
            is not sink_owner_checker
            or getattr(route_resolver, "__code__", None)
            is not captured_codes["route_resolver"]
            or getattr(route_validator, "__code__", None)
            is not captured_codes["route_validator"]
            or getattr(physical_resolver, "__code__", None)
            is not captured_codes["physical_resolver"]
            or getattr(manifest_guard, "__code__", None)
            is not captured_codes["manifest_guard"]
            or getattr(physical_guard, "__code__", None)
            is not captured_codes["physical_guard"]
            or getattr(sink_owner_checker, "__code__", None)
            is not captured_codes["sink_owner_checker"]
            or specs_ref is not None
            and globals().get("_WEB_ROUTE_SPECS") is not specs_ref
            or validate_ref is not None
            and globals().get("_WEB_VALIDATE_ROUTE_BINDING") is not validate_ref
            or physical_ref is not None
            and globals().get("_WEB_PHYSICAL_ROUTE_POLICY") is not physical_ref
            or sink_checker_ref is not None
            and globals().get("_WEB_SINK_OWNER_CHECKER") is not sink_checker_ref
            or guard_ref is not None
            and globals().get("_WEB_ROUTE_GUARD") is not guard_ref
            or _manifest_module.route_contract_bindings is not route_resolver
            or _manifest_module.validate_route_contract_binding is not route_validator
            or getattr(_manifest_module, "_assert_manifest_resolver_integrity", None)
            is not manifest_guard
            or _physical_audit_module.physical_route_policy is not physical_resolver
            or getattr(
                _physical_audit_module,
                "_assert_physical_route_policy_resolver_integrity",
                None,
            )
            is not physical_guard
            or getattr(_physical_audit_module, "_is_service_owned_physical_audit_sink", None)
            is not sink_owner_checker
            or any(
                globals().get(name) is not expected
                or getattr(globals().get(name), "__code__", None)
                is not getattr(expected, "__code__", None)
                for name, expected in entry_refs.items()
            )
        ):
            raise ManifestGateError("route or physical-audit capability was replaced")
        try:
            # These are the exact closures supplied by the source modules;
            # invoking them also checks their captured canonical declarations.
            manifest_guard()
            physical_guard()
        except Exception as exc:
            raise ManifestGateError("route policy source is invalid") from exc

    def specs() -> Dict[str, Tuple[str, str, str]]:
        guard()
        bindings = route_resolver()
        result = {
            binding.endpoint_category: (
                binding.method,
                binding.path_template,
                binding.contract_category,
            )
            for binding in bindings
        }
        if len(result) != len(bindings):
            raise ManifestGateError("route contract binding set contains duplicates")
        return result

    def validate_binding(*args, **kwargs) -> None:
        guard()
        return route_validator(*args, **kwargs)

    def resolve_physical(*args, **kwargs):
        guard()
        return physical_resolver(*args, **kwargs)

    def check_sink_owner(*args, **kwargs) -> bool:
        guard()
        return bool(sink_owner_checker(*args, **kwargs))

    specs_ref = specs
    validate_ref = validate_binding
    physical_ref = resolve_physical
    sink_checker_ref = check_sink_owner
    guard_ref = guard
    return guard, specs, validate_binding, resolve_physical, check_sink_owner, entry_refs


(
    _WEB_ROUTE_GUARD,
    _WEB_ROUTE_SPECS,
    _WEB_VALIDATE_ROUTE_BINDING,
    _WEB_PHYSICAL_ROUTE_POLICY,
    _WEB_SINK_OWNER_CHECKER,
    _WEB_ROUTE_ENTRY_REFS,
) = _make_web_route_capabilities(
    route_contract_bindings,
    validate_route_contract_binding,
    physical_route_policy,
    getattr(_manifest_module, "_assert_manifest_resolver_integrity"),
    _assert_physical_route_policy_resolver_integrity,
    _is_service_owned_physical_audit_sink,
)


def _web_route_guard_entry(_guard=_WEB_ROUTE_GUARD) -> None:
    _guard()


def _web_route_specs_entry(_resolver=_WEB_ROUTE_SPECS, _guard=_WEB_ROUTE_GUARD):
    _guard()
    return _resolver()


def _web_validate_route_binding_entry(
    *args,
    _validator=_WEB_VALIDATE_ROUTE_BINDING,
    _guard=_WEB_ROUTE_GUARD,
    **kwargs,
) -> None:
    _guard()
    return _validator(*args, **kwargs)


def _web_physical_route_policy_entry(
    *args,
    _resolver=_WEB_PHYSICAL_ROUTE_POLICY,
    _guard=_WEB_ROUTE_GUARD,
    **kwargs,
):
    _guard()
    return _resolver(*args, **kwargs)


def _web_sink_owner_entry(
    *args,
    _checker=_WEB_SINK_OWNER_CHECKER,
    _guard=_WEB_ROUTE_GUARD,
    **kwargs,
) -> bool:
    _guard()
    return bool(_checker(*args, **kwargs))


def _web_capability_guard(_guard=_WEB_ROUTE_GUARD) -> None:
    """Invoke the captured guard without trusting a public entry wrapper."""

    _guard()


def _assert_route_resolver_integrity() -> None:
    """Compatibility seam backed by the closure-captured route guard."""

    _web_capability_guard()


_WEB_ROUTE_ENTRY_REFS.update(
    {
        "_web_route_guard_entry": _web_route_guard_entry,
        "_web_route_specs_entry": _web_route_specs_entry,
        "_web_validate_route_binding_entry": _web_validate_route_binding_entry,
        "_web_physical_route_policy_entry": _web_physical_route_policy_entry,
        "_web_sink_owner_entry": _web_sink_owner_entry,
        "_web_capability_guard": _web_capability_guard,
        "_assert_route_resolver_integrity": _assert_route_resolver_integrity,
    }
)


# Every API path used by this client is selected from the one fixed
# manifest-side route binding.  The URL can contain a runtime query string or
# a signed storage origin, but the audit/gate boundary receives only the
# literal path template and structural contract category from that binding.
def _route_specs() -> Dict[str, Tuple[str, str, str]]:
    _web_capability_guard()
    return _web_route_specs_entry()


def _trusted_route_specs() -> Dict[str, Tuple[str, str, str]]:
    """Compatibility wrapper backed by the closure-captured route map."""

    _web_capability_guard()
    return _web_route_specs_entry()


def _route_by_path(method: Optional[str] = None) -> Dict[str, str]:
    """Return only explicitly approved routes for a method/path pair.

    ``/oauth2/signin`` is intentionally shared by the GET sign-in page and
    POST sign-in submission.  A path-only map would let insertion order decide
    which contract wins, so ambiguous paths are omitted unless the caller
    supplies the HTTP method.
    """
    _web_capability_guard()
    specs = _web_route_specs_entry()
    if method is not None:
        if not isinstance(method, str) or not method:
            raise ManifestGateError("AnyShare endpoint method is invalid")
        method = method.upper()
    candidates: Dict[str, List[str]] = {}
    for route, (expected_method, path, contract_category) in specs.items():
        if method is not None and expected_method != method:
            continue
        paths = set()
        if path.startswith("/"):
            paths.add(path)
        # Aliases are manifest-owned facts.  Dynamic storage paths are never
        # derived from this table; storage callers must pass the explicit
        # storage route category after their separate origin preflight.
        for alias in APPROVED_ENDPOINT_PATHS.get(contract_category, ()):
            if isinstance(alias, str) and alias.startswith("/"):
                paths.add(alias)
        for candidate_path in paths:
            candidates.setdefault(candidate_path, []).append(route)
    return {
        path: routes[0]
        for path, routes in candidates.items()
        if len(routes) == 1
    }

_BOOTSTRAP_READ_ONLY_ROUTES = frozenset(
    {
        "auth.login",
        "auth.authorize",
        "auth.signin",
        "auth.signin_submit",
        "auth.verifier",
        "auth.consent",
        "auth.code",
        "auth.callback",
        "refresh",
        "owned",
        "quota",
        "directory_list",
    }
)

_AUTH_RECOVERY_ROUTES = frozenset(
    {
        "auth.login",
        "auth.authorize",
        "auth.signin",
        "auth.signin_submit",
        "auth.verifier",
        "auth.consent",
        "auth.code",
        "auth.callback",
        "refresh",
    }
)
_AUTH_RECOVERY_STATES = frozenset({"armed", "refreshing", "reauthenticating"})


def _canonical_https_origin(value: object) -> str:
    """Return a credential-free HTTPS origin or reject it."""
    parsed, authority = _strict_https_authority(value)
    if parsed.path not in ("", "/") or parsed.params or parsed.query or parsed.fragment:
        raise ValueError("storage origin must not contain a path or query")
    return f"https://{authority}"


def _canonical_https_url_origin(value: object) -> str:
    """Validate a complete HTTPS URL and return its canonical origin."""
    parsed, authority = _strict_https_authority(value)
    if parsed.fragment:
        raise ValueError("signed URL must not contain a fragment")
    return f"https://{authority}"


_RUN_ROOT_FINGERPRINT_DOMAIN = b"anyshare-sync-probe/run-root/v1"


def compute_run_root_fingerprint(api_origin: object, root_docid: object) -> str:
    """Return a stable, non-reversible binding for one API origin and root.

    The origin is canonicalized using the same strict HTTPS parser as the web
    configuration.  The root identifier remains an exact (validated) value,
    while neither input is returned or persisted by this helper.  Explicit
    length prefixes and a domain separator prevent concatenation ambiguity and
    cross-purpose hash reuse.
    """

    origin = _canonical_https_origin(api_origin)
    if not isinstance(root_docid, str) or not root_docid.startswith("gns://"):
        raise ValueError("root_docid must be an AnyShare gns:// document id")
    # NFC is only applied to the already canonical origin.  The root is an
    # opaque service identifier and is intentionally hashed byte-for-byte.
    origin_bytes = unicodedata.normalize("NFC", origin).encode("utf-8")
    root_bytes = root_docid.encode("utf-8")
    material = (
        _RUN_ROOT_FINGERPRINT_DOMAIN
        + len(origin_bytes).to_bytes(8, "big")
        + origin_bytes
        + len(root_bytes).to_bytes(8, "big")
        + root_bytes
    )
    return sha256(material).hexdigest()


# Descriptive aliases used by integrations and evidence readers.
run_root_fingerprint = compute_run_root_fingerprint
root_docid_fingerprint = compute_run_root_fingerprint


def _strict_https_authority(value: object):
    """Parse an HTTPS URL without accepting ambiguous authority spellings."""
    if not isinstance(value, str):
        raise ValueError("HTTPS URL must be a string")
    if any(character == "\\" or character.isspace() or ord(character) < 0x20 or ord(character) == 0x7F for character in value):
        raise ValueError("HTTPS URL contains unsafe whitespace or control characters")
    try:
        parsed = urlparse(value)
        scheme = parsed.scheme.lower()
        netloc = parsed.netloc
        username = parsed.username
        password = parsed.password
        hostname = parsed.hostname
        port = parsed.port
    except (TypeError, ValueError) as exc:
        raise ValueError("HTTPS URL has an invalid host or port") from exc
    if scheme != "https" or not netloc:
        raise ValueError("HTTPS URL must be an absolute HTTPS URL")
    if username is not None or password is not None:
        raise ValueError("HTTPS URL must not contain userinfo")
    if not hostname:
        raise ValueError("HTTPS URL must include a host")
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("HTTPS URL has an invalid port")

    if ":" in hostname:
        if "%" in hostname:
            raise ValueError("HTTPS URL has an invalid IPv6 host")
        try:
            address = ipaddress.ip_address(hostname)
        except ValueError as exc:
            raise ValueError("HTTPS URL has an invalid IPv6 host") from exc
        if address.version != 6:
            raise ValueError("HTTPS URL has an invalid IPv6 host")
        canonical_host = address.compressed.lower()
        canonical_authority = f"[{canonical_host}]"
    else:
        try:
            hostname.encode("ascii")
        except UnicodeEncodeError as exc:
            raise ValueError("HTTPS URL has a non-ASCII host") from exc
        if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*", hostname):
            raise ValueError("HTTPS URL has an invalid host")
        canonical_authority = hostname.lower()

    # 443 is the canonical HTTPS default and is deliberately not retained.
    if port not in (None, 443):
        canonical_authority = f"{canonical_authority}:{port}"
    if netloc != canonical_authority:
        raise ValueError("HTTPS URL authority is not canonical")
    return parsed, canonical_authority


class _FrozenList(tuple):
    """An immutable descriptor sequence that thaws back to a JSON list."""


class _FrozenTuple(tuple):
    """An immutable descriptor tuple that thaws back to a request tuple."""


def _freeze_request_value(value: object) -> object:
    """Recursively freeze a validated request value for a prepared descriptor."""

    if isinstance(value, Mapping):
        return MappingProxyType(
            {key: _freeze_request_value(child) for key, child in value.items()}
        )
    if isinstance(value, list):
        return _FrozenList(_freeze_request_value(child) for child in value)
    if isinstance(value, tuple):
        return _FrozenTuple(_freeze_request_value(child) for child in value)
    return value


def _thaw_request_value(value: object) -> object:
    """Materialize a fresh requests-compatible copy from a descriptor value."""

    if isinstance(value, Mapping):
        return {key: _thaw_request_value(child) for key, child in value.items()}
    if isinstance(value, _FrozenList):
        return [_thaw_request_value(child) for child in value]
    if isinstance(value, _FrozenTuple):
        return tuple(_thaw_request_value(child) for child in value)
    return value


def _url_contract(value: object) -> Tuple[str, str, str, Tuple[Tuple[str, str], ...]]:
    """Return the stable URL facts bound into a physical request descriptor."""

    try:
        parsed, authority = _strict_https_authority(value)
    except ValueError:
        raise
    path = parsed.path or "/"
    try:
        query = (
            tuple(
                sorted(
                    (str(key), str(item))
                    for key, item in parse_qsl(
                        parsed.query, keep_blank_values=True, strict_parsing=True
                    )
                )
            )
            if parsed.query
            else ()
        )
    except ValueError as exc:
        raise ValueError("HTTPS URL query is malformed") from exc
    return "https", f"https://{authority}", path, query


def _descriptor_canonical(value: object) -> object:
    """Return a deterministic, non-secret projection for descriptor hashing."""

    if isinstance(value, Mapping):
        entries = [
            (_descriptor_canonical(key), _descriptor_canonical(child))
            for key, child in value.items()
        ]
        entries.sort(
            key=lambda item: json.dumps(
                item[0], sort_keys=True, separators=(",", ":"), ensure_ascii=True
            )
        )
        return ["mapping", entries]
    if isinstance(value, (list, tuple)):
        return ["sequence", [_descriptor_canonical(child) for child in value]]
    if isinstance(value, bytes):
        return ["bytes", value.hex()]
    if value is None or isinstance(value, (bool, int, float, str)):
        return [type(value).__name__, value]
    # _validate_request_mappings rejects this branch for normal descriptors;
    # retaining a type-only fallback keeps digest verification fail-closed if
    # an instance is modified through object.__setattr__ in a test seam.
    return ["unsupported", type(value).__module__, type(value).__qualname__]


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
    # The longer spelling is the evidence-contract vocabulary.  Keep both
    # names as immutable aliases so integrations can use either public seam.
    signed_form_field_name_allowlist: Tuple[str, ...] = ()
    signed_form_field_names: Tuple[str, ...] = ()
    storage_allowlist_approved: bool = False
    retry_policy: Optional[Dict[str, object]] = None
    auth_refresh_max_attempts: int = 1
    # This is a derived, non-secret binding for the configured API origin and
    # dedicated run root.  Callers may supply it as an approved preflight
    # value, but the canonical value is always recomputed here.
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


@dataclass(frozen=True)
class _PreparedPhysicalRequest:
    """A validated request whose caller-owned mappings are no longer used."""

    route: str
    expected_path: str
    contract_category: str
    safe_method: str
    request_fields: Dict[str, object]
    storage: bool
    request_field_types: Dict[str, object]
    payload: Optional[Dict[object, object]]
    params: Optional[Dict[object, object]]
    headers: Optional[Dict[str, str]]
    data: Optional[Dict[object, object]]
    files: Optional[Dict[str, object]]
    # The complete URL identity is part of the descriptor.  ``expected_path``
    # remains the redacted manifest path, while ``normalized_path`` is kept
    # only inside this private object so a signed URL cannot be swapped for a
    # different path between preflight and send.
    scheme: str
    origin: str
    normalized_path: str
    normalized_query: Tuple[Tuple[str, str], ...]
    # A nonce indexes the private registry on the owning client.  The digest
    # is frozen at prepare time and re-derived before every physical send;
    # neither value is emitted to the audit sink.
    descriptor_nonce: str = field(default="", repr=False, compare=False)
    descriptor_digest: str = field(default="", repr=False, compare=False)
    # A descriptor is an internal capability, not a caller-provided request
    # tuple.  Binding it to the client instance prevents a separately
    # constructed or cross-client descriptor from being replayed at the last
    # network boundary, even when its visible fields happen to look valid.
    descriptor_token: object = field(default=None, repr=False, compare=False)

    def _clone_unregistered(self):
        """Make a copy that deliberately is not a registered capability."""
        cloned = object.__new__(type(self))
        for name in self.__dataclass_fields__:
            object.__setattr__(cloned, name, getattr(self, name))
        return cloned

    def __copy__(self):
        return self._clone_unregistered()

    def __deepcopy__(self, memo):
        del memo
        return self._clone_unregistered()

    def _legacy_values(self) -> Tuple[object, ...]:
        """Keep the old seven-value private seam usable by local callers."""
        return (
            self.route,
            self.expected_path,
            self.contract_category,
            self.safe_method,
            self.request_fields,
            self.storage,
            self.request_field_types,
        )

    def __iter__(self):
        return iter(self._legacy_values())

    def __getitem__(self, index):
        return self._legacy_values()[index]


def _prepared_descriptor_digest(prepared: _PreparedPhysicalRequest) -> str:
    """Hash all frozen request facts without persisting any of their values."""

    value = {
        "route": prepared.route,
        "expected_path": prepared.expected_path,
        "contract_category": prepared.contract_category,
        "safe_method": prepared.safe_method,
        "request_fields": prepared.request_fields,
        "storage": prepared.storage,
        "request_field_types": prepared.request_field_types,
        "payload": prepared.payload,
        "params": prepared.params,
        "headers": prepared.headers,
        "data": prepared.data,
        "files": prepared.files,
        "scheme": prepared.scheme,
        "origin": prepared.origin,
        "normalized_path": prepared.normalized_path,
        "normalized_query": prepared.normalized_query,
    }
    encoded = json.dumps(
        _descriptor_canonical(value),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return sha256(encoded.encode("utf-8")).hexdigest()


class AnyShareWebClient:
    """Owns the deployment-specific OAuth and efast file contract."""

    def __init__(self, config: AnyShareWebConfig) -> None:
        self.config = config
        self._session = None
        self._access_token: Optional[str] = None
        self._readonly_audit_hook = None
        self._readonly_audit_lock = RLock()
        self._manifest_gate: Optional[ManifestGate] = None
        self._manifest_probe_manifest: Optional[Dict[str, object]] = None
        self._manifest_probe_depth = 0
        self._last_live_manifest_probe: Optional[Dict[str, object]] = None
        self._active_manifest_audit_token: Optional[str] = None
        self._contract_gate_hook = None
        self._physical_audit_sink = None
        self._physical_audit_required = False
        self._physical_audit_binding_token = None
        self._physical_audit_binding_sink = None
        self._physical_audit_binding_required = False
        self._physical_audit_binding_locked = False
        self._physical_audit_binding_callable_ids = {}
        self._physical_audit_binding_client_callable_ids = {}
        self._physical_request_descriptor_token = object()
        self._physical_request_descriptor_lock = RLock()
        # The registry is an identity capability table, not a request cache.
        # Keep only the prepared object's identity and its digest; headers,
        # files, payloads and field values live solely in the short-lived
        # descriptor and never in this registry.
        self._physical_request_descriptor_registry: Dict[str, Tuple[int, str]] = {}
        self._physical_request_descriptor_scope = local()
        self._physical_attempt_scope = local()
        self._physical_audit_records: List[Dict[str, object]] = []
        self._preflight_audit_records: List[Dict[str, object]] = []
        self._audit_records: List[Dict[str, object]] = []
        # Authentication recovery is an internal, one-shot state machine.  A
        # caller cannot provide or reuse this opaque permit; it is issued only
        # around the first original 401/403 and consumed before the single
        # original-request retry.
        self._auth_recovery_permit: Optional[object] = None
        self._auth_recovery_state = "idle"

    def set_manifest_gate(self, gate: ManifestGate) -> None:
        """Attach the evidence gate used for mid-response contract checks."""
        if not isinstance(gate, ManifestGate):
            raise TypeError("manifest gate is invalid")
        self._manifest_gate = gate
        # An evidence gate cannot be attached to a forged or duck-typed sink.
        # Leave a missing sink to the normal request-time error so callers can
        # attach the service binding after constructing the gate.
        if getattr(gate, "_evidence_mode", False) and self._physical_audit_binding_locked:
            self._assert_physical_audit_binding()

    def set_contract_gate_hook(self, hook: object) -> None:
        """Attach an optional hook receiving only safe physical-call metadata."""
        if hook is not None and self._physical_evidence_mode():
            raise ManifestGateError(
                "evidence mode disables external physical-audit hooks"
            )
        if hook is not None and not callable(hook) and not callable(getattr(hook, "begin", None)):
            raise TypeError("contract gate hook must be callable or expose begin")
        self._contract_gate_hook = hook

    def set_physical_audit_sink(
        self,
        sink: object,
        *,
        required: bool = False,
        owner_token: object = None,
    ) -> None:
        """Attach the durable raw physical-HTTP evidence sink.

        The sink is deliberately a separate seam from the structural manifest
        hook and from the legacy in-memory read-only audit.  Evidence-mode
        services set ``required=True``; ordinary Phase 1 clients remain
        unaffected when no sink is attached.
        """
        if sink is not None and not callable(getattr(sink, "begin", None)):
            raise TypeError("physical audit sink must expose begin")
        if sink is not None and not callable(getattr(sink, "finish", None)):
            raise TypeError("physical audit sink must expose finish")
        if not isinstance(required, bool):
            raise TypeError("physical audit sink required flag must be boolean")
        gate = self._manifest_gate
        # ``required=True`` is an authorization request, not a caller-owned
        # diagnostic option.  Only the ProbeService handshake can issue the
        # exact sink/capability/client binding accepted here.  Check this
        # even before a ManifestGate is attached, so a standalone client
        # cannot lock a real, duck-typed, or forged sink and authorize its
        # first network call later.
        if required is True and (
            sink is None
            or owner_token is None
            or not _web_sink_owner_entry(sink, owner_token, client=self)
        ):
            raise ManifestGateError(
                "required physical audit sink must be bound by ProbeService"
            )
        if (
            isinstance(gate, ManifestGate)
            and getattr(gate, "_evidence_mode", False)
            and (
                sink is None
                or required is not True
                or not _web_sink_owner_entry(sink, owner_token)
            )
        ):
            raise ManifestGateError(
                "evidence mode requires a service-owned StateDB physical audit sink"
            )
        if self._physical_audit_binding_locked:
            if (
                sink is not self._physical_audit_binding_sink
                or required is not self._physical_audit_binding_required
                or owner_token is not self._physical_audit_binding_token
            ):
                raise ManifestGateError(
                    "service-owned physical audit sink binding cannot be replaced or downgraded"
                )
            self._assert_physical_audit_binding()
            return
        self._physical_audit_sink = sink
        self._physical_audit_required = required
        if required or owner_token is not None:
            self._physical_audit_binding_sink = sink
            self._physical_audit_binding_required = required
            self._physical_audit_binding_token = owner_token
            self._physical_audit_binding_locked = True
            self._physical_audit_binding_callable_ids = {
                name: self._callable_identity(getattr(sink, name))
                for name in ("begin", "finish")
            }
            self._physical_audit_binding_client_callable_ids = {
                name: self._callable_identity(getattr(self, name))
                for name in (
                    "_physical_request",
                    "_physical_request_impl",
                    "_prepare_physical_request",
                    "_validate_prepared_physical_request",
                    "_route_spec",
                    "_record_physical_audit",
                    "_invoke_physical_sink",
                )
            }

    @staticmethod
    def _callable_identity(value: object) -> Tuple[object, object]:
        return (getattr(value, "__self__", None), getattr(value, "__func__", value))

    def _assert_physical_audit_binding(self) -> None:
        """Revalidate a service-owned sink immediately before every request."""

        _web_capability_guard()
        if not self._physical_audit_binding_locked:
            return
        if (
            self._physical_audit_sink is not self._physical_audit_binding_sink
            or self._physical_audit_required is not self._physical_audit_binding_required
            or self._physical_audit_binding_sink is None
            or self._physical_audit_binding_required is not True
        ):
            raise ManifestGateError("physical audit sink binding was altered")
        sink = self._physical_audit_binding_sink
        gate = self._manifest_gate
        if not _web_sink_owner_entry(
            sink,
            self._physical_audit_binding_token,
            client=self,
        ):
            raise ManifestGateError(
                "required physical audit sink is not ProbeService-owned"
            )
        if isinstance(gate, ManifestGate) and getattr(gate, "_evidence_mode", False):
            if gate.state == "started":
                if getattr(gate, "_owner_token", None) is not self._physical_audit_binding_token:
                    raise ManifestGateError(
                        "evidence manifest gate owner binding was altered"
                    )
        for name in ("begin", "finish"):
            current = getattr(sink, name, None)
            if not callable(current) or self._callable_identity(current) != self._physical_audit_binding_callable_ids.get(name):
                raise ManifestGateError("physical audit sink method binding was altered")
        for name, expected in self._physical_audit_binding_client_callable_ids.items():
            current = getattr(self, name, None)
            if not callable(current) or self._callable_identity(current) != expected:
                raise ManifestGateError("physical audit client method binding was altered")

    def _physical_evidence_mode(self) -> bool:
        gate = self._manifest_gate
        return self._physical_audit_required or bool(
            isinstance(gate, ManifestGate) and getattr(gate, "_evidence_mode", False)
        )

    def _require_physical_audit_sink(self) -> None:
        """Require a durable, bound sink before any evidence-mode network call."""

        if not self._physical_evidence_mode():
            return
        gate = self._manifest_gate
        sink_bound = self._physical_audit_sink is not None and self._physical_audit_required is True
        # A required sink is always service-owned, with or without a gate.  A
        # gate may be attached before the service starts it, but it never
        # replaces the ProbeService/client ownership handshake.
        service_bound = (
            self._physical_audit_binding_locked
            and self._physical_audit_binding_token is not None
            and _web_sink_owner_entry(
                self._physical_audit_sink,
                self._physical_audit_binding_token,
                client=self,
            )
            and (
                not isinstance(gate, ManifestGate)
                or not getattr(gate, "_evidence_mode", False)
                or gate.state != "started"
                or getattr(gate, "_owner_token", None)
                is self._physical_audit_binding_token
            )
        )
        if not sink_bound or not service_bound:
            if isinstance(gate, ManifestGate) and gate.state == "started":
                gate.fail_closed("durable physical HTTP audit sink is missing")
            raise ManifestGateError("durable physical HTTP audit sink is missing")
        self._assert_physical_audit_binding()

    def begin_physical_audit_scope(self) -> None:
        """Collect this thread's completed physical handles for one logical write.

        A service write can fan out to preflight, upload, and finalize HTTP
        calls.  A thread-local scope lets the caller bind only the attempts
        produced by that write; a global "latest attempt" query would be
        ambiguous when two probes upload concurrently.
        """
        if getattr(self._physical_attempt_scope, "attempt_ids", None) is not None:
            raise RuntimeError("physical audit scope is already active")
        self._physical_attempt_scope.attempt_ids = []

    def end_physical_audit_scope(self) -> Tuple[str, ...]:
        """Return and close the current thread's physical-attempt scope."""
        attempt_ids = getattr(self._physical_attempt_scope, "attempt_ids", None)
        if attempt_ids is None:
            raise RuntimeError("physical audit scope is not active")
        del self._physical_attempt_scope.attempt_ids
        return tuple(str(value) for value in attempt_ids)

    def _track_physical_attempt(self, handle: object) -> None:
        attempt_ids = getattr(self._physical_attempt_scope, "attempt_ids", None)
        if isinstance(attempt_ids, list) and isinstance(handle, str):
            attempt_ids.append(handle)

    def _invoke_physical_sink(self, sink_method: str, *args, **kwargs):
        """Invoke a sink method with an explicit same-thread reentrancy guard."""

        if getattr(self._physical_attempt_scope, "sink_call_active", False):
            raise ManifestGateError("physical audit sink callback is not reentrant")
        sink = self._physical_audit_sink
        if sink is None:
            raise ManifestGateError("durable physical HTTP audit sink is missing")
        self._physical_attempt_scope.sink_call_active = True
        try:
            callback = getattr(sink, sink_method, None)
            if not callable(callback):
                raise ManifestGateError("physical audit sink callback is invalid")
            return callback(*args, **kwargs)
        finally:
            self._physical_attempt_scope.sink_call_active = False

    @staticmethod
    def _legacy_physical_endpoint(endpoint_category: object) -> str:
        try:
            policy = AnyShareWebClient._route_policy(endpoint_category)
            return policy.audit_endpoint_category
        except Exception as exc:
            raise ManifestGateError("physical audit endpoint category is not approved") from exc

    @staticmethod
    def _physical_route_side_effecting(endpoint_category: object) -> bool:
        try:
            return AnyShareWebClient._route_policy(endpoint_category).side_effecting
        except Exception as exc:
            raise ManifestGateError("physical audit endpoint category is not approved") from exc

    @staticmethod
    def _route_policy(endpoint_category: object):
        _web_capability_guard()
        specs = _web_route_specs_entry()
        try:
            method = specs[endpoint_category][0]
        except (KeyError, TypeError) as exc:
            raise ManifestGateError("physical audit endpoint category is not approved") from exc
        # Operation and side-effect facts are owned by physical_audit's
        # immutable policy tuple; the manifest remains authoritative for the
        # route method/path contract above.
        # The operation/side-effect mapping is owned by the immutable
        # physical-audit policy.  Trying the two possible side-effect bits is
        # enough because every concrete route's operation name is its route
        # label; there is no second operation list here that could drift.
        for side_effecting in (False, True):
            try:
                return _web_physical_route_policy_entry(
                    endpoint_category,
                    endpoint_category,
                    method,
                    side_effecting,
                )
            except Exception:
                continue
        raise ManifestGateError("physical audit route policy is not approved")

    @staticmethod
    def _physical_error_kind(exc: BaseException, result: str) -> Optional[str]:
        if result == "http_error":
            return "http_error"
        if result == "protocol_error":
            return "protocol_error"
        # ``requests`` exposes Timeout/ReadTimeout/ConnectTimeout as its own
        # exception hierarchy rather than as the built-in TimeoutError.  We
        # intentionally use the class name here instead of importing or
        # trusting a mutable third-party type: this is only a redacted error
        # category, never an exception payload.
        exception_name = type(exc).__name__.casefold()
        if isinstance(exc, TimeoutError) or exception_name in {
            "timeout",
            "readtimeout",
            "connecttimeout",
            "connecttimeouterror",
        } or exception_name.endswith("timeout"):
            return "timeout"
        if isinstance(exc, ConnectionError) or "connection" in exception_name:
            return "connection_error"
        if isinstance(exc, _ProtocolResponseError):
            return "protocol_error"
        if isinstance(exc, OSError):
            return "body_read"
        if isinstance(exc, (ValueError, TypeError, ManifestGateError)):
            return "protocol_error"
        return "error"

    # Alias used by integrations that call this an HTTP audit hook.
    set_physical_request_hook = set_contract_gate_hook

    @property
    def physical_audit_records(self) -> Tuple[Dict[str, object], ...]:
        """Return copies of non-sensitive physical request metadata."""
        with self._readonly_audit_lock:
            return tuple(copy.deepcopy(record) for record in self._physical_audit_records)

    @property
    def preflight_audit_records(self) -> Tuple[Dict[str, object], ...]:
        """Return non-physical validation failures without HTTP values."""
        with self._readonly_audit_lock:
            return tuple(copy.deepcopy(record) for record in self._preflight_audit_records)

    @property
    def audit_records(self) -> Tuple[Dict[str, object], ...]:
        """Return the combined physical and non-physical audit sequence."""
        with self._readonly_audit_lock:
            return tuple(copy.deepcopy(record) for record in self._audit_records)

    @property
    def last_live_manifest_probe(self) -> Optional[Dict[str, object]]:
        """Return the latest live probe result without exposing dynamic data."""
        with self._readonly_audit_lock:
            return copy.deepcopy(self._last_live_manifest_probe)

    @property
    def live_manifest_observations(self) -> Tuple[Dict[str, object], ...]:
        """Return redacted physical observations from the latest live probe."""
        latest = self.last_live_manifest_probe
        if not isinstance(latest, dict):
            return ()
        observations = latest.get("observations", ())
        if not isinstance(observations, (list, tuple)):
            return ()
        return tuple(copy.deepcopy(item) for item in observations if isinstance(item, dict))

    def _issue_auth_recovery_permit(self) -> None:
        """Arm one private recovery window for a prospective original call."""
        if self._auth_recovery_permit is not None:
            raise RuntimeError("authentication recovery is already in progress")
        self._auth_recovery_permit = object()
        self._auth_recovery_state = "armed"

    def _auth_recovery_is_active(self) -> bool:
        return (
            self._auth_recovery_permit is not None
            and self._auth_recovery_state in _AUTH_RECOVERY_STATES
        )

    def _auth_recovery_refresh_allowed(self, route: object) -> bool:
        return (
            route == "refresh"
            and self._auth_recovery_is_active()
            and self._auth_recovery_state in {"refreshing", "reauthenticating"}
        )

    def _auth_recovery_signal_allowed(self, route: object, status_code: object) -> bool:
        return (
            self._auth_recovery_state == "armed"
            and self._auth_recovery_permit is not None
            and route not in _AUTH_RECOVERY_ROUTES
            and status_code in (401, 403)
        )

    def _mark_original_auth_failure(self) -> None:
        if self._auth_recovery_permit is None or self._auth_recovery_state != "armed":
            raise RuntimeError("authentication recovery permit is not available")
        self._auth_recovery_state = "refreshing"

    def _mark_reauth_started(self) -> None:
        if not self._auth_recovery_is_active():
            raise RuntimeError("authentication recovery permit is not available")
        self._auth_recovery_state = "reauthenticating"

    def _mark_recovery_ready_for_retry(self) -> None:
        if not self._auth_recovery_is_active():
            raise RuntimeError("authentication recovery permit is not available")
        self._auth_recovery_state = "ready_to_retry"

    def _consume_auth_recovery_permit(self) -> None:
        """Consume the permit before the one allowed original retry."""
        if self._auth_recovery_permit is None:
            raise RuntimeError("authentication recovery permit is not available")
        self._auth_recovery_permit = None
        self._auth_recovery_state = "idle"

    def _discard_auth_recovery_permit(self) -> None:
        self._auth_recovery_permit = None
        self._auth_recovery_state = "idle"

    def _fail_auth_recovery(self, reason: str) -> None:
        """Close an active gate after recovery itself has failed."""
        gate = self._manifest_gate
        self._discard_auth_recovery_permit()
        if isinstance(gate, ManifestGate) and gate.state == "started":
            gate.fail_closed(reason)

    def _observe_manifest_mid_run(self) -> None:
        # A service-owned live probe is the only start/end manifest boundary.
        # Runtime responses are checked directly against the immutable start
        # snapshot; there is intentionally no injectable provider callback.
        return

    def _close_response_gate(
        self, reason: str, result: str, *, route: object = None
    ) -> bool:
        """Fail a running gate before a response failure is audited.

        Bootstrap failures intentionally leave a ``new`` gate untouched so
        the caller can preserve its partial, redacted observations.  Once a
        gate has started, both protocol failures and unreadable response
        bodies must seal it before the one terminal physical audit record is
        emitted.  The boolean lets callers replace a protocol exception with
        the gate error without changing the no-gate/bootstrap exception path.
        """

        gate = self._manifest_gate
        if gate is None or gate.state != "started" or result not in {
            "protocol_error",
            "error",
            "http_error",
        }:
            return False
        if self._auth_recovery_refresh_allowed(route):
            # The refresh response is the one recoverable physical failure.
            # Its terminal audit is emitted by the caller before reauth; keep
            # the gate started long enough for that bounded internal chain.
            return False
        gate.fail_closed(reason)
        return True

    def _response_failure(
        self,
        finish: Callable[..., None],
        reason: str,
        exc: BaseException,
        *,
        result: str = "protocol_error",
    ) -> None:
        """Close the running gate, emit one terminal audit, and stop.

        This is the shared path for deferred authentication/body parsing and
        API-level semantic validation.  Physical requests use the same gate
        transition directly in their exception handler because their audit
        record is assembled there, before this method can be called.
        """

        gate_closed = self._close_response_gate(reason, result)
        # Keep the raw body-read/protocol category on the durable physical
        # record.  The callback remains backward-compatible with the old
        # two-argument audit seam, while the physical sink receives this
        # additional structural error kind.
        finish(result, error_kind=self._physical_error_kind(exc, result))
        if gate_closed and result == "protocol_error":
            raise ManifestGateError(reason) from exc
        raise exc

    def _assert_route_access(self, route: str, *, bootstrap: bool = False) -> None:
        """Reject every gated network call before a session can send it."""
        gate = self._manifest_gate
        if gate is None:
            return
        if gate.state == "started":
            if (
                self._auth_recovery_state in {"refreshing", "reauthenticating"}
                and route not in _AUTH_RECOVERY_ROUTES
            ):
                raise ManifestGateError(
                    "gated API route is blocked outside authentication recovery"
                )
            return
        if gate.state == "new" and bootstrap and route in _BOOTSTRAP_READ_ONLY_ROUTES:
            return
        if gate.state == "new":
            raise ManifestGateError(
                "gated API route is blocked until the internal live probe starts the gate"
            )
        raise ManifestGateError("gated API route is blocked by the manifest gate")

    @staticmethod
    def _safe_audit_method(method: object) -> str:
        if not isinstance(method, str):
            return "UNKNOWN"
        value = method.upper()
        return value if re.fullmatch(r"[A-Z]{1,12}", value) else "UNKNOWN"

    @staticmethod
    def _safe_audit_field_names(*mappings: object) -> List[str]:
        names = set()
        for mapping in mappings:
            if not isinstance(mapping, Mapping):
                continue
            for name in mapping:
                if isinstance(name, str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]*", name):
                    names.add(name)
        return sorted(names)

    @classmethod
    def _copy_request_scalar(cls, value: object, *, header: bool = False) -> object:
        """Return an ordinary immutable scalar suitable for a request copy."""
        if value is None:
            if header:
                raise TypeError("header values must be strings")
            return None
        if isinstance(value, bool):
            if header:
                raise TypeError("header values must be strings")
            return bool(value)
        if isinstance(value, int):
            if header:
                raise TypeError("header values must be strings")
            return int(value)
        if isinstance(value, float):
            if header:
                raise TypeError("header values must be strings")
            return float(value)
        if isinstance(value, str):
            if header and not cls._header_value_is_safe(value):
                raise TypeError("header value contains a control character")
            # A str subclass can override methods used by a requests adapter;
            # copy it to the built-in scalar before it crosses the boundary.
            return str.__str__(value)
        if isinstance(value, bytes):
            if header:
                raise TypeError("header values must be strings")
            return bytes(value)
        raise TypeError("request value is not an allowed scalar")

    @classmethod
    def _mapping_key_index(
        cls,
        keys: object,
        *,
        label: str,
        header: bool = False,
        string_keys: bool = False,
    ) -> Dict[object, None]:
        """Validate and index one complete key snapshot without retaining it."""
        try:
            values = list(keys)
        except Exception as exc:
            raise TypeError(f"{label} keys cannot be iterated") from exc
        result: Dict[object, None] = {}
        header_names = set()
        for key in values:
            if string_keys and not isinstance(key, str):
                raise TypeError(f"{label} field names must be strings")
            if header:
                if not isinstance(key, str) or not cls._header_name_is_safe(key):
                    raise TypeError("header field names must be safe strings")
                try:
                    normalized = str.__str__(key).casefold()
                except Exception as exc:
                    raise TypeError("header field name cannot be read") from exc
                if normalized in header_names:
                    raise TypeError("header field names must be unique")
                header_names.add(normalized)
            else:
                try:
                    hash(key)
                except Exception as exc:
                    raise TypeError(f"{label} field names must be hashable") from exc
            try:
                if key in result:
                    raise TypeError(f"{label} field names must be unique")
                result[key] = None
            except TypeError:
                raise
            except Exception as exc:
                raise TypeError(f"{label} field name cannot be compared") from exc
        return result

    @classmethod
    def _copy_request_value(
        cls,
        value: object,
        *,
        label: str,
        active: set,
        header: bool = False,
        file_value: bool = False,
    ) -> object:
        """Recursively copy only request structures understood by the adapter."""
        if value is None or isinstance(value, (bool, int, float, str, bytes)):
            return cls._copy_request_scalar(value, header=header)
        if header:
            raise TypeError("header values must be scalar strings")
        marker = id(value)
        if marker in active:
            raise TypeError(f"{label} contains a cyclic request value")
        if isinstance(value, Mapping):
            return cls._copy_request_mapping(
                value,
                label=label,
                active=active,
                header=False,
                file_value=file_value,
            )
        if isinstance(value, list):
            active.add(marker)
            try:
                return [
                    cls._copy_request_value(
                        child,
                        label=f"{label}[{index}]",
                        active=active,
                        file_value=file_value,
                    )
                    for index, child in enumerate(value)
                ]
            except Exception as exc:
                if isinstance(exc, TypeError):
                    raise
                raise TypeError(f"{label} list cannot be copied") from exc
            finally:
                active.remove(marker)
        if isinstance(value, tuple):
            active.add(marker)
            try:
                return tuple(
                    cls._copy_request_value(
                        child,
                        label=f"{label}[{index}]",
                        active=active,
                        file_value=file_value,
                    )
                    for index, child in enumerate(value)
                )
            except Exception as exc:
                if isinstance(exc, TypeError):
                    raise
                raise TypeError(f"{label} tuple cannot be copied") from exc
            finally:
                active.remove(marker)
        if file_value:
            raise TypeError("files value contains an unsupported descriptor")
        raise TypeError(f"{label} contains an unsupported request value")

    @classmethod
    def _copy_request_mapping(
        cls,
        mapping: object,
        *,
        label: str,
        active: Optional[set] = None,
        header: bool = False,
        file_value: bool = False,
    ) -> Dict[object, object]:
        """Materialize a Mapping completely, then return a plain safe dict.

        All protocol surfaces are deliberately exercised before the copy is
        accepted.  This makes a broken ``keys``/``items``/``__iter__``/
        ``__getitem__`` implementation, or a mapping that changes while it is
        being read, a single preflight failure rather than a partially sent
        request.
        """
        if not isinstance(mapping, Mapping):
            raise TypeError(f"{label} must be a mapping")
        active = set() if active is None else active
        marker = id(mapping)
        if marker in active:
            raise TypeError(f"{label} contains a cyclic mapping")
        active.add(marker)
        try:
            try:
                initial_length = len(mapping)
                if isinstance(initial_length, bool) or not isinstance(initial_length, int):
                    raise TypeError
            except Exception as exc:
                raise TypeError(f"{label} length cannot be read") from exc
            try:
                raw_keys = list(mapping.keys())
            except Exception as exc:
                raise TypeError(f"{label} keys cannot be read") from exc
            try:
                raw_iter_keys = list(iter(mapping))
            except Exception as exc:
                raise TypeError(f"{label} iterator cannot be read") from exc
            try:
                raw_items = list(mapping.items())
            except Exception as exc:
                raise TypeError(f"{label} items cannot be read") from exc

            keys_index = cls._mapping_key_index(
                raw_keys, label=label, header=header, string_keys=file_value
            )
            iter_index = cls._mapping_key_index(
                raw_iter_keys, label=label, header=header, string_keys=file_value
            )
            if keys_index != iter_index:
                raise TypeError(f"{label} changed during iteration")
            if len(raw_keys) != initial_length or len(raw_items) != initial_length:
                raise TypeError(f"{label} changed during iteration")

            item_values: Dict[object, object] = {}
            for item in raw_items:
                try:
                    item_key, item_value = item
                except Exception as exc:
                    raise TypeError(f"{label} items contain an invalid pair") from exc
                try:
                    if item_key in item_values:
                        raise TypeError(f"{label} field names must be unique")
                except TypeError:
                    raise
                except Exception as exc:
                    raise TypeError(f"{label} field name cannot be compared") from exc
                item_values[item_key] = item_value
            items_index = cls._mapping_key_index(
                item_values.keys(), label=label, header=header, string_keys=file_value
            )
            if keys_index != items_index:
                raise TypeError(f"{label} changed during iteration")

            copied: Dict[object, object] = {}
            for key in raw_keys:
                try:
                    current_value = mapping[key]
                except Exception as exc:
                    raise TypeError(f"{label} value cannot be read") from exc
                item_value = item_values[key]
                copied_item = cls._copy_request_value(
                    item_value,
                    label=f"{label}.{key}",
                    active=active,
                    header=header,
                    file_value=file_value,
                )
                copied_current = cls._copy_request_value(
                    current_value,
                    label=f"{label}.{key}",
                    active=active,
                    header=header,
                    file_value=file_value,
                )
                if copied_item != copied_current:
                    raise TypeError(f"{label} changed during iteration")
                copied_key = (
                    str.__str__(key) if isinstance(key, str) else key
                )
                copied[copied_key] = copied_item

            try:
                final_length = len(mapping)
                final_keys = list(mapping.keys())
                final_iter_keys = list(iter(mapping))
                final_items = list(mapping.items())
            except Exception as exc:
                raise TypeError(f"{label} changed during iteration") from exc
            if (
                final_length != initial_length
                or cls._mapping_key_index(
                    final_keys, label=label, header=header, string_keys=file_value
                )
                != keys_index
                or cls._mapping_key_index(
                    final_iter_keys, label=label, header=header, string_keys=file_value
                )
                != keys_index
            ):
                raise TypeError(f"{label} changed during iteration")
            final_item_keys = []
            final_item_values: Dict[object, object] = {}
            for item in final_items:
                try:
                    final_key, final_value = item
                except Exception as exc:
                    raise TypeError(f"{label} changed during iteration") from exc
                try:
                    duplicate = final_key in final_item_values
                except Exception as exc:
                    raise TypeError(f"{label} changed during iteration") from exc
                if duplicate:
                    raise TypeError(f"{label} field names must be unique")
                final_item_keys.append(final_key)
                final_item_values[final_key] = final_value
            if (
                cls._mapping_key_index(
                    final_item_keys,
                    label=label,
                    header=header,
                    string_keys=file_value,
                )
                != keys_index
            ):
                raise TypeError(f"{label} changed during iteration")
            for key in raw_keys:
                final_copy = cls._copy_request_value(
                    final_item_values[key],
                    label=f"{label}.{key}",
                    active=active,
                    header=header,
                    file_value=file_value,
                )
                if final_copy != copied[key]:
                    raise TypeError(f"{label} changed during iteration")
            return copied
        finally:
            active.remove(marker)

    @classmethod
    def _validate_request_mappings(
        cls,
        *,
        payload: object = None,
        params: object = None,
        headers: object = None,
        data: object = None,
        files: object = None,
    ) -> Tuple[
        Optional[Dict[object, object]],
        Optional[Dict[object, object]],
        Optional[Dict[str, str]],
        Optional[Dict[object, object]],
        Optional[Dict[str, object]],
    ]:
        """Copy every non-None requests mapping before route/session setup."""
        copied_payload = (
            cls._copy_request_mapping(payload, label="payload")
            if payload is not None
            else None
        )
        copied_params = (
            cls._copy_request_mapping(params, label="params")
            if params is not None
            else None
        )
        copied_headers = (
            cls._copy_request_mapping(headers, label="headers", header=True)
            if headers is not None
            else None
        )
        copied_data = (
            cls._copy_request_mapping(data, label="data")
            if data is not None
            else None
        )
        copied_files = (
            cls._copy_request_mapping(files, label="files", file_value=True)
            if files is not None
            else None
        )
        return (
            copied_payload,
            copied_params,
            copied_headers,
            copied_data,
            copied_files,
        )

    @staticmethod
    def _validate_file_value(value: object) -> None:
        """Reject opaque file descriptors while allowing requests tuple forms."""
        # Kept as a compatibility seam.  Actual request validation now copies
        # and validates the complete files structure in one preflight pass.
        if value is None or isinstance(value, (bool, int, float, str, bytes)):
            return
        if isinstance(value, Mapping):
            for name, child in value.items():
                if not isinstance(name, str):
                    raise TypeError("nested files field names must be strings")
                AnyShareWebClient._validate_file_value(child)
            return
        if isinstance(value, (list, tuple)):
            for child in value:
                AnyShareWebClient._validate_file_value(child)
            return
        raise TypeError("files value contains an unsupported descriptor")

    def _record_preflight_audit(
        self,
        *,
        endpoint_category: object,
        method: object,
        path_template: object,
        request_fields: object,
        error: BaseException,
    ) -> None:
        """Record one safe validation failure that never reached HTTP.

        This record is deliberately separate from ``physical_audit_records``:
        it is evidence that a request was rejected before a session/request
        call, and therefore must not inflate the physical HTTP ``D_u``
        denominator.  No URL, payload value, signed value, or exception text
        crosses this boundary.
        """
        route = endpoint_category if isinstance(endpoint_category, str) else None
        contract_category = None
        safe_path = None
        try:
            specs = _web_route_specs_entry()
            if route in specs:
                _method, safe_path, contract_category = specs[route]
                # Storage paths are always represented by the opaque marker.
                if route.startswith("storage_"):
                    safe_path = OPAQUE_STORAGE_PATH_TEMPLATE
        except Exception:
            route = None
            contract_category = None
            safe_path = None
        record = {
            "audit_kind": "non_physical",
            "physical": False,
            "counts_toward_http_D_u": False,
            "endpoint_category": route,
            "contract_category": contract_category,
            "method": self._safe_audit_method(method),
            "path_template": safe_path,
            "request_field_names": self._safe_audit_field_names(request_fields),
            "status_code": None,
            "media_type": None,
            "response_field_names": [],
            "additional_fields": False,
            "result": "blocked_preflight",
            "error_type": type(error).__name__,
        }
        with self._readonly_audit_lock:
            self._preflight_audit_records.append(record)
            self._audit_records.append(record)

    def _handle_preflight_failure(
        self,
        exc: BaseException,
        *,
        endpoint_category: object,
        method: object,
        path_template: object,
        request_fields: object,
    ) -> None:
        """Audit and close a gate for a failure before ``session.request``."""
        self._record_preflight_audit(
            endpoint_category=endpoint_category,
            method=method,
            path_template=path_template,
            request_fields=request_fields,
            error=exc,
        )
        gate = self._manifest_gate
        gate_closed = False
        if isinstance(gate, ManifestGate) and gate.state in {"new", "started"}:
            gate.fail_closed("AnyShare request preflight validation failed")
            gate_closed = True
        if gate_closed:
            raise ManifestGateError("AnyShare request preflight validation failed") from exc
        raise exc

    @staticmethod
    def _response_media_type(response) -> Optional[str]:
        try:
            headers = getattr(response, "headers", None)
            if headers is None:
                return None
            value = headers.get("Content-Type") or headers.get("content-type")
        except Exception:
            return None
        if not isinstance(value, str):
            return None
        # Manifest media types are type/subtype values.  Parameters such as
        # ``charset`` are transport decoration and must not make equivalent
        # responses produce different descriptor shapes.
        return value.split(";", 1)[0].strip().casefold()

    def _validate_contract_response(
        self, endpoint_category: str, response, value: object
    ) -> None:
        _web_capability_guard()
        specs = _web_route_specs_entry()
        contract_category = specs.get(endpoint_category, (None, None, endpoint_category))[2]
        status_code = getattr(response, "status_code", None)
        media_type = self._response_media_type(response)
        if self._manifest_probe_manifest is None and (
            self._manifest_gate is None or self._manifest_gate.state != "started"
        ):
            return
        if self._manifest_probe_manifest is None:
            # Runtime calls are checked against the immutable start snapshot.
            self._observe_manifest_mid_run()
            if self._auth_recovery_refresh_allowed(endpoint_category):
                # A malformed refresh body is recoverable, but calling the
                # gate's mutating validator here would seal it before the
                # bounded reauth chain can run.  Validate against the same
                # immutable snapshot without changing gate state; the caller
                # still records this physical request's protocol terminal.
                snapshot = self._manifest_gate.start_snapshot
                if snapshot is None:
                    raise _ProtocolResponseError(
                        "authentication refresh has no approved start snapshot"
                    )
                try:
                    validate_endpoint_response(
                        snapshot.manifest,
                        contract_category,
                        value,
                        status_code=status_code,
                        media_type=media_type,
                    )
                except Exception as exc:
                    raise _ProtocolResponseError(
                        "AnyShare refresh response contract validation failed"
                    ) from exc
                return
            self._manifest_gate.validate_response(
                contract_category,
                value,
                status_code=status_code,
                media_type=media_type,
            )
            return
        # Bootstrap responses use the same route contract as started-state
        # requests.  The state difference is only which operations are
        # permitted; a successful 2xx body must still match the approved
        # recursive schema before authentication/business code consumes it.
        try:
            validate_endpoint_response(
                self._manifest_probe_manifest,
                contract_category,
                value,
                status_code=status_code,
                media_type=media_type,
                validate_body=True,
            )
        except Exception as exc:
            raise ManifestGateError(
                "live response contract validation failed"
            ) from exc

    @staticmethod
    def _field_type(value: object) -> str:
        if value is None:
            return "null"
        if isinstance(value, bool):
            return "boolean"
        if isinstance(value, int):
            return "integer"
        if isinstance(value, float):
            return "number"
        if isinstance(value, str):
            return "string"
        if isinstance(value, bytes):
            return "bytes"
        if isinstance(value, dict):
            return "object"
        if isinstance(value, (list, tuple)):
            return "array"
        return "unknown"

    @classmethod
    def _field_types(cls, value: object) -> Dict[str, object]:
        """Return recursive redacted descriptors for a mapping.

        This name is kept for the existing audit seam, but the result is no
        longer a shallow ``object``/``array`` label.  A descriptor is a
        structural contract at every level, so callers can detect a nested
        field appearing, disappearing, or changing type.
        """
        if not isinstance(value, dict):
            return {}
        return cls._semantic_field_types(value)

    @classmethod
    def _semantic_descriptor(
        cls,
        value: object,
        expected_descriptor: object = None,
        *,
        label: str = "live value",
        require_approved_array_schema: bool = False,
        allow_missing_authrequest_headers: bool = False,
        allow_flat_authrequest_headers: bool = False,
        allow_flat_authrequest_form_fields: bool = False,
    ) -> object:
        """Describe an observed JSON value without retaining its contents.

        Empty arrays are not self-describing.  They may only be represented
        when the approved route supplies a recursive item descriptor; a
        client cannot manufacture a broad object or a guessed ``null`` item
        schema for them.
        """
        type_name = cls._field_type(value)
        if type_name == "object":
            if any(not isinstance(key, str) for key in value):
                raise ManifestGateError(f"{label} object contains a non-string field name")
            expected_fields: Dict[str, object] = {}
            if isinstance(expected_descriptor, dict):
                if expected_descriptor.get("type") != "object":
                    raise ManifestGateError(f"{label} changed from its approved type")
                fields = expected_descriptor.get("fields")
                if isinstance(fields, dict):
                    expected_fields = fields
            descriptor: Dict[str, object] = {
                "type": "object",
                "fields": {
                    key: cls._semantic_descriptor(
                        child,
                        expected_fields.get(key),
                        label=f"{label}.{key}",
                        require_approved_array_schema=require_approved_array_schema,
                        allow_missing_authrequest_headers=allow_missing_authrequest_headers,
                        allow_flat_authrequest_headers=allow_flat_authrequest_headers,
                        allow_flat_authrequest_form_fields=allow_flat_authrequest_form_fields,
                    )
                    for key, child in sorted(value.items())
                    if isinstance(key, str)
                },
                "additional_fields": False,
            }
            if isinstance(expected_descriptor, dict) and "required" in expected_descriptor:
                descriptor["required"] = expected_descriptor["required"]
            return descriptor
        if type_name == "array":
            if _is_authrequest_descriptor(expected_descriptor):
                if not _is_authrequest_value(
                    value,
                    allow_missing_headers=allow_missing_authrequest_headers,
                    allow_flat_headers=allow_flat_authrequest_headers,
                    allow_flat_form_fields=allow_flat_authrequest_form_fields,
                ):
                    raise ManifestGateError(
                        f"{label} does not match the approved authrequest shape"
                    )
                return copy.deepcopy(expected_descriptor)
            # Outside a live manifest probe the ordinary client still needs
            # to record the known signed-request response without treating
            # its positional string/string/list tuple as an unsafe mixed
            # array.  The route parser and storage allowlist perform the
            # subsequent method/origin/header checks.
            if (
                expected_descriptor is None
                and label.rsplit(".", 1)[-1] == "authrequest"
                and _is_authrequest_value(
                    value,
                    allow_missing_headers=allow_missing_authrequest_headers,
                    allow_flat_headers=allow_flat_authrequest_headers,
                    allow_flat_form_fields=allow_flat_authrequest_form_fields,
                )
            ):
                return {
                    "type": "array",
                    "items": {"type": "array", "items": "string"},
                }
            values = value if isinstance(value, (list, tuple)) else ()
            expected_items = None
            if isinstance(expected_descriptor, dict):
                if expected_descriptor.get("type") != "array":
                    raise ManifestGateError(f"{label} changed from its approved type")
                expected_items = expected_descriptor.get("items")
            if not values and expected_items is None and require_approved_array_schema:
                raise ManifestGateError(
                    f"{label} is an empty array without an approved item schema"
                )
            item_descriptors = [
                cls._semantic_descriptor(
                    child,
                    expected_items,
                    label=f"{label}[{index}]",
                    require_approved_array_schema=require_approved_array_schema,
                    allow_missing_authrequest_headers=allow_missing_authrequest_headers,
                    allow_flat_authrequest_headers=allow_flat_authrequest_headers,
                    allow_flat_authrequest_form_fields=allow_flat_authrequest_form_fields,
                )
                for index, child in enumerate(values)
            ]
            if not item_descriptors:
                item_descriptor = (
                    copy.deepcopy(expected_items)
                    if expected_items is not None
                    else {"type": "null"}
                )
            else:
                first = item_descriptors[0]
                if any(child != first for child in item_descriptors[1:]):
                    raise ManifestGateError("live response array contains mixed field types")
                item_descriptor = first
            descriptor = {"type": "array", "items": item_descriptor}
            if isinstance(expected_descriptor, dict) and "required" in expected_descriptor:
                descriptor["required"] = expected_descriptor["required"]
            return descriptor
        if isinstance(expected_descriptor, dict) and "required" in expected_descriptor:
            return {"type": type_name, "required": expected_descriptor["required"]}
        return type_name

    @classmethod
    def _semantic_field_types(
        cls,
        value: object,
        expected_fields: Optional[Dict[str, object]] = None,
        *,
        require_approved_array_schema: bool = False,
        allow_missing_authrequest_headers: bool = False,
        allow_flat_authrequest_headers: bool = False,
        allow_flat_authrequest_form_fields: bool = False,
    ) -> Dict[str, object]:
        if not isinstance(value, dict):
            return {
                "$value": cls._semantic_descriptor(
                    value,
                    require_approved_array_schema=require_approved_array_schema,
                    allow_missing_authrequest_headers=allow_missing_authrequest_headers,
                    allow_flat_authrequest_headers=allow_flat_authrequest_headers,
                    allow_flat_authrequest_form_fields=allow_flat_authrequest_form_fields,
                )
            }
        if any(not isinstance(key, str) for key in value):
            raise ManifestGateError("live object contains a non-string field name")
        expected_fields = expected_fields or {}
        return {
            key: cls._semantic_descriptor(
                child,
                expected_fields.get(key),
                label=f"live value.{key}",
                require_approved_array_schema=require_approved_array_schema,
                allow_missing_authrequest_headers=allow_missing_authrequest_headers,
                allow_flat_authrequest_headers=allow_flat_authrequest_headers,
                allow_flat_authrequest_form_fields=allow_flat_authrequest_form_fields,
            )
            for key, child in sorted(value.items())
            if isinstance(key, str)
        }

    @classmethod
    def _response_field_types(cls, value: object) -> Dict[str, object]:
        if isinstance(value, dict):
            return cls._field_types(value)
        return {"$value": cls._field_type(value)}

    def _semantic_contract_fields(
        self,
        contract_category: str,
        value: object,
        *,
        request: bool = False,
    ) -> Dict[str, object]:
        """Build a recursive descriptor using the approved route as context."""
        expected_fields: Optional[Dict[str, object]] = None
        if isinstance(self._manifest_probe_manifest, dict):
            endpoints = self._manifest_probe_manifest.get("endpoints")
            endpoint = endpoints.get(contract_category) if isinstance(endpoints, dict) else None
            key = "request_field_types" if request else "response_field_types"
            if isinstance(endpoint, dict) and isinstance(endpoint.get(key), dict):
                expected_fields = endpoint[key]
        return self._semantic_field_types(
            value,
            expected_fields,
            require_approved_array_schema=self._manifest_probe_manifest is not None,
            allow_missing_authrequest_headers=(
                contract_category == "osdownload" and not request
            ),
            allow_flat_authrequest_headers=(
                contract_category == "osdownload" and not request
            ),
            allow_flat_authrequest_form_fields=(
                contract_category == "osbegin" and not request
            ),
        )

    @staticmethod
    def _select_hook_call(callback: object, candidates: Tuple[Tuple[Tuple[object, ...], Dict[str, object]], ...]):
        """Select one callback shape without invoking or trusting hook metadata.

        The code object is used only to reject candidates that cannot bind.
        Once a candidate is selected, any ``TypeError`` raised by the callback
        body propagates directly and is never treated as a shape mismatch.
        In particular, no user-provided ``__signature__`` attribute is read.
        """

        for args, kwargs in candidates:
            bindable = AnyShareWebClient._hook_candidate_bindable(callback, args, kwargs)
            if bindable is not False:
                return args, kwargs
        raise TypeError("contract gate hook does not implement an approved contract")

    @staticmethod
    def _hook_callable_code(callback: object):
        """Return ``(code, function, bound_count)`` for ordinary Python hooks."""

        function = getattr(callback, "__func__", None)
        if function is not None:
            code = getattr(function, "__code__", None)
            return code, function, 1 if getattr(callback, "__self__", None) is not None else 0
        code = getattr(callback, "__code__", None)
        if code is not None:
            return code, callback, 0
        if callable(callback):
            call = getattr(type(callback), "__call__", None)
            code = getattr(call, "__code__", None)
            if code is not None:
                return code, call, 1
        return None, callback, 0

    @staticmethod
    def _hook_candidate_bindable(callback: object, args: Tuple[object, ...], kwargs: Dict[str, object]):
        """Conservatively bind a candidate using Python code-object metadata."""

        code, function, bound_count = AnyShareWebClient._hook_callable_code(callback)
        if code is None:
            # Extension/builtin callables do not expose a Python code object.
            # Select the canonical candidate once; invocation errors are not
            # retried and therefore cannot hide a callback-internal TypeError.
            return None
        positional_total = code.co_argcount - bound_count
        if positional_total < 0:
            return False
        positional_names = tuple(code.co_varnames[: code.co_argcount])
        user_positional_names = positional_names[bound_count:]
        posonly_count = getattr(code, "co_posonlyargcount", 0)
        user_posonly_count = max(0, posonly_count - bound_count)
        user_posonly_names = set(user_positional_names[:user_posonly_count])
        kwonly_start = code.co_argcount
        kwonly_names = tuple(
            code.co_varnames[kwonly_start : kwonly_start + code.co_kwonlyargcount]
        )
        varargs = bool(code.co_flags & 0x04)
        varkw = bool(code.co_flags & 0x08)
        if not varargs and len(args) > positional_total:
            return False
        supplied_positional_names = set(user_positional_names[: len(args)])
        for name in kwargs:
            if name in user_posonly_names:
                return False
            if name in supplied_positional_names:
                return False
            if name not in user_positional_names and name not in kwonly_names and not varkw:
                return False

        defaults = getattr(function, "__defaults__", ()) or ()
        default_start = code.co_argcount - len(defaults)
        for index in range(bound_count, code.co_argcount):
            name = positional_names[index]
            supplied = index < bound_count + len(args) or name in kwargs
            has_default = index >= default_start
            if not supplied and not has_default:
                return False
        kwdefaults = getattr(function, "__kwdefaults__", {}) or {}
        for name in kwonly_names:
            if name not in kwargs and name not in kwdefaults:
                return False
        return True

    @classmethod
    def _safe_hook_begin(
        cls,
        hook: object,
        *,
        endpoint_category: str,
        method: str,
        path_template: str,
        request_field_types: Dict[str, object],
        strict: bool = False,
    ) -> object:
        if hook is None:
            return None
        begin = getattr(hook, "begin", None)
        metadata = {
            "endpoint_category": endpoint_category,
            "method": method,
            "path_template": path_template,
            "request_field_types": dict(request_field_types),
            "request_field_names": sorted(request_field_types),
        }
        if callable(begin):
            if strict:
                candidates = (((metadata,), {}),)
            else:
                candidates = (
                    ((), metadata),
                    ((metadata,), {}),
                    (
                        (
                            endpoint_category,
                            method,
                            path_template,
                            dict(request_field_types),
                        ),
                        {},
                    ),
                    ((endpoint_category, method), {}),
                )
            args, kwargs = cls._select_hook_call(begin, candidates)
            return begin(*args, **kwargs)
        if strict:
            raise TypeError("evidence contract gate hook must expose begin(metadata)")
        if callable(hook):
            args, kwargs = cls._select_hook_call(
                hook,
                ((("begin", metadata), {}),),
            )
            return hook(*args, **kwargs)
        return None

    @classmethod
    def _safe_hook_finish(
        cls,
        hook: object,
        handle: object,
        *,
        endpoint_category: str,
        method: str,
        path_template: str,
        status_code: object,
        media_type: Optional[str],
        response_field_types: Dict[str, object],
        result: str,
    ) -> None:
        if hook is None:
            return
        metadata = {
            "endpoint_category": endpoint_category,
            "method": method,
            "path_template": path_template,
            "status_code": status_code
            if isinstance(status_code, int) and not isinstance(status_code, bool)
            else None,
            "media_type": media_type if isinstance(media_type, str) else None,
            "response_field_types": dict(response_field_types),
            "response_field_names": sorted(response_field_types),
            "additional_fields": False,
            "result": result if result in {"ok", "http_error", "protocol_error", "error"} else "error",
        }
        finish = getattr(hook, "finish", None)
        if callable(finish):
            candidates = (
                ((handle,), metadata),
                (
                    (handle, metadata),
                    {},
                ),
                (
                    (
                        handle,
                        metadata["result"],
                        metadata["status_code"],
                        dict(response_field_types),
                    ),
                    {},
                ),
                ((handle, metadata["result"], metadata["status_code"]), {}),
            )
            args, kwargs = cls._select_hook_call(finish, candidates)
            finish(*args, **kwargs)
            return
        if callable(hook):
            args, kwargs = cls._select_hook_call(
                hook,
                ((("finish", metadata), {}),),
            )
            hook(*args, **kwargs)

    def _record_physical_audit(
        self,
        *,
        endpoint_category: str,
        method: str,
        path_template: str,
        request_field_types: Dict[str, object],
        status_code: object,
        media_type: Optional[str],
        response_field_types: Dict[str, object],
        result: str,
        error_kind: Optional[str] = None,
    ) -> None:
        """Keep only structural request/response metadata in local memory."""
        _web_capability_guard()
        specs = _web_route_specs_entry()
        contract_category = specs.get(endpoint_category, (None, None, None))[2]
        try:
            _web_validate_route_binding_entry(
                endpoint_category,
                contract_category,
                method,
                path_template,
            )
        except Exception as exc:
            raise ManifestGateError("physical audit route binding is invalid") from exc
        record = {
            "endpoint_category": endpoint_category,
            "contract_category": contract_category,
            "method": method,
            "path_template": path_template,
            "request_field_types": dict(request_field_types),
            "status_code": status_code
            if isinstance(status_code, int) and not isinstance(status_code, bool)
            else None,
            "media_type": media_type if isinstance(media_type, str) else None,
            "response_field_types": dict(response_field_types),
            "request_field_names": sorted(request_field_types),
            "response_field_names": sorted(response_field_types),
            "additional_fields": False,
            "result": result if result in {"ok", "http_error", "protocol_error", "error"} else "error",
            "error_kind": error_kind,
        }
        # A live bootstrap returns this opaque run token separately from its
        # observations.  It lets the service bind the returned list to the
        # immutable physical-audit snapshot without exposing any request
        # values.  Ordinary runtime requests remain unscoped.
        if self._active_manifest_audit_token is not None:
            record["audit_run_token"] = self._active_manifest_audit_token
        with self._readonly_audit_lock:
            self._physical_audit_records.append(record)
            self._audit_records.append(record)

    def _route_spec(self, endpoint_category: str, path: str, method: str):
        """Resolve a route and reject caller-controlled path/method changes."""
        _web_capability_guard()
        if not isinstance(endpoint_category, str):
            raise ManifestGateError("AnyShare endpoint category is invalid")
        route = endpoint_category
        specs = _web_route_specs_entry()
        if route not in specs:
            # An explicitly supplied endpoint label is part of the semantic
            # descriptor.  Do not silently recover from a tampered label by
            # deriving a different route from the URL; that would let a
            # caller validate one contract while sending another request.
            raise ManifestGateError("AnyShare endpoint category is not approved")
        expected_method, expected_path, contract_category = specs[route]
        if method.upper() != expected_method:
            raise ManifestGateError("AnyShare endpoint method is not approved")
        parsed = urlparse(path)
        actual_path = parsed.path if parsed.scheme else path.split("?", 1)[0]
        if expected_path.startswith("/"):
            approved_paths = APPROVED_ENDPOINT_PATHS.get(contract_category, ())
            if actual_path not in approved_paths:
                raise ManifestGateError("AnyShare endpoint path is not approved")
        if route.startswith("storage_"):
            return route, OPAQUE_STORAGE_PATH_TEMPLATE, contract_category
        return route, expected_path or actual_path, contract_category

    @staticmethod
    def _header_name_is_safe(name: object) -> bool:
        return isinstance(name, str) and bool(
            re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name)
        )

    @staticmethod
    def _header_value_is_safe(value: object) -> bool:
        return isinstance(value, str) and not any(
            ord(character) < 0x20 or ord(character) == 0x7F for character in value
        )

    def _validate_signed_storage_request(
        self, route: str, url: str, headers: Optional[Mapping[str, str]]
    ) -> None:
        """Require manually approved origin/header policy for signed I/O."""
        if not isinstance(headers, Mapping):
            raise ManifestGateError("signed storage headers are not approved")
        forbidden = {
            "cookie", "host", "content-length", "proxy-authorization", "set-cookie",
            "connection", "keep-alive", "proxy-authenticate", "te", "trailer",
            "transfer-encoding", "upgrade", "forwarded", "via", "x-forwarded-for",
            "x-forwarded-host", "x-forwarded-port", "x-forwarded-proto", "x-real-ip",
        }
        for name, value in headers.items():
            if (
                not self._header_name_is_safe(name)
                or not self._header_value_is_safe(value)
                or name.casefold() in forbidden
                or name.casefold().startswith("proxy-")
            ):
                raise ManifestGateError("signed storage header is not approved")
        self._validate_signed_storage_origin(url)
        if not headers:
            return
        approved_headers = {value.casefold() for value in self.config.signed_header_allowlist}
        if not approved_headers:
            raise ManifestGateError("signed storage headers are not approved")
        seen_headers = set()
        for name, value in headers.items():
            normalized_name = name.casefold()
            if normalized_name in seen_headers:
                raise ManifestGateError("signed storage headers contain a duplicate name")
            seen_headers.add(normalized_name)
            if (
                not self._header_name_is_safe(name)
                or not self._header_value_is_safe(value)
                or normalized_name not in approved_headers
                or normalized_name in forbidden
                or normalized_name.startswith("proxy-")
            ):
                raise ManifestGateError("signed storage header is not approved")

    def _validate_signed_storage_origin(self, url: str) -> str:
        approved = getattr(self.config, "storage_allowlist_approved", False)
        if not approved:
            raise ManifestGateError("signed storage requires explicit origin approval")
        try:
            origin = _canonical_https_url_origin(url)
        except ValueError as exc:
            raise ManifestGateError("signed storage URL is not a safe HTTPS URL") from exc
        allowlisted = {value.casefold() for value in self.config.storage_origin_allowlist}
        if origin.casefold() not in allowlisted:
            raise ManifestGateError("signed storage origin is not approved")
        return origin

    def _validate_signed_form_request(
        self, url: str, form_fields: Optional[Mapping[str, str]]
    ) -> None:
        """Validate signed multipart fields before placing them in ``data``.

        Values are dynamic signatures and are intentionally never copied into
        the audit record.  Only the explicitly approved field names cross the
        evidence boundary.
        """
        if not isinstance(form_fields, Mapping):
            raise ManifestGateError("signed multipart form fields are not approved")
        self._validate_signed_storage_origin(url)
        approved_fields = set(self.config.signed_form_field_allowlist)
        if not approved_fields:
            raise ManifestGateError("signed multipart form fields are not approved")
        for name, value in form_fields.items():
            if (
                not isinstance(name, str)
                or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]*", name)
                or name not in approved_fields
                or not self._header_value_is_safe(value)
            ):
                raise ManifestGateError("signed multipart form field is not approved")

    def _validate_physical_url(
        self,
        route: str,
        url: str,
        headers: Optional[Dict[str, str]],
        form_fields: Optional[Dict[str, str]] = None,
    ) -> None:
        parsed = urlparse(url)
        if route == "storage_upload":
            self._validate_signed_form_request(url, form_fields)
            return
        if route == "storage_download":
            self._validate_signed_storage_request(route, url, headers)
            return
        try:
            origin = _canonical_https_url_origin(url)
        except ValueError as exc:
            raise ManifestGateError("AnyShare API URL is not a safe HTTPS URL") from exc
        if origin != self.config.server_url:
            raise ManifestGateError("AnyShare API URL origin is not the configured server")

    def _prepare_physical_request(
        self,
        method: str,
        url: str,
        *,
        endpoint_category: str,
        path_template: Optional[str] = None,
        payload: Optional[Mapping[str, object]] = None,
        params: Optional[Mapping[str, object]] = None,
        headers: Optional[Mapping[str, str]] = None,
        data: Optional[Mapping[str, str]] = None,
        files: Optional[Mapping[str, object]] = None,
    ) -> _PreparedPhysicalRequest:
        """Run one complete request preflight without using an HTTP session."""
        (
            payload_copy,
            params_copy,
            headers_copy,
            data_copy,
            files_copy,
        ) = self._validate_request_mappings(
            payload=payload,
            params=params,
            headers=headers,
            data=data,
            files=files,
        )
        route, expected_path, contract_category = self._route_spec(
            endpoint_category, path_template or url, method
        )
        if path_template is not None and expected_path and path_template != expected_path:
            raise ManifestGateError("physical request path template is not approved")
        safe_method = method.upper()
        self._assert_route_access(
            route,
            bootstrap=self._manifest_probe_depth > 0,
        )
        self._validate_physical_url(route, url, headers_copy, data_copy)
        storage = route.startswith("storage_")
        request_fields: Dict[str, object] = {}
        if payload_copy is not None:
            request_fields.update(payload_copy)
        if params_copy is not None:
            request_fields.update(params_copy)
        if data_copy is not None:
            request_fields.update(data_copy)
        if files_copy is not None:
            request_fields.update({name: b"" for name in files_copy})
        bootstrap_manifest = self._manifest_probe_manifest
        expected_request_fields: Optional[Dict[str, object]] = None
        if isinstance(bootstrap_manifest, dict):
            endpoints = bootstrap_manifest.get("endpoints")
            endpoint = endpoints.get(contract_category) if isinstance(endpoints, dict) else None
            if isinstance(endpoint, dict) and isinstance(endpoint.get("request_field_types"), dict):
                expected_request_fields = endpoint["request_field_types"]
        request_field_types = self._semantic_field_types(
            request_fields,
            expected_request_fields,
            require_approved_array_schema=bootstrap_manifest is not None,
        )
        # During the explicit bootstrap probe the request descriptor is itself
        # being observed.  Runtime calls, by contrast, must match the immutable
        # start contract before their session is allowed to send anything.
        if bootstrap_manifest is None and self._manifest_gate is not None and self._manifest_gate.state == "started":
            self._manifest_gate.validate_request(contract_category, request_fields)
        try:
            scheme, origin, normalized_path, normalized_query = _url_contract(url)
        except ValueError as exc:
            raise ManifestGateError("physical request URL descriptor is invalid") from exc
        prepared = _PreparedPhysicalRequest(
            route=route,
            expected_path=expected_path,
            contract_category=contract_category,
            safe_method=safe_method,
            request_fields=_freeze_request_value(request_fields),
            storage=storage,
            request_field_types=_freeze_request_value(request_field_types),
            payload=_freeze_request_value(payload_copy),
            params=_freeze_request_value(params_copy),
            headers=_freeze_request_value(headers_copy),
            data=_freeze_request_value(data_copy),
            files=_freeze_request_value(files_copy),
            scheme=scheme,
            origin=origin,
            normalized_path=normalized_path,
            normalized_query=normalized_query,
            descriptor_nonce=uuid.uuid4().hex,
            descriptor_token=self._physical_request_descriptor_token,
        )
        digest = _prepared_descriptor_digest(prepared)
        object.__setattr__(prepared, "descriptor_digest", digest)
        with self._physical_request_descriptor_lock:
            self._physical_request_descriptor_registry[prepared.descriptor_nonce] = (
                id(prepared),
                digest,
            )
        active_nonces = getattr(self._physical_request_descriptor_scope, "nonces", None)
        if isinstance(active_nonces, set):
            active_nonces.add(prepared.descriptor_nonce)
        return prepared

    def _validate_prepared_physical_request(
        self,
        prepared: _PreparedPhysicalRequest,
        method: str,
        url: str,
        *,
        endpoint_category: str,
        path_template: Optional[str],
        payload: Optional[Mapping[str, object]],
        params: Optional[Mapping[str, object]],
        headers: Optional[Mapping[str, str]],
        data: Optional[Mapping[str, str]],
        files: Optional[Mapping[str, object]],
        storage: bool,
    ) -> None:
        """Revalidate descriptor identity immediately before a physical send."""

        if type(prepared) is not _PreparedPhysicalRequest:
            raise ManifestGateError("prepared physical request is invalid")
        if prepared.descriptor_token is not self._physical_request_descriptor_token:
            raise ManifestGateError("prepared physical request is not owned by this client")
        self._validate_prepared_descriptor_registry(prepared)
        route, expected_path, contract_category = self._route_spec(
            endpoint_category, url, method
        )
        if (
            prepared.route != route
            or prepared.expected_path != expected_path
            or prepared.contract_category != contract_category
            or prepared.safe_method != method.upper()
            or (path_template is not None and path_template != expected_path)
        ):
            raise ManifestGateError("prepared physical request contract drifted")
        policy = self._route_policy(route)
        if policy.method != method.upper():
            raise ManifestGateError("prepared physical request method policy drifted")
        prepared_storage = bool(prepared.storage)
        if prepared_storage != route.startswith("storage_"):
            raise ManifestGateError("prepared physical request storage policy drifted")
        if storage and not prepared_storage:
            raise ManifestGateError("prepared physical request storage flag does not match route")
        self._assert_route_access(route, bootstrap=self._manifest_probe_depth > 0)

        try:
            scheme, origin, normalized_path, normalized_query = _url_contract(url)
        except ValueError as exc:
            raise ManifestGateError("physical request URL descriptor is invalid") from exc
        if (
            prepared.scheme != scheme
            or prepared.origin != origin
            or prepared.normalized_path != normalized_path
            or tuple(prepared.normalized_query) != normalized_query
        ):
            raise ManifestGateError("prepared physical request URL identity drifted")

        expected_headers = _thaw_request_value(prepared.headers)
        expected_data = _thaw_request_value(prepared.data)
        if expected_headers is not None and not isinstance(expected_headers, dict):
            raise ManifestGateError("prepared physical request headers are invalid")
        if expected_data is not None and not isinstance(expected_data, dict):
            raise ManifestGateError("prepared physical request form is invalid")
        self._validate_physical_url(route, url, expected_headers, expected_data)

        (
            payload_copy,
            params_copy,
            headers_copy,
            data_copy,
            files_copy,
        ) = self._validate_request_mappings(
            payload=payload,
            params=params,
            headers=headers,
            data=data,
            files=files,
        )
        supplied = (
            (payload_copy, _thaw_request_value(prepared.payload), "payload"),
            (params_copy, _thaw_request_value(prepared.params), "params"),
            (headers_copy, expected_headers, "headers"),
            (data_copy, expected_data, "data"),
            (files_copy, _thaw_request_value(prepared.files), "files"),
        )
        for actual, expected, label in supplied:
            if actual is not None and actual != expected:
                raise ManifestGateError(
                    f"prepared physical request {label} does not match the bound descriptor"
                )

        descriptor_fields = _thaw_request_value(prepared.request_fields)
        descriptor_types = _thaw_request_value(prepared.request_field_types)
        if not isinstance(descriptor_fields, dict) or not isinstance(descriptor_types, dict):
            raise ManifestGateError("prepared physical request field descriptors are invalid")
        fields: Dict[str, object] = {}
        for value in (
            _thaw_request_value(prepared.payload),
            _thaw_request_value(prepared.params),
            expected_data,
        ):
            if isinstance(value, dict):
                fields.update(value)
        frozen_files = _thaw_request_value(prepared.files)
        if isinstance(frozen_files, dict):
            fields.update({name: b"" for name in frozen_files})
        if fields != descriptor_fields:
            raise ManifestGateError("prepared physical request field descriptor drifted")
        expected_request_fields: Optional[Dict[str, object]] = None
        if isinstance(self._manifest_probe_manifest, dict):
            endpoints = self._manifest_probe_manifest.get("endpoints")
            endpoint = endpoints.get(contract_category) if isinstance(endpoints, dict) else None
            if isinstance(endpoint, dict) and isinstance(endpoint.get("request_field_types"), dict):
                expected_request_fields = endpoint["request_field_types"]
        recomputed_types = self._semantic_field_types(
            fields,
            expected_request_fields,
            require_approved_array_schema=self._manifest_probe_manifest is not None,
        )
        if recomputed_types != descriptor_types:
            raise ManifestGateError("prepared physical request field types drifted")

    def _validate_prepared_descriptor_registry(
        self, prepared: _PreparedPhysicalRequest
    ) -> None:
        """Check the private identity/nonce/digest capability registry."""

        nonce = prepared.descriptor_nonce
        if not isinstance(nonce, str) or not nonce:
            raise ManifestGateError("prepared physical request capability is invalid")
        digest = _prepared_descriptor_digest(prepared)
        if prepared.descriptor_digest != digest:
            raise ManifestGateError("prepared physical request descriptor digest drifted")
        with self._physical_request_descriptor_lock:
            entry = self._physical_request_descriptor_registry.get(nonce)
        if entry is None or entry[0] != id(prepared) or entry[1] != digest:
            raise ManifestGateError(
                "prepared physical request capability is unknown or already consumed"
            )

    def _consume_prepared_descriptor(
        self, prepared: _PreparedPhysicalRequest
    ) -> None:
        """Atomically consume a descriptor immediately before network I/O."""

        nonce = prepared.descriptor_nonce
        digest = _prepared_descriptor_digest(prepared)
        with self._physical_request_descriptor_lock:
            entry = self._physical_request_descriptor_registry.get(nonce)
            if (
                entry is None
                or entry[0] != id(prepared)
                or entry[1] != digest
                or prepared.descriptor_digest != digest
            ):
                raise ManifestGateError(
                    "prepared physical request capability is unknown or already consumed"
                )
            del self._physical_request_descriptor_registry[nonce]

    def _revoke_prepared_descriptor(
        self, prepared: Optional[_PreparedPhysicalRequest]
    ) -> None:
        """Drop a descriptor when a caller-owned preflight never reaches send."""

        if not isinstance(prepared, _PreparedPhysicalRequest):
            return
        nonce = prepared.descriptor_nonce
        if not isinstance(nonce, str) or not nonce:
            return
        with self._physical_request_descriptor_lock:
            self._physical_request_descriptor_registry.pop(nonce, None)
        active_nonces = getattr(self._physical_request_descriptor_scope, "nonces", None)
        if isinstance(active_nonces, set):
            active_nonces.discard(nonce)

    def _preflight_request(
        self,
        method: str,
        path: str,
        *,
        endpoint_category: Optional[str] = None,
        payload: Optional[Mapping[str, object]] = None,
        params: Optional[Mapping[str, object]] = None,
        headers: Optional[Mapping[str, str]] = None,
        data: Optional[Mapping[str, str]] = None,
        files: Optional[Mapping[str, object]] = None,
    ) -> _PreparedPhysicalRequest:
        """Validate and copy a request before ``_session_or_authenticate``."""
        candidate_route = endpoint_category
        request_fields: Dict[str, object] = {}
        try:
            if candidate_route is None:
                candidate_route = self._endpoint_category_for_path(path, method)
            url = self._url(path)
            return self._prepare_physical_request(
                method,
                url,
                endpoint_category=candidate_route,
                payload=payload,
                params=params,
                headers=headers,
                data=data,
                files=files,
            )
        except Exception as exc:
            self._handle_preflight_failure(
                exc,
                endpoint_category=candidate_route,
                method=method,
                path_template=None,
                request_fields=request_fields,
            )
        raise AssertionError("unreachable")

    def _physical_request(self, *args, **kwargs):
        """Run one physical request with an always-revoked descriptor scope.

        Preflight creates a one-shot descriptor before the adapter call.  Any
        failure before that call (including a hook, sink, route, or descriptor
        check) must consume the nonce as well; otherwise a failed preflight
        leaves a replayable capability in the process.  The thread-local set
        also makes nested authentication requests safe.
        """

        scope = self._physical_request_descriptor_scope
        marker = object()
        previous = getattr(scope, "nonces", marker)
        scope.nonces = set()
        prepared_request = kwargs.get("prepared_request")
        if prepared_request is not None:
            nonce = getattr(prepared_request, "descriptor_nonce", None)
            if isinstance(nonce, str) and nonce:
                scope.nonces.add(nonce)
        try:
            return self._physical_request_impl(*args, **kwargs)
        finally:
            nonces = tuple(getattr(scope, "nonces", ()))
            with self._physical_request_descriptor_lock:
                for nonce in nonces:
                    self._physical_request_descriptor_registry.pop(nonce, None)
            if previous is marker:
                try:
                    del scope.nonces
                except AttributeError:
                    pass
            else:
                scope.nonces = previous

    def _physical_request_impl(
        self,
        session,
        method: str,
        url: str,
        *,
        endpoint_category: str,
        path_template: Optional[str] = None,
        operation: Optional[str] = None,
        payload: Optional[Mapping[str, object]] = None,
        params: Optional[Mapping[str, object]] = None,
        headers: Optional[Mapping[str, str]] = None,
        data: Optional[Mapping[str, str]] = None,
        files: Optional[Mapping[str, object]] = None,
        allow_redirects: bool = False,
        parse_json: bool = False,
        storage: bool = False,
        defer_finalize: bool = False,
        allow_error_statuses: bool = False,
        allow_auth_recovery: bool = False,
        read_binary: bool = False,
        stream: bool = False,
        prepared_request: Optional[_PreparedPhysicalRequest] = None,
    ):
        """Perform one narrow physical request and gate before business use."""
        route: object = endpoint_category
        expected_path: Optional[str] = None
        contract_category: Optional[str] = None
        safe_method = self._safe_audit_method(method)
        request_fields: Dict[str, object] = {}
        request_field_types: Dict[str, object] = {}
        hook = self._contract_gate_hook
        hook_handle = None
        audit_hook = self._readonly_audit_hook
        audit_handle = None
        physical_sink = self._physical_audit_sink
        physical_sink_handle = None
        physical_sink_finished = False
        # The boolean argument is intentionally only a requester's hint.  It
        # becomes effective for an active gate only while this instance owns
        # its private recovery permit and state.
        allow_auth_recovery = bool(
            allow_auth_recovery and self._auth_recovery_is_active()
        )
        self._assert_physical_audit_binding()
        try:
            self._require_physical_audit_sink()
            if self._physical_evidence_mode() and (hook is not None or audit_hook is not None):
                raise ManifestGateError(
                    "evidence mode disables external physical-audit hooks"
                )
            if self._physical_evidence_mode() and allow_redirects:
                raise ManifestGateError(
                    "evidence physical requests must disable redirects"
                )
            if prepared_request is None:
                prepared_request = self._prepare_physical_request(
                    method,
                    url,
                    endpoint_category=endpoint_category,
                    path_template=path_template,
                    payload=payload,
                    params=params,
                    headers=headers,
                    data=data,
                    files=files,
                )
            self._validate_prepared_physical_request(
                prepared_request,
                method,
                url,
                endpoint_category=endpoint_category,
                path_template=path_template,
                payload=payload,
                params=params,
                headers=headers,
                data=data,
                files=files,
                storage=storage,
            )
            (
                route,
                expected_path,
                contract_category,
                safe_method,
                request_fields,
                prepared_storage,
                request_field_types,
            ) = prepared_request
            payload = _thaw_request_value(prepared_request.payload)
            params = _thaw_request_value(prepared_request.params)
            headers = _thaw_request_value(prepared_request.headers)
            data = _thaw_request_value(prepared_request.data)
            files = _thaw_request_value(prepared_request.files)
            request_fields = _thaw_request_value(prepared_request.request_fields)
            request_field_types = _thaw_request_value(prepared_request.request_field_types)
            storage = bool(storage or prepared_storage)
            policy = self._route_policy(route)
            safe_operation = operation or policy.operation
            allowed_operations = {policy.operation}
            # The old OAuth façade uses one redacted ``auth`` hook label for
            # every concrete authentication route.  It remains a hook-only
            # alias; the durable sink always receives the concrete policy op.
            if isinstance(route, str) and route.startswith("auth."):
                allowed_operations.add("auth")
            # The intentionally narrow read-only façade reuses the observed
            # dir/list and osdownload HTTP routes for metadata/content reads;
            # these are semantic caller labels, not alternate physical route
            # policies.  No arbitrary operation is accepted here.
            allowed_operations.update(
                {
                    "metadata_read"
                    if route == "directory_list"
                    else "content_download"
                    if route == "osdownload"
                    else "content_read"
                    if route == "storage_download"
                    else "__no_alias__"
                }
            )
            if safe_operation not in allowed_operations:
                raise ManifestGateError("physical request operation is not approved for its route")
            physical_operation = policy.operation
            hook_handle = self._safe_hook_begin(
                hook,
                endpoint_category=route,
                method=safe_method,
                path_template=expected_path,
                request_field_types=request_field_types,
                strict=self._physical_evidence_mode(),
            )
            if audit_hook is not None:
                audit_handle = audit_hook.begin(safe_operation, safe_method)
        except Exception as exc:
            self._handle_preflight_failure(
                exc,
                endpoint_category=route,
                method=method,
                path_template=expected_path,
                request_fields=request_fields,
            )
        if self._physical_audit_required and physical_sink is None:
            gate = self._manifest_gate
            if isinstance(gate, ManifestGate) and gate.state == "started":
                gate.fail_closed("durable physical HTTP audit sink is missing")
            raise ManifestGateError("durable physical HTTP audit sink is missing")
        if physical_sink is not None:
            try:
                self._assert_physical_audit_binding()
                physical_sink_handle = self._invoke_physical_sink(
                    "begin",
                    endpoint_category=route,
                    operation=physical_operation,
                    method=policy.method,
                    side_effecting=policy.side_effecting,
                )
            except Exception as exc:
                if self._physical_audit_required:
                    gate = self._manifest_gate
                    if isinstance(gate, ManifestGate) and gate.state == "started":
                        gate.fail_closed("durable physical HTTP audit begin failed")
                    raise ManifestGateError(
                        "durable physical HTTP audit begin failed"
                    ) from exc
                # An optional diagnostic sink must not change Phase 1 client
                # behavior.  Evidence services always use required=True.
                physical_sink = None
        bootstrap_manifest = self._manifest_probe_manifest
        try:
            request_kwargs: Dict[str, object] = {
                "timeout": self.config.timeout_seconds,
                "allow_redirects": bool(allow_redirects),
            }
            if payload is not None:
                request_kwargs["json"] = payload
            if params is not None:
                request_kwargs["params"] = params
            if headers is not None:
                request_kwargs["headers"] = headers
            if data is not None:
                request_kwargs["data"] = data
            if files is not None:
                request_kwargs["files"] = files
            if stream:
                request_kwargs["stream"] = True
            if storage:
                request_kwargs["verify"] = self.config.verify
            # Sink callbacks and test seams execute between begin and the
            # adapter call.  Recheck both the service-owned binding and the
            # complete URL descriptor at this final pre-network boundary.
            self._assert_physical_audit_binding()
            self._validate_prepared_physical_request(
                prepared_request,
                safe_method,
                url,
                endpoint_category=route,
                path_template=expected_path,
                payload=payload,
                params=params,
                headers=headers,
                data=data,
                files=files,
                storage=storage,
            )
            request_kwargs["allow_redirects"] = False if self._physical_evidence_mode() else bool(allow_redirects)
            # Consume the private descriptor only after every mutable hook and
            # sink binding has been rechecked, and immediately before the
            # adapter call.  A retry therefore needs a freshly prepared
            # descriptor; dataclass/copy/deepcopy/cross-client clones cannot
            # reach this network boundary.
            self._consume_prepared_descriptor(prepared_request)
            response = session.request(safe_method, url, **request_kwargs)
            status_code = getattr(response, "status_code", None)
            media_type = self._response_media_type(response)
            deferred_http_error = (
                allow_error_statuses
                and defer_finalize
                and isinstance(status_code, int)
                and not isinstance(status_code, bool)
                and not 200 <= status_code < 300
            )
            bootstrap_non_allowed_status = False
            if bootstrap_manifest is not None and isinstance(status_code, int) and not isinstance(status_code, bool):
                endpoints = bootstrap_manifest.get("endpoints")
                endpoint = endpoints.get(contract_category) if isinstance(endpoints, dict) else None
                allowed_statuses = endpoint.get("allowed_statuses") if isinstance(endpoint, dict) else None
                if isinstance(allowed_statuses, list):
                    bootstrap_non_allowed_status = (
                        status_code not in allowed_statuses and status_code not in (401, 403)
                    )
            if bootstrap_non_allowed_status:
                # A bootstrap response with a status outside the approved
                # route statuses is an HTTP failure.  Leave it deferred for
                # the caller's one terminal audit so this branch cannot turn
                # a 500/302 into a manifest/protocol error.
                if (
                    self._manifest_gate is not None
                    and self._manifest_gate.state == "started"
                ):
                    self._manifest_gate.fail_closed(
                        "AnyShare bootstrap status is outside the approved contract"
                    )
                if not defer_finalize:
                    raise _HTTPStatusError(
                        f"AnyShare endpoint failed with HTTP {status_code}"
                    )
            elif (
                bootstrap_manifest is None
                and self._manifest_gate is not None
                and self._manifest_gate.state == "started"
                and isinstance(status_code, int)
                and not isinstance(status_code, bool)
            ):
                # A running evidence gate may remain open only for the first
                # 401/403 from the original API request, while its bounded
                # refresh/reauth state machine runs.  Every other status
                # outside the immutable route status allowlist closes the
                # gate immediately, including deferred 3xx/4xx/5xx values.
                allowed_statuses = None
                snapshot = self._manifest_gate.start_snapshot
                if snapshot is not None:
                    try:
                        endpoint = snapshot.manifest["endpoints"][contract_category]
                        if isinstance(endpoint, dict):
                            allowed_statuses = endpoint.get("allowed_statuses")
                    except (KeyError, TypeError):
                        allowed_statuses = None
                status_is_contract = (
                    isinstance(allowed_statuses, list)
                    and status_code in allowed_statuses
                )
                auth_signal_allowed = self._auth_recovery_signal_allowed(
                    route, status_code
                ) and allow_auth_recovery
                refresh_failure_allowed = self._auth_recovery_refresh_allowed(route) and allow_auth_recovery
                if not status_is_contract and not auth_signal_allowed and not refresh_failure_allowed:
                    self._manifest_gate.fail_closed(
                        "AnyShare response status is outside the approved contract"
                    )
            elif (
                self._manifest_gate is not None
                and self._manifest_gate.state == "started"
                and status_code not in (401, 403)
                and not deferred_http_error
            ):
                self._observe_manifest_mid_run()
                if not self._auth_recovery_refresh_allowed(route):
                    self._manifest_gate.validate_http_response(
                        contract_category, status_code, media_type
                    )
            elif bootstrap_manifest is not None:
                try:
                    validate_endpoint_response(
                        bootstrap_manifest,
                        contract_category,
                        None,
                        status_code=status_code,
                        media_type=media_type,
                        validate_body=False,
                    )
                except Exception as exc:
                    raise ManifestGateError("live manifest HTTP response validation failed") from exc
            if not isinstance(status_code, int) or isinstance(status_code, bool):
                raise _ProtocolResponseError(
                    "AnyShare endpoint returned an invalid HTTP status"
                )
            value = None
            response_field_types: Dict[str, object] = {}
            status_is_acceptable = not bootstrap_non_allowed_status and (
                status_code in policy.allowed_statuses
            )
            status_is_auth_failure = allow_error_statuses and status_code in (401, 403)
            deferred_noncontract_http_error = deferred_http_error and not status_is_acceptable
            if not status_is_acceptable and not deferred_noncontract_http_error:
                # Deferred callers (authentication and the read-only bridge)
                # receive non-contract responses so they can record one
                # terminal http_error audit.  They must not parse them.
                raise _HTTPStatusError(
                    f"AnyShare endpoint returned a non-contract HTTP status {status_code}"
                )
            elif deferred_noncontract_http_error:
                value = None
                response_field_types = {}
            elif parse_json:
                try:
                    value = response.json()
                except (ValueError, TypeError) as exc:
                    # Keep the public RuntimeError-compatible failure type,
                    # but preserve the protocol-error classification for the
                    # physical audit (including JSONDecodeError, a
                    # ValueError subclass).
                    raise _ProtocolResponseError(
                        "AnyShare endpoint returned non-JSON content"
                    ) from exc
                except Exception:
                    raise
                expected_response_fields: Optional[Dict[str, object]] = None
                if isinstance(bootstrap_manifest, dict):
                    endpoints = bootstrap_manifest.get("endpoints")
                    endpoint = endpoints.get(contract_category) if isinstance(endpoints, dict) else None
                    if isinstance(endpoint, dict) and isinstance(endpoint.get("response_field_types"), dict):
                        expected_response_fields = endpoint["response_field_types"]
                response_field_types = self._semantic_field_types(
                    value,
                    expected_response_fields,
                    require_approved_array_schema=bootstrap_manifest is not None,
                    allow_missing_authrequest_headers=(contract_category == "osdownload"),
                    allow_flat_authrequest_headers=(contract_category == "osdownload"),
                    allow_flat_authrequest_form_fields=(contract_category == "osbegin"),
                )
                self._validate_contract_response(route, response, value)
            elif read_binary:
                try:
                    value = response.content
                except Exception:
                    raise
                if not isinstance(value, bytes):
                    raise _ProtocolResponseError(
                        "AnyShare storage response returned non-bytes content"
                    )
                response_field_types = {"$value": "bytes"}
            elif 300 <= status_code < 400:
                # Redirect stages are HTML transport responses; the
                # response semantic observable is the non-sensitive header
                # name/type, never the dynamic target value.
                response_headers = getattr(response, "headers", {}) or {}
                try:
                    location = response_headers.get("Location")
                except Exception as exc:
                    raise _ProtocolResponseError(
                        "AnyShare redirect response headers could not be read"
                    ) from exc
                if (
                    policy.operation
                    in {"auth.login", "auth.authorize", "auth.verifier", "auth.consent", "auth.code"}
                    and status_code in policy.allowed_statuses
                    and not defer_finalize
                    and (not isinstance(location, str) or not location)
                ):
                    # The 302 is still a physical HTTP fact.  Missing the
                    # required Location header is a protocol-contract failure,
                    # so the audit must retain status=302 with protocol_error
                    # instead of relabelling it as an HTTP status failure.
                    raise _ProtocolResponseError(
                        "AnyShare redirect response omitted Location"
                    )
                if isinstance(location, str):
                    response_field_types = {"Location": "string"}
            def finalize(
                result: str = "ok",
                fields: Optional[Dict[str, object]] = None,
                error_kind: Optional[str] = None,
            ) -> None:
                nonlocal physical_sink, physical_sink_finished
                if physical_sink_finished:
                    return
                final_fields = fields or response_field_types
                if (
                    result == "ok"
                    and policy.operation
                    in {"auth.login", "auth.authorize", "auth.verifier", "auth.consent", "auth.code"}
                    and isinstance(status_code, int)
                    and not isinstance(status_code, bool)
                    and status_code in policy.allowed_statuses
                    and "Location" not in final_fields
                ):
                    # A deferred caller can only claim a successful OAuth
                    # redirect after the required Location header has been
                    # observed.  Keep the HTTP status while recording the
                    # protocol contract failure.
                    result = "protocol_error"
                    error_kind = "protocol_error"
                terminal_result = result
                terminal_error_kind = error_kind
                # A deferred caller may only claim success when the observed
                # status is one of this concrete route's exact contract
                # statuses.  Otherwise close the physical row as an HTTP
                # failure, retaining the real status and avoiding a sink
                # rejection that would leave the attempt incomplete.
                if terminal_result == "ok" and (
                    not isinstance(status_code, int)
                    or isinstance(status_code, bool)
                    or status_code not in policy.allowed_statuses
                ):
                    terminal_result = "http_error"
                    terminal_error_kind = "http_error"
                if terminal_error_kind is None and terminal_result == "http_error":
                    terminal_error_kind = "http_error"
                if physical_sink is not None:
                    try:
                        self._invoke_physical_sink(
                            "finish",
                            physical_sink_handle,
                            result=terminal_result,
                            status_code=status_code
                            if isinstance(status_code, int) and not isinstance(status_code, bool)
                            else None,
                            error_kind=terminal_error_kind,
                        )
                    except Exception as exc:
                        physical_sink_finished = True
                        if self._physical_audit_required:
                            gate = self._manifest_gate
                            if isinstance(gate, ManifestGate) and gate.state == "started":
                                gate.fail_closed("durable physical HTTP audit finish failed")
                            raise ManifestGateError(
                                "durable physical HTTP audit finish failed"
                            ) from exc
                        # Optional diagnostics must never alter ordinary
                        # Phase 1 behavior when their terminal write fails.
                        physical_sink = None
                    else:
                        self._track_physical_attempt(physical_sink_handle)
                physical_sink_finished = True
                self._record_physical_audit(
                    endpoint_category=route,
                    method=safe_method,
                    path_template=expected_path,
                    request_field_types=request_field_types,
                    status_code=status_code,
                    media_type=media_type,
                    response_field_types=final_fields,
                    result=terminal_result,
                    error_kind=terminal_error_kind,
                )
                self._safe_hook_finish(
                    hook,
                    hook_handle,
                    endpoint_category=route,
                    method=safe_method,
                    path_template=expected_path,
                    status_code=status_code,
                    media_type=media_type,
                    response_field_types=final_fields,
                    result=terminal_result,
                )
                if audit_hook is not None:
                    audit_hook.finish(audit_handle, terminal_result, status_code)

            if not defer_finalize:
                finalize("ok")
            return (response, value, finalize) if defer_finalize else (response, value)
        except Exception as exc:
            response_object = locals().get("response")
            try:
                status_code = getattr(response_object, "status_code", None)
            except Exception:
                # A response whose status cannot be read is itself a
                # protocol/body-read terminal.  Do not let a second
                # status-property exception bypass the durable sink.
                status_code = None
            media_type = self._response_media_type(response_object)
            result = (
                "protocol_error"
                if isinstance(exc, (_ProtocolResponseError, ValueError, TypeError, ManifestGateError))
                else "error"
            )
            if isinstance(exc, _HTTPStatusError):
                result = "http_error"
            elif isinstance(status_code, int) and not isinstance(status_code, bool) and status_code >= 300:
                try:
                    status_is_contract = status_code in policy.allowed_statuses
                except (AttributeError, TypeError):
                    status_is_contract = False
                if not status_is_contract:
                    result = "http_error"
            # A received contract status with a malformed protocol/header
            # value is not an HTTP failure.  Preserve body-read failures for
            # 2xx as ``error/body_read``; all other contract-status exceptions
            # use the explicit protocol-error terminal.
            if (
                isinstance(status_code, int)
                and not isinstance(status_code, bool)
                and result == "error"
            ):
                try:
                    status_is_contract = status_code in policy.allowed_statuses
                except (AttributeError, TypeError):
                    status_is_contract = False
                if status_is_contract and not (
                    200 <= status_code < 300 and isinstance(exc, OSError)
                ):
                    result = "protocol_error"
            failure_reason = (
                f"AnyShare {route} response protocol validation failed"
                if result == "protocol_error"
                else f"AnyShare {route} response could not be read"
            )
            gate_closed = self._close_response_gate(
                failure_reason, result, route=route
            )
            error_kind = self._physical_error_kind(exc, result)
            if status_code is None and error_kind == "body_read":
                # An OSError without a received response is a transport
                # failure, not proof that an HTTP body was read.  Reserve the
                # body_read fact for a physically received response status.
                error_kind = "error"
            if status_code is None and error_kind in {
                "timeout",
                "connection_error",
                "connection_reset",
                "network_timeout",
                "network_transient",
                "response_loss",
                "response_lost",
            }:
                # Preserve the raw transport fact for evidence.py instead of
                # collapsing every exception to the generic ``error`` label.
                result = error_kind
            if physical_sink is not None and not physical_sink_finished:
                outcome_pending = (
                    "unknown"
                    if status_code is None
                    and self._physical_route_side_effecting(route)
                    and result
                    in {
                        "timeout",
                        "connection_error",
                        "connection_reset",
                        "network_timeout",
                        "network_transient",
                        "response_loss",
                        "response_lost",
                        "unknown",
                        "outcome_unknown",
                        "pending_unknown",
                    }
                    else None
                )
                try:
                    self._invoke_physical_sink(
                        "finish",
                        physical_sink_handle,
                        result=result,
                        status_code=status_code
                        if isinstance(status_code, int) and not isinstance(status_code, bool)
                        else None,
                        error_kind=error_kind,
                        outcome_pending=outcome_pending,
                    )
                except Exception as sink_exc:
                    physical_sink_finished = True
                    if self._physical_audit_required:
                        gate = self._manifest_gate
                        if isinstance(gate, ManifestGate) and gate.state == "started":
                            gate.fail_closed("durable physical HTTP audit finish failed")
                        raise ManifestGateError(
                            "durable physical HTTP audit finish failed"
                        ) from sink_exc
                else:
                    self._track_physical_attempt(physical_sink_handle)
                    physical_sink_finished = True
            self._record_physical_audit(
                endpoint_category=route,
                method=safe_method,
                path_template=expected_path,
                request_field_types=request_field_types,
                status_code=status_code,
                media_type=media_type,
                response_field_types={},
                result=result,
                error_kind=error_kind,
            )
            self._safe_hook_finish(
                hook,
                hook_handle,
                endpoint_category=route,
                method=safe_method,
                path_template=expected_path,
                status_code=status_code,
                media_type=media_type,
                response_field_types={},
                result=result,
            )
            if audit_hook is not None:
                audit_hook.finish(audit_handle, result, status_code if isinstance(status_code, int) else None)
            if gate_closed and result == "protocol_error":
                raise ManifestGateError(failure_reason) from exc
            raise

    def authenticate(self) -> None:
        self._assert_route_access(
            "auth.login",
            bootstrap=self._manifest_probe_depth > 0,
        )
        session = self._new_session()
        session.headers.update({"User-Agent": "anyshare-sync-probe/0.2"})

        login, finish_login = self._audited_request(
            session,
            "GET",
            self._url("/anyshare/oauth2/login"),
            operation="auth",
            endpoint_category="auth.login",
            params={"lang": "zh-cn", "redirect": "/anyshare/zh-cn/homepage"},
            allow_redirects=False,
            timeout=self.config.timeout_seconds,
        )
        try:
            self._raise(login, "start OAuth login", allow_redirect=True)
            authorization_url = self._location(login)
        except Exception:
            self._finish_failed_audit(finish_login, login, protocol_failure=True)
            raise
        finish_login("ok")

        authorize, finish_authorize = self._audited_request(
            session,
            "GET",
            authorization_url,
            operation="auth",
            endpoint_category="auth.authorize",
            allow_redirects=False,
            timeout=self.config.timeout_seconds,
        )
        try:
            self._raise(authorize, "request OAuth challenge", allow_redirect=True)
            signin_url = self._location(authorize)
        except Exception:
            self._finish_failed_audit(finish_authorize, authorize, protocol_failure=True)
            raise
        finish_authorize("ok")

        signin, finish_signin_page = self._audited_request(
            session,
            "GET",
            signin_url,
            operation="auth",
            endpoint_category="auth.signin",
            allow_redirects=False,
            timeout=self.config.timeout_seconds,
        )
        try:
            self._raise(signin, "load sign-in page")
        except Exception:
            self._finish_failed_audit(finish_signin_page, signin)
            raise
        try:
            signin_page = signin.text
        except Exception as exc:
            self._response_failure(
                finish_signin_page,
                "AnyShare sign-in page response could not be read",
                exc,
                result="error",
            )
        try:
            signin_state = self._parse_next_data(signin_page)
            # The parsed page state is the semantic response consumed below;
            # validate it against the active route contract before reading
            # challenge/csrf/device fields from it.
            self._validate_contract_response("auth.signin", signin, signin_state)
            props = signin_state.get("props", {}).get("pageProps", {})
            challenge = props.get("challenge") or props.get("login_challenge")
            csrf_token = props.get("csrftoken") or props.get("csrfToken")
            device = props.get("device") or {
                "name": "web",
                "description": "web",
                "client_type": "web",
                "udids": [],
            }
            if not challenge or not csrf_token:
                raise RuntimeError("AnyShare sign-in page no longer exposes challenge/csrftoken")
        except Exception as exc:
            self._response_failure(
                finish_signin_page,
                "AnyShare sign-in page protocol validation failed",
                exc,
            )
        try:
            signin_page_fields = self._semantic_contract_fields(
                "auth_signin_page", signin_state
            )
        except Exception as exc:
            self._response_failure(
                finish_signin_page,
                "AnyShare sign-in page protocol validation failed",
                exc,
            )
        finish_signin_page("ok", signin_page_fields)

        signin_response, finish_signin = self._audited_request(
            session,
            "POST",
            self._url("/oauth2/signin"),
            operation="auth",
            endpoint_category="auth.signin_submit",
            json={
                "_csrf": csrf_token,
                "challenge": challenge,
                "account": self.config.username,
                "password": self._encrypt_password(),
                "vcode": {"id": "", "content": ""},
                "dualfactorauthinfo": {"validcode": {"vcode": ""}, "OTP": {"OTP": ""}},
                "remember": True,
                "device": device,
            },
            allow_redirects=False,
            timeout=self.config.timeout_seconds,
        )
        try:
            self._raise(signin_response, "submit OAuth sign-in")
        except Exception:
            self._finish_failed_audit(finish_signin, signin_response)
            raise
        try:
            signin_payload = signin_response.json()
        except (ValueError, TypeError) as exc:
            self._response_failure(
                finish_signin,
                "AnyShare sign-in response protocol validation failed",
                RuntimeError("sign-in response returned non-JSON content"),
            )
        except Exception as exc:
            self._response_failure(
                finish_signin,
                "AnyShare sign-in response could not be read",
                exc,
                result="error",
            )
        try:
            if not isinstance(signin_payload, dict):
                raise RuntimeError("sign-in response returned non-object JSON")
            self._validate_contract_response("auth.signin_submit", signin_response, signin_payload)
            redirect = signin_payload.get("redirect")
            if not redirect:
                raise RuntimeError("AnyShare sign-in response omitted redirect")
        except Exception as exc:
            self._response_failure(
                finish_signin,
                "AnyShare sign-in response protocol validation failed",
                exc,
            )
        try:
            signin_submit_fields = self._semantic_contract_fields(
                "auth.signin_submit", signin_payload
            )
        except Exception as exc:
            self._response_failure(
                finish_signin,
                "AnyShare sign-in response protocol validation failed",
                exc,
            )
        finish_signin("ok", signin_submit_fields)

        login_verifier, finish_verifier = self._audited_request(
            session,
            "GET",
            redirect,
            operation="auth",
            endpoint_category="auth.verifier",
            allow_redirects=False,
            timeout=self.config.timeout_seconds,
        )
        try:
            self._raise(login_verifier, "exchange login verifier", allow_redirect=True)
            consent_url = self._location(login_verifier)
        except Exception:
            self._finish_failed_audit(finish_verifier, login_verifier, protocol_failure=True)
            raise
        finish_verifier("ok")

        consent, finish_consent = self._audited_request(
            session,
            "GET",
            consent_url,
            operation="auth",
            endpoint_category="auth.consent",
            allow_redirects=False,
            timeout=self.config.timeout_seconds,
        )
        try:
            self._raise(consent, "approve OAuth consent", allow_redirect=True)
            consent_verifier_url = self._location(consent)
        except Exception:
            self._finish_failed_audit(finish_consent, consent, protocol_failure=True)
            raise
        finish_consent("ok")

        authorization_code, finish_authorization_code = self._audited_request(
            session,
            "GET",
            consent_verifier_url,
            operation="auth",
            endpoint_category="auth.code",
            allow_redirects=False,
            timeout=self.config.timeout_seconds,
        )
        try:
            self._raise(
                authorization_code,
                "issue authorization code",
                allow_redirect=True,
                allow_redirect_statuses=(302, 303),
            )
            callback_url = self._location(authorization_code)
        except Exception:
            self._finish_failed_audit(
                finish_authorization_code, authorization_code, protocol_failure=True
            )
            raise
        finish_authorization_code("ok")

        callback, finish_callback = self._audited_request(
            session,
            "GET",
            callback_url,
            operation="auth",
            endpoint_category="auth.callback",
            allow_redirects=False,
            timeout=self.config.timeout_seconds,
        )
        try:
            self._raise(callback, "exchange authorization code")
            access_token = session.cookies.get("client.oauth2_token")
            if not access_token:
                raise RuntimeError("AnyShare callback did not issue client.oauth2_token")
        except Exception:
            self._finish_failed_audit(finish_callback, callback)
            raise
        finish_callback("ok")

        session.headers["Authorization"] = f"Bearer {access_token}"
        self._session = session
        self._access_token = access_token

    def status(self) -> Dict[str, object]:
        libraries = self._request_json_value("GET", "/api/efast/v1/owned-doc-lib")
        quota = self._request_json("GET", "/api/efast/v1/quota/user")
        root_listing = self.list_dir(self.config.root_docid)
        allocated = int(quota.get("allocated", 0))
        used = int(quota.get("used", 0))
        free = max(allocated - used, 0)
        library_items = libraries if isinstance(libraries, list) else libraries.get("items", [])
        return {
            "backend": "anyshare-web-api",
            "server_origin": self._server_origin(),
            "root_docid": self.config.root_docid,
            "tls_verification": self.config.verify is not False,
            "library_count": len(library_items),
            "quota_allocated": allocated,
            "quota_used": used,
            "quota_free": free,
            "quota_ok": free >= self.config.min_free_bytes,
            "root_dirs": len(root_listing.get("dirs", [])),
            "root_files": len(root_listing.get("files", [])),
        }

    def run_root_fingerprint(self) -> str:
        """Return the non-secret binding for this client configuration."""

        expected = compute_run_root_fingerprint(
            self.config.server_url, self.config.root_docid
        )
        configured = getattr(self.config, "run_root_fingerprint", None)
        if configured != expected:
            raise RuntimeError("configured run-root fingerprint is invalid")
        return expected

    # Keep a noun-shaped alias for callers that use the evidence vocabulary.
    remote_root_fingerprint = run_root_fingerprint

    def quota_sample(
        self,
        sample_role: str,
        sample_time_monotonic: Optional[float] = None,
    ) -> Dict[str, object]:
        """Collect one live quota observation for the Phase 2 runner.

        The route is the same authenticated quota endpoint used by
        :meth:`status`; the runner supplies the monotonic observation time so
        it cannot be replaced by a wall-clock value returned by the server.
        """

        if sample_role not in {"start", "before_send", "periodic", "end"}:
            raise ValueError("quota sample role is invalid")
        if sample_time_monotonic is None:
            sample_time_monotonic = time.monotonic()
        if isinstance(sample_time_monotonic, bool) or not isinstance(
            sample_time_monotonic, (int, float)
        ):
            raise ValueError("quota sample monotonic time is invalid")
        quota = self._request_json("GET", "/api/efast/v1/quota/user")
        # The deployed endpoint returns the quota object directly after the
        # JSON envelope is decoded.  Accept the common envelope shape as a
        # narrow compatibility seam, but never infer missing values.
        if (
            isinstance(quota, dict)
            and isinstance(quota.get("result"), dict)
            and not {"quota_used", "quota_free", "allocated", "used"}.intersection(quota)
        ):
            quota = quota["result"]
        if not isinstance(quota, dict):
            raise ValueError("quota response is not an object")
        allocated = quota.get("allocated")
        used = quota.get("used")
        if isinstance(allocated, bool) or not isinstance(allocated, (int, float)):
            raise ValueError("quota response has no numeric allocated value")
        if isinstance(used, bool) or not isinstance(used, (int, float)):
            raise ValueError("quota response has no numeric used value")
        if allocated < 0 or used < 0 or not math.isfinite(float(allocated)) or not math.isfinite(float(used)):
            raise ValueError("quota response has an invalid numeric value")
        free = float(allocated) - float(used)
        if free < 0:
            raise ValueError("quota response has negative free capacity")
        return {
            "sample_role": sample_role,
            "sample_time_monotonic": sample_time_monotonic,
            "quota_used": used,
            "quota_free": free,
        }

    def live_manifest_probe(
        self,
        approved_manifest: object,
        *,
        force_auth: bool = True,
        return_details: bool = False,
    ) -> Dict[str, object]:
        """Run the approved read-only contract probe and return observations.

        The approved manifest supplies the route allowlist and the contracts
        for routes not exercised by this read-only probe.  This client returns
        only redacted per-physical-request observations and an opaque audit
        run token.  The service, which owns the evidence boundary, rebuilds a
        manifest independently from those observations and its approved
        static routes; a client-returned manifest or completion flag is never
        a proof of a live run.

        No directory creation, upload, delete, rename, or other business write
        is performed here.  A missing response or any shape/status/media drift
        raises a ``ManifestGateError`` so callers cannot use a static provider
        as a start or end proof.
        """
        _web_capability_guard()
        try:
            expected = validate_contract_manifest(approved_manifest, evidence_mode=True)
        except Exception as exc:
            raise ManifestGateError("approved live manifest is invalid") from exc
        if self._manifest_gate is not None and self._manifest_gate.state not in {"new", "started"}:
            raise ManifestGateError("live manifest probe is blocked by the manifest gate")

        # Nested calls (including an auth refresh) use the same bootstrap
        # manifest.  Preserve an outer probe context for callers that wrap a
        # probe in another read-only operation.
        outer_manifest = self._manifest_probe_manifest
        outer_depth = self._manifest_probe_depth
        outer_audit_token = self._active_manifest_audit_token
        start_index = len(self._physical_audit_records)
        audit_run_token = uuid.uuid4().hex
        self._manifest_probe_manifest = copy.deepcopy(expected)
        self._manifest_probe_depth = outer_depth + 1
        self._active_manifest_audit_token = audit_run_token

        def preserve_failed_probe_audit() -> None:
            """Keep redacted observations for a failed bootstrap diagnosis."""
            with self._readonly_audit_lock:
                raw_records = tuple(
                    copy.deepcopy(record)
                    for record in self._physical_audit_records[start_index:]
                    if isinstance(record, dict)
                    and record.get("audit_run_token") == audit_run_token
                )
                if not raw_records:
                    return
                observations = tuple(
                    {
                        key: value
                        for key, value in record.items()
                        if key != "audit_run_token"
                        and not (key == "error_kind" and value is None)
                    }
                    for record in raw_records
                )
                self._last_live_manifest_probe = {
                    "observations": list(observations),
                    "audit_run_token": audit_run_token,
                }

        try:
            if force_auth or self._session is None:
                self.authenticate()

            # Refresh is a read-only GET and provides an observed token-refresh
            # contract response without exposing its token value.
            self._request_json_value(
                "GET",
                "/anyshare/oauth2/login/refreshToken",
                params={"isforced": "true"},
                endpoint_category="refresh",
            )
            self._request_json_value(
                "GET",
                "/api/efast/v1/owned-doc-lib",
                endpoint_category="owned",
            )
            self._request_json_value(
                "GET",
                "/api/efast/v1/quota/user",
                endpoint_category="quota",
            )
            listing = self._request_json_value(
                "POST",
                "/api/efast/v1/dir/list",
                {"docid": self.config.root_docid},
                endpoint_category="directory_list",
            )
            if not isinstance(listing, dict):
                raise ManifestGateError("live root directory listing is not an object")

            with self._readonly_audit_lock:
                raw_records = tuple(
                    copy.deepcopy(record) for record in self._physical_audit_records[start_index:]
                )
            if not raw_records or any(
                not isinstance(record, dict)
                or record.get("audit_run_token") != audit_run_token
                for record in raw_records
            ):
                raise ManifestGateError(
                    "live manifest probe physical audit is incomplete or unbound"
                )
            observations = tuple(
                {
                    key: value
                    for key, value in record.items()
                    if key != "audit_run_token"
                    and not (key == "error_kind" and value is None)
                }
                for record in raw_records
            )
            observed_contracts = {
                record.get("contract_category")
                for record in observations
            }
            specs = _web_route_specs_entry()
            required_contracts = {specs[route][2] for route in _BOOTSTRAP_READ_ONLY_ROUTES}
            if (
                len(observations) != len(required_contracts)
                or observed_contracts != required_contracts
                or any(record.get("result") != "ok" for record in observations)
            ):
                missing = ", ".join(sorted(required_contracts - observed_contracts))
                duplicate_or_extra = ", ".join(
                    sorted(str(category) for category in observed_contracts - required_contracts)
                )
                raise ManifestGateError(
                    "live manifest bootstrap is incomplete"
                    + (": " + missing if missing else "")
                    + ("; unexpected: " + duplicate_or_extra if duplicate_or_extra else "")
                )

            # A successful callback and a usable bearer session are separate
            # facts from a structurally valid HTTP response.  Require both so
            # an auth-shaped fixture cannot open the write gate.
            session = self._session
            headers = getattr(session, "headers", None) if session is not None else None
            access_token = self._access_token
            authorization = headers.get("Authorization") if isinstance(headers, dict) else None
            if (
                session is None
                or not isinstance(access_token, str)
                or not access_token
                or not isinstance(authorization, str)
                or not authorization.startswith("Bearer ")
                or authorization == "Bearer "
            ):
                raise ManifestGateError("live manifest probe has no authenticated session")

            # Preserve the redacted physical evidence even when the pure
            # rebuild below rejects a drifted response.  This is diagnostic
            # state only; callers still receive an exception and the service
            # remains fail-closed.  Keeping the snapshot bound to its opaque
            # run token also lets local tests and audits inspect the exact
            # observations that caused rejection without exposing a client
            # derived manifest.
            details = {
                "observations": list(observations),
                "audit_run_token": audit_run_token,
            }
            with self._readonly_audit_lock:
                self._last_live_manifest_probe = copy.deepcopy(details)

            try:
                # This local validation is deliberately not returned.  The
                # service repeats the pure rebuild against its own immutable
                # audit snapshot, so this call cannot be the trust boundary.
                manifest_from_observations(expected, observations)
            except Exception as exc:
                raise ManifestGateError(
                    "live manifest observations could not rebuild the route contracts"
                ) from exc
            # ``return_details`` remains an accepted keyword for callers that
            # used the former API, but the evidence result has one shape and
            # never contains a client-derived manifest or completion flag.
            return details
        except ManifestGateError:
            preserve_failed_probe_audit()
            raise
        except Exception as exc:
            preserve_failed_probe_audit()
            raise ManifestGateError("live manifest probe failed closed") from exc
        finally:
            self._manifest_probe_manifest = outer_manifest
            self._manifest_probe_depth = outer_depth
            self._active_manifest_audit_token = outer_audit_token

    # Descriptive aliases make the live-only seam easy to discover while
    # keeping one implementation and one set of validation rules.
    probe_live_manifest = live_manifest_probe
    collect_live_manifest = live_manifest_probe

    def list_dir(self, docid: str) -> Dict[str, object]:
        result = self._request_json("POST", "/api/efast/v1/dir/list", {"docid": docid})
        result.setdefault("dirs", [])
        result.setdefault("files", [])
        return result

    def ensure_dir(self, parent_docid: str, name: str) -> str:
        try:
            self._validate_name(name)
        except Exception as exc:
            self._handle_preflight_failure(
                exc,
                endpoint_category="directory_create",
                method="POST",
                path_template="/api/efast/v1/dir/create",
                request_fields={"docid": parent_docid, "name": name, "ondup": 2},
            )
        for entry in self.list_dir(parent_docid).get("dirs", []):
            if entry.get("name") == name:
                return self._docid(entry)
        created = self._request_json(
            "POST",
            "/api/efast/v1/dir/create",
            {"docid": parent_docid, "name": name, "ondup": 2},
        )
        return self._docid(created)

    def upload_bytes(
        self,
        parent_docid: str,
        name: str,
        data: bytes,
        *,
        ondup: int = 1,
        efast_ondup: int | None = None,
    ) -> str:
        try:
            self._validate_name(name)
            if isinstance(ondup, bool) or ondup not in (0, 1):
                raise ValueError("ondup must be 0 (no duplicate replacement) or 1 (replace)")
            if efast_ondup is not None and (isinstance(efast_ondup, bool) or efast_ondup not in (1, 3)):
                raise ValueError("efast_ondup must be 1 (reject duplicate) or 3 (replace)")
            if len(data) > self.config.max_direct_upload_bytes:
                raise ValueError(
                    f"file is {len(data)} bytes; configured direct-upload limit is "
                    f"{self.config.max_direct_upload_bytes} bytes"
                )
            digest = md5(data).hexdigest()
            slice_md5 = md5(data[:204800]).hexdigest()
            crc32 = str(zlib.crc32(data) & 0xFFFFFFFF)
        except Exception as exc:
            self._handle_preflight_failure(
                exc,
                endpoint_category="preupload",
                method="POST",
                path_template="/api/efast/v1/file/predupload",
                request_fields={"slice_md5": None, "length": None},
            )
        assert isinstance(digest, str)
        preupload = self._request_json(
            "POST",
            "/api/efast/v1/file/predupload",
            {"slice_md5": slice_md5, "length": len(data)},
        )
        common = {
            "client_mtime": int(time.time()),
            "docid": parent_docid,
            "length": len(data),
            "name": name,
            "ondup": ondup if efast_ondup is None else efast_ondup,
        }
        if preupload.get("match"):
            completed = self._request_json(
                "POST",
                "/api/efast/v1/file/dupload",
                {
                    **common,
                    "crc32": crc32,
                    "md5": digest,
                    "csflevel": 5,
                },
            )
            return self._docid(completed)

        begun = self._request_json(
            "POST",
            "/api/efast/v1/file/osbeginupload",
            {**common, "reqmethod": "POST"},
        )
        uploaded_docid = self._docid(begun)
        rev = begun.get("rev")
        auth_request = begun.get("authrequest")
        if rev is None or not auth_request:
            raise RuntimeError("osbeginupload response omitted rev/authrequest")
        self._curl_multipart_upload(auth_request, name, data)
        self._request_json(
            "POST",
            "/api/efast/v1/file/osendupload",
            {"docid": uploaded_docid, "rev": rev, "csflevel": 5},
        )
        return uploaded_docid

    def download_file(self, docid: str, name: str, rev: object = "") -> bytes:
        signed = self._request_json(
            "POST",
            "/api/efast/v1/file/osdownload",
            {"docid": docid, "authtype": "", "savename": name, "usehttps": True, "rev": rev},
        )
        method: object = None
        url: object = None
        headers: object = None
        prepared: Optional[_PreparedPhysicalRequest] = None
        try:
            method, url, headers = self._parse_auth_request(
                signed.get("authrequest"),
                allow_missing_headers=True,
                allow_flat_headers=True,
            )
            self._validate_signed_storage_request("storage_download", url, headers)
            prepared = self._prepare_physical_request(
                method,
                url,
                endpoint_category="storage_download",
                path_template=OPAQUE_STORAGE_PATH_TEMPLATE,
                headers=headers,
            )
        except Exception as exc:
            self._handle_preflight_failure(
                exc,
                endpoint_category="storage_download",
                method=method,
                path_template=OPAQUE_STORAGE_PATH_TEMPLATE,
                request_fields=headers,
            )
        assert isinstance(method, str)
        assert isinstance(url, str)
        assert isinstance(headers, dict)
        assert isinstance(prepared, _PreparedPhysicalRequest)
        try:
            response, content = self._physical_request(
                self._isolated_storage_session(),
                method,
                url,
                endpoint_category="storage_download",
                operation="storage_download",
                headers=headers,
                allow_redirects=False,
                storage=True,
                read_binary=True,
                prepared_request=prepared,
            )
            if not isinstance(content, bytes):
                raise RuntimeError("download signed object returned non-bytes content")
            return content
        finally:
            self._revoke_prepared_descriptor(prepared)

    def _isolated_storage_session(self):
        """Create a credential-free session for a signed storage operation."""
        session = self._new_session()
        for attribute in ("headers", "cookies"):
            value = getattr(session, attribute, None)
            if hasattr(value, "clear"):
                value.clear()
        if hasattr(session, "auth"):
            session.auth = None
        return session

    def _new_session(self):
        """Create a fresh transport session; integrations may mount strict adapters."""
        session = self._requests().Session()
        session.verify = self.config.verify
        return session

    def read_only(self, audit_log=None):
        """Return the Phase 2 façade without exposing this client's write API."""
        from .readonly import AnyShareReadOnlyAdapter

        return AnyShareReadOnlyAdapter.from_web_client(self, audit_log=audit_log)

    def _request_json(
        self,
        method: str,
        path: str,
        payload: Optional[Dict[str, object]] = None,
        *,
        endpoint_category: Optional[str] = None,
    ) -> Dict[str, object]:
        value = self._request_json_value(
            method, path, payload, endpoint_category=endpoint_category
        )
        if not isinstance(value, dict):
            raise RuntimeError(f"{path} returned non-object JSON")
        return value

    def _request_json_value(self, *args, **kwargs):
        """Own descriptors created across auth/retry pre-network paths."""

        scope = self._physical_request_descriptor_scope
        marker = object()
        previous = getattr(scope, "nonces", marker)
        scope.nonces = set()
        try:
            return self._request_json_value_impl(*args, **kwargs)
        finally:
            nonces = tuple(getattr(scope, "nonces", ()))
            with self._physical_request_descriptor_lock:
                for nonce in nonces:
                    self._physical_request_descriptor_registry.pop(nonce, None)
            if previous is marker:
                try:
                    del scope.nonces
                except AttributeError:
                    pass
            else:
                scope.nonces = previous

    def _request_json_value_impl(
        self,
        method: str,
        path: str,
        payload: Optional[Dict[str, object]] = None,
        *,
        endpoint_category: Optional[str] = None,
        params: Optional[Dict[str, object]] = None,
    ):
        self._assert_physical_audit_binding()
        # Validate the route and payload before obtaining an authenticated
        # session.  A malformed descriptor must not trigger OAuth or any
        # other network call merely because the caller supplied no session.
        prepared = self._preflight_request(
            method,
            path,
            endpoint_category=endpoint_category,
            payload=payload,
            params=params,
        )
        self._require_physical_audit_sink()
        route = prepared.route
        endpoint_category = route
        url = self._url(path)
        self._issue_auth_recovery_permit()
        try:
            session = self._session_or_authenticate()
            response, value, finish = self._physical_request(
                session,
                method,
                url,
                endpoint_category=endpoint_category,
                operation=endpoint_category,
                allow_redirects=False,
                parse_json=True,
                allow_error_statuses=True,
                defer_finalize=True,
                allow_auth_recovery=True,
                prepared_request=prepared,
            )
            status_code = getattr(response, "status_code", None)
            if status_code in (401, 403):
                # The first original unauthorized response is a complete
                # physical terminal, but the private permit keeps the gate
                # open while refresh/reauth is bounded and audited.
                finish("http_error")
                self._mark_original_auth_failure()
                try:
                    self._refresh_or_reauthenticate()
                except Exception:
                    self._fail_auth_recovery(
                        "AnyShare authentication recovery failed"
                    )
                    raise
                # The recovery permit is consumed before the only allowed
                # retry.  A second failure therefore cannot re-enter refresh.
                self._consume_auth_recovery_permit()
                retry_prepared = self._preflight_request(
                    method,
                    path,
                    endpoint_category=endpoint_category,
                    payload=payload,
                    params=params,
                )
                response, value, finish = self._physical_request(
                    self._session_or_authenticate(),
                    method,
                    url,
                    endpoint_category=endpoint_category,
                    operation=endpoint_category,
                    allow_redirects=False,
                    parse_json=True,
                    allow_error_statuses=True,
                    defer_finalize=True,
                    prepared_request=retry_prepared,
                )
                try:
                    # The retry is a normal API response now.  Every status
                    # other than the endpoint's successful contract (including
                    # a second 401/403, 3xx, or 5xx) is terminal http_error
                    # and the body is never interpreted.
                    self._raise(response, f"{method} {path}")
                except Exception:
                    finish("http_error")
                    self._close_response_gate(
                        "AnyShare retry returned a non-contract HTTP status",
                        "http_error",
                    )
                    raise
                finish("ok")
            else:
                try:
                    self._raise(response, f"{method} {path}")
                except Exception:
                    finish("http_error")
                    self._close_response_gate(
                        "AnyShare request returned a non-contract HTTP status",
                        "http_error",
                    )
                    raise
                finish("ok")
            if not isinstance(value, (dict, list)):
                raise RuntimeError(f"{path} returned unsupported JSON")
            return value
        finally:
            # A normal request, a pre-retry failure, and a completed retry all
            # leave no reusable recovery capability behind.
            self._discard_auth_recovery_permit()

    @staticmethod
    def _endpoint_category_for_path(path: str, method: Optional[str] = None) -> str:
        """Map only an approved method/path pair to a route category."""
        if not isinstance(path, str):
            raise ManifestGateError("AnyShare endpoint path is invalid")
        parsed = urlparse(path)
        normalized = parsed.path if parsed.scheme else path.split("?", 1)[0]
        try:
            return _route_by_path(method)[normalized]
        except KeyError as exc:
            raise ManifestGateError("AnyShare endpoint path is not approved") from exc

    def _refresh_or_reauthenticate(self) -> None:
        """Refresh once, or fall back to exactly one complete re-auth.

        Ticket 03 permits a refresh failure (HTTP, protocol, or body-read) to
        enter one re-authentication chain.  A successful refresh is defined
        narrowly as a 2xx response with the approved JSON body and a new
        session cookie.  The caller owns the single retry of its original
        request; this method never retries that request or recursively calls
        itself.
        """

        temporary_permit = False
        if self._manifest_gate is not None:
            if self._auth_recovery_permit is None:
                self._fail_auth_recovery(
                    "authentication recovery requires an internal permit"
                )
                raise ManifestGateError("authentication recovery requires an internal permit")
            if self._auth_recovery_state == "armed":
                self._mark_original_auth_failure()
            elif self._auth_recovery_state != "refreshing":
                raise ManifestGateError("authentication recovery is not in its refresh phase")
        elif self._auth_recovery_permit is None:
            # Existing no-gate callers may use this private helper directly;
            # give those tests the same bounded behavior without exposing a
            # reusable permit to a gated caller.
            self._issue_auth_recovery_permit()
            self._mark_original_auth_failure()
            temporary_permit = True

        try:
            session = self._session_or_authenticate()
            old_cookie = session.cookies.get("client.oauth2_token")
            old_access_token = self._access_token
            response = None
            try:
                response, value, finish = self._physical_request(
                    session,
                    "GET",
                    self._url("/anyshare/oauth2/login/refreshToken"),
                    endpoint_category="refresh",
                    operation="refresh",
                    params={"isforced": "true"},
                    allow_redirects=False,
                    parse_json=True,
                    allow_error_statuses=True,
                    defer_finalize=True,
                    allow_auth_recovery=True,
                )
            except ManifestGateError:
                # _physical_request already emitted the terminal audit record.
                # A contract failure that closes the gate cannot be hidden by
                # another authentication chain.
                raise
            except Exception:
                # Transport/protocol failures from _physical_request are
                # already terminally audited.  Ticket 03 still permits one
                # complete re-authentication chain after that failed refresh.
                self._mark_reauth_started()
                self.authenticate()
                self._mark_recovery_ready_for_retry()
                return

            status_code = getattr(response, "status_code", None)
            if not isinstance(status_code, int) or isinstance(status_code, bool):
                finish("protocol_error")
            elif status_code not in self._route_policy("refresh").allowed_statuses:
                finish("http_error")
            else:
                try:
                    self._validate_refresh_body(value)
                    access_token = session.cookies.get("client.oauth2_token")
                    if not isinstance(access_token, str) or not access_token:
                        raise RuntimeError("refresh response omitted client.oauth2_token")
                    if access_token == old_cookie or (
                        isinstance(old_access_token, str)
                        and old_access_token
                        and access_token == old_access_token
                    ):
                        raise RuntimeError("refresh response did not rotate client.oauth2_token")
                    session.headers["Authorization"] = f"Bearer {access_token}"
                    self._access_token = access_token
                except Exception:
                    # The response was physically obtained, so close its one
                    # deferred audit handle before entering reauth.
                    finish("protocol_error")
                else:
                    # Only this branch is refresh success.  500/302, malformed
                    # JSON, a bad body shape, and a missing/old cookie all
                    # enter the one re-authentication chain below.
                    finish("ok")
                    self._mark_recovery_ready_for_retry()
                    return

            # Refresh failed after one physical attempt.  Re-authentication is
            # a separate, bounded chain; authenticate() itself does not call
            # the 401/403 wrapper, so no loop can form here.
            self._mark_reauth_started()
            self.authenticate()
            self._mark_recovery_ready_for_retry()
        finally:
            if temporary_permit:
                self._discard_auth_recovery_permit()

    @staticmethod
    def _validate_refresh_body(value: object) -> None:
        """Validate the deployment's JSON refresh body before using its cookie."""

        if not isinstance(value, dict) or set(value) != set(REFRESH_RESPONSE_FIELD_TYPES):
            raise RuntimeError("refresh response has an unexpected JSON shape")
        code = value.get("code")
        message = value.get("message")
        if isinstance(code, bool) or not isinstance(code, int) or not isinstance(message, str):
            raise RuntimeError("refresh response has an unexpected JSON shape")

    def _curl_multipart_upload(self, auth_request: object, name: str, data: bytes) -> None:
        method: object = None
        url: object = None
        fields: object = None
        prepared: Optional[_PreparedPhysicalRequest] = None
        try:
            method, url, fields = self._parse_auth_request(
                auth_request, allow_flat_form_fields=True
            )
            if method.upper() != "POST":
                raise RuntimeError("unsupported signed upload method")
            self._validate_name(name)
            if not isinstance(data, bytes):
                raise TypeError("signed multipart upload data must be bytes")
            file_content_type = fields.get("Content-Type") or "application/octet-stream"
            # The signed values are multipart form fields, not HTTP headers.
            # The storage session remains isolated from the authenticated API
            # session; only approved form names are sent.
            self._validate_signed_form_request(url, fields)
            # Validate the complete multipart descriptor, including the
            # required file field, before creating the isolated storage
            # session.  This keeps missing/extra fields on the same
            # blocked_preflight path as origin and form-name failures.
            prepared = self._prepare_physical_request(
                method,
                url,
                endpoint_category="storage_upload",
                path_template=OPAQUE_STORAGE_PATH_TEMPLATE,
                data=fields,
                files={"file": (name, data, file_content_type)},
            )
        except Exception as exc:
            self._handle_preflight_failure(
                exc,
                endpoint_category="storage_upload",
                method=method,
                path_template=OPAQUE_STORAGE_PATH_TEMPLATE,
                request_fields=fields,
            )
        assert isinstance(method, str)
        assert isinstance(url, str)
        assert isinstance(fields, dict)
        assert isinstance(prepared, _PreparedPhysicalRequest)
        try:
            response, _value = self._physical_request(
                self._isolated_storage_session(),
                method,
                url,
                endpoint_category="storage_upload",
                operation="storage_upload",
                data=fields,
                files={"file": (name, data, file_content_type)},
                allow_redirects=False,
                storage=True,
                prepared_request=prepared,
            )
            self._raise(response, "signed multipart upload")
        finally:
            self._revoke_prepared_descriptor(prepared)

    # Keep the historical private name as a compatibility seam; implementation
    # and transport semantics are the form-field path above, not curl.
    _signed_multipart_upload = _curl_multipart_upload

    def _encrypt_password(self) -> str:
        try:
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric import padding
        except ImportError as exc:
            raise RuntimeError("cryptography is required for AnyShare OAuth password encryption") from exc
        public_key = serialization.load_pem_public_key(self.config.signin_public_key.read_bytes())
        encrypted = public_key.encrypt(self.config.password.encode("utf-8"), padding.PKCS1v15())
        return base64.b64encode(encrypted).decode("ascii")

    def _session_or_authenticate(self):
        if self._session is None:
            self.authenticate()
        return self._session

    def _audited_request(
        self,
        session,
        method: str,
        url: str,
        *,
        operation: str,
        endpoint_category: Optional[str] = None,
        path_template: Optional[str] = None,
        **kwargs,
    ):
        """Send one physical request and return a one-shot audit finalizer."""
        self._assert_physical_audit_binding()
        if endpoint_category is None:
            endpoint_category = self._endpoint_category_for_path(url, method)
        payload = kwargs.pop("json", None)
        params = kwargs.pop("params", None)
        headers = kwargs.pop("headers", None)
        data = kwargs.pop("data", None)
        files = kwargs.pop("files", None)
        allow_redirects = bool(kwargs.pop("allow_redirects", False))
        stream = bool(kwargs.pop("stream", False))
        storage = bool(kwargs.pop("verify", None) is not None and urlparse(url).netloc != urlparse(self.config.server_url).netloc)
        # ``_physical_request`` owns the common request path.  Authentication
        # callers defer finalization until they have safely consumed any body,
        # preserving one terminal audit record for body-read failures.
        response, _value, finalize = self._physical_request(
            session,
            method,
            url,
            endpoint_category=endpoint_category,
            path_template=path_template,
            operation=operation,
            payload=payload,
            params=params,
            headers=headers,
            data=data,
            files=files,
            allow_redirects=allow_redirects,
            parse_json=False,
            storage=storage,
            defer_finalize=True,
            allow_error_statuses=True,
            allow_auth_recovery=self._auth_recovery_is_active(),
            stream=stream,
        )

        def finish(
            result: str,
            fields: Optional[Dict[str, object]] = None,
            *,
            error_kind: Optional[str] = None,
        ) -> None:
            finalize(result, fields, error_kind)

        return response, finish

    @staticmethod
    def _finish_failed_audit(finish, response, *, protocol_failure: bool = False) -> None:
        try:
            status_code = getattr(response, "status_code", None)
        except Exception:
            finish("error")
            return
        if not isinstance(status_code, int) or isinstance(status_code, bool):
            finish("protocol_error", error_kind="protocol_error")
        elif protocol_failure and status_code in (302, 303):
            # OAuth redirect stages have an exact successful status set.  A
            # received allowed redirect whose required Location is missing is
            # a protocol failure; deferred non-contract statuses (for example
            # 500) have already been classified as HTTP failures by the
            # physical path.
            finish("protocol_error", error_kind="protocol_error")
        elif 200 <= status_code < 300:
            finish("protocol_error", error_kind="protocol_error")
        else:
            finish("http_error")

    def _url(self, path: str) -> str:
        return urljoin(self.config.server_url.rstrip("/") + "/", path.lstrip("/"))

    def _server_origin(self) -> str:
        parsed = urlparse(self.config.server_url)
        return f"{parsed.scheme}://{parsed.netloc}"

    @staticmethod
    def _requests():
        try:
            import requests
        except ImportError as exc:
            raise RuntimeError("requests is required for the AnyShare web backend") from exc
        return requests

    @staticmethod
    def _parse_next_data(page: str) -> Dict[str, object]:
        match = re.search(r'<script[^>]+id=["\']__NEXT_DATA__["\'][^>]*>(.*?)</script>', page, re.DOTALL)
        if not match:
            raise RuntimeError("AnyShare sign-in page omitted __NEXT_DATA__")
        value = json.loads(html.unescape(match.group(1)))
        if not isinstance(value, dict):
            raise RuntimeError("AnyShare __NEXT_DATA__ is not an object")
        return value

    @staticmethod
    def _location(response) -> str:
        location = response.headers.get("Location")
        if not location:
            raise RuntimeError("OAuth response omitted Location header")
        return urljoin(response.url, location)

    @staticmethod
    def _json_object(response, label: str) -> Dict[str, object]:
        try:
            value = response.json()
        except ValueError as exc:
            raise RuntimeError(f"{label} returned non-JSON content") from exc
        if not isinstance(value, dict):
            raise RuntimeError(f"{label} returned non-object JSON")
        return value

    @staticmethod
    def _raise(
        response,
        action: str,
        *,
        allow_redirect: bool = False,
        allow_redirect_statuses: Tuple[int, ...] = (302,),
    ) -> None:
        status_code = getattr(response, "status_code", None)
        if not isinstance(status_code, int) or isinstance(status_code, bool):
            raise RuntimeError(f"{action} returned an invalid HTTP status")
        if 200 <= status_code < 300:
            return
        if allow_redirect and status_code in allow_redirect_statuses:
            return
        raise RuntimeError(f"{action} failed with HTTP {status_code}")

    @staticmethod
    def _docid(value: Dict[str, object]) -> str:
        docid = value.get("docid") or value.get("id")
        if not isinstance(docid, str) or not docid.startswith("gns://"):
            raise RuntimeError("AnyShare response omitted a valid docid/id")
        return docid

    @staticmethod
    def _validate_name(name: str) -> None:
        if not name or name in (".", "..") or "/" in name or "\\" in name:
            raise ValueError(f"unsafe AnyShare item name: {name!r}")

    @staticmethod
    def _parse_auth_request(
        value: object,
        *,
        allow_missing_headers: bool = False,
        allow_flat_headers: bool = False,
        allow_flat_form_fields: bool = False,
    ) -> Tuple[str, str, Dict[str, str]]:
        if not _is_authrequest_value(
            value,
            allow_missing_headers=allow_missing_headers,
            allow_flat_headers=allow_flat_headers,
            allow_flat_form_fields=allow_flat_form_fields,
        ):
            raise RuntimeError("signed authrequest has an unsupported shape")
        method, url = value[:2]
        if len(value) == 2:
            raw_items = []
        elif type(value[2]) is list:
            raw_items = value[2]
        else:
            raw_items = value[2:]
        fields: Dict[str, str] = {}
        normalized_keys = set()
        for item in raw_items:
            if not isinstance(item, str) or ":" not in item:
                raise RuntimeError("signed authrequest field is invalid")
            key, field_value = item.split(":", 1)
            if AnyShareWebClient._contains_header_control(item):
                raise RuntimeError("signed authrequest field contains a control character")
            if AnyShareWebClient._contains_header_control(key) or AnyShareWebClient._contains_header_control(
                field_value
            ):
                raise RuntimeError("signed authrequest field contains a control character")
            key = key.strip(" ")
            field_value = field_value.strip(" ")
            if not key:
                raise RuntimeError("signed authrequest field has an empty header name")
            normalized_key = key.casefold()
            if normalized_key in normalized_keys:
                raise RuntimeError("signed authrequest contains a duplicate field name")
            normalized_keys.add(normalized_key)
            fields[key] = field_value
        return method, url, fields

    @staticmethod
    def _contains_header_control(value: str) -> bool:
        return any(ord(character) < 0x20 or ord(character) == 0x7F for character in value)


class AnyShareWebTransport(Transport):
    REQUIRED_DIRS = (
        "protocol_v1/messages",
        "protocol_v1/acks",
        "protocol_v1/objects",
    )

    def __init__(
        self, client: AnyShareWebClient, *, manifest_gate: Optional[ManifestGate] = None
    ) -> None:
        self.client = client
        self.root_docid = client.config.root_docid
        self._dir_cache: Dict[str, str] = {"": self.root_docid}
        self._manifest_gate = manifest_gate

    def bind_manifest_gate(self, gate: ManifestGate) -> None:
        if not isinstance(gate, ManifestGate):
            raise TypeError("manifest gate is invalid")
        self._manifest_gate = gate

    def run_root_fingerprint(self) -> str:
        """Return the service-owned fingerprint of this remote run root."""

        config = getattr(self.client, "config", None)
        server_url = getattr(config, "server_url", None)
        configured_root = getattr(config, "root_docid", None)
        if not isinstance(server_url, str) or not isinstance(configured_root, str):
            raise RuntimeError("transport configuration has no canonical run root")
        if self.root_docid != configured_root:
            raise RuntimeError("transport run root binding changed")
        computed = compute_run_root_fingerprint(server_url, configured_root)
        configured = getattr(config, "run_root_fingerprint", computed)
        if configured != computed:
            raise RuntimeError("transport run-root fingerprint is invalid")
        return computed

    remote_root_fingerprint = run_root_fingerprint

    def _require_write_gate(self) -> None:
        if self._manifest_gate is None:
            return
        if not self._manifest_gate.can_probe_write:
            raise ManifestGateError("remote write is blocked until the evidence gate starts")

    def ensure_layout(self) -> None:
        self._require_write_gate()
        for relative_dir in self.REQUIRED_DIRS:
            self._directory_docid(relative_dir, create=True)

    def assert_empty_root(self) -> Dict[str, object]:
        """Read the configured run root and require it to be unused.

        A Phase 2 run must not turn a partially used directory into a new
        run by appending ``protocol_v1`` beside old data.  Keep this check
        separate from :meth:`ensure_layout` so the caller can perform the
        read-only check immediately before the first remote directory write.
        The returned value is deliberately limited to redacted counts.
        """
        listing = self.client.list_dir(self.root_docid)
        if not isinstance(listing, dict):
            raise RuntimeError("remote run root listing is not an object")
        dirs = listing.get("dirs", [])
        files = listing.get("files", [])
        if not isinstance(dirs, list) or not isinstance(files, list):
            raise RuntimeError("remote run root listing has invalid entries")
        if dirs or files:
            raise RuntimeError("remote run root is not empty")
        return {"root_dirs": 0, "root_files": 0, "root_empty": True}

    def assert_layout(self) -> Dict[str, object]:
        """Read-only verification of an already-created probe layout."""
        root_listing = self.client.list_dir(self.root_docid)
        if not isinstance(root_listing, dict):
            raise RuntimeError("remote run root listing is not an object")
        root_dirs = root_listing.get("dirs", [])
        root_files = root_listing.get("files", [])
        if not isinstance(root_dirs, list) or not isinstance(root_files, list):
            raise RuntimeError("remote run root listing has invalid entries")
        root_names = {
            item.get("name") for item in root_dirs if isinstance(item, dict)
        }
        if root_names != {"protocol_v1"} or root_files:
            raise RuntimeError("remote run root does not contain the expected probe layout")
        for relative_dir in self.REQUIRED_DIRS:
            if not self._directory_docid(relative_dir, create=False):
                raise RuntimeError("remote probe layout is incomplete")
        return {"root_dirs": 1, "root_files": 0, "layout_verified": True}

    def write_bytes(self, relative_path: str, data: bytes) -> None:
        self._require_write_gate()
        path = PurePosixPath(validate_relative_path(relative_path))
        parent_docid = self._directory_docid(str(path.parent), create=True)
        if self._file_entry(str(path)) is not None:
            raise FileExistsError(f"immutable remote object already exists: {path}")
        self.client.upload_bytes(parent_docid, path.name, data)

    def read_bytes(self, relative_path: str) -> bytes:
        entry = self._file_entry(relative_path)
        if entry is None:
            raise FileNotFoundError(relative_path)
        return self.client.download_file(
            AnyShareWebClient._docid(entry),
            str(entry.get("name", PurePosixPath(relative_path).name)),
            entry.get("rev", ""),
        )

    def exists(self, relative_path: str) -> bool:
        return self._file_entry(relative_path) is not None

    def list_files(self, relative_dir: str, suffix: str) -> List[str]:
        safe_dir = validate_relative_path(relative_dir)
        docid = self._directory_docid(safe_dir, create=False)
        if not docid:
            return []
        files = self.client.list_dir(docid).get("files", [])
        names = sorted(
            entry["name"]
            for entry in files
            if isinstance(entry.get("name"), str) and entry["name"].endswith(suffix)
        )
        return [f"{safe_dir}/{name}" for name in names]

    def doctor(self) -> Dict[str, object]:
        status = self.client.status()
        status["required_dirs"] = list(self.REQUIRED_DIRS)
        return status

    def _file_entry(self, relative_path: str) -> Optional[Dict[str, object]]:
        path = PurePosixPath(validate_relative_path(relative_path))
        parent_docid = self._directory_docid(str(path.parent), create=False)
        if not parent_docid:
            return None
        for entry in self.client.list_dir(parent_docid).get("files", []):
            if entry.get("name") == path.name:
                return entry
        return None

    def _directory_docid(self, relative_dir: str, create: bool) -> str:
        normalized = "" if relative_dir in ("", ".") else validate_relative_path(relative_dir)
        if normalized in self._dir_cache:
            return self._dir_cache[normalized]
        current_path = ""
        current_docid = self.root_docid
        for part in PurePosixPath(normalized).parts:
            current_path = f"{current_path}/{part}".strip("/")
            if current_path in self._dir_cache:
                current_docid = self._dir_cache[current_path]
                continue
            found = None
            for entry in self.client.list_dir(current_docid).get("dirs", []):
                if entry.get("name") == part:
                    found = AnyShareWebClient._docid(entry)
                    break
            if found is None:
                if not create:
                    return ""
                found = self.client.ensure_dir(current_docid, part)
            self._dir_cache[current_path] = found
            current_docid = found
        return current_docid
