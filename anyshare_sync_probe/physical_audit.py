"""Durable, redacted physical HTTP audit for the Phase 2 evidence seam.

The ordinary ``request_attempts`` table belongs to the Phase 1 transport
state machine and contains caller-level classifications.  This module owns a
separate raw-fact table.  It records one row when a real HTTP request is
about to be sent and closes that row exactly once when the response (or the
transport failure) reaches a terminal path.  Only route categories and
structural facts cross this boundary; URLs, paths, headers, cookies, tokens,
payloads and remote identifiers are deliberately not accepted.
"""

from __future__ import annotations

import json
import math
import re
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from functools import wraps
from hashlib import sha256
from pathlib import Path
from threading import RLock, local
from types import MappingProxyType
from typing import Any, Callable, Dict, Iterable, List, Mapping, NamedTuple, Optional, Sequence, Tuple
from weakref import WeakKeyDictionary

from . import manifest as _manifest_module
from .manifest import (
    _is_service_evidence_capability,
    _MANIFEST_SERVICE_CAPABILITY_CHECKER,
    _MANIFEST_SERVICE_CAPABILITY_GUARD,
)


REQUEST_TIMEOUT_SECONDS = 600.0
MAX_SAFE_MONOTONIC_SECONDS = 1_000_000_000_000_000.0

PHYSICAL_AUDIT_TABLE = "http_physical_audit"
LOGICAL_PROBE_TABLE = "http_logical_probes"
CONTROLLED_EVENT_TABLE = "http_controlled_events"

_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$")
_IDENTIFIER_FORBIDDEN_RE = re.compile(
    r"(?i)(?:https?://|https?:|gns://|gns:|bearer(?:[:\s]|$)|"
    r"cookie(?:[:\s]|$)|set-cookie(?:[:\s]|$)|authorization(?:[:\s]|$))"
)
_METHOD_RE = re.compile(r"^[A-Z]{1,12}$")
_EVENT_HASH_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_SAFE_RESULTS = frozenset(
    {
        "ok",
        "http_error",
        "protocol_error",
        "error",
        "timeout",
        "connection_reset",
        "connection_error",
        "network_timeout",
        "network_transient",
        "response_loss",
        "response_lost",
        "unknown",
        "outcome_unknown",
        "pending_unknown",
    }
)
_SAFE_ERROR_KINDS = frozenset(_SAFE_RESULTS | {"body_read", "invalid_status"})
# Keep this vocabulary identical to the evidence importer.  ``completed`` is
# an ordinary StateDB transport status, not a physical evidence terminal.

_SAFE_RESULTS_CANONICAL = _SAFE_RESULTS
_SAFE_ERROR_KINDS_CANONICAL = _SAFE_ERROR_KINDS
_SAFE_OUTCOME_ENUMS_GUARD = None


def _assert_safe_outcome_enums_integrity(
    _canonical_results=_SAFE_RESULTS_CANONICAL,
    _canonical_error_kinds=_SAFE_ERROR_KINDS_CANONICAL,
) -> None:
    """Keep physical and imported terminal vocabularies on one immutable source."""

    current_results = globals().get("_SAFE_RESULTS")
    current_error_kinds = globals().get("_SAFE_ERROR_KINDS")
    if (
        current_results is not _canonical_results
        or type(current_results) is not frozenset
        or current_results != _canonical_results
        or current_error_kinds is not _canonical_error_kinds
        or type(current_error_kinds) is not frozenset
        or current_error_kinds != _canonical_error_kinds
        or globals().get("_SAFE_RESULTS_CANONICAL") is not _canonical_results
        or globals().get("_SAFE_ERROR_KINDS_CANONICAL") is not _canonical_error_kinds
        or globals().get("_SAFE_OUTCOME_ENUMS_GUARD")
        is not globals().get("_assert_safe_outcome_enums_integrity")
    ):
        raise PhysicalAuditPersistenceError("physical outcome vocabulary was replaced")


_SAFE_OUTCOME_ENUMS_GUARD = _assert_safe_outcome_enums_integrity

PHYSICAL_STATUS_CONFIRM_RESULTS = frozenset(
    {"confirmed", "recovered", "present_valid", "absent_confirmed"}
)
_TERMINAL_CONFIRMATIONS = PHYSICAL_STATUS_CONFIRM_RESULTS

# A real upload can consist of a preflight, an optional direct upload, or an
# osbegin -> signed storage upload -> osend chain.  These are the only phase
# operation labels that may be represented by the aggregate ``probe_upload``
# bucket.  A logical send binds the final side-effecting write stage, not an
# arbitrary phase or a caller-provided alias.
PROBE_UPLOAD_PHASE_OPERATIONS = frozenset(
    {"preupload", "dupload", "osbeginupload", "osendupload"}
)
PROBE_UPLOAD_LOGICAL_SEND_OPERATIONS = frozenset({"dupload", "osendupload"})
PROBE_UPLOAD_EVENT_OPERATIONS = frozenset(
    {
        "dupload",
        "osbeginupload",
        "osendupload",
    }
)
_POLLING_RESULTS = frozenset(
    {
        "pending",
        "unresolved",
        "unknown",
        "outcome_unknown",
        "pending_unknown",
        "timeout",
        "connection_reset",
        "connection_error",
        "network_timeout",
        "network_transient",
        "response_loss",
        "response_lost",
        "confirmed",
        "recovered",
        "present_valid",
        "absent_confirmed",
        "http_error",
        "protocol_error",
        "error",
        "failed",
    }
)

# These closed vocabularies are compatibility surfaces for older fixtures.
# Runtime producers and consumers use the factory-captured capabilities below;
# rebinding any public alias therefore fails closed before a row can be read or
# written.
_PHYSICAL_STATUS_CONFIRM_RESULTS_CANONICAL = PHYSICAL_STATUS_CONFIRM_RESULTS
_TERMINAL_CONFIRMATIONS_CANONICAL = _TERMINAL_CONFIRMATIONS
_POLLING_RESULTS_CANONICAL = _POLLING_RESULTS
_PROBE_UPLOAD_LOGICAL_SEND_OPERATIONS_CANONICAL = (
    PROBE_UPLOAD_LOGICAL_SEND_OPERATIONS
)


def _make_physical_contract_enum_capabilities():
    canonical_confirmations = PHYSICAL_STATUS_CONFIRM_RESULTS
    canonical_polling_results = _POLLING_RESULTS
    canonical_logical_send_operations = PROBE_UPLOAD_LOGICAL_SEND_OPERATIONS
    guard_ref = None
    confirmation_ref = None
    polling_ref = None
    logical_send_ref = None
    logical_operations_ref = None

    def guard() -> None:
        if (
            type(canonical_confirmations) is not frozenset
            or type(canonical_polling_results) is not frozenset
            or type(canonical_logical_send_operations) is not frozenset
            or globals().get("PHYSICAL_STATUS_CONFIRM_RESULTS")
            is not canonical_confirmations
            or globals().get("_TERMINAL_CONFIRMATIONS") is not canonical_confirmations
            or globals().get("_PHYSICAL_STATUS_CONFIRM_RESULTS_CANONICAL")
            is not canonical_confirmations
            or globals().get("_TERMINAL_CONFIRMATIONS_CANONICAL")
            is not canonical_confirmations
            or globals().get("_POLLING_RESULTS") is not canonical_polling_results
            or globals().get("_POLLING_RESULTS_CANONICAL") is not canonical_polling_results
            or globals().get("PROBE_UPLOAD_LOGICAL_SEND_OPERATIONS")
            is not canonical_logical_send_operations
            or globals().get("_PROBE_UPLOAD_LOGICAL_SEND_OPERATIONS_CANONICAL")
            is not canonical_logical_send_operations
            or (guard_ref is not None and globals().get("_PHYSICAL_CONTRACT_ENUM_GUARD") is not guard_ref)
            or (
                confirmation_ref is not None
                and globals().get("_PHYSICAL_TERMINAL_CONFIRMATION") is not confirmation_ref
            )
            or (
                polling_ref is not None
                and globals().get("_PHYSICAL_POLLING_RESULT") is not polling_ref
            )
            or (
                logical_send_ref is not None
                and globals().get("_PHYSICAL_LOGICAL_SEND_OPERATION") is not logical_send_ref
            )
            or (
                logical_operations_ref is not None
                and globals().get("_PHYSICAL_LOGICAL_SEND_OPERATIONS")
                is not logical_operations_ref
            )
        ):
            raise PhysicalAuditPersistenceError("physical evidence vocabulary was replaced")

    def validate_confirmation(value: object) -> str:
        guard()
        if not isinstance(value, str) or value not in canonical_confirmations:
            raise PhysicalAuditPersistenceError("status confirmation is not approved")
        return value

    def validate_polling_result(value: object) -> str:
        guard()
        if not isinstance(value, str) or value not in canonical_polling_results:
            raise PhysicalAuditPersistenceError("polling result is not approved")
        return value

    def validate_logical_send_operation(value: object) -> str:
        guard()
        if (
            not isinstance(value, str)
            or value not in canonical_logical_send_operations
        ):
            raise PhysicalAuditPersistenceError("logical send operation is not approved")
        return value

    def logical_send_operations() -> Tuple[str, ...]:
        guard()
        return tuple(sorted(canonical_logical_send_operations))

    guard_ref = guard
    confirmation_ref = validate_confirmation
    polling_ref = validate_polling_result
    logical_send_ref = validate_logical_send_operation
    logical_operations_ref = logical_send_operations
    return (
        guard,
        validate_confirmation,
        validate_polling_result,
        validate_logical_send_operation,
        logical_send_operations,
    )


(
    _PHYSICAL_CONTRACT_ENUM_GUARD,
    _PHYSICAL_TERMINAL_CONFIRMATION,
    _PHYSICAL_POLLING_RESULT,
    _PHYSICAL_LOGICAL_SEND_OPERATION,
    _PHYSICAL_LOGICAL_SEND_OPERATIONS,
) = _make_physical_contract_enum_capabilities()


_PHYSICAL_ENDPOINTS = frozenset(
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


class PhysicalRoutePolicy(NamedTuple):
    """The structural facts allowed for one concrete web route.

    ``manifest.py`` remains the source of URL/method/path contracts.  This
    table is the single source for the audit classification that must agree
    with those contracts: operation name, side-effect bit, and the redacted
    legacy bucket stored by the v5 physical table.
    """

    endpoint_category: str
    operation: str
    method: str
    side_effecting: bool
    audit_endpoint_category: str

    @property
    def allowed_statuses(self) -> Tuple[int, ...]:
        """Exact HTTP statuses accepted as contract success for this route."""

        _assert_route_policy_source_integrity()
        try:
            return tuple(_PHYSICAL_ALLOWED_STATUS_CANONICAL[self.operation])
        except KeyError as exc:
            raise PhysicalAuditPersistenceError(
                "physical route success status policy is missing"
            ) from exc


def _route_policy(
    endpoint_category: str,
    operation: str,
    method: str,
    side_effecting: bool,
    audit_endpoint_category: str,
) -> PhysicalRoutePolicy:
    return PhysicalRoutePolicy(
        endpoint_category,
        operation,
        method,
        side_effecting,
        audit_endpoint_category,
    )


# Keep this tuple immutable.  The web client and the evidence importer both
# call ``physical_route_policy`` rather than carrying independent route-side
# effect maps.  URL/path/method contract details still come from manifest.py.
_PHYSICAL_ROUTE_POLICIES_SOURCE: Tuple[PhysicalRoutePolicy, ...] = (
    _route_policy("auth.login", "auth.login", "GET", False, "auth"),
    _route_policy("auth.authorize", "auth.authorize", "GET", False, "auth"),
    _route_policy("auth.signin", "auth.signin", "GET", False, "auth"),
    _route_policy("auth.signin_submit", "auth.signin_submit", "POST", False, "auth"),
    _route_policy("auth.verifier", "auth.verifier", "GET", False, "auth"),
    _route_policy("auth.consent", "auth.consent", "GET", False, "auth"),
    _route_policy("auth.code", "auth.code", "GET", False, "auth"),
    _route_policy("auth.callback", "auth.callback", "GET", False, "auth"),
    _route_policy("refresh", "refresh", "GET", False, "token_refresh"),
    _route_policy("owned", "owned", "GET", False, "quota"),
    _route_policy("quota", "quota", "GET", False, "quota"),
    _route_policy("directory_list", "directory_list", "POST", False, "directory_list"),
    _route_policy("directory_create", "directory_create", "POST", True, "directory_list"),
    _route_policy("preupload", "preupload", "POST", False, "probe_upload"),
    _route_policy("dupload", "dupload", "POST", True, "probe_upload"),
    _route_policy("osbeginupload", "osbeginupload", "POST", True, "probe_upload"),
    _route_policy("storage_upload", "storage_upload", "POST", True, "signed_request"),
    _route_policy("osendupload", "osendupload", "POST", True, "probe_upload"),
    _route_policy("osdownload", "osdownload", "POST", False, "probe_download"),
    _route_policy("storage_download", "storage_download", "GET", False, "signed_request"),
)
PHYSICAL_ROUTE_POLICIES = _PHYSICAL_ROUTE_POLICIES_SOURCE

_PHYSICAL_ROUTE_POLICY_INDEX_SOURCE = {
    policy.endpoint_category: policy for policy in _PHYSICAL_ROUTE_POLICIES_SOURCE
}
# Keep the compatibility name mutable so a test or integration that tampers
# with the old module index can be detected and rejected.  Resolution below
# never trusts this object; it scans the immutable canonical tuple.
_PHYSICAL_ROUTE_POLICY_INDEX = _PHYSICAL_ROUTE_POLICY_INDEX_SOURCE

_PHYSICAL_ROUTE_POLICIES_CANONICAL = _PHYSICAL_ROUTE_POLICIES_SOURCE
_PHYSICAL_ROUTE_POLICY_INDEX_CANONICAL = _PHYSICAL_ROUTE_POLICY_INDEX_SOURCE


# These aliases are accepted only for the legacy seven-bucket raw fixtures.
# They deliberately do not accept an arbitrary operation/method tuple: in
# particular, ``quota + probe_upload`` cannot masquerade as a write probe.
_LEGACY_ROUTE_OPERATIONS_SOURCE = MappingProxyType(
    {
        "auth": frozenset({"auth", "auth.login", "auth.authorize", "auth.signin", "auth.signin_submit", "auth.verifier", "auth.consent", "auth.code", "auth.callback"}),
        "token_refresh": frozenset({"token_refresh", "refresh"}),
        "quota": frozenset({"quota", "owned"}),
        "directory_list": frozenset({"directory_list", "directory_create"}),
        "probe_upload": frozenset({"probe_upload", *PROBE_UPLOAD_PHASE_OPERATIONS}),
        "probe_download": frozenset({"probe_download", "osdownload"}),
        "signed_request": frozenset({"signed_request", "storage_upload", "storage_download"}),
    }
)
_LEGACY_ROUTE_OPERATIONS = _LEGACY_ROUTE_OPERATIONS_SOURCE

_LEGACY_ROUTE_OPERATIONS_CANONICAL = _LEGACY_ROUTE_OPERATIONS_SOURCE

# The approved local manifest uses one exact response status per concrete
# route.  Keep that status contract beside the physical route policy so the
# web client, durable sink, and evidence importer cannot independently decide
# that an arbitrary 2xx/3xx response was successful.  OAuth redirect stages
# intentionally accept only 302; ordinary API stages accept only 200; the
# signed multipart upload is the one 204 route.
# Concrete status tuples are owned by the immutable manifest route source.  The
# authorization-code route accepts the observed 303 alongside legacy 302.
# The legacy bucket spellings below are only compatibility projections; they
# do not define a second status trust root for concrete route categories.
# Resolve concrete statuses through the manifest's closure-backed capability,
# rather than through its mutable compatibility alias.  Keep both the resolver
# and its source guard captured so the physical policy cannot outlive a
# manifest route-source replacement.
_MANIFEST_ROUTE_BINDINGS_RESOLVER = _manifest_module.route_contract_bindings
_MANIFEST_ROUTE_BINDINGS_GUARD = _manifest_module._assert_manifest_resolver_integrity
_MANIFEST_ROUTE_BINDINGS_SOURCE = _MANIFEST_ROUTE_BINDINGS_RESOLVER()
_MANIFEST_ROUTE_STATUS_SOURCE = MappingProxyType(
    {
        binding.contract_category: tuple(binding.allowed_statuses)
        for binding in _MANIFEST_ROUTE_BINDINGS_SOURCE
    }
)
_PHYSICAL_ALLOWED_STATUS_SOURCE = MappingProxyType(
    {
        "auth.login": _MANIFEST_ROUTE_STATUS_SOURCE["auth_login"],
        "auth.authorize": _MANIFEST_ROUTE_STATUS_SOURCE["auth_authorize"],
        "auth.signin": _MANIFEST_ROUTE_STATUS_SOURCE["auth_signin_page"],
        "auth.signin_submit": _MANIFEST_ROUTE_STATUS_SOURCE["auth_signin_submit"],
        "auth.verifier": _MANIFEST_ROUTE_STATUS_SOURCE["auth_verifier"],
        "auth.consent": _MANIFEST_ROUTE_STATUS_SOURCE["auth_consent"],
        "auth.code": _MANIFEST_ROUTE_STATUS_SOURCE["auth_code"],
        "auth.callback": _MANIFEST_ROUTE_STATUS_SOURCE["auth_callback"],
        "refresh": _MANIFEST_ROUTE_STATUS_SOURCE["refresh"],
        "owned": _MANIFEST_ROUTE_STATUS_SOURCE["owned"],
        "quota": _MANIFEST_ROUTE_STATUS_SOURCE["quota"],
        "dir_list": _MANIFEST_ROUTE_STATUS_SOURCE["dir_list"],
        "dir_create": _MANIFEST_ROUTE_STATUS_SOURCE["dir_create"],
        "preupload": _MANIFEST_ROUTE_STATUS_SOURCE["preupload"],
        "dupload": _MANIFEST_ROUTE_STATUS_SOURCE["dupload"],
        "osbeginupload": _MANIFEST_ROUTE_STATUS_SOURCE["osbegin"],
        "storage_upload": _MANIFEST_ROUTE_STATUS_SOURCE["signed_upload"],
        "osendupload": _MANIFEST_ROUTE_STATUS_SOURCE["osend"],
        "osdownload": _MANIFEST_ROUTE_STATUS_SOURCE["osdownload"],
        "storage_download": _MANIFEST_ROUTE_STATUS_SOURCE["signed_download"],
        "auth": _MANIFEST_ROUTE_STATUS_SOURCE["auth_callback"],
        "token_refresh": _MANIFEST_ROUTE_STATUS_SOURCE["refresh"],
        "directory_list": _MANIFEST_ROUTE_STATUS_SOURCE["dir_list"],
        "directory_create": _MANIFEST_ROUTE_STATUS_SOURCE["dir_create"],
        "probe_upload": _MANIFEST_ROUTE_STATUS_SOURCE["preupload"],
        "probe_download": _MANIFEST_ROUTE_STATUS_SOURCE["osdownload"],
        "signed_request": _MANIFEST_ROUTE_STATUS_SOURCE["signed_download"],
    }
)
_PHYSICAL_ALLOWED_STATUS = _PHYSICAL_ALLOWED_STATUS_SOURCE
_PHYSICAL_ALLOWED_STATUS_CANONICAL = _PHYSICAL_ALLOWED_STATUS_SOURCE


def _physical_allowed_status_digest(value: Mapping[object, object]) -> str:
    try:
        encoded = json.dumps(
            sorted((str(key), tuple(statuses)) for key, statuses in value.items()),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        )
    except (TypeError, ValueError, OverflowError):
        return ""
    return sha256(encoded.encode("utf-8")).hexdigest()


_PHYSICAL_ALLOWED_STATUS_DIGEST = _physical_allowed_status_digest(
    _PHYSICAL_ALLOWED_STATUS_CANONICAL
)
_PHYSICAL_ALLOWED_STATUS_DIGEST_CODE = getattr(
    _physical_allowed_status_digest, "__code__", None
)
_PHYSICAL_ALLOWED_STATUS_DIGEST_RESOLVER = _physical_allowed_status_digest


def _route_policy_source_digest(value: Mapping[object, object]) -> str:
    """Hash a route index without trusting a caller-provided serializer."""

    try:
        encoded = json.dumps(
            sorted(
                (str(key), tuple(item) if isinstance(item, PhysicalRoutePolicy) else repr(item))
                for key, item in value.items()
            ),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        )
    except (TypeError, ValueError, OverflowError):
        return ""
    return sha256(encoded.encode("utf-8")).hexdigest()


def _legacy_route_operations_digest(value: Mapping[object, object]) -> str:
    """Hash the legacy operation buckets in a deterministic representation."""

    try:
        encoded = json.dumps(
            sorted(
                (
                    str(key),
                    tuple(sorted(str(operation) for operation in operations)),
                )
                for key, operations in value.items()
            ),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        )
    except (TypeError, ValueError, OverflowError):
        return ""
    return sha256(encoded.encode("utf-8")).hexdigest()


_PHYSICAL_ROUTE_POLICY_INDEX_CANONICAL_DIGEST = _route_policy_source_digest(
    _PHYSICAL_ROUTE_POLICY_INDEX_CANONICAL
)
_ROUTE_POLICY_SOURCE_DIGEST = _route_policy_source_digest
_ROUTE_POLICY_SOURCE_DIGEST_CODE = getattr(_ROUTE_POLICY_SOURCE_DIGEST, "__code__", None)
_LEGACY_ROUTE_OPERATIONS_CANONICAL_DIGEST = _legacy_route_operations_digest(
    _LEGACY_ROUTE_OPERATIONS_CANONICAL
)
_LEGACY_ROUTE_OPERATIONS_DIGEST_RESOLVER = _legacy_route_operations_digest
_LEGACY_ROUTE_OPERATIONS_DIGEST_CODE = getattr(
    _LEGACY_ROUTE_OPERATIONS_DIGEST_RESOLVER, "__code__", None
)


def _assert_route_policy_source_integrity(
    *,
    _canonical_policies: Tuple[PhysicalRoutePolicy, ...] = _PHYSICAL_ROUTE_POLICIES_CANONICAL,
    _canonical_index: Mapping[object, object] = _PHYSICAL_ROUTE_POLICY_INDEX_CANONICAL,
    _canonical_legacy: Mapping[object, object] = _LEGACY_ROUTE_OPERATIONS_CANONICAL,
    _canonical_status: Mapping[object, object] = _PHYSICAL_ALLOWED_STATUS_CANONICAL,
    _canonical_digest: str = _PHYSICAL_ROUTE_POLICY_INDEX_CANONICAL_DIGEST,
    _canonical_legacy_digest: str = _LEGACY_ROUTE_OPERATIONS_CANONICAL_DIGEST,
    _canonical_status_digest: str = _PHYSICAL_ALLOWED_STATUS_DIGEST,
) -> None:
    """Reject replacement or mutation of every physical route trust root."""

    if (
        getattr(_manifest_module, "route_contract_bindings", None)
        is not _MANIFEST_ROUTE_BINDINGS_RESOLVER
        or getattr(_manifest_module, "_assert_manifest_resolver_integrity", None)
        is not _MANIFEST_ROUTE_BINDINGS_GUARD
    ):
        raise PhysicalAuditPersistenceError("manifest route source was replaced")
    try:
        _MANIFEST_ROUTE_BINDINGS_GUARD()
        current_manifest_bindings = _MANIFEST_ROUTE_BINDINGS_RESOLVER()
    except Exception as exc:
        raise PhysicalAuditPersistenceError("manifest route source is invalid") from exc
    if current_manifest_bindings is not _MANIFEST_ROUTE_BINDINGS_SOURCE:
        raise PhysicalAuditPersistenceError("manifest route source was replaced")

    if _PHYSICAL_ROUTE_POLICIES_SOURCE is not _canonical_policies:
        raise PhysicalAuditPersistenceError("physical route canonical source was replaced")
    if PHYSICAL_ROUTE_POLICIES is not _canonical_policies:
        raise PhysicalAuditPersistenceError("physical route policy source was replaced")
    if _PHYSICAL_ROUTE_POLICY_INDEX_SOURCE is not _canonical_index:
        raise PhysicalAuditPersistenceError("physical route canonical index was replaced")
    if _PHYSICAL_ROUTE_POLICY_INDEX is not _canonical_index:
        raise PhysicalAuditPersistenceError("physical route policy index was replaced")
    if _LEGACY_ROUTE_OPERATIONS_SOURCE is not _canonical_legacy:
        raise PhysicalAuditPersistenceError("legacy route canonical source was replaced")
    if _LEGACY_ROUTE_OPERATIONS is not _canonical_legacy:
        raise PhysicalAuditPersistenceError("legacy route policy source was replaced")
    if (
        _legacy_route_operations_digest is not _LEGACY_ROUTE_OPERATIONS_DIGEST_RESOLVER
        or getattr(_legacy_route_operations_digest, "__code__", None)
        is not _LEGACY_ROUTE_OPERATIONS_DIGEST_CODE
        or _LEGACY_ROUTE_OPERATIONS_DIGEST_RESOLVER
        is not _legacy_route_operations_digest
    ):
        raise PhysicalAuditPersistenceError("legacy route digest resolver was replaced")
    if _legacy_route_operations_digest(_canonical_legacy) != _canonical_legacy_digest:
        raise PhysicalAuditPersistenceError("legacy route operation map was tampered")
    if _LEGACY_ROUTE_OPERATIONS_CANONICAL_DIGEST != _canonical_legacy_digest:
        raise PhysicalAuditPersistenceError("legacy route import digest was altered")
    if _PHYSICAL_ALLOWED_STATUS_SOURCE is not _canonical_status:
        raise PhysicalAuditPersistenceError("physical route status source was replaced")
    if _PHYSICAL_ALLOWED_STATUS is not _canonical_status:
        raise PhysicalAuditPersistenceError("physical route status policy was replaced")
    if _PHYSICAL_ALLOWED_STATUS_CANONICAL is not _canonical_status:
        raise PhysicalAuditPersistenceError("physical route status canonical source was replaced")
    if (
        _physical_allowed_status_digest is not _PHYSICAL_ALLOWED_STATUS_DIGEST_RESOLVER
        or getattr(_physical_allowed_status_digest, "__code__", None)
        is not _PHYSICAL_ALLOWED_STATUS_DIGEST_CODE
        or _PHYSICAL_ALLOWED_STATUS_DIGEST_RESOLVER is not _physical_allowed_status_digest
    ):
        raise PhysicalAuditPersistenceError("physical route status digest resolver was replaced")
    if _physical_allowed_status_digest(_canonical_status) != _canonical_status_digest:
        raise PhysicalAuditPersistenceError("physical route status policy was tampered")
    if _PHYSICAL_ALLOWED_STATUS_DIGEST != _canonical_status_digest:
        raise PhysicalAuditPersistenceError("physical route status import digest was altered")
    if (
        _route_policy_source_digest is not _ROUTE_POLICY_SOURCE_DIGEST
        or getattr(_route_policy_source_digest, "__code__", None)
        is not _ROUTE_POLICY_SOURCE_DIGEST_CODE
    ):
        raise PhysicalAuditPersistenceError("physical route digest resolver was replaced")
    if _ROUTE_POLICY_SOURCE_DIGEST(_canonical_index) != _canonical_digest:
        raise PhysicalAuditPersistenceError("physical route policy index was tampered")
    if _PHYSICAL_ROUTE_POLICY_INDEX_CANONICAL_DIGEST != _canonical_digest:
        raise PhysicalAuditPersistenceError("physical route policy import digest was altered")


def _resolve_route_policy_from_sources(
    endpoint_category: object,
    operation: object,
    method: object,
    side_effecting: object,
    *,
    policies: Sequence[PhysicalRoutePolicy],
    index: object,
    legacy: object,
) -> PhysicalRoutePolicy:
    """Resolve a route using only caller-selected immutable route sources."""

    if not isinstance(endpoint_category, str):
        raise PhysicalAuditPersistenceError("endpoint_category is not an evidence endpoint")
    if isinstance(index, Mapping):
        concrete = index.get(endpoint_category)
    else:
        concrete = next(
            (
                policy
                for key, policy in index
                if key == endpoint_category
            ),
            None,
        )
    if endpoint_category not in _PHYSICAL_ENDPOINTS and concrete is None:
        raise PhysicalAuditPersistenceError("endpoint_category is not an evidence endpoint")
    if not isinstance(operation, str) or _IDENTIFIER_RE.fullmatch(operation) is None:
        raise PhysicalAuditPersistenceError("operation is not safe")
    if not isinstance(method, str) or _METHOD_RE.fullmatch(method) is None:
        raise PhysicalAuditPersistenceError("method is not safe")
    if not isinstance(side_effecting, bool):
        raise PhysicalAuditPersistenceError("side_effecting must be boolean")

    if concrete is not None:
        if operation == concrete.operation:
            if method != concrete.method or side_effecting is not concrete.side_effecting:
                raise PhysicalAuditPersistenceError(
                    "physical route policy does not match the endpoint"
                )
            return concrete
        # Durable rows intentionally store the redacted audit bucket (for
        # example ``owned`` is stored under ``quota``), while retaining the
        # concrete operation.  Resolve that fixed operation-to-bucket alias
        # before rejecting it; only a canonical policy with the same bucket,
        # method, and side-effect bit is accepted.
        aliased = next(
            (
                policy
                for policy in policies
                if policy.operation == operation
                and policy.audit_endpoint_category == endpoint_category
            ),
            None,
        )
        if aliased is None:
            raise PhysicalAuditPersistenceError(
                "physical route policy does not match the endpoint"
            )
        if method != aliased.method or side_effecting is not aliased.side_effecting:
            raise PhysicalAuditPersistenceError(
                "physical route policy does not match the endpoint"
            )
        return aliased

    if isinstance(legacy, Mapping):
        allowed_operations = legacy.get(endpoint_category)
    else:
        allowed_operations = next(
            (
                operations
                for key, operations in legacy
                if key == endpoint_category
            ),
            None,
        )
    if allowed_operations is None or operation not in allowed_operations:
        raise PhysicalAuditPersistenceError("legacy physical route operation is not approved")
    if endpoint_category == "auth":
        if method not in {"GET", "POST"} or side_effecting:
            raise PhysicalAuditPersistenceError("legacy auth route policy is invalid")
    elif endpoint_category == "token_refresh":
        if method not in {"GET", "POST"} or side_effecting:
            raise PhysicalAuditPersistenceError("legacy refresh route policy is invalid")
    elif endpoint_category == "quota":
        if method not in {"GET", "POST"} or side_effecting:
            raise PhysicalAuditPersistenceError("legacy quota route policy is invalid")
    elif endpoint_category == "directory_list":
        expected_side_effecting = operation == "directory_create"
        if method != "POST" or side_effecting is not expected_side_effecting:
            raise PhysicalAuditPersistenceError("legacy directory-list route policy is invalid")
    elif endpoint_category == "probe_upload":
        expected_side_effecting = operation != "preupload"
        if method != "POST" or side_effecting is not expected_side_effecting:
            raise PhysicalAuditPersistenceError("legacy upload route policy is invalid")
    elif endpoint_category == "probe_download":
        if method != "POST" or side_effecting:
            raise PhysicalAuditPersistenceError("legacy download route policy is invalid")
    elif endpoint_category == "signed_request":
        expected_side_effecting = operation == "storage_upload"
        expected_method = "POST" if operation == "storage_upload" else "GET"
        if method != expected_method or side_effecting is not expected_side_effecting:
            raise PhysicalAuditPersistenceError("legacy signed route policy is invalid")
    return PhysicalRoutePolicy(
        endpoint_category,
        operation,
        method,
        side_effecting,
        endpoint_category,
    )


def physical_route_policy(
    endpoint_category: object,
    operation: object,
    method: object,
    side_effecting: object,
) -> PhysicalRoutePolicy:
    """Validate and return one approved physical route policy.

    Concrete route labels are used by the web client.  The seven old bucket
    labels remain readable for existing local evidence fixtures, but their
    operation and side-effect combinations are still closed and validated.
    """

    _assert_route_policy_source_integrity()
    return _resolve_route_policy_from_sources(
        endpoint_category,
        operation,
        method,
        side_effecting,
        policies=_PHYSICAL_ROUTE_POLICIES_SOURCE,
        index=_PHYSICAL_ROUTE_POLICY_INDEX_SOURCE,
        legacy=_LEGACY_ROUTE_OPERATIONS,
    )


def _make_physical_route_capabilities():
    """Capture the physical route trust root in private closures.

    Module attributes are intentionally retained as inspection/compatibility
    caches, but no runtime caller treats a rebinding of those names as a new
    policy.  In particular, replacing a resolver and a former trusted alias
    together cannot change the resolver captured here.
    """

    canonical_policies = _PHYSICAL_ROUTE_POLICIES_SOURCE
    canonical_index = _PHYSICAL_ROUTE_POLICY_INDEX_SOURCE
    canonical_legacy = _LEGACY_ROUTE_OPERATIONS_SOURCE
    canonical_digest = _PHYSICAL_ROUTE_POLICY_INDEX_CANONICAL_DIGEST
    canonical_legacy_digest = _LEGACY_ROUTE_OPERATIONS_CANONICAL_DIGEST
    canonical_policies_snapshot = tuple(canonical_policies)
    # A MappingProxyType still exposes its backing dict to ``gc`` referents;
    # use only value-immutable tuples for the closure-owned resolver inputs.
    canonical_index_snapshot = tuple(canonical_index.items())
    canonical_legacy_snapshot = tuple(
        (key, frozenset(operations))
        for key, operations in canonical_legacy.items()
    )
    digest = _route_policy_source_digest
    digest_code = getattr(digest, "__code__", None)
    legacy_digest = _legacy_route_operations_digest
    legacy_digest_code = getattr(legacy_digest, "__code__", None)
    source_resolver = _resolve_route_policy_from_sources
    source_resolver_code = getattr(source_resolver, "__code__", None)
    original_resolver = physical_route_policy
    original_resolver_code = getattr(original_resolver, "__code__", None)
    source_guard = _assert_route_policy_source_integrity
    source_guard_code = getattr(source_guard, "__code__", None)

    def assert_source_integrity() -> None:
        if globals().get("_PHYSICAL_ROUTE_POLICIES_SOURCE") is not canonical_policies:
            raise PhysicalAuditPersistenceError("physical route canonical source was replaced")
        if globals().get("PHYSICAL_ROUTE_POLICIES") is not canonical_policies:
            raise PhysicalAuditPersistenceError("physical route policy source was replaced")
        if globals().get("_PHYSICAL_ROUTE_POLICIES_CANONICAL") is not canonical_policies:
            raise PhysicalAuditPersistenceError("physical route canonical declaration was replaced")
        if globals().get("_PHYSICAL_ROUTE_POLICY_INDEX_SOURCE") is not canonical_index:
            raise PhysicalAuditPersistenceError("physical route canonical index was replaced")
        if globals().get("_PHYSICAL_ROUTE_POLICY_INDEX_CANONICAL") is not canonical_index:
            raise PhysicalAuditPersistenceError("physical route canonical index declaration was replaced")
        if globals().get("_PHYSICAL_ROUTE_POLICY_INDEX") is not canonical_index:
            raise PhysicalAuditPersistenceError("physical route policy index was replaced")
        if globals().get("_LEGACY_ROUTE_OPERATIONS_SOURCE") is not canonical_legacy:
            raise PhysicalAuditPersistenceError("legacy route canonical source was replaced")
        if globals().get("_LEGACY_ROUTE_OPERATIONS_CANONICAL") is not canonical_legacy:
            raise PhysicalAuditPersistenceError("legacy route canonical declaration was replaced")
        if globals().get("_LEGACY_ROUTE_OPERATIONS") is not canonical_legacy:
            raise PhysicalAuditPersistenceError("legacy route policy source was replaced")
        try:
            current_legacy_snapshot = tuple(
                (key, frozenset(operations))
                for key, operations in canonical_legacy.items()
            )
        except (AttributeError, TypeError, ValueError) as exc:
            raise PhysicalAuditPersistenceError(
                "legacy route policy source is invalid"
            ) from exc
        if current_legacy_snapshot != canonical_legacy_snapshot:
            raise PhysicalAuditPersistenceError("legacy route operation map was tampered")
        if globals().get("_legacy_route_operations_digest") is not legacy_digest or getattr(
            globals().get("_legacy_route_operations_digest"), "__code__", None
        ) is not legacy_digest_code:
            raise PhysicalAuditPersistenceError("legacy route digest resolver was replaced")
        if (
            globals().get("_LEGACY_ROUTE_OPERATIONS_DIGEST_RESOLVER") is not legacy_digest
            or getattr(
                globals().get("_LEGACY_ROUTE_OPERATIONS_DIGEST_RESOLVER"),
                "__code__",
                None,
            )
            is not legacy_digest_code
            or globals().get("_LEGACY_ROUTE_OPERATIONS_DIGEST_CODE") is not legacy_digest_code
        ):
            raise PhysicalAuditPersistenceError("legacy route digest alias was replaced")
        if legacy_digest(canonical_legacy) != canonical_legacy_digest:
            raise PhysicalAuditPersistenceError("legacy route operation map was tampered")
        if globals().get("_LEGACY_ROUTE_OPERATIONS_CANONICAL_DIGEST") != canonical_legacy_digest:
            raise PhysicalAuditPersistenceError("legacy route import digest was altered")
        if globals().get("_route_policy_source_digest") is not digest or getattr(
            globals().get("_route_policy_source_digest"), "__code__", None
        ) is not digest_code:
            raise PhysicalAuditPersistenceError("physical route digest resolver was replaced")
        if digest(canonical_index) != canonical_digest:
            raise PhysicalAuditPersistenceError("physical route policy index was tampered")
        if globals().get("_PHYSICAL_ROUTE_POLICY_INDEX_CANONICAL_DIGEST") != canonical_digest:
            raise PhysicalAuditPersistenceError("physical route policy import digest was altered")
        if getattr(original_resolver, "__code__", None) is not original_resolver_code:
            raise PhysicalAuditPersistenceError("physical route policy implementation was altered")
        if globals().get("_assert_route_policy_source_integrity") is not source_guard or getattr(
            source_guard, "__code__", None
        ) is not source_guard_code:
            raise PhysicalAuditPersistenceError("physical route policy source guard was replaced")
        if globals().get("_ROUTE_POLICY_SOURCE_DIGEST") is not digest or getattr(
            globals().get("_ROUTE_POLICY_SOURCE_DIGEST"), "__code__", None
        ) is not digest_code:
            raise PhysicalAuditPersistenceError("physical route policy digest alias was replaced")
        if (
            globals().get("_resolve_route_policy_from_sources") is not source_resolver
            or getattr(
                globals().get("_resolve_route_policy_from_sources"), "__code__", None
            )
            is not source_resolver_code
        ):
            raise PhysicalAuditPersistenceError("physical route source resolver was replaced")

    resolver_ref = None

    def assert_resolver_integrity() -> None:
        assert_source_integrity()
        current_resolver = globals().get("physical_route_policy")
        current_validator = globals().get("validate_physical_route_policy")
        if (
            current_resolver is not resolver_ref
            or current_validator is not resolver_ref
            or globals().get("_PHYSICAL_ROUTE_POLICY_RESOLVER") is not resolver_ref
            or globals().get("_PHYSICAL_ROUTE_POLICY_GUARD") is not assert_resolver_integrity
        ):
            raise PhysicalAuditPersistenceError("physical route policy resolver was replaced")
        if getattr(current_resolver, "__code__", None) is not getattr(
            resolver_ref, "__code__", None
        ):
            raise PhysicalAuditPersistenceError("physical route policy resolver code was replaced")

    def resolver(endpoint_category: object, operation: object, method: object, side_effecting: object):
        assert_resolver_integrity()
        return source_resolver(
            endpoint_category,
            operation,
            method,
            side_effecting,
            policies=canonical_policies_snapshot,
            index=canonical_index_snapshot,
            legacy=canonical_legacy_snapshot,
        )

    resolver_ref = resolver
    return resolver, assert_resolver_integrity


# Descriptive aliases used by the evidence importer and integrations.  These
# are public derived references; the resolver closure above is the only trust
# root used by runtime paths.
_PHYSICAL_ROUTE_POLICY_RESOLVER, _PHYSICAL_ROUTE_POLICY_GUARD = (
    _make_physical_route_capabilities()
)
physical_route_policy = _PHYSICAL_ROUTE_POLICY_RESOLVER
validate_physical_route_policy = _PHYSICAL_ROUTE_POLICY_RESOLVER
_assert_physical_route_policy_resolver_integrity = _PHYSICAL_ROUTE_POLICY_GUARD


def _make_service_capability_capabilities():
    """Capture the exact service-capability checker used by the sink.

    The imported helper is a compatibility alias only.  Sink construction and
    ownership checks use this closure, which also validates the manifest
    capability guard and every local/source-module alias before checking a
    value.  Rebinding the checker to an always-true function therefore cannot
    manufacture an evidence sink.
    """

    checker = _MANIFEST_SERVICE_CAPABILITY_CHECKER
    checker_guard = _MANIFEST_SERVICE_CAPABILITY_GUARD
    compatibility_checker = _is_service_evidence_capability
    checker_code = getattr(checker, "__code__", None)
    checker_guard_code = getattr(checker_guard, "__code__", None)
    compatibility_checker_code = getattr(compatibility_checker, "__code__", None)
    checker_ref = None
    guard_ref = None
    checker_ref_code = None
    guard_ref_code = None
    entry_refs: Dict[str, object] = {}

    def guard() -> None:
        if (
            globals().get("_is_service_evidence_capability") is not compatibility_checker
            or getattr(
                globals().get("_is_service_evidence_capability"), "__code__", None
            )
            is not compatibility_checker_code
            or globals().get("_MANIFEST_SERVICE_CAPABILITY_CHECKER") is not checker
            or getattr(
                globals().get("_MANIFEST_SERVICE_CAPABILITY_CHECKER"), "__code__", None
            )
            is not checker_code
            or globals().get("_MANIFEST_SERVICE_CAPABILITY_GUARD") is not checker_guard
            or getattr(
                globals().get("_MANIFEST_SERVICE_CAPABILITY_GUARD"), "__code__", None
            )
            is not checker_guard_code
            or getattr(_manifest_module, "_MANIFEST_SERVICE_CAPABILITY_CHECKER", None)
            is not checker
            or getattr(_manifest_module, "_MANIFEST_SERVICE_CAPABILITY_GUARD", None)
            is not checker_guard
            or (
                checker_ref is not None
                and globals().get("_SERVICE_CAPABILITY_CHECKER") is not checker_ref
            )
            or (
                checker_ref is not None
                and getattr(
                    globals().get("_SERVICE_CAPABILITY_CHECKER"), "__code__", None
                )
                is not checker_ref_code
            )
            or (
                guard_ref is not None
                and globals().get("_SERVICE_CAPABILITY_GUARD") is not guard_ref
            )
            or (
                guard_ref is not None
                and getattr(globals().get("_SERVICE_CAPABILITY_GUARD"), "__code__", None)
                is not guard_ref_code
            )
            or any(
                globals().get(name) is not expected
                or getattr(globals().get(name), "__code__", None)
                is not getattr(expected, "__code__", None)
                for name, expected in entry_refs.items()
            )
        ):
            raise PhysicalAuditPersistenceError(
                "service evidence capability checker was replaced"
            )
        if getattr(checker, "__code__", None) is not checker_code or getattr(
            checker_guard, "__code__", None
        ) is not checker_guard_code:
            raise PhysicalAuditPersistenceError(
                "service evidence capability implementation was altered"
            )
        try:
            checker_guard()
        except Exception as exc:
            raise PhysicalAuditPersistenceError(
                "service evidence capability source is invalid"
            ) from exc

    def check(value: object) -> bool:
        guard()
        try:
            return bool(checker(value))
        except Exception:
            return False

    checker_ref = check
    guard_ref = guard
    checker_ref_code = getattr(check, "__code__", None)
    guard_ref_code = getattr(guard, "__code__", None)
    return check, guard, entry_refs


(
    _SERVICE_CAPABILITY_CHECKER,
    _SERVICE_CAPABILITY_GUARD,
    _SERVICE_CAPABILITY_ENTRY_REFS,
) = _make_service_capability_capabilities()


def _make_sink_route_capabilities():
    """Capture the route policy used by ``StateDBPhysicalAuditSink.begin``."""

    resolver = _PHYSICAL_ROUTE_POLICY_RESOLVER
    route_guard = _PHYSICAL_ROUTE_POLICY_GUARD
    resolver_code = getattr(resolver, "__code__", None)
    route_guard_code = getattr(route_guard, "__code__", None)
    resolver_ref = None
    guard_ref = None
    resolver_ref_code = None
    guard_ref_code = None
    entry_refs: Dict[str, object] = {}
    expected_entry_refs = None

    def guard() -> None:
        if (
            globals().get("_PHYSICAL_ROUTE_POLICY_RESOLVER") is not resolver
            or globals().get("_PHYSICAL_ROUTE_POLICY_GUARD") is not route_guard
            or getattr(resolver, "__code__", None) is not resolver_code
            or getattr(route_guard, "__code__", None) is not route_guard_code
            or (
                resolver_ref is not None
                and globals().get("_SINK_ROUTE_POLICY_RESOLVER") is not resolver_ref
            )
            or (
                resolver_ref is not None
                and getattr(
                    globals().get("_SINK_ROUTE_POLICY_RESOLVER"), "__code__", None
                )
                is not resolver_ref_code
            )
            or (
                guard_ref is not None
                and globals().get("_SINK_ROUTE_POLICY_GUARD") is not guard_ref
            )
            or (
                guard_ref is not None
                and getattr(globals().get("_SINK_ROUTE_POLICY_GUARD"), "__code__", None)
                is not guard_ref_code
            )
            or (
                expected_entry_refs is not None
                and tuple(entry_refs.items()) != expected_entry_refs
            )
            or globals().get("_SINK_ROUTE_POLICY_ENTRY_REFS") is not entry_refs
            or any(
                globals().get(name) is not expected
                or getattr(globals().get(name), "__code__", None)
                is not getattr(expected, "__code__", None)
                for name, expected in entry_refs.items()
            )
        ):
            raise PhysicalAuditPersistenceError("physical sink route policy was replaced")
        route_guard()

    def resolve(
        endpoint_category: object,
        operation: object,
        method: object,
        side_effecting: object,
    ) -> PhysicalRoutePolicy:
        guard()
        return resolver(endpoint_category, operation, method, side_effecting)

    resolver_ref = resolve
    guard_ref = guard
    resolver_ref_code = getattr(resolve, "__code__", None)
    guard_ref_code = getattr(guard, "__code__", None)

    def freeze_entry_refs() -> None:
        nonlocal expected_entry_refs
        expected_entry_refs = tuple(entry_refs.items())

    return resolve, guard, entry_refs, freeze_entry_refs


(
    _SINK_ROUTE_POLICY_RESOLVER,
    _SINK_ROUTE_POLICY_GUARD,
    _SINK_ROUTE_POLICY_ENTRY_REFS,
    _SINK_ROUTE_POLICY_ENTRY_REFS_FREEZE,
) = _make_sink_route_capabilities()


def _service_capability_entry(
    value: object,
    _checker=_SERVICE_CAPABILITY_CHECKER,
    _guard=_SERVICE_CAPABILITY_GUARD,
) -> bool:
    """Check a capability through the closure captured at module load."""

    _guard()
    return bool(_checker(value))


_SERVICE_CAPABILITY_ENTRY_REFS.update(
    {"_service_capability_entry": _service_capability_entry}
)


def _sink_route_policy_entry(
    endpoint_category: object,
    operation: object,
    method: object,
    side_effecting: object,
    _resolver=_SINK_ROUTE_POLICY_RESOLVER,
    _guard=_SINK_ROUTE_POLICY_GUARD,
) -> PhysicalRoutePolicy:
    """Resolve a sink route through the fixed, non-caller-replaceable closure."""

    _guard()
    return _resolver(endpoint_category, operation, method, side_effecting)


_SINK_ROUTE_POLICY_ENTRY_REFS.update(
    {"_sink_route_policy_entry": _sink_route_policy_entry}
)


def _sink_route_policy_guard_entry(_guard=_SINK_ROUTE_POLICY_GUARD) -> None:
    """Run the sink route guard captured at module initialization."""

    _guard()


_SINK_ROUTE_POLICY_ENTRY_REFS.update(
    {"_sink_route_policy_guard_entry": _sink_route_policy_guard_entry}
)


def _resolve_sink_route_policy(
    endpoint_category: object,
    operation: object,
    method: object,
    side_effecting: object,
    _resolver=_SINK_ROUTE_POLICY_RESOLVER,
    _guard=_SINK_ROUTE_POLICY_GUARD,
) -> PhysicalRoutePolicy:
    """Resolve a sink route through a factory-captured entry point."""

    _guard()
    return _resolver(endpoint_category, operation, method, side_effecting)


_SINK_ROUTE_POLICY_ENTRY_REFS.update(
    {"_resolve_sink_route_policy": _resolve_sink_route_policy}
)
_SINK_ROUTE_POLICY_ENTRY_REFS_FREEZE()


def _trusted_sink_route_guard(
    _guard=_SINK_ROUTE_POLICY_GUARD,
) -> None:
    """Run the sink route guard captured by the factory.

    The public entry wrappers and their registry are compatibility surfaces.
    Runtime sink methods use this default-captured capability directly so
    rebinding either wrapper cannot replace the route trust root.  The
    captured guard still checks those aliases and the immutable snapshot.
    """

    _guard()


def _trusted_sink_route_policy(
    endpoint_category: object,
    operation: object,
    method: object,
    side_effecting: object,
    _resolver=_SINK_ROUTE_POLICY_RESOLVER,
    _guard=_SINK_ROUTE_POLICY_GUARD,
) -> PhysicalRoutePolicy:
    """Resolve a sink route through the factory-captured capability."""

    _guard()
    return _resolver(endpoint_category, operation, method, side_effecting)


def _non_reentrant_sink_call(function):
    """Reject recursive ``begin``/``finish`` before another transaction starts."""

    @wraps(function)
    def guarded(self, *args, **kwargs):
        if getattr(self._sink_call_scope, "active", False):
            raise PhysicalAuditPersistenceError(
                "physical audit sink call is not reentrant"
            )
        self._sink_call_scope.active = True
        try:
            return function(self, *args, **kwargs)
        finally:
            self._sink_call_scope.active = False

    return guarded
_CONTROLLED_EVENT_KINDS = frozenset(
    {"network_interruption", "token_expiry", "process_crash"}
)
_PROCESS_CRASH_PHASES = frozenset(
    {"before_send", "after_remote_commit_before_local_state", "ack_processing"}
)
_EVENT_COMMON_FIELDS = frozenset(
    {
        "event_id",
        "kind",
        "scenario_id",
        "run_id",
        "node_id",
        "endpoint_category",
        "pre_registered",
        "injection_evidence_sha256",
        "T_event_start",
        "window_start",
        "window_end",
        "T_event_deadline",
        "status_confirmation_monotonic",
    }
)
_EVENT_KIND_FIELDS = {
    "network_interruption": frozenset(
        {
            "T_event_external_deadline",
            "T_event_external_recovery",
            "T_event_recovery",
            "pending_drain_start",
            "T_event_observation_cutoff",
            "pending_at_deadline",
            "duration_seconds",
        }
    ),
    "token_expiry": frozenset(
        {
            "refresh_attempts",
            "reauth_attempts",
            "original_retries",
            "recovery_succeeded",
            "recovery_monotonic",
            "first401_attempt_ref",
        }
    ),
    "process_crash": frozenset(
        {
            "crash_phase",
            "state_db_integrity",
            "outbox_reconciled",
            "no_replay",
            "no_duplicate",
            "status_confirm",
            "status_confirm_result",
            "recovery_succeeded",
            "recovery_monotonic",
            "request_attempt_ref",
        }
    ),
}
_EVENT_TIME_FIELDS = frozenset(
    {
        "T_event_start",
        "window_start",
        "window_end",
        "T_event_deadline",
        "status_confirmation_monotonic",
        "T_event_external_deadline",
        "T_event_external_recovery",
        "T_event_recovery",
        "pending_drain_start",
        "T_event_observation_cutoff",
        "recovery_monotonic",
    }
)
_EVENT_BOOLEAN_FIELDS = frozenset(
    {
        "pre_registered",
        "recovery_succeeded",
        "state_db_integrity",
        "outbox_reconciled",
        "no_replay",
        "no_duplicate",
        "status_confirm",
    }
)
_EVENT_COUNT_FIELDS = frozenset(
    {"pending_at_deadline", "refresh_attempts", "reauth_attempts", "original_retries"}
)
_EVENT_ID_FIELDS = frozenset(
    {"event_id", "scenario_id", "run_id", "node_id", "first401_attempt_ref", "request_attempt_ref"}
)


class PhysicalAuditPersistenceError(RuntimeError):
    """Raised when a physical audit row cannot be durably recorded."""


def _safe_identifier(value: object, name: str) -> str:
    if (
        not isinstance(value, str)
        or _IDENTIFIER_RE.fullmatch(value) is None
        or ".." in value
        or _IDENTIFIER_FORBIDDEN_RE.search(value) is not None
    ):
        raise PhysicalAuditPersistenceError(f"{name} is not a safe identifier")
    return value


_SAFE_IDENTIFIER_CANONICAL = _safe_identifier
_SAFE_IDENTIFIER_CANONICAL_CODE = getattr(_SAFE_IDENTIFIER_CANONICAL, "__code__", None)
_SAFE_IDENTIFIER_GUARD = None


def _assert_safe_identifier_integrity(
    _canonical=_SAFE_IDENTIFIER_CANONICAL,
    _canonical_code=_SAFE_IDENTIFIER_CANONICAL_CODE,
) -> None:
    """Keep every producer and consumer on the same identifier validator."""

    current = globals().get("_safe_identifier")
    if (
        current is not _canonical
        or getattr(current, "__code__", None) is not _canonical_code
        or globals().get("_SAFE_IDENTIFIER_CANONICAL") is not _canonical
        or globals().get("_SAFE_IDENTIFIER_CANONICAL_CODE") is not _canonical_code
        or globals().get("_SAFE_IDENTIFIER_GUARD")
        is not globals().get("_assert_safe_identifier_integrity")
    ):
        raise PhysicalAuditPersistenceError("safe identifier validator was replaced")


def _safe_identifier_capability(
    value: object,
    name: str,
    _canonical=_SAFE_IDENTIFIER_CANONICAL,
    _guard=_assert_safe_identifier_integrity,
) -> str:
    _guard()
    return _canonical(value, name)


_SAFE_IDENTIFIER_GUARD = _assert_safe_identifier_integrity


def _sink_identifier_capability_entry(
    value: object,
    name: str,
    _capability=_safe_identifier_capability,
) -> str:
    """Validate an identifier through the captured canonical capability.

    Construction and read-only query helpers are not wrapped by
    ``_bind_sink_lifecycle``, so they use this entry with the canonical
    capability captured as a default.  Rebinding the module alias to a looser
    validator is rejected before the value can be stored or echoed.
    """

    current = globals().get("_safe_identifier_capability")
    if (
        current is not _capability
        or getattr(current, "__code__", None) is not getattr(_capability, "__code__", None)
    ):
        raise PhysicalAuditPersistenceError(
            "sink safe identifier capability was replaced"
        )
    return _capability(value, name)


def _make_sink_outcome_capabilities():
    """Capture the physical terminal vocabulary for durable sink writes.

    The module-level sets and validator names are compatibility aliases.  A
    sink must continue using the exact vocabulary captured at import time,
    while also rejecting any replacement of those aliases before it writes a
    terminal row.
    """

    physical_results = _SAFE_RESULTS
    physical_error_kinds = _SAFE_ERROR_KINDS
    source_guard = _assert_safe_outcome_enums_integrity
    source_guard_code = getattr(source_guard, "__code__", None)
    guard_ref = None
    result_ref = None
    error_kind_ref = None

    def guard() -> None:
        if (
            globals().get("_SAFE_RESULTS") is not physical_results
            or type(physical_results) is not frozenset
            or globals().get("_SAFE_ERROR_KINDS") is not physical_error_kinds
            or type(physical_error_kinds) is not frozenset
            or globals().get("_SAFE_RESULTS_CANONICAL") is not physical_results
            or globals().get("_SAFE_ERROR_KINDS_CANONICAL") is not physical_error_kinds
            or globals().get("_assert_safe_outcome_enums_integrity") is not source_guard
            or getattr(source_guard, "__code__", None) is not source_guard_code
            or globals().get("_SAFE_OUTCOME_ENUMS_GUARD") is not source_guard
            or (
                guard_ref is not None
                and globals().get("_SINK_OUTCOME_GUARD") is not guard_ref
            )
            or (
                result_ref is not None
                and globals().get("_SINK_SAFE_RESULT") is not result_ref
            )
            or (
                error_kind_ref is not None
                and globals().get("_SINK_SAFE_ERROR_KIND") is not error_kind_ref
            )
        ):
            raise PhysicalAuditPersistenceError("physical outcome vocabulary was replaced")
        try:
            source_guard()
        except Exception as exc:
            raise PhysicalAuditPersistenceError(
                "physical outcome vocabulary is invalid"
            ) from exc

    def validate_result(value: object) -> str:
        guard()
        if not isinstance(value, str) or value not in physical_results:
            raise PhysicalAuditPersistenceError("result is not safe")
        return value

    def validate_error_kind(value: object) -> Optional[str]:
        guard()
        if value is None:
            return None
        if not isinstance(value, str) or value not in physical_error_kinds:
            raise PhysicalAuditPersistenceError("error_kind is not safe")
        return value

    guard_ref = guard
    result_ref = validate_result
    error_kind_ref = validate_error_kind
    return guard, validate_result, validate_error_kind


(
    _SINK_OUTCOME_GUARD,
    _SINK_SAFE_RESULT,
    _SINK_SAFE_ERROR_KIND,
) = _make_sink_outcome_capabilities()


def _trusted_sink_outcome_guard(
    _guard=_SINK_OUTCOME_GUARD,
) -> None:
    """Run the sink outcome guard captured by the enum factory."""

    _guard()


def _trusted_sink_result(
    value: object,
    _validator=_SINK_SAFE_RESULT,
) -> str:
    """Validate a result through the factory-captured enum capability."""

    return _validator(value)


def _trusted_sink_error_kind(
    value: object,
    _validator=_SINK_SAFE_ERROR_KIND,
) -> Optional[str]:
    """Validate an error kind through the factory-captured enum capability."""

    return _validator(value)


def _make_sink_lifecycle_capabilities():
    """Capture the trusted sink lifecycle entry points.

    The ``_trusted_*`` names remain compatibility aliases for integrations and
    inspection.  Runtime lifecycle methods use these factory-captured
    closures instead, while the closures fail closed if a compatibility alias
    is rebound before a row can be written or exported.
    """

    route_guard = _trusted_sink_route_guard
    route_policy = _trusted_sink_route_policy
    outcome_guard = _trusted_sink_outcome_guard
    result_validator = _trusted_sink_result
    error_kind_validator = _trusted_sink_error_kind
    route_guard_code = getattr(route_guard, "__code__", None)
    route_policy_code = getattr(route_policy, "__code__", None)
    outcome_guard_code = getattr(outcome_guard, "__code__", None)
    result_validator_code = getattr(result_validator, "__code__", None)
    error_kind_validator_code = getattr(error_kind_validator, "__code__", None)

    def assert_route_aliases() -> None:
        if (
            globals().get("_trusted_sink_route_guard") is not route_guard
            or getattr(globals().get("_trusted_sink_route_guard"), "__code__", None)
            is not route_guard_code
            or globals().get("_trusted_sink_route_policy") is not route_policy
            or getattr(globals().get("_trusted_sink_route_policy"), "__code__", None)
            is not route_policy_code
            or globals().get("_SINK_LIFECYCLE_ROUTE_GUARD") is not trusted_route_guard
            or globals().get("_SINK_LIFECYCLE_ROUTE_POLICY") is not trusted_route_policy
        ):
            raise PhysicalAuditPersistenceError("trusted sink route capability was replaced")
        route_guard()

    def trusted_route_guard() -> None:
        assert_route_aliases()

    def trusted_route_policy(
        endpoint_category: object,
        operation: object,
        method: object,
        side_effecting: object,
    ) -> PhysicalRoutePolicy:
        assert_route_aliases()
        return route_policy(endpoint_category, operation, method, side_effecting)

    def assert_outcome_aliases() -> None:
        if (
            globals().get("_trusted_sink_outcome_guard") is not outcome_guard
            or getattr(globals().get("_trusted_sink_outcome_guard"), "__code__", None)
            is not outcome_guard_code
            or globals().get("_trusted_sink_result") is not result_validator
            or getattr(globals().get("_trusted_sink_result"), "__code__", None)
            is not result_validator_code
            or globals().get("_trusted_sink_error_kind") is not error_kind_validator
            or getattr(globals().get("_trusted_sink_error_kind"), "__code__", None)
            is not error_kind_validator_code
            or globals().get("_SINK_LIFECYCLE_OUTCOME_GUARD") is not trusted_outcome_guard
            or globals().get("_SINK_LIFECYCLE_RESULT") is not trusted_result
            or globals().get("_SINK_LIFECYCLE_ERROR_KIND") is not trusted_error_kind
        ):
            raise PhysicalAuditPersistenceError("trusted sink outcome capability was replaced")
        outcome_guard()

    def trusted_outcome_guard() -> None:
        assert_outcome_aliases()

    def trusted_result(value: object) -> str:
        assert_outcome_aliases()
        return result_validator(value)

    def trusted_error_kind(value: object) -> Optional[str]:
        assert_outcome_aliases()
        return error_kind_validator(value)

    return (
        trusted_route_guard,
        trusted_route_policy,
        trusted_outcome_guard,
        trusted_result,
        trusted_error_kind,
    )


(
    _SINK_LIFECYCLE_ROUTE_GUARD,
    _SINK_LIFECYCLE_ROUTE_POLICY,
    _SINK_LIFECYCLE_OUTCOME_GUARD,
    _SINK_LIFECYCLE_RESULT,
    _SINK_LIFECYCLE_ERROR_KIND,
) = _make_sink_lifecycle_capabilities()


def _sink_lifecycle_route_guard_entry(
    _guard=_SINK_LIFECYCLE_ROUTE_GUARD,
) -> None:
    """Invoke the sink route capability captured at module initialization."""

    _guard()


def _sink_lifecycle_route_policy_entry(
    endpoint_category: object,
    operation: object,
    method: object,
    side_effecting: object,
    _resolver=_SINK_LIFECYCLE_ROUTE_POLICY,
    _guard=_SINK_LIFECYCLE_ROUTE_GUARD,
) -> PhysicalRoutePolicy:
    """Resolve a route through the lifecycle capability, never its alias."""

    _guard()
    return _resolver(endpoint_category, operation, method, side_effecting)


def _sink_lifecycle_outcome_guard_entry(
    _guard=_SINK_LIFECYCLE_OUTCOME_GUARD,
) -> None:
    """Invoke the sink outcome capability captured at module initialization."""

    _guard()


def _sink_lifecycle_result_entry(
    value: object,
    _validator=_SINK_LIFECYCLE_RESULT,
    _guard=_SINK_LIFECYCLE_OUTCOME_GUARD,
) -> str:
    """Validate a result through the lifecycle capability, never its alias."""

    _guard()
    return _validator(value)


def _sink_lifecycle_error_kind_entry(
    value: object,
    _validator=_SINK_LIFECYCLE_ERROR_KIND,
    _guard=_SINK_LIFECYCLE_OUTCOME_GUARD,
) -> Optional[str]:
    """Validate an error kind through the lifecycle capability, never its alias."""

    _guard()
    return _validator(value)


def _bind_sink_lifecycle(function):
    """Bind lifecycle capabilities around every durable sink operation.

    Method bodies use the entry wrappers above rather than looking up the
    factory products by module name.  This decorator captures the lifecycle
    route guard and entry identities, so rebinding either compatibility surface
    is rejected before a method can read or write StateDB rows.  The
    safe-identifier capability is part of that capture because every durable
    identifier (run, node, attempt, event, probe) passes through it before a
    row is written or echoed.
    """

    route_guard = _SINK_LIFECYCLE_ROUTE_GUARD
    outcome_guard = _SINK_LIFECYCLE_OUTCOME_GUARD
    contract_enum_guard = _PHYSICAL_CONTRACT_ENUM_GUARD
    identifier_capability = _safe_identifier_capability
    identifier_capability_code = getattr(identifier_capability, "__code__", None)
    entry_refs = {
        "_sink_lifecycle_route_guard_entry": _sink_lifecycle_route_guard_entry,
        "_sink_lifecycle_route_policy_entry": _sink_lifecycle_route_policy_entry,
        "_sink_lifecycle_outcome_guard_entry": _sink_lifecycle_outcome_guard_entry,
        "_sink_lifecycle_result_entry": _sink_lifecycle_result_entry,
        "_sink_lifecycle_error_kind_entry": _sink_lifecycle_error_kind_entry,
    }

    @wraps(function)
    def guarded(*args, **kwargs):
        if any(
            globals().get(name) is not expected
            for name, expected in entry_refs.items()
        ):
            raise PhysicalAuditPersistenceError("sink lifecycle entry point was replaced")
        current_identifier = globals().get("_safe_identifier_capability")
        if (
            current_identifier is not identifier_capability
            or getattr(current_identifier, "__code__", None)
            is not identifier_capability_code
        ):
            raise PhysicalAuditPersistenceError(
                "sink safe identifier capability was replaced"
            )
        # Outcome and evidence vocabulary guards must run before the wrapped
        # method can validate arguments, open a transaction, or persist a row.
        outcome_guard()
        contract_enum_guard()
        route_guard()
        return function(*args, **kwargs)

    return guarded


def _finite_time(value: object, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise PhysicalAuditPersistenceError(f"{name} must be a finite number")
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError) as exc:
        raise PhysicalAuditPersistenceError(f"{name} must be a finite number") from exc
    if not math.isfinite(number) or abs(number) > MAX_SAFE_MONOTONIC_SECONDS:
        raise PhysicalAuditPersistenceError(f"{name} must be a finite number")
    return number


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _json_safe_event_ref(value: object) -> Dict[str, object]:
    if not isinstance(value, Mapping):
        raise PhysicalAuditPersistenceError("controlled_event_ref must be an object")
    ref = dict(value)
    expected = {"event_id", "kind", "pre_registered", "injection_evidence_sha256"}
    if set(ref) != expected:
        raise PhysicalAuditPersistenceError("controlled_event_ref has an unsafe shape")
    event_id = _safe_identifier_capability(ref["event_id"], "controlled_event_ref.event_id")
    kind = ref["kind"]
    if kind not in {"network_interruption", "token_expiry", "process_crash"}:
        raise PhysicalAuditPersistenceError("controlled_event_ref.kind is unsupported")
    if ref["pre_registered"] is not True:
        raise PhysicalAuditPersistenceError("controlled_event_ref is not pre-registered")
    evidence_hash = ref["injection_evidence_sha256"]
    if not isinstance(evidence_hash, str) or _EVENT_HASH_RE.fullmatch(evidence_hash) is None:
        raise PhysicalAuditPersistenceError("controlled event evidence hash is invalid")
    return {
        "event_id": event_id,
        "kind": kind,
        "pre_registered": True,
        "injection_evidence_sha256": evidence_hash.lower(),
    }


def _json_safe_polling(value: object) -> List[Dict[str, object]]:
    if isinstance(value, (str, bytes, Mapping)):
        raise PhysicalAuditPersistenceError("polling_records must be a sequence")
    try:
        values = tuple(value)  # type: ignore[arg-type]
    except (TypeError, ValueError, OverflowError) as exc:
        raise PhysicalAuditPersistenceError("polling_records must be a sequence") from exc
    if not 1 <= len(values) <= 3:
        raise PhysicalAuditPersistenceError("polling_records must contain one to three cycles")
    result: List[Dict[str, object]] = []
    previous_time: Optional[float] = None
    for index, raw in enumerate(values, start=1):
        if not isinstance(raw, Mapping):
            raise PhysicalAuditPersistenceError("polling record must be an object")
        item = dict(raw)
        if set(item) != {"poll_index", "T_poll", "result"}:
            raise PhysicalAuditPersistenceError("polling record has an unsafe shape")
        if isinstance(item["poll_index"], bool) or item["poll_index"] != index:
            raise PhysicalAuditPersistenceError("polling records must be contiguous")
        poll_time = _finite_time(item["T_poll"], "polling T_poll")
        if previous_time is not None and poll_time < previous_time:
            raise PhysicalAuditPersistenceError("polling records are not ordered")
        poll_result = _safe_identifier_capability(item["result"], "polling result")
        _PHYSICAL_POLLING_RESULT(poll_result)
        result.append({"poll_index": index, "T_poll": poll_time, "result": poll_result})
        previous_time = poll_time
    return result


def _sanitize_controlled_event(value: Mapping[str, object]) -> Dict[str, object]:
    """Validate and retain only the exact evidence event contract.

    Event records are control-plane metadata, but they are still persisted in
    the same StateDB as the raw HTTP facts.  Accepting an arbitrary mapping
    here would allow credentials, URLs, paths, or business identifiers to be
    smuggled into ``event_json``.  Requiring the exact per-kind key set also
    means a partial event can never be exported as if it were a valid
    controlled event; callers must supply the complete evidence facts or the
    registration fails closed.
    """
    event = dict(value)
    kind = event.get("kind")
    if not isinstance(kind, str) or kind not in _CONTROLLED_EVENT_KINDS:
        raise PhysicalAuditPersistenceError("controlled event kind is unsupported")
    required = _EVENT_COMMON_FIELDS | _EVENT_KIND_FIELDS[kind]
    if set(event) != required:
        raise PhysicalAuditPersistenceError("controlled event has an unsafe or incomplete shape")

    normalized: Dict[str, object] = {}
    for field in _EVENT_ID_FIELDS & set(required):
        normalized[field] = _safe_identifier_capability(event[field], field)
    if normalized["event_id"] != event["event_id"]:
        raise PhysicalAuditPersistenceError("event_id is not canonical")
    if (
        not isinstance(event["endpoint_category"], str)
        or event["endpoint_category"] not in _PHYSICAL_ENDPOINTS
    ):
        raise PhysicalAuditPersistenceError("controlled event endpoint is not supported")
    normalized["endpoint_category"] = _safe_identifier_capability(
        event["endpoint_category"], "endpoint_category"
    )
    if event["pre_registered"] is not True:
        raise PhysicalAuditPersistenceError("controlled event must be pre-registered")
    normalized["pre_registered"] = True
    evidence_hash = event["injection_evidence_sha256"]
    if not isinstance(evidence_hash, str) or _EVENT_HASH_RE.fullmatch(evidence_hash) is None:
        raise PhysicalAuditPersistenceError("controlled event evidence hash is invalid")
    normalized["injection_evidence_sha256"] = evidence_hash.lower()
    normalized["kind"] = kind

    for field in _EVENT_TIME_FIELDS & set(required):
        normalized[field] = _finite_time(event[field], field)
    for field in _EVENT_BOOLEAN_FIELDS & set(required):
        if not isinstance(event[field], bool):
            raise PhysicalAuditPersistenceError(f"{field} must be boolean")
        normalized[field] = event[field]
    for field in _EVENT_COUNT_FIELDS & set(required):
        count = event[field]
        if isinstance(count, bool) or not isinstance(count, int) or count < 0:
            raise PhysicalAuditPersistenceError(f"{field} must be a non-negative integer")
        normalized[field] = count
    if "duration_seconds" in required:
        duration = _finite_time(event["duration_seconds"], "duration_seconds")
        if duration <= 0:
            raise PhysicalAuditPersistenceError("duration_seconds must be positive")
        normalized["duration_seconds"] = duration
    if "crash_phase" in required:
        phase = event["crash_phase"]
        if not isinstance(phase, str) or phase not in _PROCESS_CRASH_PHASES:
            raise PhysicalAuditPersistenceError("crash_phase is unsupported")
        normalized["crash_phase"] = phase
    if "status_confirm_result" in required:
        confirmation = event["status_confirm_result"]
        try:
            confirmation = _PHYSICAL_TERMINAL_CONFIRMATION(confirmation)
        except PhysicalAuditPersistenceError:
            raise
        if confirmation not in {"present_valid", "absent_confirmed"}:
            raise PhysicalAuditPersistenceError("status_confirm_result is unsupported")
        normalized["status_confirm_result"] = confirmation
    # No other free-form string fields are part of the contract.  The two
    # reference fields above are deliberately identifier constrained, and all
    # remaining values are numbers, booleans, or fixed enums.
    return {field: normalized[field] for field in sorted(required)}


def create_physical_audit_schema(conn: sqlite3.Connection) -> None:
    """Create the v5 physical-audit tables inside the caller's transaction."""

    conn.execute(
        f"""
        CREATE TABLE IF NOT EXISTS {PHYSICAL_AUDIT_TABLE} (
            attempt_id TEXT PRIMARY KEY,
            scenario_id TEXT NOT NULL,
            run_id TEXT NOT NULL,
            node_id TEXT NOT NULL,
            endpoint_category TEXT NOT NULL,
            operation TEXT NOT NULL,
            method TEXT NOT NULL,
            side_effecting INTEGER NOT NULL,
            network_sent INTEGER NOT NULL,
            T_u_start REAL NOT NULL,
            T_u_deadline REAL NOT NULL,
            audit_state TEXT NOT NULL DEFAULT 'incomplete',
            result TEXT,
            status_code INTEGER,
            error_kind TEXT,
            T_u_success REAL,
            T_u_status_confirm REAL,
            status_confirm_result TEXT,
            controlled_event_ref_json TEXT,
            outcome_pending TEXT,
            logical_probe_id TEXT,
            probe_role TEXT,
            polling_records_json TEXT,
            created_at TEXT NOT NULL,
            terminal_at REAL
        )
        """
    )
    conn.execute(
        f"""
        CREATE TABLE IF NOT EXISTS {LOGICAL_PROBE_TABLE} (
            logical_probe_id TEXT PRIMARY KEY,
            scenario_id TEXT NOT NULL,
            run_id TEXT NOT NULL,
            node_id TEXT NOT NULL,
            T_probe_start REAL NOT NULL,
            T_ack_first REAL,
            ack_status TEXT NOT NULL DEFAULT 'pending',
            send_attempt_id TEXT NOT NULL UNIQUE,
            confirmation_attempt_id TEXT UNIQUE,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        f"""
        CREATE TABLE IF NOT EXISTS {CONTROLLED_EVENT_TABLE} (
            event_id TEXT PRIMARY KEY,
            scenario_id TEXT NOT NULL,
            run_id TEXT NOT NULL,
            node_id TEXT NOT NULL,
            kind TEXT NOT NULL,
            endpoint_category TEXT NOT NULL,
            event_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        f"CREATE INDEX IF NOT EXISTS idx_{PHYSICAL_AUDIT_TABLE}_start "
        f"ON {PHYSICAL_AUDIT_TABLE}(T_u_start, attempt_id)"
    )
    conn.execute(
        f"CREATE INDEX IF NOT EXISTS idx_{PHYSICAL_AUDIT_TABLE}_logical "
        f"ON {PHYSICAL_AUDIT_TABLE}(logical_probe_id, probe_role)"
    )


PHYSICAL_AUDIT_COLUMNS = frozenset(
    {
        "attempt_id",
        "scenario_id",
        "run_id",
        "node_id",
        "endpoint_category",
        "operation",
        "method",
        "side_effecting",
        "network_sent",
        "T_u_start",
        "T_u_deadline",
        "audit_state",
        "result",
        "status_code",
        "error_kind",
        "T_u_success",
        "T_u_status_confirm",
        "status_confirm_result",
        "controlled_event_ref_json",
        "outcome_pending",
        "logical_probe_id",
        "probe_role",
        "polling_records_json",
        "created_at",
        "terminal_at",
    }
)
LOGICAL_PROBE_COLUMNS = frozenset(
    {
        "logical_probe_id",
        "scenario_id",
        "run_id",
        "node_id",
        "T_probe_start",
        "T_ack_first",
        "ack_status",
        "send_attempt_id",
        "confirmation_attempt_id",
        "created_at",
    }
)
CONTROLLED_EVENT_COLUMNS = frozenset(
    {"event_id", "scenario_id", "run_id", "node_id", "kind", "endpoint_category", "event_json", "created_at"}
)


_SERVICE_SINK_CONSTRUCTION_TOKEN = object()
_SERVICE_OWNED_SINKS = WeakKeyDictionary()


def _is_probe_service_owner(value: object) -> bool:
    """Return true only for the concrete service that owns evidence sinks."""

    try:
        # Keep the import local: service.py imports this module while it is
        # defining ProbeService, but calls this check only after construction.
        from .service import ProbeService
    except (ImportError, AttributeError):
        return False
    return type(value) is ProbeService


class StateDBPhysicalAuditSink:
    """A concurrency-safe sink for raw physical HTTP facts.

    ``begin`` is called only after request preflight and immediately before a
    real session request.  Therefore a row with ``network_sent=1`` represents
    a physical attempt, even when the transport raises before a response is
    available.  A terminal update is guarded by ``audit_state='incomplete'``
    and duplicate finalization is rejected.
    """

    def __init__(
        self,
        db_path: Path,
        *,
        scenario_id: str,
        run_id: str,
        node_id: str,
        clock: Optional[Callable[[], float]] = None,
        _construction_token: object = None,
        _service_capability: object = None,
        _identifier_entry: object = _sink_identifier_capability_entry,
    ) -> None:
        if _identifier_entry is not _sink_identifier_capability_entry:
            raise PhysicalAuditPersistenceError(
                "sink safe identifier entry was replaced"
            )
        if _construction_token is not None or _service_capability is not None:
            if _construction_token is not _SERVICE_SINK_CONSTRUCTION_TOKEN:
                raise TypeError("service physical-audit sink construction is private")
            if not _service_capability_entry(_service_capability):
                raise TypeError("service physical-audit sink capability is invalid")
        self.db_path = Path(db_path)
        self.scenario_id = _identifier_entry(scenario_id, "scenario_id")
        self.run_id = _identifier_entry(run_id, "run_id")
        self.node_id = _identifier_entry(node_id, "node_id")
        self._clock = clock
        self._service_capability = _service_capability
        self._service_binding_nonce = uuid.uuid4().hex if _service_capability is not None else None
        self._lock = RLock()
        self._sink_call_scope = local()

    @contextmanager
    def _connection(self):
        conn = sqlite3.connect(self.db_path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute("BEGIN IMMEDIATE")
            yield conn
        except BaseException:
            conn.rollback()
            raise
        else:
            conn.commit()
        finally:
            conn.close()

    def _now(self) -> float:
        value = self._clock() if self._clock is not None else __import__("time").monotonic()
        return _finite_time(value, "monotonic clock")

    @staticmethod
    def _ensure_tables(conn: sqlite3.Connection) -> None:
        conn.execute("CREATE TABLE IF NOT EXISTS state_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        create_physical_audit_schema(conn)

    @_non_reentrant_sink_call
    @_bind_sink_lifecycle
    def begin(
        self,
        *,
        endpoint_category: str,
        operation: str,
        method: str,
        side_effecting: bool,
        T_u_start: Optional[float] = None,
        T_u_deadline: Optional[float] = None,
    ) -> str:
        # The route resolver and guard are fixed by this module's factory; the
        # public lifecycle method intentionally has no override seam.
        _sink_lifecycle_route_guard_entry()
        endpoint = _safe_identifier_capability(endpoint_category, "endpoint_category")
        operation_value = _safe_identifier_capability(operation, "operation")
        try:
            policy = _sink_lifecycle_route_policy_entry(
                endpoint, operation_value, method, side_effecting
            )
        except PhysicalAuditPersistenceError:
            raise
        except Exception as exc:
            raise PhysicalAuditPersistenceError(
                "physical sink route policy is invalid"
            ) from exc
        endpoint = policy.audit_endpoint_category
        start = self._now() if T_u_start is None else _finite_time(T_u_start, "T_u_start")
        deadline = (
            start + REQUEST_TIMEOUT_SECONDS
            if T_u_deadline is None
            else _finite_time(T_u_deadline, "T_u_deadline")
        )
        if deadline != start + REQUEST_TIMEOUT_SECONDS:
            raise PhysicalAuditPersistenceError("T_u_deadline must be exactly 600 seconds after start")
        with self._lock:
            try:
                with self._connection() as conn:
                    self._ensure_tables(conn)
                    row = conn.execute(
                        "SELECT value FROM state_meta WHERE key = 'next_http_attempt_sequence'"
                    ).fetchone()
                    sequence = int(row["value"]) + 1 if row is not None else 1
                    if row is None:
                        conn.execute(
                            "INSERT INTO state_meta(key, value) VALUES ('next_http_attempt_sequence', ?)",
                            (str(sequence),),
                        )
                    else:
                        conn.execute(
                            "UPDATE state_meta SET value = ? WHERE key = 'next_http_attempt_sequence'",
                            (str(sequence),),
                        )
                    attempt_id = f"{self.node_id}-http-attempt-{sequence:08d}"
                    conn.execute(
                        f"""
                        INSERT INTO {PHYSICAL_AUDIT_TABLE} (
                            attempt_id, scenario_id, run_id, node_id, endpoint_category,
                            operation, method, side_effecting, network_sent,
                            T_u_start, T_u_deadline, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
                        """,
                        (
                            attempt_id,
                            self.scenario_id,
                            self.run_id,
                            self.node_id,
                            endpoint,
                            operation_value,
                            method,
                            int(side_effecting),
                            start,
                            deadline,
                            _utc_now(),
                        ),
                    )
                    return attempt_id
            except PhysicalAuditPersistenceError:
                raise
            except Exception as exc:
                raise PhysicalAuditPersistenceError("physical audit begin failed") from exc

    @_non_reentrant_sink_call
    @_bind_sink_lifecycle
    def finish(
        self,
        handle: object,
        *,
        result: str,
        status_code: Optional[int],
        error_kind: Optional[str] = None,
        T_u_success: Optional[float] = None,
        T_u_status_confirm: Optional[float] = None,
        status_confirm_result: Optional[str] = None,
        controlled_event_ref: object = None,
        outcome_pending: object = None,
        logical_probe_id: Optional[str] = None,
        probe_role: Optional[str] = None,
        polling_records: object = None,
    ) -> None:
        _sink_lifecycle_route_guard_entry()
        _sink_lifecycle_outcome_guard_entry()
        attempt_id = _safe_identifier_capability(handle, "attempt_id")
        result = _sink_lifecycle_result_entry(result)
        if status_code is not None and (
            isinstance(status_code, bool) or not isinstance(status_code, int) or not 100 <= status_code <= 599
        ):
            raise PhysicalAuditPersistenceError("status_code is invalid")
        if error_kind is not None:
            error_kind = _sink_lifecycle_error_kind_entry(error_kind)
        if status_code is None and error_kind is None:
            raise PhysicalAuditPersistenceError("a physical terminal needs status or error kind")
        if outcome_pending not in (None, True, "unknown"):
            raise PhysicalAuditPersistenceError("outcome_pending is not safe")
        if logical_probe_id is not None:
            logical_probe_id = _safe_identifier_capability(logical_probe_id, "logical_probe_id")
        if probe_role is not None and probe_role not in {"send", "confirmation"}:
            raise PhysicalAuditPersistenceError("probe_role is not supported")
        success_time = None if T_u_success is None else _finite_time(T_u_success, "T_u_success")
        confirm_time = None if T_u_status_confirm is None else _finite_time(T_u_status_confirm, "T_u_status_confirm")
        terminal_time = self._now()
        ref_json = None
        if controlled_event_ref is not None:
            ref_json = json.dumps(_json_safe_event_ref(controlled_event_ref), sort_keys=True, separators=(",", ":"))
        polling_json = None
        if polling_records is not None:
            polling_json = json.dumps(_json_safe_polling(polling_records), sort_keys=True, separators=(",", ":"))
        if status_confirm_result is not None:
            status_confirm_result = _safe_identifier_capability(status_confirm_result, "status_confirm_result")
            _PHYSICAL_TERMINAL_CONFIRMATION(status_confirm_result)
        with self._lock:
            try:
                with self._connection() as conn:
                    self._ensure_tables(conn)
                    row = conn.execute(
                        f"SELECT * FROM {PHYSICAL_AUDIT_TABLE} WHERE attempt_id = ?",
                        (attempt_id,),
                    ).fetchone()
                    if row is None:
                        raise PhysicalAuditPersistenceError("unknown physical audit attempt")
                    if row["scenario_id"] != self.scenario_id or row["run_id"] != self.run_id or row["node_id"] != self.node_id:
                        raise PhysicalAuditPersistenceError("physical audit attempt owner mismatch")
                    if row["audit_state"] != "incomplete":
                        raise PhysicalAuditPersistenceError("physical audit attempt was finalized twice")
                    start = float(row["T_u_start"])
                    deadline = float(row["T_u_deadline"])
                    if result == "ok":
                        try:
                            route_policy = _sink_lifecycle_route_policy_entry(
                                row["endpoint_category"],
                                row["operation"],
                                row["method"],
                                bool(row["side_effecting"]),
                            )
                        except Exception as exc:
                            raise PhysicalAuditPersistenceError(
                                "physical audit route policy is invalid"
                            ) from exc
                        if status_code not in route_policy.allowed_statuses:
                            raise PhysicalAuditPersistenceError(
                                "successful physical HTTP status is outside the route contract"
                            )
                    # A test/frozen clock may not advance between begin and
                    # finish.  Preserve the physical attempt's monotonic
                    # ordering while never accepting a caller-supplied early
                    # confirmation timestamp.
                    terminal_time = max(terminal_time, start)
                    if terminal_time > deadline:
                        raise PhysicalAuditPersistenceError(
                            "physical terminal is outside the request deadline"
                        )
                    if result == "ok":
                        # The sink owns both physical terminal facts.  Caller
                        # timestamps are accepted only as a compatibility
                        # input and are canonicalized to the terminal
                        # observation; they can never move a fact before or
                        # after the response that actually closed the row.
                        if row["endpoint_category"] == "probe_upload":
                            success_time = terminal_time
                        confirm_time = terminal_time
                        status_confirm_result = status_confirm_result or "confirmed"
                    if success_time is not None and not start <= success_time <= deadline:
                        raise PhysicalAuditPersistenceError("T_u_success is outside the request deadline")
                    if confirm_time is not None and not start <= confirm_time <= deadline:
                        raise PhysicalAuditPersistenceError("T_u_status_confirm is outside the request deadline")
                    if result == "ok" and status_confirm_result is None:
                        raise PhysicalAuditPersistenceError("successful physical request lacks confirmation")
                    if confirm_time is not None and status_confirm_result is None:
                        raise PhysicalAuditPersistenceError("confirmation timestamp lacks a result")
                    cursor = conn.execute(
                        f"""
                        UPDATE {PHYSICAL_AUDIT_TABLE}
                        SET audit_state = 'terminal', result = ?, status_code = ?, error_kind = ?,
                            T_u_success = ?, T_u_status_confirm = ?, status_confirm_result = ?,
                            controlled_event_ref_json = ?, outcome_pending = ?, logical_probe_id = ?,
                            probe_role = ?, polling_records_json = ?, terminal_at = ?
                        WHERE attempt_id = ? AND audit_state = 'incomplete'
                        """,
                        (
                            result,
                            status_code,
                            error_kind,
                            success_time,
                            confirm_time,
                            status_confirm_result,
                            ref_json,
                            outcome_pending,
                            logical_probe_id,
                            probe_role,
                            polling_json,
                            terminal_time,
                            attempt_id,
                        ),
                    )
                    if cursor.rowcount != 1:
                        raise PhysicalAuditPersistenceError("physical audit terminal update was lost")
            except PhysicalAuditPersistenceError:
                raise
            except Exception as exc:
                raise PhysicalAuditPersistenceError("physical audit finish failed") from exc

    def _row(self, conn: sqlite3.Connection, attempt_id: str) -> sqlite3.Row:
        row = conn.execute(
            f"SELECT * FROM {PHYSICAL_AUDIT_TABLE} WHERE attempt_id = ?", (attempt_id,)
        ).fetchone()
        if row is None:
            raise PhysicalAuditPersistenceError("unknown physical audit attempt")
        if row["scenario_id"] != self.scenario_id or row["run_id"] != self.run_id or row["node_id"] != self.node_id:
            raise PhysicalAuditPersistenceError("physical audit owner mismatch")
        return row

    def _bind_physical_locked(
        self,
        conn: sqlite3.Connection,
        *,
        attempt_id: str,
        logical_probe_id: str,
        probe_role: str,
    ) -> sqlite3.Row:
        row = self._row(conn, attempt_id)
        if row["audit_state"] != "terminal":
            raise PhysicalAuditPersistenceError("logical probe cannot bind an incomplete attempt")
        if row["logical_probe_id"] is not None and row["logical_probe_id"] != logical_probe_id:
            raise PhysicalAuditPersistenceError("physical attempt is already bound to another logical probe")
        if row["probe_role"] is not None and row["probe_role"] != probe_role:
            raise PhysicalAuditPersistenceError("physical attempt already has another role")
        existing = conn.execute(
            f"SELECT attempt_id FROM {PHYSICAL_AUDIT_TABLE} WHERE logical_probe_id = ? AND probe_role = ? AND attempt_id != ?",
            (logical_probe_id, probe_role, attempt_id),
        ).fetchone()
        if existing is not None:
            raise PhysicalAuditPersistenceError("logical probe has more than one physical attempt for this role")
        conn.execute(
            f"UPDATE {PHYSICAL_AUDIT_TABLE} SET logical_probe_id = ?, probe_role = ? WHERE attempt_id = ?",
            (logical_probe_id, probe_role, attempt_id),
        )
        return row

    @_bind_sink_lifecycle
    def register_logical_probe(
        self,
        logical_probe_id: str,
        *,
        send_attempt_id: str,
        T_probe_start: Optional[float] = None,
    ) -> None:
        _sink_lifecycle_route_guard_entry()
        logical = _safe_identifier_capability(logical_probe_id, "logical_probe_id")
        send_id = _safe_identifier_capability(send_attempt_id, "send_attempt_id")
        with self._lock:
            with self._connection() as conn:
                self._ensure_tables(conn)
                row = self._bind_physical_locked(conn, attempt_id=send_id, logical_probe_id=logical, probe_role="send")
                if (
                    row["endpoint_category"] != "probe_upload"
                    or not _PHYSICAL_LOGICAL_SEND_OPERATION(row["operation"])
                    or row["method"] != "POST"
                    or not bool(row["side_effecting"])
                ):
                    raise PhysicalAuditPersistenceError("logical send is not a side-effecting probe_upload")
                try:
                    send_policy = _sink_lifecycle_route_policy_entry(
                        row["endpoint_category"],
                        row["operation"],
                        row["method"],
                        bool(row["side_effecting"]),
                    )
                except Exception as exc:
                    raise PhysicalAuditPersistenceError(
                        "logical send route policy is invalid"
                    ) from exc
                if (
                    row["result"] != "ok"
                    or row["status_code"] not in send_policy.allowed_statuses
                ):
                    raise PhysicalAuditPersistenceError("logical send did not succeed")
                start = _finite_time(row["T_u_start"] if T_probe_start is None else T_probe_start, "T_probe_start")
                if start != float(row["T_u_start"]):
                    raise PhysicalAuditPersistenceError("logical probe start does not match send attempt")
                existing = conn.execute(
                    f"SELECT * FROM {LOGICAL_PROBE_TABLE} WHERE logical_probe_id = ?", (logical,)
                ).fetchone()
                if existing is not None:
                    if existing["send_attempt_id"] != send_id:
                        raise PhysicalAuditPersistenceError("logical probe send binding conflicts")
                    return
                conn.execute(
                    f"""
                    INSERT INTO {LOGICAL_PROBE_TABLE} (
                        logical_probe_id, scenario_id, run_id, node_id, T_probe_start,
                        ack_status, send_attempt_id, created_at
                    ) VALUES (?, ?, ?, ?, ?, 'pending', ?, ?)
                    """,
                    (logical, self.scenario_id, self.run_id, self.node_id, start, send_id, _utc_now()),
                )

    @_bind_sink_lifecycle
    def bind_logical_confirmation(
        self,
        logical_probe_id: str,
        *,
        confirmation_attempt_id: str,
        T_ack_first: float,
        status_confirm_result: str = "present_valid",
    ) -> None:
        logical = _safe_identifier_capability(logical_probe_id, "logical_probe_id")
        confirmation_id = _safe_identifier_capability(confirmation_attempt_id, "confirmation_attempt_id")
        ack_time = _finite_time(T_ack_first, "T_ack_first")
        _PHYSICAL_TERMINAL_CONFIRMATION(status_confirm_result)
        if status_confirm_result not in {"present_valid", "absent_confirmed"}:
            raise PhysicalAuditPersistenceError("logical confirmation result is unsupported")
        _sink_lifecycle_route_guard_entry()
        with self._lock:
            with self._connection() as conn:
                self._ensure_tables(conn)
                probe = conn.execute(
                    f"SELECT * FROM {LOGICAL_PROBE_TABLE} WHERE logical_probe_id = ?", (logical,)
                ).fetchone()
                if probe is None:
                    raise PhysicalAuditPersistenceError("logical probe is not registered")
                if (
                    probe["scenario_id"] != self.scenario_id
                    or probe["run_id"] != self.run_id
                    or probe["node_id"] != self.node_id
                ):
                    raise PhysicalAuditPersistenceError("logical confirmation owner mismatch")
                row = self._bind_physical_locked(
                    conn, attempt_id=confirmation_id, logical_probe_id=logical, probe_role="confirmation"
                )
                if (
                    row["endpoint_category"] != "directory_list"
                    or row["operation"] != "directory_list"
                    or row["method"] != "POST"
                    or bool(row["side_effecting"])
                ):
                    raise PhysicalAuditPersistenceError("logical confirmation is not a directory_list read")
                try:
                    confirmation_policy = _sink_lifecycle_route_policy_entry(
                        row["endpoint_category"],
                        row["operation"],
                        row["method"],
                        bool(row["side_effecting"]),
                    )
                except Exception as exc:
                    raise PhysicalAuditPersistenceError(
                        "logical confirmation route policy is invalid"
                    ) from exc
                if (
                    row["result"] != "ok"
                    or row["status_code"] not in confirmation_policy.allowed_statuses
                ):
                    raise PhysicalAuditPersistenceError("logical confirmation did not succeed")
                terminal_at = row["terminal_at"]
                if terminal_at is None:
                    raise PhysicalAuditPersistenceError("logical confirmation has no physical terminal time")
                terminal_time = _finite_time(terminal_at, "confirmation terminal_at")
                if terminal_time < float(row["T_u_start"]) or terminal_time > float(row["T_u_deadline"]):
                    raise PhysicalAuditPersistenceError("logical confirmation terminal is outside its deadline")
                if ack_time < float(probe["T_probe_start"]) or ack_time > float(row["T_u_deadline"]):
                    raise PhysicalAuditPersistenceError("logical confirmation is outside the request deadline")
                send = self._row(conn, str(probe["send_attempt_id"]))
                upload_success = send["T_u_success"]
                if (
                    upload_success is None
                    or ack_time < float(upload_success)
                    or ack_time > float(send["T_u_deadline"])
                ):
                    raise PhysicalAuditPersistenceError(
                        "ACK must be within the upload deadline and at or after its terminal"
                    )
                if ack_time > terminal_time:
                    raise PhysicalAuditPersistenceError(
                        "ACK must arrive no later than the confirmation terminal"
                    )
                conn.execute(
                    f"""
                    UPDATE {PHYSICAL_AUDIT_TABLE}
                    SET T_u_status_confirm = ?, status_confirm_result = ?
                    WHERE attempt_id = ?
                    """,
                    (terminal_time, status_confirm_result, confirmation_id),
                )
                conn.execute(
                    f"""
                    UPDATE {LOGICAL_PROBE_TABLE}
                    SET T_ack_first = ?, ack_status = 'valid', confirmation_attempt_id = ?
                    WHERE logical_probe_id = ?
                    """,
                    (ack_time, confirmation_id, logical),
                )

    @_bind_sink_lifecycle
    def record_rtt(self, logical_probe_id: str) -> Dict[str, object]:
        logical = _safe_identifier_capability(logical_probe_id, "logical_probe_id")
        with self._lock:
            with self._connection() as conn:
                self._ensure_tables(conn)
                probe = conn.execute(
                    f"SELECT * FROM {LOGICAL_PROBE_TABLE} WHERE logical_probe_id = ?", (logical,)
                ).fetchone()
                if probe is None or probe["ack_status"] != "valid" or probe["confirmation_attempt_id"] is None:
                    raise PhysicalAuditPersistenceError("logical probe has no valid confirmation")
                send = self._row(conn, str(probe["send_attempt_id"]))
                confirmation = self._row(conn, str(probe["confirmation_attempt_id"]))
                upload = send["T_u_success"]
                ack = probe["T_ack_first"]
                confirmation_terminal = confirmation["T_u_status_confirm"]
                if (
                    upload is None
                    or ack is None
                    or confirmation_terminal is None
                    or float(ack) < float(upload)
                    or float(ack) > float(confirmation_terminal)
                    or confirmation["status_confirm_result"]
                    not in {"present_valid", "absent_confirmed"}
                ):
                    raise PhysicalAuditPersistenceError("logical probe has no valid RTT timestamps")
                return {
                    "logical_probe_id": logical,
                    "T_upload_success": float(upload),
                    "T_ack_first": float(ack),
                    "rtt_seconds": float(ack) - float(upload),
                    "send_attempt_id": send["attempt_id"],
                    "confirmation_attempt_id": confirmation["attempt_id"],
                }

    def attempt_ids(self) -> Tuple[str, ...]:
        """Return this run's physical attempt IDs without dynamic values."""
        with self._lock:
            conn = sqlite3.connect(self.db_path, timeout=30.0)
            try:
                rows = conn.execute(
                    f"SELECT attempt_id FROM {PHYSICAL_AUDIT_TABLE} "
                    "WHERE scenario_id = ? AND run_id = ? AND node_id = ? "
                    "ORDER BY T_u_start, attempt_id",
                    (self.scenario_id, self.run_id, self.node_id),
                ).fetchall()
                return tuple(str(row[0]) for row in rows)
            finally:
                conn.close()

    @_bind_sink_lifecycle
    def latest_unbound_attempt(
        self,
        endpoint_category: str,
        *,
        exclude_attempt_ids: Iterable[str] = (),
        candidate_attempt_ids: Optional[Iterable[str]] = None,
    ) -> Optional[str]:
        endpoint = _safe_identifier_capability(endpoint_category, "endpoint_category")
        excluded = {_safe_identifier_capability(value, "attempt_id") for value in exclude_attempt_ids}
        candidates = None
        if candidate_attempt_ids is not None:
            candidates = {
                _safe_identifier_capability(value, "candidate_attempt_id")
                for value in candidate_attempt_ids
            }
            if not candidates:
                return None
        with self._lock:
            conn = sqlite3.connect(self.db_path, timeout=30.0)
            conn.row_factory = sqlite3.Row
            try:
                conditions = [
                    "scenario_id = ?",
                    "run_id = ?",
                    "node_id = ?",
                    "endpoint_category = ?",
                    "audit_state = 'terminal'",
                    "logical_probe_id IS NULL",
                    "result = 'ok'",
                ]
                if endpoint == "probe_upload":
                    logical_operations = _PHYSICAL_LOGICAL_SEND_OPERATIONS()
                    placeholders = ",".join("?" for _ in logical_operations)
                    conditions.extend(
                        [
                            "method = 'POST'",
                            "side_effecting = 1",
                            f"operation IN ({placeholders})",
                        ]
                    )
                elif endpoint == "directory_list":
                    conditions.extend(
                        [
                            "method = 'POST'",
                            "side_effecting = 0",
                            "operation = 'directory_list'",
                        ]
                    )
                params: List[object] = [self.scenario_id, self.run_id, self.node_id, endpoint]
                if endpoint == "probe_upload":
                    params.extend(logical_operations)
                if candidates is not None:
                    placeholders = ",".join("?" for _ in candidates)
                    conditions.append(f"attempt_id IN ({placeholders})")
                    params.extend(sorted(candidates))
                rows = conn.execute(
                    f"SELECT attempt_id FROM {PHYSICAL_AUDIT_TABLE} "
                    f"WHERE {' AND '.join(conditions)} ORDER BY T_u_start DESC, attempt_id DESC",
                    tuple(params),
                ).fetchall()
                for row in rows:
                    attempt_id = str(row["attempt_id"])
                    if attempt_id not in excluded:
                        return attempt_id
                return None
            finally:
                conn.close()

    @_bind_sink_lifecycle
    def register_controlled_event(self, event: Mapping[str, object]) -> None:
        """Persist a validated event registry entry without inventing one."""
        _sink_lifecycle_route_guard_entry()
        if not isinstance(event, Mapping):
            raise PhysicalAuditPersistenceError("controlled event must be an object")
        value = _sanitize_controlled_event(event)
        if (
            value["scenario_id"] != self.scenario_id
            or value["run_id"] != self.run_id
            or value["node_id"] != self.node_id
        ):
            raise PhysicalAuditPersistenceError("controlled event owner mismatch")
        try:
            encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        except (TypeError, ValueError, OverflowError) as exc:
            raise PhysicalAuditPersistenceError("controlled event is not JSON-safe") from exc
        with self._lock:
            with self._connection() as conn:
                self._ensure_tables(conn)
                existing = conn.execute(
                    f"SELECT scenario_id, run_id, node_id, event_json "
                    f"FROM {CONTROLLED_EVENT_TABLE} WHERE event_id = ?",
                    (value["event_id"],),
                ).fetchone()
                if existing is not None:
                    if (
                        existing["scenario_id"] != self.scenario_id
                        or existing["run_id"] != self.run_id
                        or existing["node_id"] != self.node_id
                        or existing["event_json"] != encoded
                    ):
                        raise PhysicalAuditPersistenceError(
                            "controlled event registration conflicts with an existing event"
                        )
                    return
                conn.execute(
                    f"""
                    INSERT INTO {CONTROLLED_EVENT_TABLE} (
                        event_id, scenario_id, run_id, node_id, kind,
                        endpoint_category, event_json, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        value["event_id"],
                        self.scenario_id,
                        self.run_id,
                        self.node_id,
                        value["kind"],
                        value["endpoint_category"],
                        encoded,
                        _utc_now(),
                    ),
                )

    def _export_records(self, conn: sqlite3.Connection) -> List[Dict[str, object]]:
        rows = conn.execute(
            f"""
            SELECT attempt_id, scenario_id, run_id, node_id, endpoint_category,
                   operation, method, side_effecting, network_sent, T_u_start,
                   T_u_deadline, audit_state, result, status_code, error_kind,
                   T_u_success, T_u_status_confirm, status_confirm_result,
                   controlled_event_ref_json, outcome_pending, logical_probe_id,
                   polling_records_json
            FROM {PHYSICAL_AUDIT_TABLE}
            WHERE scenario_id = ? AND run_id = ? AND node_id = ?
            ORDER BY T_u_start, attempt_id
            """,
            (self.scenario_id, self.run_id, self.node_id),
        ).fetchall()
        records: List[Dict[str, object]] = []
        for row in rows:
            record: Dict[str, object] = {
                "attempt_id": row["attempt_id"],
                "network_sent": bool(row["network_sent"]),
                "endpoint_category": row["endpoint_category"],
                "operation": row["operation"],
                "method": row["method"],
                "side_effecting": bool(row["side_effecting"]),
                "result": row["result"],
                "status_code": row["status_code"],
                "error_kind": row["error_kind"],
                "T_u_start": row["T_u_start"],
                "T_u_deadline": row["T_u_deadline"],
                "scenario_id": row["scenario_id"],
                "run_id": row["run_id"],
                "node_id": row["node_id"],
            }
            if row["T_u_success"] is not None:
                record["T_u_success"] = row["T_u_success"]
            if row["T_u_status_confirm"] is not None:
                record["T_u_status_confirm"] = row["T_u_status_confirm"]
            if row["status_confirm_result"] is not None:
                record["status_confirm_result"] = row["status_confirm_result"]
            if row["controlled_event_ref_json"] is not None:
                record["controlled_event_ref"] = json.loads(row["controlled_event_ref_json"])
            if row["outcome_pending"] is not None:
                record["outcome_pending"] = row["outcome_pending"]
            if row["logical_probe_id"] is not None:
                record["logical_probe_id"] = row["logical_probe_id"]
            if row["polling_records_json"] is not None:
                record["polling_records"] = json.loads(row["polling_records_json"])
            records.append(record)
        return records

    @_bind_sink_lifecycle
    def export_node(self) -> Dict[str, object]:
        """Export the safe v4 node shape consumed by ``evidence.py``."""
        _sink_lifecycle_route_guard_entry()
        _sink_lifecycle_outcome_guard_entry()
        with self._lock:
            conn = sqlite3.connect(self.db_path, timeout=30.0)
            conn.row_factory = sqlite3.Row
            try:
                self._ensure_tables(conn)
                records = self._export_records(conn)
                incomplete = any(
                    row["audit_state"] != "terminal"
                    for row in conn.execute(
                        f"SELECT audit_state FROM {PHYSICAL_AUDIT_TABLE} WHERE scenario_id = ? AND run_id = ? AND node_id = ?",
                        (self.scenario_id, self.run_id, self.node_id),
                    )
                )
                logical_rows = conn.execute(
                    f"""
                    SELECT logical_probe_id, T_probe_start, T_ack_first, ack_status,
                           send_attempt_id, confirmation_attempt_id
                    FROM {LOGICAL_PROBE_TABLE}
                    WHERE scenario_id = ? AND run_id = ? AND node_id = ?
                    ORDER BY T_probe_start, logical_probe_id
                    """,
                    (self.scenario_id, self.run_id, self.node_id),
                ).fetchall()
                logical_probes = [
                    {
                        "logical_probe_id": row["logical_probe_id"],
                        "T_probe_start": row["T_probe_start"],
                        "T_ack_first": row["T_ack_first"],
                        "ack_status": row["ack_status"],
                        "send_attempt_id": row["send_attempt_id"],
                        "confirmation_attempt_id": row["confirmation_attempt_id"],
                    }
                    for row in logical_rows
                ]
                rtt: List[Dict[str, object]] = []
                for row in logical_rows:
                    if row["ack_status"] != "valid" or row["confirmation_attempt_id"] is None:
                        continue
                    send = conn.execute(
                        f"SELECT * FROM {PHYSICAL_AUDIT_TABLE} WHERE attempt_id = ?",
                        (row["send_attempt_id"],),
                    ).fetchone()
                    confirmation = conn.execute(
                        f"SELECT * FROM {PHYSICAL_AUDIT_TABLE} WHERE attempt_id = ?",
                        (row["confirmation_attempt_id"],),
                    ).fetchone()
                    if send is None or confirmation is None:
                        raise PhysicalAuditPersistenceError(
                            "logical probe export references a missing physical attempt"
                        )
                    try:
                        send_policy = _sink_lifecycle_route_policy_entry(
                            send["endpoint_category"],
                            send["operation"],
                            send["method"],
                            bool(send["side_effecting"]),
                        )
                        confirmation_policy = _sink_lifecycle_route_policy_entry(
                            confirmation["endpoint_category"],
                            confirmation["operation"],
                            confirmation["method"],
                            bool(confirmation["side_effecting"]),
                        )
                    except Exception as exc:
                        raise PhysicalAuditPersistenceError(
                            "logical probe export route policy is invalid"
                        ) from exc
                    if (
                        send["scenario_id"] != self.scenario_id
                        or send["run_id"] != self.run_id
                        or send["node_id"] != self.node_id
                        or confirmation["scenario_id"] != self.scenario_id
                        or confirmation["run_id"] != self.run_id
                        or confirmation["node_id"] != self.node_id
                        or send["logical_probe_id"] != row["logical_probe_id"]
                        or confirmation["logical_probe_id"] != row["logical_probe_id"]
                        or send["endpoint_category"] != "probe_upload"
                        or not _PHYSICAL_LOGICAL_SEND_OPERATION(send["operation"])
                        or send["method"] != "POST"
                        or not bool(send["side_effecting"])
                        or send["result"] != "ok"
                        or send["status_code"] not in send_policy.allowed_statuses
                        or confirmation["endpoint_category"] != "directory_list"
                        or confirmation["operation"] != "directory_list"
                        or confirmation["method"] != "POST"
                        or bool(confirmation["side_effecting"])
                        or confirmation["result"] != "ok"
                        or confirmation["status_code"]
                        not in confirmation_policy.allowed_statuses
                        or float(send["T_u_start"]) != float(row["T_probe_start"])
                        or send["T_u_success"] is None
                        or row["T_ack_first"] is None
                        or confirmation["T_u_status_confirm"] is None
                        or float(send["T_u_success"]) > float(row["T_ack_first"])
                        or float(row["T_ack_first"]) > float(confirmation["T_u_status_confirm"])
                        or float(row["T_ack_first"]) > float(send["T_u_deadline"])
                        or float(row["T_ack_first"]) > float(confirmation["T_u_deadline"])
                        or confirmation["status_confirm_result"]
                        not in {"present_valid", "absent_confirmed"}
                    ):
                        raise PhysicalAuditPersistenceError(
                            "logical probe export contains inconsistent ACK/confirmation timing"
                        )
                    rtt.append(
                        {
                            "logical_probe_id": row["logical_probe_id"],
                            "T_upload_success": send["T_u_success"],
                            "T_ack_first": row["T_ack_first"],
                        }
                    )
                events = [
                    json.loads(row["event_json"])
                    for row in conn.execute(
                        f"SELECT event_json FROM {CONTROLLED_EVENT_TABLE} WHERE scenario_id = ? AND run_id = ? AND node_id = ? ORDER BY event_id",
                        (self.scenario_id, self.run_id, self.node_id),
                    )
                ]
                return {
                    "node_id": self.node_id,
                    "logical_probes": logical_probes,
                    "normal_rtt_observations": rtt,
                    "http_physical": {
                        "audit_level": "incomplete" if incomplete or not records else "complete",
                        "request_records": records,
                        "controlled_events": events,
                        "declared_d_u": len(records),
                    },
                }
            finally:
                conn.close()

    @property
    def audit_level(self) -> str:
        return str(self.export_node()["http_physical"]["audit_level"])

    def records(self) -> Tuple[Dict[str, object], ...]:
        return tuple(self.export_node()["http_physical"]["request_records"])


def _create_service_owned_physical_audit_sink(
    db_path: Path,
    *,
    scenario_id: str,
    run_id: str,
    node_id: str,
    clock: Optional[Callable[[], float]],
    capability: object,
    service_owner: object = None,
    client: object = None,
) -> StateDBPhysicalAuditSink:
    """Construct the only sink shape accepted by an evidence-mode client.

    A valid capability is necessary but not sufficient.  The concrete
    ``ProbeService`` and its exact web client must participate in the
    handshake, so a caller cannot turn a standalone sink into an evidence
    authorization by passing ``required=True``.
    """

    if (
        not _is_probe_service_owner(service_owner)
        or client is None
        or getattr(service_owner, "evidence_mode", False) is not True
        or getattr(service_owner, "evidence_client", None) is not client
        or getattr(service_owner, "_evidence_binding_token", None) is not capability
    ):
        raise TypeError("service physical-audit sink requires a ProbeService owner")
    if not _service_capability_entry(capability):
        raise TypeError("service physical-audit sink capability is invalid")
    sink = StateDBPhysicalAuditSink(
        db_path,
        scenario_id=scenario_id,
        run_id=run_id,
        node_id=node_id,
        clock=clock,
        _construction_token=_SERVICE_SINK_CONSTRUCTION_TOKEN,
        _service_capability=capability,
    )
    _SERVICE_OWNED_SINKS[sink] = (
        capability,
        sink._service_binding_nonce,
        sink.db_path,
        sink.scenario_id,
        sink.run_id,
        sink.node_id,
        service_owner,
        client,
    )
    return sink


def _is_service_owned_physical_audit_sink(
    sink: object,
    capability: object,
    *,
    db_path: Optional[Path] = None,
    scenario_id: Optional[str] = None,
    run_id: Optional[str] = None,
    node_id: Optional[str] = None,
    service_owner: object = None,
    client: object = None,
) -> bool:
    """Check object identity, capability, construction nonce and ownership."""

    if type(sink) is not StateDBPhysicalAuditSink or not _service_capability_entry(capability):
        return False
    try:
        entry = _SERVICE_OWNED_SINKS.get(sink)
    except (KeyError, TypeError):
        return False
    if entry is None:
        return False
    (
        expected_capability,
        expected_nonce,
        expected_path,
        expected_scenario,
        expected_run,
        expected_node,
        expected_owner,
        expected_client,
    ) = entry
    if (
        not _is_probe_service_owner(expected_owner)
        or getattr(expected_owner, "evidence_mode", False) is not True
        or getattr(expected_owner, "evidence_client", None) is not expected_client
        or getattr(expected_owner, "_evidence_binding_token", None)
        is not expected_capability
    ):
        return False
    if service_owner is not None and expected_owner is not service_owner:
        return False
    if client is not None and expected_client is not client:
        return False
    if (
        expected_capability is not capability
        or getattr(sink, "_service_capability", None) is not capability
        or getattr(sink, "_service_binding_nonce", None) != expected_nonce
        or getattr(sink, "db_path", None) != expected_path
        or db_path is not None
        and Path(db_path) != expected_path
        or scenario_id is not None
        and sink.scenario_id != scenario_id
        or run_id is not None
        and sink.run_id != run_id
        or node_id is not None
        and sink.node_id != node_id
    ):
        return False
    return True


__all__ = [
    "CONTROLLED_EVENT_COLUMNS",
    "CONTROLLED_EVENT_TABLE",
    "LOGICAL_PROBE_COLUMNS",
    "LOGICAL_PROBE_TABLE",
    "MAX_SAFE_MONOTONIC_SECONDS",
    "PHYSICAL_AUDIT_COLUMNS",
    "PHYSICAL_AUDIT_TABLE",
    "PHYSICAL_STATUS_CONFIRM_RESULTS",
    "PROBE_UPLOAD_EVENT_OPERATIONS",
    "PROBE_UPLOAD_LOGICAL_SEND_OPERATIONS",
    "PROBE_UPLOAD_PHASE_OPERATIONS",
    "PHYSICAL_ROUTE_POLICIES",
    "PhysicalRoutePolicy",
    "PhysicalAuditPersistenceError",
    "REQUEST_TIMEOUT_SECONDS",
    "StateDBPhysicalAuditSink",
    "create_physical_audit_schema",
    "physical_route_policy",
    "validate_physical_route_policy",
]
