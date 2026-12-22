"""Fail-closed calculations for the Phase 2 evidence contract.

The evidence collector owns the raw audit facts.  This module deliberately
does not accept a caller supplied terminal class as evidence: terminal
classes are derived from the HTTP facts and a validated, pre-registered event
registry.  Matrix data is accepted only in the explicit nested schema used by
ticket 08.
"""

from __future__ import annotations

import math
import re
from collections.abc import Mapping
from functools import wraps
from types import MappingProxyType
from typing import Dict, List, Optional, Sequence, Tuple

from . import physical_audit as _physical_audit_module
from .physical_audit import (
    _assert_physical_route_policy_resolver_integrity,
    _assert_safe_outcome_enums_integrity,
    _assert_safe_identifier_integrity,
    _safe_identifier as _physical_safe_identifier,
    _safe_identifier_capability as _physical_safe_identifier_capability,
    _SAFE_ERROR_KINDS as _PHYSICAL_SAFE_ERROR_KINDS,
    _SAFE_RESULTS as _PHYSICAL_SAFE_RESULTS,
    _POLLING_RESULTS as _PHYSICAL_POLLING_RESULTS,
    _PHYSICAL_CONTRACT_ENUM_GUARD,
    PHYSICAL_STATUS_CONFIRM_RESULTS,
    PROBE_UPLOAD_EVENT_OPERATIONS,
    PROBE_UPLOAD_LOGICAL_SEND_OPERATIONS,
    PhysicalAuditPersistenceError,
    physical_route_policy,
)


def _make_evidence_route_capabilities(
    route_resolver,
    route_guard,
):
    """Capture the physical route capability used by raw evidence import.

    ``_EVIDENCE_PHYSICAL_ROUTE_POLICY`` is retained as a compatibility alias,
    but importer calls use the closure returned here.  The closure also
    captures the source digest and canonical index so replacing the evidence,
    physical-module, or digest aliases cannot create a new route policy.
    """

    resolver_code = getattr(route_resolver, "__code__", None)
    guard_code = getattr(route_guard, "__code__", None)
    physical_module = _physical_audit_module
    physical_digest = getattr(physical_module, "_route_policy_source_digest")
    physical_digest_alias = getattr(physical_module, "_ROUTE_POLICY_SOURCE_DIGEST")
    physical_digest_code = getattr(physical_digest, "__code__", None)
    physical_digest_alias_code = getattr(physical_digest_alias, "__code__", None)
    physical_digest_code_alias = getattr(
        physical_module, "_ROUTE_POLICY_SOURCE_DIGEST_CODE"
    )
    canonical_index = getattr(physical_module, "_PHYSICAL_ROUTE_POLICY_INDEX_CANONICAL")
    canonical_digest = getattr(
        physical_module, "_PHYSICAL_ROUTE_POLICY_INDEX_CANONICAL_DIGEST"
    )
    resolver_ref = None
    guard_ref = None
    resolver_ref_code = None
    guard_ref_code = None
    entry_refs = {}
    expected_entry_refs = None

    def guard() -> None:
        if (
            globals().get("_physical_audit_module") is not physical_module
            or globals().get("physical_route_policy") is not route_resolver
            or globals().get("_assert_physical_route_policy_resolver_integrity") is not route_guard
            or getattr(route_resolver, "__code__", None) is not resolver_code
            or getattr(route_guard, "__code__", None) is not guard_code
            or getattr(physical_module, "physical_route_policy", None) is not route_resolver
            or getattr(physical_module, "validate_physical_route_policy", None)
            is not route_resolver
            or getattr(physical_module, "_PHYSICAL_ROUTE_POLICY_RESOLVER", None)
            is not route_resolver
            or getattr(
                physical_module,
                "_assert_physical_route_policy_resolver_integrity",
                None,
            )
            is not route_guard
            or getattr(physical_module, "_route_policy_source_digest", None)
            is not physical_digest
            or getattr(physical_module, "_ROUTE_POLICY_SOURCE_DIGEST", None)
            is not physical_digest_alias
            or getattr(physical_digest, "__code__", None) is not physical_digest_code
            or getattr(physical_digest_alias, "__code__", None)
            is not physical_digest_alias_code
            or getattr(physical_module, "_ROUTE_POLICY_SOURCE_DIGEST_CODE", None)
            is not physical_digest_code_alias
            or getattr(physical_module, "_PHYSICAL_ROUTE_POLICY_INDEX_CANONICAL", None)
            is not canonical_index
            or getattr(
                physical_module, "_PHYSICAL_ROUTE_POLICY_INDEX_CANONICAL_DIGEST", None
            )
            != canonical_digest
            or (
                resolver_ref is not None
                and globals().get("_EVIDENCE_ROUTE_POLICY_CHECKER") is not resolver_ref
            )
            or (
                resolver_ref is not None
                and getattr(
                    globals().get("_EVIDENCE_ROUTE_POLICY_CHECKER"), "__code__", None
                )
                is not resolver_ref_code
            )
            or (
                resolver_ref is not None
                and globals().get("_EVIDENCE_PHYSICAL_ROUTE_POLICY") is not resolver_ref
            )
            or (
                resolver_ref is not None
                and getattr(
                    globals().get("_EVIDENCE_PHYSICAL_ROUTE_POLICY"), "__code__", None
                )
                is not resolver_ref_code
            )
            or (
                guard_ref is not None
                and globals().get("_EVIDENCE_ROUTE_GUARD") is not guard_ref
            )
            or (
                guard_ref is not None
                and getattr(globals().get("_EVIDENCE_ROUTE_GUARD"), "__code__", None)
                is not guard_ref_code
            )
            or (
                expected_entry_refs is not None
                and tuple(entry_refs.items()) != expected_entry_refs
            )
            or any(
                globals().get(name) is not expected
                or getattr(globals().get(name), "__code__", None)
                is not getattr(expected, "__code__", None)
                for name, expected in entry_refs.items()
            )
        ):
            raise EvidenceValidationError("physical route policy resolver was replaced")
        if physical_digest(canonical_index) != canonical_digest:
            raise EvidenceValidationError("physical route policy digest was altered")
        try:
            route_guard()
        except Exception as exc:
            raise EvidenceValidationError("physical route policy source is invalid") from exc

    def resolve(*args, **kwargs):
        guard()
        return route_resolver(*args, **kwargs)

    resolver_ref = resolve
    guard_ref = guard
    resolver_ref_code = getattr(resolve, "__code__", None)
    guard_ref_code = getattr(guard, "__code__", None)

    def freeze_entry_refs() -> None:
        nonlocal expected_entry_refs
        expected_entry_refs = tuple(entry_refs.items())

    return guard, resolve, entry_refs, freeze_entry_refs


(
    _EVIDENCE_ROUTE_GUARD,
    _EVIDENCE_PHYSICAL_ROUTE_POLICY,
    _EVIDENCE_ROUTE_ENTRY_REFS,
    _EVIDENCE_ROUTE_ENTRY_REFS_FREEZE,
) = _make_evidence_route_capabilities(
    physical_route_policy,
    _assert_physical_route_policy_resolver_integrity,
)
_EVIDENCE_ROUTE_POLICY_CHECKER = _EVIDENCE_PHYSICAL_ROUTE_POLICY


def _evidence_route_guard_entry(_guard=_EVIDENCE_ROUTE_GUARD) -> None:
    _guard()


def _evidence_route_policy_entry(
    *args, _resolver=_EVIDENCE_PHYSICAL_ROUTE_POLICY, _guard=_EVIDENCE_ROUTE_GUARD, **kwargs
):
    """Resolve raw evidence routes through the captured policy capability."""

    _guard()
    return _resolver(*args, **kwargs)


_EVIDENCE_ROUTE_ENTRY_REFS.update(
    {
        "_evidence_route_guard_entry": _evidence_route_guard_entry,
        "_evidence_route_policy_entry": _evidence_route_policy_entry,
    }
)


def _resolve_evidence_route(
    *args,
    _resolver=_EVIDENCE_PHYSICAL_ROUTE_POLICY,
    _guard=_EVIDENCE_ROUTE_GUARD,
    **kwargs,
):
    """Resolve an evidence route through a factory-captured entry point."""

    _guard()
    return _resolver(*args, **kwargs)


_EVIDENCE_ROUTE_ENTRY_REFS["_resolve_evidence_route"] = _resolve_evidence_route
_EVIDENCE_ROUTE_ENTRY_REFS_FREEZE()
_EVIDENCE_ROUTE_ENTRY_REFS = MappingProxyType(_EVIDENCE_ROUTE_ENTRY_REFS)


def _assert_evidence_route_resolver_integrity(_route_guard=_EVIDENCE_ROUTE_GUARD) -> None:
    """Compatibility seam backed by the closure-captured route capability."""

    _route_guard()
    _evidence_lifecycle_outcome_guard_entry()


def _make_evidence_outcome_capability():
    """Capture the sink's immutable result/error-kind vocabularies."""

    physical_module = _physical_audit_module
    canonical_results = _PHYSICAL_SAFE_RESULTS
    canonical_error_kinds = _PHYSICAL_SAFE_ERROR_KINDS
    source_guard = _assert_safe_outcome_enums_integrity
    source_guard_code = getattr(source_guard, "__code__", None)
    guard_ref = None
    result_validator_ref = None
    error_validator_ref = None

    def guard() -> None:
        if (
            globals().get("_PHYSICAL_SAFE_RESULTS") is not canonical_results
            or globals().get("_PHYSICAL_SAFE_ERROR_KINDS") is not canonical_error_kinds
            or getattr(physical_module, "_SAFE_RESULTS", None) is not canonical_results
            or getattr(physical_module, "_SAFE_ERROR_KINDS", None) is not canonical_error_kinds
            or getattr(physical_module, "_SAFE_RESULTS_CANONICAL", None) is not canonical_results
            or getattr(physical_module, "_SAFE_ERROR_KINDS_CANONICAL", None)
            is not canonical_error_kinds
            or getattr(physical_module, "_assert_safe_outcome_enums_integrity", None)
            is not source_guard
            or getattr(source_guard, "__code__", None) is not source_guard_code
            or (
                guard_ref is not None
                and globals().get("_EVIDENCE_OUTCOME_GUARD") is not guard_ref
            )
            or (
                result_validator_ref is not None
                and globals().get("_EVIDENCE_SAFE_RESULT") is not result_validator_ref
            )
            or (
                error_validator_ref is not None
                and globals().get("_EVIDENCE_SAFE_ERROR_KIND") is not error_validator_ref
            )
        ):
            raise EvidenceValidationError("physical outcome vocabulary was replaced")
        try:
            source_guard()
        except Exception as exc:
            raise EvidenceValidationError("physical outcome vocabulary is invalid") from exc

    def validate_result(value: object) -> str:
        guard()
        if not isinstance(value, str) or value not in canonical_results:
            raise EvidenceValidationError("result is not an approved physical terminal")
        return value

    def validate_error_kind(value: object) -> Optional[str]:
        guard()
        if value is None:
            return None
        if not isinstance(value, str) or value not in canonical_error_kinds:
            raise EvidenceValidationError("error_kind is not an approved physical terminal")
        return value

    guard_ref = guard
    result_validator_ref = validate_result
    error_validator_ref = validate_error_kind
    return guard, validate_result, validate_error_kind


(
    _EVIDENCE_OUTCOME_GUARD,
    _EVIDENCE_SAFE_RESULT,
    _EVIDENCE_SAFE_ERROR_KIND,
) = _make_evidence_outcome_capability()


def _trusted_evidence_route_guard(
    _route_guard=_EVIDENCE_ROUTE_GUARD,
    _outcome_guard=_EVIDENCE_OUTCOME_GUARD,
) -> None:
    """Run the importer guards captured by the route and enum factories."""

    _route_guard()
    _outcome_guard()


def _trusted_evidence_route_policy(
    *args,
    _resolver=_EVIDENCE_PHYSICAL_ROUTE_POLICY,
    _route_guard=_EVIDENCE_ROUTE_GUARD,
    _outcome_guard=_EVIDENCE_OUTCOME_GUARD,
    **kwargs,
):
    """Resolve a raw evidence route through factory-captured capabilities."""

    _route_guard()
    _outcome_guard()
    return _resolver(*args, **kwargs)


def _trusted_evidence_result(
    value: object,
    _validator=_EVIDENCE_SAFE_RESULT,
    _outcome_guard=_EVIDENCE_OUTCOME_GUARD,
) -> str:
    """Validate a raw result with the immutable outcome capability."""

    _outcome_guard()
    return _validator(value)


def _trusted_evidence_error_kind(
    value: object,
    _validator=_EVIDENCE_SAFE_ERROR_KIND,
    _outcome_guard=_EVIDENCE_OUTCOME_GUARD,
) -> Optional[str]:
    """Validate a raw error kind with the immutable outcome capability."""

    _outcome_guard()
    return _validator(value)


def _make_evidence_lifecycle_capabilities():
    """Capture trusted outcome validators for public evidence aggregation.

    The ``_trusted_*`` names remain compatibility aliases.  The public
    aggregation path uses these factory-captured closures and fails closed if
    a trusted alias is rebound before a route, raw result, or error kind is
    imported.
    """

    route_guard = _trusted_evidence_route_guard
    route_policy = _trusted_evidence_route_policy
    result_validator = _trusted_evidence_result
    error_kind_validator = _trusted_evidence_error_kind
    route_guard_code = getattr(route_guard, "__code__", None)
    route_policy_code = getattr(route_policy, "__code__", None)
    result_validator_code = getattr(result_validator, "__code__", None)
    error_kind_validator_code = getattr(error_kind_validator, "__code__", None)

    def assert_aliases() -> None:
        if (
            globals().get("_trusted_evidence_route_guard") is not route_guard
            or getattr(globals().get("_trusted_evidence_route_guard"), "__code__", None)
            is not route_guard_code
            or globals().get("_trusted_evidence_route_policy") is not route_policy
            or getattr(globals().get("_trusted_evidence_route_policy"), "__code__", None)
            is not route_policy_code
            or globals().get("_trusted_evidence_result") is not result_validator
            or getattr(globals().get("_trusted_evidence_result"), "__code__", None)
            is not result_validator_code
            or globals().get("_trusted_evidence_error_kind") is not error_kind_validator
            or getattr(
                globals().get("_trusted_evidence_error_kind"), "__code__", None
            )
            is not error_kind_validator_code
            or globals().get("_EVIDENCE_LIFECYCLE_GUARD") is not trusted_route_guard
            or globals().get("_EVIDENCE_LIFECYCLE_ROUTE_POLICY") is not trusted_route_policy
            or globals().get("_EVIDENCE_LIFECYCLE_RESULT") is not trusted_result
            or globals().get("_EVIDENCE_LIFECYCLE_ERROR_KIND") is not trusted_error_kind
        ):
            raise EvidenceValidationError("trusted evidence outcome capability was replaced")
        route_guard()

    def trusted_route_guard() -> None:
        assert_aliases()

    def trusted_route_policy(*args, **kwargs):
        assert_aliases()
        return route_policy(*args, **kwargs)

    def trusted_result(value: object) -> str:
        assert_aliases()
        return result_validator(value)

    def trusted_error_kind(value: object) -> Optional[str]:
        assert_aliases()
        return error_kind_validator(value)

    return trusted_route_guard, trusted_route_policy, trusted_result, trusted_error_kind


(
    _EVIDENCE_LIFECYCLE_GUARD,
    _EVIDENCE_LIFECYCLE_ROUTE_POLICY,
    _EVIDENCE_LIFECYCLE_RESULT,
    _EVIDENCE_LIFECYCLE_ERROR_KIND,
) = _make_evidence_lifecycle_capabilities()


def _evidence_lifecycle_route_guard_entry(
    _guard=_EVIDENCE_LIFECYCLE_GUARD,
) -> None:
    """Invoke the evidence lifecycle route guard captured at import time."""

    _guard()


def _evidence_lifecycle_route_policy_entry(
    *args,
    _resolver=_EVIDENCE_LIFECYCLE_ROUTE_POLICY,
    _guard=_EVIDENCE_LIFECYCLE_GUARD,
    **kwargs,
):
    """Resolve an evidence route through the captured lifecycle capability."""

    _guard()
    return _resolver(*args, **kwargs)


def _evidence_lifecycle_outcome_guard_entry(
    _guard=_EVIDENCE_LIFECYCLE_GUARD,
) -> None:
    """Invoke the evidence lifecycle outcome guard captured at import time."""

    _guard()


def _evidence_lifecycle_result_entry(
    value: object,
    _validator=_EVIDENCE_LIFECYCLE_RESULT,
    _guard=_EVIDENCE_LIFECYCLE_GUARD,
) -> str:
    """Validate a result through the captured evidence lifecycle capability."""

    _guard()
    return _validator(value)


def _evidence_lifecycle_error_kind_entry(
    value: object,
    _validator=_EVIDENCE_LIFECYCLE_ERROR_KIND,
    _guard=_EVIDENCE_LIFECYCLE_GUARD,
) -> Optional[str]:
    """Validate an error kind through the captured lifecycle capability."""

    _guard()
    return _validator(value)


def _bind_evidence_lifecycle(function):
    """Bind all lifecycle capabilities around a public evidence operation.

    The wrapper keeps the public signature unchanged while capturing the
    trusted entry points.  It also rejects replacement of lower wrappers or
    the lifecycle aliases before the implementation can inspect or emit
    evidence.
    """

    route_guard = _EVIDENCE_LIFECYCLE_GUARD
    contract_enum_guard = _EVIDENCE_CONTRACT_ENUM_GUARD
    identifier_guard = _EVIDENCE_IDENTIFIER_GUARD
    identifier_validator = _EVIDENCE_SAFE_IDENTIFIER
    identifier_guard_code = getattr(identifier_guard, "__code__", None)
    identifier_validator_code = getattr(identifier_validator, "__code__", None)
    entry_refs = {
        "_evidence_lifecycle_route_guard_entry": _evidence_lifecycle_route_guard_entry,
        "_evidence_lifecycle_route_policy_entry": _evidence_lifecycle_route_policy_entry,
        "_evidence_lifecycle_outcome_guard_entry": _evidence_lifecycle_outcome_guard_entry,
        "_evidence_lifecycle_result_entry": _evidence_lifecycle_result_entry,
        "_evidence_lifecycle_error_kind_entry": _evidence_lifecycle_error_kind_entry,
    }

    @wraps(function)
    def guarded(*args, **kwargs):
        if any(
            globals().get(name) is not expected
            for name, expected in entry_refs.items()
        ):
            raise EvidenceValidationError("evidence lifecycle entry point was replaced")
        current_identifier_guard = globals().get("_EVIDENCE_IDENTIFIER_GUARD")
        current_identifier_validator = globals().get("_EVIDENCE_SAFE_IDENTIFIER")
        if (
            current_identifier_guard is not identifier_guard
            or getattr(current_identifier_guard, "__code__", None)
            is not identifier_guard_code
            or current_identifier_validator is not identifier_validator
            or getattr(current_identifier_validator, "__code__", None)
            is not identifier_validator_code
        ):
            raise EvidenceValidationError(
                "evidence safe identifier capability was replaced"
            )
        contract_enum_guard()
        route_guard()
        return function(*args, **kwargs)

    return guarded


_safe_identifier = _physical_safe_identifier


def _make_evidence_identifier_capability():
    """Capture the physical sink's one safe-identifier implementation.

    Raw evidence and durable sink rows must accept the same narrow grammar.
    This guard checks both module aliases and the physical helper's own guard
    before importing any identifier, so rebinding either side cannot widen
    what the strict importer persists or echoes in an aggregate.
    """

    physical_module = _physical_audit_module
    canonical = _physical_safe_identifier
    canonical_code = getattr(canonical, "__code__", None)
    capability = _physical_safe_identifier_capability
    capability_code = getattr(capability, "__code__", None)
    source_guard = _assert_safe_identifier_integrity
    source_guard_code = getattr(source_guard, "__code__", None)
    guard_ref = None
    validator_ref = None

    def guard() -> None:
        if (
            globals().get("_safe_identifier") is not canonical
            or globals().get("_physical_safe_identifier") is not canonical
            or getattr(physical_module, "_safe_identifier", None) is not canonical
            or getattr(physical_module, "_safe_identifier_capability", None)
            is not capability
            or getattr(capability, "__code__", None) is not capability_code
            or getattr(physical_module, "_assert_safe_identifier_integrity", None)
            is not source_guard
            or getattr(source_guard, "__code__", None) is not source_guard_code
            or (
                guard_ref is not None
                and globals().get("_EVIDENCE_IDENTIFIER_GUARD") is not guard_ref
            )
            or (
                validator_ref is not None
                and globals().get("_EVIDENCE_SAFE_IDENTIFIER") is not validator_ref
            )
        ):
            raise EvidenceValidationError("safe identifier validator was replaced")
        try:
            source_guard()
        except Exception as exc:
            raise EvidenceValidationError("safe identifier validator is invalid") from exc

    def validate(value: object, label: str) -> str:
        guard()
        try:
            return capability(value, label)
        except PhysicalAuditPersistenceError as exc:
            raise EvidenceValidationError(f"{label} must be a safe identifier") from exc

    guard_ref = guard
    validator_ref = validate
    return guard, validate


_EVIDENCE_IDENTIFIER_GUARD, _EVIDENCE_SAFE_IDENTIFIER = (
    _make_evidence_identifier_capability()
)


NORMAL_RTT_MIN_SAMPLES = 100
NORMAL_RTT_P99_BUDGET_SECONDS = 120.0
NORMAL_RTT_MAX_BUDGET_SECONDS = 300.0
RECOVERY_WINDOW_SECONDS = 600.0
# A monotonic timestamp is represented as an IEEE-754 double by the JSON
# evidence boundary.  Values above this limit make the 600-second recovery
# interval vulnerable to precision collapse on common runtimes.  Real
# ``monotonic()`` values are many orders of magnitude smaller.
MAX_SAFE_MONOTONIC_SECONDS = 1_000_000_000_000_000.0
REQUEST_CLASSES = ("success", "E_c", "E_u", "U_unknown", "other_zero")
CONTROLLED_EVENT_KINDS = (
    "network_interruption",
    "token_expiry",
    "process_crash",
)
PROCESS_CRASH_PHASES = (
    "before_send",
    "after_remote_commit_before_local_state",
    "ack_processing",
)
PHASE2_MATRIX_AGGREGATOR_VERSION = 2
PHASE2_REQUIRED_SCENARIOS = (
    "dual_baseline_1",
    "dual_baseline_2",
    "dual_fault_recovery",
    "single_external",
    "single_internal",
    "contract_negative",
)
PHASE2_REQUIRED_ENDPOINTS = (
    "auth",
    "token_refresh",
    "quota",
    "directory_list",
    "probe_upload",
    "probe_download",
    "signed_request",
)
PHASE2_REQUIRED_NODES = ("external", "internal")
PHASE2_SCENARIO_NODES = {
    "dual_baseline_1": PHASE2_REQUIRED_NODES,
    "dual_baseline_2": PHASE2_REQUIRED_NODES,
    "dual_fault_recovery": PHASE2_REQUIRED_NODES,
    "single_external": ("external",),
    "single_internal": ("internal",),
    "contract_negative": PHASE2_REQUIRED_NODES,
}

_MISSING = object()
_HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")
_TRANSIENT_RESULTS = frozenset(
    {
        "timeout",
        "connection_reset",
        "connection_error",
        "network_timeout",
        "network_transient",
        "response_loss",
        "response_lost",
    }
)
_TRANSIENT_ERROR_KINDS = frozenset(
    {
        "timeout",
        "connection_reset",
        "connection_error",
        "network_timeout",
        "network_transient",
        "response_loss",
        "response_lost",
    }
)
_UNKNOWN_RESULTS = frozenset({"outcome_unknown", "unknown", "pending_unknown"})
_UNKNOWN_ERROR_KINDS = frozenset({"outcome_unknown", "unknown", "pending_unknown"})
_POLLING_NON_TERMINAL_RESULTS = frozenset(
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
    }
)
_POLLING_TERMINAL_RESULTS = PHYSICAL_STATUS_CONFIRM_RESULTS
_POLLING_FAILURE_RESULTS = frozenset(
    {
        "timeout",
        "connection_reset",
        "connection_error",
        "network_timeout",
        "network_transient",
        "response_loss",
        "response_lost",
        "http_error",
        "protocol_error",
        "error",
        "failed",
    }
)

# Keep the confirmation and polling vocabularies on immutable, factory-captured
# trust roots.  The module-level names are retained for compatibility with
# existing fixtures, but none of the evidence paths below trusts a rebound
# alias or an expanded set.
_EVIDENCE_STATUS_CONFIRM_RESULTS_CANONICAL = PHYSICAL_STATUS_CONFIRM_RESULTS
_EVIDENCE_POLLING_TERMINAL_RESULTS_CANONICAL = _POLLING_TERMINAL_RESULTS
_EVIDENCE_POLLING_NON_TERMINAL_RESULTS_CANONICAL = _POLLING_NON_TERMINAL_RESULTS
_EVIDENCE_POLLING_FAILURE_RESULTS_CANONICAL = _POLLING_FAILURE_RESULTS
_EVIDENCE_LOGICAL_SEND_OPERATIONS_CANONICAL = PROBE_UPLOAD_LOGICAL_SEND_OPERATIONS
_EVIDENCE_PHYSICAL_POLLING_RESULTS_CANONICAL = _PHYSICAL_POLLING_RESULTS


def _make_evidence_contract_enum_capabilities():
    physical_module = _physical_audit_module
    physical_enum_guard = _PHYSICAL_CONTRACT_ENUM_GUARD
    canonical_confirmations = PHYSICAL_STATUS_CONFIRM_RESULTS
    canonical_polling_terminal = _POLLING_TERMINAL_RESULTS
    canonical_polling_non_terminal = _POLLING_NON_TERMINAL_RESULTS
    canonical_polling_failure = _POLLING_FAILURE_RESULTS
    canonical_logical_send_operations = PROBE_UPLOAD_LOGICAL_SEND_OPERATIONS
    canonical_physical_polling = _PHYSICAL_POLLING_RESULTS
    guard_ref = None
    confirmation_ref = None
    polling_ref = None
    polling_failure_ref = None
    logical_send_ref = None

    def guard() -> None:
        if (
            type(canonical_confirmations) is not frozenset
            or type(canonical_polling_terminal) is not frozenset
            or type(canonical_polling_non_terminal) is not frozenset
            or type(canonical_polling_failure) is not frozenset
            or type(canonical_logical_send_operations) is not frozenset
            or type(canonical_physical_polling) is not frozenset
            or globals().get("PHYSICAL_STATUS_CONFIRM_RESULTS")
            is not canonical_confirmations
            or globals().get("_POLLING_TERMINAL_RESULTS")
            is not canonical_polling_terminal
            or globals().get("_POLLING_NON_TERMINAL_RESULTS")
            is not canonical_polling_non_terminal
            or globals().get("_POLLING_FAILURE_RESULTS") is not canonical_polling_failure
            or globals().get("PROBE_UPLOAD_LOGICAL_SEND_OPERATIONS")
            is not canonical_logical_send_operations
            or globals().get("_PHYSICAL_POLLING_RESULTS") is not canonical_physical_polling
            or globals().get("_EVIDENCE_STATUS_CONFIRM_RESULTS_CANONICAL")
            is not canonical_confirmations
            or globals().get("_EVIDENCE_POLLING_TERMINAL_RESULTS_CANONICAL")
            is not canonical_polling_terminal
            or globals().get("_EVIDENCE_POLLING_NON_TERMINAL_RESULTS_CANONICAL")
            is not canonical_polling_non_terminal
            or globals().get("_EVIDENCE_POLLING_FAILURE_RESULTS_CANONICAL")
            is not canonical_polling_failure
            or globals().get("_EVIDENCE_LOGICAL_SEND_OPERATIONS_CANONICAL")
            is not canonical_logical_send_operations
            or globals().get("_EVIDENCE_PHYSICAL_POLLING_RESULTS_CANONICAL")
            is not canonical_physical_polling
            or getattr(physical_module, "PHYSICAL_STATUS_CONFIRM_RESULTS", None)
            is not canonical_confirmations
            or getattr(physical_module, "PROBE_UPLOAD_LOGICAL_SEND_OPERATIONS", None)
            is not canonical_logical_send_operations
            or getattr(physical_module, "_POLLING_RESULTS", None)
            is not canonical_physical_polling
            or getattr(physical_module, "_PHYSICAL_CONTRACT_ENUM_GUARD", None)
            is not physical_enum_guard
            or (guard_ref is not None and globals().get("_EVIDENCE_CONTRACT_ENUM_GUARD") is not guard_ref)
            or (
                confirmation_ref is not None
                and globals().get("_EVIDENCE_TERMINAL_CONFIRMATION") is not confirmation_ref
            )
            or (
                polling_ref is not None
                and globals().get("_EVIDENCE_POLLING_RESULT") is not polling_ref
            )
            or (
                polling_failure_ref is not None
                and globals().get("_EVIDENCE_POLLING_FAILURE") is not polling_failure_ref
            )
            or (
                logical_send_ref is not None
                and globals().get("_EVIDENCE_LOGICAL_SEND_OPERATION") is not logical_send_ref
            )
        ):
            raise EvidenceValidationError("evidence vocabulary was replaced")
        try:
            physical_enum_guard()
        except Exception as exc:
            raise EvidenceValidationError("physical evidence vocabulary is invalid") from exc

    def validate_confirmation(value: object) -> Optional[str]:
        guard()
        if value is None:
            return None
        if not isinstance(value, str) or value not in canonical_confirmations:
            raise EvidenceValidationError("status confirmation is not approved")
        return value

    def classify_polling_result(value: object) -> str:
        guard()
        if not isinstance(value, str):
            raise EvidenceValidationError("polling result is not approved")
        if value in canonical_polling_terminal:
            return "terminal"
        if value in canonical_polling_non_terminal:
            return "non_terminal"
        raise EvidenceValidationError("polling result is not approved")

    def is_polling_failure(value: object) -> bool:
        guard()
        return isinstance(value, str) and value in canonical_polling_failure

    def validate_logical_send_operation(value: object) -> str:
        guard()
        if not isinstance(value, str) or value not in canonical_logical_send_operations:
            raise EvidenceValidationError("logical send operation is not approved")
        return value

    guard_ref = guard
    confirmation_ref = validate_confirmation
    polling_ref = classify_polling_result
    polling_failure_ref = is_polling_failure
    logical_send_ref = validate_logical_send_operation
    return guard, validate_confirmation, classify_polling_result, is_polling_failure, validate_logical_send_operation


(
    _EVIDENCE_CONTRACT_ENUM_GUARD,
    _EVIDENCE_TERMINAL_CONFIRMATION,
    _EVIDENCE_POLLING_RESULT,
    _EVIDENCE_POLLING_FAILURE,
    _EVIDENCE_LOGICAL_SEND_OPERATION,
) = _make_evidence_contract_enum_capabilities()

_VALID_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})

# OAuth uses redirects as successful contract responses for these fixed route
# operations.  The raw physical projection keeps the observed 3xx status;
# only this evidence-side predicate gives those structural route labels their
# contract meaning.  A bare ``auth`` operation or an arbitrary redirect is
# deliberately not accepted, so a caller cannot turn a non-contract status
# into success by pre-classifying it.
_AUTH_REDIRECT_OPERATIONS = frozenset(
    {"auth.login", "auth.authorize", "auth.verifier", "auth.consent", "auth.code"}
)

# This is intentionally a closed schema.  In particular, ``request_class``
# is not a permitted input field.  A pre-classified value would allow a
# forged E_u/success marker to bypass the factual classification below.
_RAW_RECORD_REQUIRED_KEYS = frozenset(
    {
        "attempt_id",
        "network_sent",
        "endpoint_category",
        "operation",
        "method",
        "side_effecting",
        "result",
        "status_code",
        "error_kind",
        "T_u_start",
        "T_u_deadline",
    }
)
_RAW_RECORD_OPTIONAL_KEYS = frozenset(
    {
        "scenario_id",
        "run_id",
        "node_id",
        "T_u_success",
        "T_u_status_confirm",
        "status_confirm_result",
        "controlled_event_ref",
        "outcome_pending",
        "logical_probe_id",
        "polling_records",
    }
)
_RAW_RECORD_ALLOWED_KEYS = _RAW_RECORD_REQUIRED_KEYS | _RAW_RECORD_OPTIONAL_KEYS

_CONTROLLED_EVENT_COMMON_KEYS = frozenset(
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
_CONTROLLED_EVENT_KIND_KEYS = {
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
            "status_confirmation_monotonic",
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
            "status_confirmation_monotonic",
            "request_attempt_ref",
        }
    ),
}
_CONTROLLED_EVENT_REF_KEYS = frozenset(
    {"event_id", "kind", "pre_registered", "injection_evidence_sha256"}
)
_MATRIX_KEYS = frozenset({"aggregator_version", "scenarios"})
_SCENARIO_KEYS = frozenset(
    {
        "scenario_id",
        "run_id",
        "single_request_timeout_seconds",
        "nodes",
    }
)
_NODE_KEYS = frozenset(
    {"node_id", "logical_probes", "normal_rtt_observations", "http_physical"}
)
_HTTP_PHYSICAL_KEYS = frozenset({"audit_level", "request_records", "controlled_events", "declared_d_u"})
_LOGICAL_PROBE_KEYS = frozenset(
    {
        "logical_probe_id",
        "T_probe_start",
        "T_ack_first",
        "ack_status",
        "send_attempt_id",
        "confirmation_attempt_id",
    }
)
_RTT_OBSERVATION_KEYS = frozenset(
    {"logical_probe_id", "T_upload_success", "T_ack_first"}
)
_POLLING_RECORD_KEYS = frozenset({"poll_index", "T_poll", "result"})


class EvidenceValidationError(ValueError):
    """Raised when evidence cannot be evaluated safely."""


def _validation_boundary(function):
    """Keep malformed evidence from leaking implementation exceptions."""

    @wraps(function)
    def wrapped(*args, **kwargs):
        try:
            return function(*args, **kwargs)
        except EvidenceValidationError:
            raise
        except Exception as exc:
            raise EvidenceValidationError("evidence contains an invalid value") from exc

    return wrapped


@_validation_boundary
def summarize_normal_rtt(samples: Sequence[float]) -> Dict[str, object]:
    """Summarize already-filtered normal-window RTT samples."""

    if isinstance(samples, (str, bytes, Mapping)):
        raise EvidenceValidationError("RTT samples must be a sequence of numbers")
    try:
        values = tuple(samples)
    except (TypeError, ValueError, OverflowError) as exc:
        raise EvidenceValidationError("RTT samples must be a sequence of numbers") from exc
    if not values:
        raise EvidenceValidationError("RTT samples must not be empty")

    normalized: List[float] = []
    for value in values:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise EvidenceValidationError("RTT samples must contain finite non-negative numbers")
        try:
            numeric = float(value)
        except (TypeError, ValueError, OverflowError) as exc:
            raise EvidenceValidationError(
                "RTT samples must contain finite non-negative numbers"
            ) from exc
        if (
            not math.isfinite(numeric)
            or numeric < 0
            or numeric > MAX_SAFE_MONOTONIC_SECONDS
        ):
            raise EvidenceValidationError("RTT samples must contain finite non-negative numbers")
        normalized.append(numeric)

    ordered = tuple(sorted(normalized))
    p50 = _nearest_rank(ordered, 0.50)
    p95 = _nearest_rank(ordered, 0.95)
    p99 = _nearest_rank(ordered, 0.99)
    result: Dict[str, object] = {
        "sample_count": len(ordered),
        "nearest_rank": "x[ceil(p*n)] with 1-based indexing",
        "p50_seconds": p50,
        "p95_seconds": p95,
        "p99_seconds": p99,
        "max_seconds": ordered[-1],
        "p99_equals_max": p99 == ordered[-1],
        "sample_count_sufficient": len(ordered) >= NORMAL_RTT_MIN_SAMPLES,
        "p99_budget_seconds": NORMAL_RTT_P99_BUDGET_SECONDS,
        "max_budget_seconds": NORMAL_RTT_MAX_BUDGET_SECONDS,
        "p99_within_budget": p99 <= NORMAL_RTT_P99_BUDGET_SECONDS,
        "max_within_budget": ordered[-1] <= NORMAL_RTT_MAX_BUDGET_SECONDS,
    }
    result["budget_status"] = (
        "pass"
        if result["sample_count_sufficient"]
        and result["p99_within_budget"]
        and result["max_within_budget"]
        else "fail"
    )
    return result


def _nearest_rank(ordered: Sequence[float], percentile: float) -> float:
    rank = max(1, math.ceil(percentile * len(ordered)))
    return ordered[rank - 1]


@_validation_boundary
def summarize_request_classes(request_classes: Sequence[str]) -> Dict[str, object]:
    """Reject the old caller-class seam.

    Ticket 08 evidence must enter through :func:`summarize_request_records`.
    Keeping this name as a fail-closed compatibility stub prevents old callers
    from silently turning an arbitrary list of labels into evidence.
    """

    del request_classes
    raise EvidenceValidationError(
        "pre-classified request classes are not evidence; supply raw physical records"
    )


@_validation_boundary
@_bind_evidence_lifecycle
def summarize_request_records(
    request_records: Sequence[Mapping[str, object]],
    *,
    declared_d_u: int,
    controlled_events: object = _MISSING,
    controlled_event_registry: object = _MISSING,
    event_registry: object = _MISSING,
) -> Dict[str, object]:
    """Validate raw physical records and derive their unique terminal class.

    ``request_class`` is deliberately not accepted in a raw record.  A record
    has to contain factual HTTP/audit fields; the class is derived as follows:

    * contract 2xx plus ``result == "ok"`` -> ``success``;
    * an uncontrolled read timeout/connection reset -> ``E_u``;
    * an uncontrolled side-effecting write timeout/connection/response-loss or
      outcome-unknown -> ``U_unknown``;
    * unexpected 401/403, non-contract status, protocol or other errors ->
      ``other_zero``;
    * a matching, validated controlled event can turn token 401, network
      transient, or process outcome-unknown into ``E_c``.

    The three registry keyword spellings are accepted only for this direct
    calculation seam.  The matrix schema uses the single canonical
    ``http_physical.controlled_events`` field and rejects the legacy aliases.
    """

    _evidence_lifecycle_route_guard_entry()
    registry = _resolve_event_aliases(controlled_events, controlled_event_registry, event_registry)
    events, event_index = _normalize_controlled_events(registry)

    if isinstance(request_records, (str, bytes, Mapping)):
        raise EvidenceValidationError("request records must be a sequence")
    try:
        values = tuple(request_records)
    except (TypeError, ValueError, OverflowError) as exc:
        raise EvidenceValidationError("request records must be a sequence") from exc

    if isinstance(declared_d_u, bool) or not isinstance(declared_d_u, int) or declared_d_u < 0:
        raise EvidenceValidationError("declared D_u must be a non-negative integer")
    if declared_d_u != len(values):
        raise EvidenceValidationError("D_u must equal the number of request records")

    seen_attempt_ids = set()
    normalized_records: List[Dict[str, object]] = []
    classes: List[str] = []
    status_confirmation_complete = True
    initial_unknown_controlled_count = 0
    initial_unknown_uncontrolled_count = 0
    data_correctness_failures: List[Dict[str, object]] = []
    referenced_event_ids = set()

    for position, raw_record in enumerate(values):
        if not isinstance(raw_record, Mapping):
            raise EvidenceValidationError(f"request record {position} must be a mapping")
        record = dict(raw_record)
        _require_exact_keys(
            record,
            _RAW_RECORD_REQUIRED_KEYS,
            _RAW_RECORD_ALLOWED_KEYS,
            f"request record {position}",
        )

        attempt_id = _require_non_empty_string(record["attempt_id"], "attempt_id")
        if attempt_id in seen_attempt_ids:
            raise EvidenceValidationError(f"duplicate attempt_id: {attempt_id!r}")
        seen_attempt_ids.add(attempt_id)

        if record["network_sent"] is not True:
            raise EvidenceValidationError("physical request network_sent must be true")
        endpoint_category = _require_non_empty_string(
            record["endpoint_category"], "endpoint_category"
        )
        operation = _require_non_empty_string(record["operation"], "operation")
        method = record["method"]
        if method not in _VALID_METHODS:
            raise EvidenceValidationError("physical request method must be an HTTP method")
        if not isinstance(record["side_effecting"], bool):
            raise EvidenceValidationError("side_effecting must be boolean")
        try:
            # Recheck the closed route policy at the evidence boundary.  The
            # web client performs the same check before sending; repeating it
            # here prevents a forged exported tuple (for example quota with a
            # probe-upload operation) from changing the derived denominator.
            _evidence_lifecycle_route_policy_entry(
                endpoint_category,
                operation,
                method,
                record["side_effecting"],
            )
        except PhysicalAuditPersistenceError as exc:
            # Older local fault fixtures represented a read request observed
            # during a controlled outage with ``side_effecting=true`` so it
            # could be counted in the interrupted request budget.  Retain
            # that narrow compatibility only when the raw transport fact is
            # status-less, transient, and explicitly event-bound; all normal
            # and forged tuples remain subject to the closed policy.
            legacy_controlled_read = (
                endpoint_category == "directory_list"
                and operation == "directory_list"
                and method == "POST"
                and record["side_effecting"] is True
                and record.get("status_code") is None
                and record.get("result") in _TRANSIENT_RESULTS
                and record.get("error_kind") in _TRANSIENT_ERROR_KINDS
            )
            if not legacy_controlled_read:
                raise EvidenceValidationError("physical request route policy is invalid") from exc
        # ``probe_upload`` as an operation is the pre-v4 aggregate alias.  It
        # remains readable only through a separate legacy adapter; a strict
        # v4 raw importer must accept the concrete phase operation instead.
        if endpoint_category == "probe_upload" and operation == "probe_upload":
            raise EvidenceValidationError(
                "legacy probe_upload operation is not valid v4 physical evidence"
            )
        result_value = _evidence_lifecycle_result_entry(record["result"])
        if result_value == "blocked_preflight":
            raise EvidenceValidationError("blocked_preflight is not a physical request")

        status_code = record["status_code"]
        if status_code is not None:
            if isinstance(status_code, bool) or not isinstance(status_code, int):
                raise EvidenceValidationError("status_code must be an integer or null")
            if not 100 <= status_code <= 599:
                raise EvidenceValidationError("status_code must be between 100 and 599")
        error_kind = _evidence_lifecycle_error_kind_entry(record["error_kind"])
        if status_code is None and error_kind is None:
            raise EvidenceValidationError("physical request needs status_code or error_kind")

        start = _finite_time(record["T_u_start"], "T_u_start")
        deadline = _finite_time(record["T_u_deadline"], "T_u_deadline")
        _validate_fixed_deadline(start, deadline, "T_u_deadline")

        upload_success = record.get("T_u_success")
        if upload_success is not None:
            upload_success = _finite_time(upload_success, "T_u_success")
            if upload_success < start or upload_success > deadline:
                raise EvidenceValidationError(
                    "T_u_success must be between T_u_start and T_u_deadline"
                )

        status_confirm = record.get("T_u_status_confirm")
        if status_confirm is not None:
            status_confirm = _finite_time(status_confirm, "T_u_status_confirm")
            if status_confirm < start or status_confirm > deadline:
                raise EvidenceValidationError(
                    "T_u_status_confirm must be between T_u_start and T_u_deadline"
                )
        status_confirm_result = record.get("status_confirm_result")
        if status_confirm_result is not None:
            status_confirm_result = _EVIDENCE_TERMINAL_CONFIRMATION(status_confirm_result)
        if "outcome_pending" in record and record["outcome_pending"] not in (
            True,
            "unknown",
        ):
            raise EvidenceValidationError("outcome_pending must be true or 'unknown'")
        for owner_key in ("scenario_id", "run_id", "node_id"):
            if owner_key in record:
                _require_non_empty_string(record[owner_key], owner_key)
        if "logical_probe_id" in record:
            _require_non_empty_string(record["logical_probe_id"], "logical_probe_id")
        if "polling_records" in record:
            _validate_polling_records(
                record["polling_records"],
                start=start,
                deadline=deadline,
                status_confirm=status_confirm,
                status_confirm_result=status_confirm_result,
            )

        event_ref = None
        if "controlled_event_ref" in record:
            event_ref = _normalize_event_ref(record["controlled_event_ref"])
            candidate_event = event_index.get(event_ref["event_id"])
            if candidate_event is None:
                raise EvidenceValidationError(
                    f"request references unknown controlled event_id: {event_ref['event_id']!r}"
                )
            event_applies = _validate_event_reference(
                event_ref,
                candidate_event,
                start=start,
                deadline=deadline,
                record=record,
                endpoint_category=endpoint_category,
            )
            event = candidate_event if event_applies else None
            if event_applies:
                referenced_event_ids.add(event_ref["event_id"])
        else:
            event = None

        initial_unknown = record.get("outcome_pending") in (True, "unknown")
        if initial_unknown:
            if event is None:
                initial_unknown_uncontrolled_count += 1
            else:
                initial_unknown_controlled_count += 1

        request_class = _derive_request_class(record, event=event)
        if request_class == "success" and event_ref is not None:
            if event is None or event["kind"] != "token_expiry":
                raise EvidenceValidationError("successful request cannot carry this controlled event ref")
        if request_class == "success":
            if status_confirm is None:
                status_confirmation_complete = False
            if status_confirm_result is None:
                status_confirmation_complete = False
        if request_class == "E_u":
            if status_confirm is None or status_confirm_result is None:
                raise EvidenceValidationError(
                    "E_u requires a deadline-bounded status confirmation"
                )
            if "polling_records" not in record:
                raise EvidenceValidationError("E_u requires raw polling records")
        if request_class == "E_c" and event is not None and event["kind"] == "process_crash":
            _validate_process_request_binding(record, event, deadline=deadline)
        if request_class == "U_unknown":
            if _process_crash_correctness_failure(record, event):
                data_correctness_failures.append(
                    {
                        "attempt_id": attempt_id,
                        "reason": _process_crash_failure_reason(record),
                    }
                )

        classes.append(request_class)
        normalized_record: Dict[str, object] = {
            "attempt_id": attempt_id,
            "network_sent": True,
            "endpoint_category": endpoint_category,
            "operation": operation,
            "method": method,
            "side_effecting": record["side_effecting"],
            "result": result_value,
            "status_code": status_code,
            "error_kind": error_kind,
            "T_u_start": start,
            "T_u_success": upload_success,
            "T_u_status_confirm": status_confirm,
            "T_u_deadline": deadline,
            "status_confirm_result": status_confirm_result,
            "request_class": request_class,
            "controlled_event_ref": event_ref,
        }
        for key in (
            "scenario_id",
            "run_id",
            "node_id",
            "outcome_pending",
            "logical_probe_id",
            "polling_records",
        ):
            if key in record:
                normalized_record[key] = record[key]
        normalized_records.append(normalized_record)

    _validate_process_event_bindings(events, normalized_records)
    _validate_token_first_attempt_refs(events, normalized_records)

    counts = _count_request_classes(classes)
    result = _summarize_request_counts(counts)
    class_sum = sum(counts.values())
    equality_holds = declared_d_u == class_sum == len(normalized_records)
    data_correctness_status = "fail" if data_correctness_failures else "pass"
    run_level_failures: List[Dict[str, object]] = list(data_correctness_failures)
    result.update(
        {
            "record_count": len(normalized_records),
            "request_records": normalized_records,
            "request_class_counts": counts,
            "request_class_coverage_complete": equality_holds and bool(normalized_records),
            "D_u_equality": equality_holds,
            "D_u_equals_class_sum": equality_holds,
            "request_class_sum": class_sum,
            "equality": equality_holds,
            "equality_status": "pass" if equality_holds else "fail",
            "declared_d_u": declared_d_u,
            "N_success": counts["success"],
            "N_Ec": counts["E_c"],
            "N_Eu": counts["E_u"],
            "N_Uunknown": counts["U_unknown"],
            "N_other_zero": counts["other_zero"],
            "status_confirmation_complete": status_confirmation_complete,
            "controlled_events": events,
            # Retained in direct-call output for older diagnostic consumers;
            # the strict matrix never accepts or emits this input spelling.
            "controlled_event_registry": events,
            "controlled_event_count": len(events),
            "referenced_event_ids": sorted(referenced_event_ids),
            "event_validation_status": "pass",
            "event_validation_errors": [],
            "initial_unknown_controlled_count": initial_unknown_controlled_count,
            "initial_unknown_uncontrolled_count": initial_unknown_uncontrolled_count,
            "initial_unknown_count": (
                initial_unknown_controlled_count + initial_unknown_uncontrolled_count
            ),
            "controlled_vs_uncontrolled_unknown": {
                "controlled": initial_unknown_controlled_count,
                "uncontrolled": initial_unknown_uncontrolled_count,
                "total": initial_unknown_controlled_count + initial_unknown_uncontrolled_count,
            },
            "data_correctness_zero_budget_failures": data_correctness_failures,
            "data_correctness_zero_budget_status": data_correctness_status,
            "run_level_zero_budget_failures": run_level_failures,
            "run_level_zero_budget_status": "fail" if run_level_failures else "pass",
            "request_evidence_status": (
                "pass"
                if bool(normalized_records)
                and status_confirmation_complete
                and equality_holds
                else "fail"
            ),
        }
    )
    if (
        not normalized_records
        or not status_confirmation_complete
        or not equality_holds
        or data_correctness_failures
    ):
        result["budget_status"] = "fail"
    return result


def _make_aggregate_request_summarizer_capability():
    """Capture and integrity-check the raw-record summarizer used by matrix aggregation."""

    canonical = summarize_request_records
    canonical_code = getattr(canonical, "__code__", None)
    capability_ref = None

    def guard() -> None:
        if (
            globals().get("summarize_request_records") is not canonical
            or getattr(globals().get("summarize_request_records"), "__code__", None)
            is not canonical_code
            or (
                capability_ref is not None
                and globals().get("_AGGREGATE_REQUEST_SUMMARIZER") is not capability_ref
            )
        ):
            raise EvidenceValidationError("aggregate request summarizer was replaced")

    def summarize(*args, **kwargs):
        guard()
        raw_source = args[0] if args else kwargs.get("request_records", _MISSING)
        raw_values = None
        if isinstance(raw_source, (list, tuple)):
            raw_values = tuple(raw_source)
        summary = canonical(*args, **kwargs)
        if not isinstance(summary, Mapping):
            raise EvidenceValidationError("aggregate request summarizer returned an invalid value")
        try:
            records = tuple(summary["request_records"])
            counts = summary["request_class_counts"]
            summary_events = tuple(summary["controlled_events"])
            summary_registry = tuple(summary["controlled_event_registry"])
        except (KeyError, TypeError, ValueError, OverflowError) as exc:
            raise EvidenceValidationError(
                "aggregate request summarizer returned an incomplete value"
            ) from exc
        if summary.get("record_count") != len(records):
            raise EvidenceValidationError(
                "aggregate request summarizer returned an invalid record count"
            )
        if raw_values is not None and len(raw_values) != len(records):
            raise EvidenceValidationError(
                "aggregate request summarizer changed the request record set"
            )
        declared_d_u = kwargs.get("declared_d_u", _MISSING)
        if declared_d_u is not _MISSING and summary.get("declared_d_u") != declared_d_u:
            raise EvidenceValidationError(
                "aggregate request summarizer changed declared D_u"
            )
        supplied_events = kwargs.get("controlled_events", _MISSING)
        if isinstance(supplied_events, (list, tuple)):
            if summary_events != tuple(supplied_events):
                raise EvidenceValidationError(
                    "aggregate request summarizer changed controlled events"
                )
        if summary_registry != summary_events:
            raise EvidenceValidationError(
                "aggregate request summarizer returned mismatched event registries"
            )
        if not isinstance(counts, Mapping) or set(counts) != set(REQUEST_CLASSES):
            raise EvidenceValidationError(
                "aggregate request summarizer returned incomplete class counts"
            )
        expected_counts = {name: 0 for name in REQUEST_CLASSES}
        seen_attempt_ids = set()
        for position, record in enumerate(records):
            if not isinstance(record, Mapping):
                raise EvidenceValidationError(
                    "aggregate request summarizer returned an invalid record"
                )
            attempt_id = record.get("attempt_id")
            request_class = record.get("request_class")
            if (
                not isinstance(attempt_id, str)
                or attempt_id in seen_attempt_ids
                or request_class not in REQUEST_CLASSES
            ):
                raise EvidenceValidationError(
                    "aggregate request summarizer returned inconsistent records"
                )
            seen_attempt_ids.add(attempt_id)
            expected_counts[request_class] += 1
            if raw_values is not None:
                raw_record = raw_values[position]
                if not isinstance(raw_record, Mapping):
                    raise EvidenceValidationError(
                        "aggregate request summarizer changed the request record set"
                    )
                for key in (
                    "attempt_id",
                    "network_sent",
                    "endpoint_category",
                    "operation",
                    "method",
                    "side_effecting",
                    "result",
                    "status_code",
                    "error_kind",
                    "T_u_start",
                    "T_u_deadline",
                    "T_u_success",
                    "T_u_status_confirm",
                    "status_confirm_result",
                    "controlled_event_ref",
                    "outcome_pending",
                    "logical_probe_id",
                    "polling_records",
                    "scenario_id",
                    "run_id",
                    "node_id",
                ):
                    if record.get(key) != raw_record.get(key):
                        raise EvidenceValidationError(
                            "aggregate request summarizer changed a request fact"
                        )
        normalized_counts = {}
        for name in REQUEST_CLASSES:
            value = counts[name]
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise EvidenceValidationError(
                    "aggregate request summarizer returned invalid class counts"
                )
            normalized_counts[name] = value
        if normalized_counts != expected_counts:
            raise EvidenceValidationError(
                "aggregate request summarizer returned forged class counts"
            )
        expected_b_u = min(3, len(records) // 100)
        expected_u_budget = (
            "pass" if expected_counts["E_u"] <= expected_b_u else "fail"
        )
        expected_zero_budget = (
            "pass"
            if expected_counts["U_unknown"] == 0
            and expected_counts["other_zero"] == 0
            else "fail"
        )
        expected_budget = (
            "pass"
            if expected_u_budget == "pass" and expected_zero_budget == "pass"
            else "fail"
        )
        if (
            summary.get("D_u") != len(records)
            or summary.get("declared_d_u") != len(records)
            or summary.get("request_class_sum") != len(records)
            or summary.get("record_count") != len(records)
            or summary.get("B_u") != expected_b_u
            or summary.get("E_u") != expected_counts["E_u"]
            or summary.get("E_c") != expected_counts["E_c"]
            or summary.get("U_unknown") != expected_counts["U_unknown"]
            or summary.get("other_zero") != expected_counts["other_zero"]
            or summary.get("success") != expected_counts["success"]
            or summary.get("N_success") != expected_counts["success"]
            or summary.get("N_Ec") != expected_counts["E_c"]
            or summary.get("N_Eu") != expected_counts["E_u"]
            or summary.get("N_Uunknown") != expected_counts["U_unknown"]
            or summary.get("N_other_zero") != expected_counts["other_zero"]
            or summary.get("u_request_budget_status") != expected_u_budget
            or summary.get("zero_budget_status") != expected_zero_budget
            or summary.get("budget_status") != expected_budget
            or summary.get("D_u_equality") is not True
            or summary.get("D_u_equals_class_sum") is not True
            or summary.get("equality") is not True
            or summary.get("equality_status") != "pass"
            or summary.get("request_class_coverage_complete") is not True
            or summary.get("request_evidence_status") != "pass"
            or summary.get("budget_status") != "pass"
        ):
            raise EvidenceValidationError(
                "aggregate request summarizer returned inconsistent evidence"
            )
        expected_status_confirmation_complete = all(
            record.get("request_class") != "success"
            or (
                record.get("T_u_status_confirm") is not None
                and record.get("status_confirm_result") is not None
            )
            for record in records
        )
        expected_event_ids = sorted(
            {
                record["controlled_event_ref"]["event_id"]
                for record in records
                if isinstance(record.get("controlled_event_ref"), Mapping)
            }
        )
        if (
            summary.get("status_confirmation_complete")
            is not expected_status_confirmation_complete
            or summary.get("referenced_event_ids") != expected_event_ids
            or summary.get("event_validation_status") != "pass"
            or summary.get("event_validation_errors") != []
        ):
            raise EvidenceValidationError(
                "aggregate request summarizer returned invalid event evidence"
            )
        referenced_event_ids = set(expected_event_ids)
        unknown_controlled = sum(
            record.get("outcome_pending") in (True, "unknown")
            and isinstance(record.get("controlled_event_ref"), Mapping)
            and record["controlled_event_ref"]["event_id"] in referenced_event_ids
            for record in records
        )
        unknown_uncontrolled = sum(
            record.get("outcome_pending") in (True, "unknown")
            and not isinstance(record.get("controlled_event_ref"), Mapping)
            for record in records
        )
        expected_unknown_total = unknown_controlled + unknown_uncontrolled
        if (
            summary.get("initial_unknown_controlled_count") != unknown_controlled
            or summary.get("initial_unknown_uncontrolled_count") != unknown_uncontrolled
            or summary.get("initial_unknown_count") != expected_unknown_total
            or summary.get("controlled_vs_uncontrolled_unknown")
            != {
                "controlled": unknown_controlled,
                "uncontrolled": unknown_uncontrolled,
                "total": expected_unknown_total,
            }
        ):
            raise EvidenceValidationError(
                "aggregate request summarizer returned invalid unknown counts"
            )
        failures = summary.get("data_correctness_zero_budget_failures")
        if not isinstance(failures, list):
            raise EvidenceValidationError(
                "aggregate request summarizer returned invalid correctness failures"
            )
        if (
            summary.get("data_correctness_zero_budget_status")
            != ("fail" if failures else "pass")
            or summary.get("run_level_zero_budget_failures") != failures
            or summary.get("run_level_zero_budget_status")
            != ("fail" if failures else "pass")
        ):
            raise EvidenceValidationError(
                "aggregate request summarizer returned invalid budget failures"
            )
        return summary

    capability_ref = summarize
    return guard, summarize


(
    _AGGREGATE_REQUEST_SUMMARIZER_GUARD,
    _AGGREGATE_REQUEST_SUMMARIZER,
) = _make_aggregate_request_summarizer_capability()


def _bind_evidence_aggregate_lifecycle(function):
    """Reject replacement of the aggregate guard/summarizer aliases.

    ``aggregate_phase2_matrix`` derives terminal counts from these factory
    products.  Rebinding either module alias before aggregation would let a
    caller rewrite the matrix's evidence, so the wrapper verifies both alias
    identities and runs the captured guard before the matrix body can read or
    emit any count.  It also pins the safe-identifier aliases used by every
    scenario/node/record field before the matrix body can import or echo one.
    """

    aggregate_guard = _AGGREGATE_REQUEST_SUMMARIZER_GUARD
    aggregate_summarizer = _AGGREGATE_REQUEST_SUMMARIZER
    aggregate_guard_code = getattr(aggregate_guard, "__code__", None)
    aggregate_summarizer_code = getattr(aggregate_summarizer, "__code__", None)
    identifier_guard = _EVIDENCE_IDENTIFIER_GUARD
    identifier_validator = _EVIDENCE_SAFE_IDENTIFIER
    identifier_guard_code = getattr(identifier_guard, "__code__", None)
    identifier_validator_code = getattr(identifier_validator, "__code__", None)

    @wraps(function)
    def guarded(*args, **kwargs):
        current_guard = globals().get("_AGGREGATE_REQUEST_SUMMARIZER_GUARD")
        current_summarizer = globals().get("_AGGREGATE_REQUEST_SUMMARIZER")
        if (
            current_guard is not aggregate_guard
            or getattr(current_guard, "__code__", None) is not aggregate_guard_code
            or current_summarizer is not aggregate_summarizer
            or getattr(current_summarizer, "__code__", None)
            is not aggregate_summarizer_code
        ):
            raise EvidenceValidationError("evidence aggregate capability was replaced")
        current_identifier_guard = globals().get("_EVIDENCE_IDENTIFIER_GUARD")
        current_identifier_validator = globals().get("_EVIDENCE_SAFE_IDENTIFIER")
        if (
            current_identifier_guard is not identifier_guard
            or getattr(current_identifier_guard, "__code__", None)
            is not identifier_guard_code
            or current_identifier_validator is not identifier_validator
            or getattr(current_identifier_validator, "__code__", None)
            is not identifier_validator_code
        ):
            raise EvidenceValidationError(
                "evidence safe identifier capability was replaced"
            )
        aggregate_guard()
        return function(*args, **kwargs)

    return guarded


def _resolve_event_aliases(*aliases: object) -> object:
    names = ("controlled_events", "controlled_event_registry", "event_registry")
    supplied = [(name, value) for name, value in zip(names, aliases) if value is not _MISSING]
    if not supplied:
        raise EvidenceValidationError("controlled events are required")
    first_name, first_value = supplied[0]
    for name, value in supplied[1:]:
        if value != first_value:
            raise EvidenceValidationError(f"{first_name} and {name} disagree")
    return first_value


def _normalize_controlled_events(
    registry: object,
) -> Tuple[List[Dict[str, object]], Dict[str, Dict[str, object]]]:
    if isinstance(registry, (str, bytes, Mapping)):
        raise EvidenceValidationError("controlled events must be a sequence")
    try:
        values = tuple(registry)
    except (TypeError, ValueError, OverflowError) as exc:
        raise EvidenceValidationError("controlled events must be a sequence") from exc

    normalized: List[Dict[str, object]] = []
    index: Dict[str, Dict[str, object]] = {}
    for position, raw_event in enumerate(values):
        if not isinstance(raw_event, Mapping):
            raise EvidenceValidationError(f"controlled event {position} must be a mapping")
        normalized_event = _normalize_controlled_event(dict(raw_event), position)
        event_id = normalized_event["event_id"]
        if event_id in index:
            raise EvidenceValidationError(f"duplicate controlled event_id: {event_id!r}")
        index[event_id] = normalized_event
        normalized.append(normalized_event)
    return normalized, index


def _normalize_controlled_event(event: Dict[str, object], position: int) -> Dict[str, object]:
    kind = event.get("kind")
    if kind not in CONTROLLED_EVENT_KINDS:
        raise EvidenceValidationError(f"controlled event {position} has an unsupported kind")
    required = _CONTROLLED_EVENT_COMMON_KEYS | _CONTROLLED_EVENT_KIND_KEYS[kind]
    _require_exact_keys(event, required, required, f"controlled event {position}")

    event_id = _require_non_empty_string(event["event_id"], "event_id")
    scenario_id = _require_non_empty_string(event["scenario_id"], "scenario_id")
    run_id = _require_non_empty_string(event["run_id"], "run_id")
    node_id = _require_non_empty_string(event["node_id"], "node_id")
    endpoint_category = _require_non_empty_string(event["endpoint_category"], "endpoint_category")
    if event["pre_registered"] is not True:
        raise EvidenceValidationError("controlled event pre_registered must be true")
    evidence_hash = event["injection_evidence_sha256"]
    if not isinstance(evidence_hash, str) or _HEX64.fullmatch(evidence_hash) is None:
        raise EvidenceValidationError("injection_evidence_sha256 must be 64 hexadecimal characters")
    status_confirmation = _finite_time(
        event["status_confirmation_monotonic"], "status_confirmation_monotonic"
    )

    start = _finite_time(event["T_event_start"], "T_event_start")
    window_start = _finite_time(event["window_start"], "window_start")
    window_end = _finite_time(event["window_end"], "window_end")
    deadline = _finite_time(event["T_event_deadline"], "T_event_deadline")
    if not start <= window_start <= window_end:
        raise EvidenceValidationError("controlled event window is not monotonic")
    if window_end <= window_start:
        raise EvidenceValidationError("controlled event window must have positive duration")
    if not math.isfinite(window_end - window_start) or window_end - window_start <= 0:
        raise EvidenceValidationError("controlled event window duration is not representable")
    if deadline < window_end:
        raise EvidenceValidationError("controlled event deadline precedes its window")
    if deadline <= start or not math.isfinite(deadline - start):
        raise EvidenceValidationError("controlled event deadline is not after its start")
    if status_confirmation < start or status_confirmation > deadline:
        raise EvidenceValidationError("controlled event status confirmation is outside its deadline")

    normalized: Dict[str, object] = dict(event)
    normalized.update(
        {
            "event_id": event_id,
            "scenario_id": scenario_id,
            "run_id": run_id,
            "node_id": node_id,
            "endpoint_category": endpoint_category,
            "injection_evidence_sha256": evidence_hash,
            "T_event_start": start,
            "window_start": window_start,
            "window_end": window_end,
            "T_event_deadline": deadline,
            "status_confirmation_monotonic": status_confirmation,
        }
    )

    if kind == "network_interruption":
        _validate_network_event(normalized)
    elif kind == "token_expiry":
        _validate_fixed_deadline(start, deadline, "controlled event T_event_deadline")
        _validate_token_event(normalized)
    else:
        _validate_fixed_deadline(start, deadline, "controlled event T_event_deadline")
        _validate_process_crash_event(normalized)
    return normalized


def _validate_network_event(event: Dict[str, object]) -> None:
    external_deadline = _finite_time(
        event["T_event_external_deadline"], "T_event_external_deadline"
    )
    external_recovery = _finite_time(
        event["T_event_external_recovery"], "T_event_external_recovery"
    )
    recovery = _finite_time(event["T_event_recovery"], "T_event_recovery")
    pending_start = _finite_time(event["pending_drain_start"], "pending_drain_start")
    cutoff = _finite_time(event["T_event_observation_cutoff"], "T_event_observation_cutoff")
    pending = event["pending_at_deadline"]
    if isinstance(pending, bool) or not isinstance(pending, int) or pending < 0:
        raise EvidenceValidationError("pending_at_deadline must be a non-negative integer")
    duration = _finite_time(event["duration_seconds"], "duration_seconds")
    if duration < 0:
        raise EvidenceValidationError("duration_seconds must be non-negative")
    start = event["T_event_start"]
    deadline = event["T_event_deadline"]
    if event["window_start"] != start:
        raise EvidenceValidationError(
            "network event window_start must equal T_event_start"
        )
    if event["window_end"] != external_recovery:
        raise EvidenceValidationError(
            "network event window_end must equal external recovery"
        )
    if external_recovery <= start:
        raise EvidenceValidationError(
            "network external recovery must be strictly after event start"
        )
    _validate_fixed_deadline(
        start,
        external_deadline,
        "controlled event T_event_external_deadline",
    )
    if external_recovery > external_deadline:
        raise EvidenceValidationError("external recovery is outside its deadline")
    recovery_duration = external_recovery - start
    if not math.isfinite(recovery_duration) or recovery_duration <= 0:
        raise EvidenceValidationError("network recovery duration is not representable")
    if duration <= 0 or not math.isfinite(duration):
        raise EvidenceValidationError("network duration must be positive")
    if duration != recovery_duration:
        raise EvidenceValidationError(
            "network duration must equal the monotonic recovery-start difference"
        )
    if pending_start != external_recovery:
        raise EvidenceValidationError("pending drain must start at external recovery")
    _validate_fixed_deadline(
        external_recovery,
        deadline,
        "controlled event T_event_deadline",
    )
    if recovery < external_recovery or recovery > deadline:
        raise EvidenceValidationError("network recovery is outside pending-drain deadline")
    if cutoff != deadline:
        raise EvidenceValidationError("network observation cutoff must equal event deadline")
    if pending != 0:
        raise EvidenceValidationError("network pending drain did not reach zero")


def _validate_token_event(event: Dict[str, object]) -> None:
    if (
        isinstance(event["refresh_attempts"], bool)
        or not isinstance(event["refresh_attempts"], int)
        or event["refresh_attempts"] != 1
    ):
        raise EvidenceValidationError("token event requires exactly one refresh attempt")
    if (
        isinstance(event["reauth_attempts"], bool)
        or not isinstance(event["reauth_attempts"], int)
        or event["reauth_attempts"] not in (0, 1)
    ):
        raise EvidenceValidationError("token reauth_attempts must be zero or one")
    if (
        isinstance(event["original_retries"], bool)
        or not isinstance(event["original_retries"], int)
        or event["original_retries"] != 1
    ):
        raise EvidenceValidationError("token event requires exactly one original retry")
    if event["recovery_succeeded"] is not True:
        raise EvidenceValidationError("token event recovery_succeeded must be true")
    recovery = _finite_time(event["recovery_monotonic"], "recovery_monotonic")
    confirmation = _finite_time(
        event["status_confirmation_monotonic"], "status_confirmation_monotonic"
    )
    if not event["T_event_start"] <= recovery <= event["T_event_deadline"]:
        raise EvidenceValidationError("token recovery is outside event deadline")
    if not event["T_event_start"] <= confirmation <= event["T_event_deadline"]:
        raise EvidenceValidationError("token status confirmation is outside event deadline")
    _require_non_empty_string(event["first401_attempt_ref"], "first401_attempt_ref")


def _validate_process_crash_event(event: Dict[str, object]) -> None:
    phase = event["crash_phase"]
    if phase not in PROCESS_CRASH_PHASES:
        raise EvidenceValidationError("process crash_phase is unsupported")
    for key in (
        "state_db_integrity",
        "outbox_reconciled",
        "no_replay",
        "no_duplicate",
        "status_confirm",
        "recovery_succeeded",
    ):
        if event[key] is not True:
            raise EvidenceValidationError(f"process event {key} must be true")
    _EVIDENCE_TERMINAL_CONFIRMATION(event["status_confirm_result"])
    if event["status_confirm_result"] not in ("present_valid", "absent_confirmed"):
        raise EvidenceValidationError(
            "process event status_confirm_result must be present_valid or absent_confirmed"
        )
    recovery = _finite_time(event["recovery_monotonic"], "recovery_monotonic")
    confirmation = _finite_time(
        event["status_confirmation_monotonic"], "status_confirmation_monotonic"
    )
    if event["window_start"] != event["T_event_start"]:
        raise EvidenceValidationError(
            "process event window_start must equal T_event_start"
        )
    if recovery <= event["T_event_start"]:
        raise EvidenceValidationError(
            "process crash interval must have positive duration"
        )
    if event["window_end"] != recovery:
        raise EvidenceValidationError(
            "process event window_end must equal recovery_monotonic"
        )
    if not event["T_event_start"] <= recovery <= event["T_event_deadline"]:
        raise EvidenceValidationError("process recovery is outside event deadline")
    if not event["T_event_start"] <= confirmation <= event["T_event_deadline"]:
        raise EvidenceValidationError("process status confirmation is outside event deadline")
    _require_non_empty_string(event["request_attempt_ref"], "request_attempt_ref")


def _normalize_event_ref(value: object) -> Dict[str, object]:
    if not isinstance(value, Mapping):
        raise EvidenceValidationError("controlled_event_ref must be an object")
    ref = dict(value)
    _require_exact_keys(ref, _CONTROLLED_EVENT_REF_KEYS, _CONTROLLED_EVENT_REF_KEYS, "controlled_event_ref")
    event_id = _require_non_empty_string(ref["event_id"], "controlled_event_ref.event_id")
    kind = ref["kind"]
    if kind not in CONTROLLED_EVENT_KINDS:
        raise EvidenceValidationError("controlled_event_ref.kind is unsupported")
    if ref["pre_registered"] is not True:
        raise EvidenceValidationError("controlled_event_ref.pre_registered must be true")
    evidence_hash = ref["injection_evidence_sha256"]
    if not isinstance(evidence_hash, str) or _HEX64.fullmatch(evidence_hash) is None:
        raise EvidenceValidationError(
            "controlled_event_ref.injection_evidence_sha256 must be 64 hexadecimal characters"
        )
    return {
        "event_id": event_id,
        "kind": kind,
        "pre_registered": True,
        "injection_evidence_sha256": evidence_hash,
    }


def _validate_event_reference(
    ref: Mapping[str, object],
    event: Mapping[str, object],
    *,
    start: float,
    deadline: float,
    record: Mapping[str, object],
    endpoint_category: str,
) -> bool:
    if ref["event_id"] != event["event_id"]:
        raise EvidenceValidationError("controlled event reference id does not match registry")
    if ref["kind"] != event["kind"]:
        raise EvidenceValidationError("controlled event reference kind does not match registry")
    if ref["pre_registered"] is not True or event["pre_registered"] is not True:
        raise EvidenceValidationError("controlled event must be pre-registered")
    if ref["injection_evidence_sha256"] != event["injection_evidence_sha256"]:
        raise EvidenceValidationError("controlled event reference hash does not match registry")
    for owner_key in ("scenario_id", "run_id", "node_id"):
        if owner_key in record and record[owner_key] != event[owner_key]:
            raise EvidenceValidationError(
                f"controlled event {owner_key} does not match request owner"
            )
    if event["kind"] != "token_expiry" and endpoint_category != event["endpoint_category"]:
        raise EvidenceValidationError("controlled event endpoint does not match request endpoint")
    if event["kind"] == "token_expiry":
        # The first 401 is inside the injection window; refresh/reauth/retry
        # records are allowed until the event's bounded recovery deadline.
        effective_start = event["window_start"]
        effective_end = event["T_event_deadline"]
        inclusive_end = True
    else:
        effective_start = event["T_event_start"]
        effective_end = event["window_end"]
        inclusive_end = False
        if event["kind"] == "network_interruption":
            # The external recovery timestamp is authoritative.  A request
            # starting exactly at recovery is ordinary traffic, not a
            # controlled interruption request.
            effective_end = event["T_event_external_recovery"]
    in_window = (
        effective_start <= start <= effective_end
        if inclusive_end
        else effective_start <= start < effective_end
    )
    if not in_window:
        if event["kind"] == "network_interruption":
            # A structurally valid reference outside the authoritative fault
            # interval cannot grant E_c; the caller's raw facts are still
            # classified by the ordinary rules.
            return False
        raise EvidenceValidationError("T_u_start is outside the controlled event window")
    for field in ("recovery_monotonic", "status_confirmation_monotonic"):
        if field in event and event[field] > deadline:
            raise EvidenceValidationError(
                f"controlled event {field} is after the request deadline"
            )
    return True


def _derive_request_class(
    record: Mapping[str, object],
    *,
    event: Optional[Mapping[str, object]],
) -> str:
    status = record["status_code"]
    result = record["result"]
    side_effecting = record["side_effecting"]

    _validate_http_facts(record)

    # An actual HTTP response is authoritative.  Transport/unknown labels
    # are only meaningful when no response status was observed; a non-contract
    # HTTP status is a zero-budget outcome and must never become E_u.
    if status is not None:
        if (
            event is not None
            and event["kind"] == "token_expiry"
            and status == 401
        ):
            return "E_c"
        if _is_success_response(record):
            return "success"
        return "other_zero"

    if event is not None:
        kind = event["kind"]
        if kind == "network_interruption" and _is_transient(record):
            return "E_c"
        if (
            kind == "process_crash"
            and side_effecting
            and (_is_unknown(record) or record.get("outcome_pending") in (True, "unknown"))
        ):
            return "E_c"

    if side_effecting:
        if _is_transient(record) or _is_unknown(record):
            return "U_unknown"
        return "other_zero"
    if _is_read_transient(record):
        return "E_u"
    return "other_zero"


def _validate_http_facts(record: Mapping[str, object]) -> None:
    """Reject impossible combinations before deriving a terminal class.

    ``status_code`` is an observed HTTP response.  A transport error can only
    be recorded when no response status exists.  A successful status must not
    be paired with an application/HTTP error label, while a non-success status
    must not be paired with a successful or unknown outcome.
    """

    status = record["status_code"]
    result = record["result"]
    error_kind = record["error_kind"]
    result_is_transient = result in _TRANSIENT_RESULTS
    result_is_unknown = result in _UNKNOWN_RESULTS
    error_is_transient = error_kind in _TRANSIENT_ERROR_KINDS
    error_is_unknown = error_kind in _UNKNOWN_ERROR_KINDS
    contract_status = _is_contract_http_status(record) if status is not None else False

    body_read_2xx = (
        status is not None
        and contract_status
        and error_kind == "body_read"
        and result in {"body_read", "error", "protocol_error"}
    )
    if status is not None and (
        result_is_transient
        or result_is_unknown
        or error_is_transient
        or error_is_unknown
    ):
        raise EvidenceValidationError(
            "transport or unknown outcome cannot carry an HTTP status"
        )
    if error_is_transient and not result_is_transient and not result_is_unknown:
        raise EvidenceValidationError(
            "transport error_kind disagrees with the raw result"
        )
    if error_is_unknown and not result_is_unknown and not result_is_transient:
        raise EvidenceValidationError(
            "unknown error_kind disagrees with the raw result"
        )
    if result_is_transient and error_kind is not None and not (
        error_is_transient or error_is_unknown
    ):
        raise EvidenceValidationError(
            "transport result disagrees with the raw error_kind"
        )
    if result_is_unknown and error_kind is not None and not (
        error_is_unknown or error_is_transient
    ):
        raise EvidenceValidationError(
            "unknown result disagrees with the raw error_kind"
        )
    if status is None:
        if error_kind == "body_read" or result == "body_read":
            raise EvidenceValidationError("body-read failure requires an observed HTTP status")
        return
    if contract_status:
        if result in {"http_error", "failed"} or (result == "error" and not body_read_2xx):
            raise EvidenceValidationError(
                "a contract-success HTTP status cannot carry an HTTP failure result"
            )
        if result == "body_read" and not body_read_2xx:
            raise EvidenceValidationError("body_read must identify a 2xx body-read failure")
        if result == "ok" and error_kind is not None:
            raise EvidenceValidationError(
                "a contract-success HTTP result cannot carry an error kind"
            )
    elif result == "ok" and not _is_success_response(record):
        raise EvidenceValidationError(
            "a non-success HTTP status cannot carry an ok result"
        )


def _is_transient(record: Mapping[str, object]) -> bool:
    return record["result"] in _TRANSIENT_RESULTS or record["error_kind"] in _TRANSIENT_ERROR_KINDS


def _is_unknown(record: Mapping[str, object]) -> bool:
    return record["result"] in _UNKNOWN_RESULTS or record["error_kind"] in _UNKNOWN_ERROR_KINDS


def _is_read_transient(record: Mapping[str, object]) -> bool:
    # All transport/response-loss spellings are transient read failures.  They
    # still need a bounded polling chain; none is a terminal confirmation.
    result = record["result"]
    error_kind = record["error_kind"]
    return result in _TRANSIENT_RESULTS or error_kind in _TRANSIENT_ERROR_KINDS


def _validate_token_first_attempt_refs(
    events: Sequence[Mapping[str, object]], records: Sequence[Mapping[str, object]]
) -> None:
    by_id = {record["attempt_id"]: record for record in records}
    for event in events:
        if event["kind"] != "token_expiry":
            continue
        attempt_id = event["first401_attempt_ref"]
        record = by_id.get(attempt_id)
        if record is None or record["status_code"] != 401:
            raise EvidenceValidationError("token first401_attempt_ref does not identify a 401 record")
        if record["endpoint_category"] != event["endpoint_category"]:
            raise EvidenceValidationError(
                "token first401 attempt does not identify the original endpoint"
            )
        if not event["window_start"] <= record["T_u_start"] <= event["window_end"]:
            raise EvidenceValidationError(
                "token first401 attempt is outside the token injection window"
            )
        ref = record.get("controlled_event_ref")
        if not isinstance(ref, Mapping) or ref.get("event_id") != event["event_id"]:
            raise EvidenceValidationError("token first401 attempt is not bound to its event")
        associated = [
            value
            for value in records
            if isinstance(value.get("controlled_event_ref"), Mapping)
            and value["controlled_event_ref"].get("event_id") == event["event_id"]
        ]
        if not associated:
            raise EvidenceValidationError("token event has no bound recovery records")
        associated.sort(key=lambda value: value["T_u_start"])
        if associated[0]["attempt_id"] != attempt_id:
            raise EvidenceValidationError("token first401 attempt is not first in the recovery chain")
        for previous, current in zip(associated, associated[1:]):
            if current["T_u_start"] <= previous["T_u_start"]:
                raise EvidenceValidationError(
                    "token recovery records must have a strict monotonic order"
                )
        if any(value["T_u_start"] > event["T_event_deadline"] for value in associated):
            raise EvidenceValidationError("token recovery records are after the event deadline")
        if any(value["T_u_start"] > event["recovery_monotonic"] for value in associated):
            raise EvidenceValidationError("token recovery records are after token recovery")

        associated_ids = {item["attempt_id"] for item in associated}
        chain_categories = {
            event["endpoint_category"],
            "token_refresh",
            "refresh",
        }
        for value in records:
            owner_matches = all(
                value.get(owner_key) in (None, event[owner_key])
                for owner_key in ("scenario_id", "run_id", "node_id")
            )
            if (
                value["attempt_id"] not in associated_ids
                and not isinstance(value.get("controlled_event_ref"), Mapping)
                and owner_matches
                and event["window_start"] <= value["T_u_start"] <= event["recovery_monotonic"]
                and (
                    value["endpoint_category"] in chain_categories
                    or _is_reauth_endpoint(value["endpoint_category"])
                )
            ):
                raise EvidenceValidationError(
                    "token recovery chain contains an unbound original or refresh attempt"
                )

        refreshes = [
            value
            for value in associated
            if value["endpoint_category"] in {"token_refresh", "refresh"}
        ]
        reauths = [value for value in associated if _is_reauth_endpoint(value["endpoint_category"])]
        retries = [
            value
            for value in associated
            if value["attempt_id"] != attempt_id
            and value["endpoint_category"] == event["endpoint_category"]
            and value["operation"] == record["operation"]
            and value["method"] == record["method"]
            and value["side_effecting"] == record["side_effecting"]
        ]
        if len(refreshes) != event["refresh_attempts"]:
            raise EvidenceValidationError("token refresh_attempts do not match raw physical records")
        if len(retries) != event["original_retries"]:
            raise EvidenceValidationError("token original_retries do not match raw physical records")
        if len(associated) != 1 + len(refreshes) + len(reauths) + len(retries):
            raise EvidenceValidationError("token recovery chain contains an unexpected request")
        if not refreshes or associated[1]["attempt_id"] != refreshes[0]["attempt_id"]:
            raise EvidenceValidationError("token refresh must immediately follow the first 401")

        refresh_succeeded = _is_success_response(refreshes[0])
        if refresh_succeeded:
            if event["reauth_attempts"] != 0 or reauths:
                raise EvidenceValidationError(
                    "a successful token refresh must not be followed by reauthentication"
                )
        else:
            if event["reauth_attempts"] != 1 or len(reauths) != 1:
                raise EvidenceValidationError(
                    "a failed token refresh requires exactly one reauthentication"
                )
            if associated[2]["attempt_id"] != reauths[0]["attempt_id"]:
                raise EvidenceValidationError("reauthentication must follow a failed refresh")
            if not _is_success_response(reauths[0]):
                raise EvidenceValidationError("reauthentication must complete successfully")
        if len(retries) != 1 or associated[-1]["attempt_id"] != retries[0]["attempt_id"]:
            raise EvidenceValidationError("token original retry must be the final recovery request")
        if not _is_success_response(retries[0]):
            raise EvidenceValidationError("token original retry must complete successfully")
        request_deadline = record["T_u_deadline"]
        for value in associated:
            status_confirm = value.get("T_u_status_confirm")
            if status_confirm is None or not _is_terminal_confirmation(
                value.get("status_confirm_result")
            ):
                raise EvidenceValidationError(
                    "token recovery requests need explicit terminal status confirmations"
                )
            if status_confirm > request_deadline:
                raise EvidenceValidationError(
                    "token recovery status confirmation is after the first 401 deadline"
                )
        if event["recovery_monotonic"] > request_deadline:
            raise EvidenceValidationError("token recovery is after the first 401 deadline")
        if event["status_confirmation_monotonic"] > request_deadline:
            raise EvidenceValidationError(
                "token status confirmation is after the first 401 deadline"
            )


def _is_success_response(
    record: Mapping[str, object], _route_resolver=_evidence_lifecycle_route_policy_entry
) -> bool:
    status = record.get("status_code")
    if not isinstance(status, int) or isinstance(status, bool):
        return False
    try:
        policy = _route_resolver(
            record.get("endpoint_category"),
            record.get("operation"),
            record.get("method"),
            record.get("side_effecting"),
        )
    except (PhysicalAuditPersistenceError, EvidenceValidationError):
        return False
    return (
        status in policy.allowed_statuses
        and record.get("result") == "ok"
        and record.get("error_kind") is None
    )


def _is_contract_http_status(
    record: Mapping[str, object], _route_resolver=_evidence_lifecycle_route_policy_entry
) -> bool:
    """Return whether the observed status is exact success for its route."""

    status = record.get("status_code")
    if not isinstance(status, int) or isinstance(status, bool):
        return False
    try:
        policy = _route_resolver(
            record.get("endpoint_category"),
            record.get("operation"),
            record.get("method"),
            record.get("side_effecting"),
        )
    except (PhysicalAuditPersistenceError, EvidenceValidationError):
        return False
    return status in policy.allowed_statuses


def _is_terminal_confirmation(value: object) -> bool:
    return _EVIDENCE_TERMINAL_CONFIRMATION(value) is not None


def _is_reauth_endpoint(endpoint_category: object) -> bool:
    if not isinstance(endpoint_category, str):
        return False
    return endpoint_category == "auth" or endpoint_category.startswith("auth.")


def _validate_process_event_bindings(
    events: Sequence[Mapping[str, object]],
    records: Sequence[Mapping[str, object]],
) -> None:
    """Validate every process-crash event against its physical probe upload.

    This pass intentionally runs independently of the derived request class.
    A process event is evidence about an original unknown write even when the
    HTTP facts ultimately place that request in a zero-budget class.
    """

    by_attempt = {record["attempt_id"]: record for record in records}
    for event in events:
        if event["kind"] != "process_crash":
            continue
        attempt_id = event["request_attempt_ref"]
        record = by_attempt.get(attempt_id)
        if record is None:
            raise EvidenceValidationError(
                "process event request_attempt_ref does not identify a physical request"
            )
        for owner_key in ("scenario_id", "run_id", "node_id"):
            if record.get(owner_key) != event[owner_key]:
                raise EvidenceValidationError(
                    f"process event {owner_key} does not match its request owner"
                )
        if (
            record.get("network_sent") is not True
            or record.get("endpoint_category") != "probe_upload"
            or record.get("operation") not in PROBE_UPLOAD_EVENT_OPERATIONS
            or record.get("method") != "POST"
            or record.get("side_effecting") is not True
        ):
            raise EvidenceValidationError(
                "process event must bind to a side-effecting probe_upload request"
            )
        if event.get("endpoint_category") != "probe_upload":
            raise EvidenceValidationError(
                "process event endpoint must be probe_upload"
            )
        if record.get("outcome_pending") != "unknown":
            raise EvidenceValidationError(
                "process crash request must retain outcome_pending=unknown"
            )
        expected_ref = {
            "event_id": event["event_id"],
            "kind": event["kind"],
            "pre_registered": True,
            "injection_evidence_sha256": event["injection_evidence_sha256"],
        }
        if record.get("controlled_event_ref") != expected_ref:
            raise EvidenceValidationError(
                "process event request has an inaccurate controlled event reference"
            )
        status_confirm = record.get("T_u_status_confirm")
        status_confirm_result = record.get("status_confirm_result")
        if status_confirm is None:
            raise EvidenceValidationError(
                "process crash request needs a present_valid or absent_confirmed confirmation"
            )
        _EVIDENCE_TERMINAL_CONFIRMATION(status_confirm_result)
        if status_confirm_result not in ("present_valid", "absent_confirmed"):
            raise EvidenceValidationError(
                "process crash request needs a present_valid or absent_confirmed confirmation"
            )
        if status_confirm != event["status_confirmation_monotonic"]:
            raise EvidenceValidationError(
                "process event and request confirmation timestamps disagree"
            )
        if event["status_confirm_result"] != status_confirm_result:
            raise EvidenceValidationError(
                "process event and request status confirmations disagree"
            )
        if record["T_u_start"] < event["T_event_start"] or record["T_u_start"] >= event[
            "recovery_monotonic"
        ]:
            raise EvidenceValidationError(
                "process event request is outside the real crash interval"
            )
        if event["recovery_monotonic"] > record["T_u_deadline"]:
            raise EvidenceValidationError(
                "process recovery is after the request deadline"
            )


def _validate_process_request_binding(
    record: Mapping[str, object], event: Mapping[str, object], *, deadline: float
) -> None:
    if event["request_attempt_ref"] != record["attempt_id"]:
        raise EvidenceValidationError("process event is not bound to this request")
    if record["outcome_pending"] != "unknown":
        raise EvidenceValidationError(
            "process crash request must retain outcome_pending=unknown"
        )
    if record.get("T_u_status_confirm") is None:
        raise EvidenceValidationError("process crash request needs status confirmation")
    _EVIDENCE_TERMINAL_CONFIRMATION(record.get("status_confirm_result"))
    if record.get("status_confirm_result") not in ("present_valid", "absent_confirmed"):
        raise EvidenceValidationError(
            "process crash request needs a present_valid or absent_confirmed result"
        )
    if event["status_confirm_result"] != record["status_confirm_result"]:
        raise EvidenceValidationError(
            "process event and request status confirmations disagree"
        )
    if event["recovery_monotonic"] > deadline:
        raise EvidenceValidationError("process recovery is after the request deadline")
    if event["status_confirmation_monotonic"] > deadline:
        raise EvidenceValidationError(
            "process status confirmation is after the request deadline"
        )


def _validate_polling_records(
    value: object,
    *,
    start: float,
    deadline: float,
    status_confirm: Optional[float],
    status_confirm_result: object,
) -> None:
    if isinstance(value, (str, bytes, Mapping)):
        raise EvidenceValidationError("polling_records must be a sequence")
    try:
        records = tuple(value)
    except (TypeError, ValueError, OverflowError) as exc:
        raise EvidenceValidationError("polling_records must be a sequence") from exc
    if not 1 <= len(records) <= 3:
        raise EvidenceValidationError("polling_records must contain at most three cycles")
    previous_time = start
    previous_result = None
    consecutive_failures = 0
    for expected_index, raw_record in enumerate(records, start=1):
        if not isinstance(raw_record, Mapping):
            raise EvidenceValidationError("polling record must be an object")
        poll = dict(raw_record)
        _require_exact_keys(
            poll,
            _POLLING_RECORD_KEYS,
            _POLLING_RECORD_KEYS,
            "polling record",
        )
        if (
            isinstance(poll["poll_index"], bool)
            or not isinstance(poll["poll_index"], int)
            or poll["poll_index"] != expected_index
        ):
            raise EvidenceValidationError("polling records must have contiguous indexes")
        poll_time = _finite_time(poll["T_poll"], "T_poll")
        if poll_time < previous_time or poll_time > deadline:
            raise EvidenceValidationError("polling timestamp is outside the request deadline")
        result = poll["result"]
        if not isinstance(result, str) or not result:
            raise EvidenceValidationError("polling result must be a non-empty string")
        polling_kind = _EVIDENCE_POLLING_RESULT(result)
        if polling_kind == "terminal" and expected_index != len(records):
            raise EvidenceValidationError("a polling terminal result must be the final cycle")
        if _EVIDENCE_POLLING_FAILURE(result):
            consecutive_failures += 1
            if consecutive_failures > 3:
                raise EvidenceValidationError("polling has more than three consecutive failures")
        else:
            consecutive_failures = 0
        previous_time = poll_time
        previous_result = result
    if status_confirm is None or status_confirm != previous_time:
        raise EvidenceValidationError(
            "T_u_status_confirm must equal the final polling timestamp"
        )
    if status_confirm_result != previous_result:
        raise EvidenceValidationError(
            "status_confirm_result must equal the final polling result"
        )
    if _EVIDENCE_POLLING_RESULT(previous_result) != "terminal":
        raise EvidenceValidationError(
            "polling records must end with a recovery/status confirmation"
        )


def _process_crash_correctness_failure(
    record: Mapping[str, object], event: Optional[Mapping[str, object]]
) -> bool:
    if event is None or event["kind"] != "process_crash":
        return False
    for key in ("status_confirm_result", "result", "error_kind"):
        value = record.get(key)
        if isinstance(value, str) and any(
            marker in value.lower()
            for marker in ("conflict", "duplicate", "replay", "mismatch")
        ):
            return True
    return False


def _process_crash_failure_reason(record: Mapping[str, object]) -> str:
    for key in ("status_confirm_result", "result", "error_kind"):
        value = record.get(key)
        if isinstance(value, str):
            lowered = value.lower()
            for marker in ("conflict", "duplicate", "replay", "mismatch"):
                if marker in lowered:
                    return f"process_crash_{marker}"
    return "process_crash_data_correctness"


def _count_request_classes(values: Sequence[object]) -> Dict[str, int]:
    counts = {name: 0 for name in REQUEST_CLASSES}
    for value in values:
        if value not in REQUEST_CLASSES:
            raise EvidenceValidationError(f"unsupported derived request class: {value!r}")
        counts[value] += 1
    return counts


def _summarize_request_counts(counts: Mapping[str, int]) -> Dict[str, object]:
    d_u = sum(counts.values())
    b_u = min(3, d_u // 100)
    result: Dict[str, object] = {
        "D_u": d_u,
        "E_u": counts["E_u"],
        "B_u": b_u,
        "E_c": counts["E_c"],
        "U_unknown": counts["U_unknown"],
        "other_zero": counts["other_zero"],
        "success": counts["success"],
    }
    result["u_request_budget_status"] = "pass" if counts["E_u"] <= b_u else "fail"
    result["zero_budget_status"] = (
        "pass" if counts["U_unknown"] == 0 and counts["other_zero"] == 0 else "fail"
    )
    result["budget_status"] = (
        "pass"
        if result["u_request_budget_status"] == "pass"
        and result["zero_budget_status"] == "pass"
        else "fail"
    )
    return result


@_validation_boundary
@_bind_evidence_lifecycle
@_bind_evidence_aggregate_lifecycle
def aggregate_phase2_matrix(matrix: Mapping[str, object]) -> Dict[str, object]:
    """Validate and aggregate the raw HTTP part of the Phase 2 matrix.

    The input deliberately has no scenario ``status``, manifest match, pending
    count, request summary, or global RTT fields.  Each scenario carries an
    explicit ``nodes`` mapping; a node is a local execution side and is never
    inferred from an API ``endpoint_category``.  This helper validates the
    HTTP evidence and returns a blocked full-phase status because manifest,
    quota and the real long-running runner remain separate evidence gates.
    """

    _evidence_lifecycle_route_guard_entry()
    _AGGREGATE_REQUEST_SUMMARIZER_GUARD()
    if not isinstance(matrix, Mapping):
        raise EvidenceValidationError("Phase 2 matrix must be a mapping")
    _require_exact_keys(matrix, _MATRIX_KEYS, _MATRIX_KEYS, "Phase 2 HTTP evidence matrix")
    if matrix["aggregator_version"] != PHASE2_MATRIX_AGGREGATOR_VERSION:
        raise EvidenceValidationError("Phase 2 HTTP evidence aggregator version is unknown")

    scenarios = matrix["scenarios"]
    if not isinstance(scenarios, Mapping):
        raise EvidenceValidationError("Phase 2 scenarios are missing")
    for scenario_id in scenarios:
        _require_non_empty_string(scenario_id, "scenario_id")
    if set(scenarios) != set(PHASE2_REQUIRED_SCENARIOS):
        raise EvidenceValidationError("Phase 2 scenarios do not match the required set")

    scenario_results: Dict[str, Dict[str, object]] = {}
    all_attempt_ids = set()
    all_event_ids = set()
    all_logical_probe_ids = set()
    all_run_ids = set()
    total_counts = {name: 0 for name in REQUEST_CLASSES}
    total_d_u = 0
    total_pending = 0
    total_logical_pending = 0
    total_unknown_controlled = 0
    total_unknown_uncontrolled = 0

    for name in PHASE2_REQUIRED_SCENARIOS:
        scenario_result = _validate_phase2_scenario(name, scenarios[name])
        run_id = scenario_result["run_id"]
        if run_id in all_run_ids:
            raise EvidenceValidationError(f"duplicate run_id: {run_id!r}")
        all_run_ids.add(run_id)
        node_results = scenario_result["nodes"]
        for node_id, node_result in node_results.items():
            for logical_id in node_result["logical_probe_ids"]:
                if logical_id in all_logical_probe_ids:
                    raise EvidenceValidationError(f"duplicate logical_probe_id: {logical_id!r}")
                all_logical_probe_ids.add(logical_id)
            physical = node_result["http_physical"]
            for record in physical["request_records"]:
                attempt_id = record["attempt_id"]
                if attempt_id in all_attempt_ids:
                    raise EvidenceValidationError(f"duplicate attempt_id: {attempt_id!r}")
                all_attempt_ids.add(attempt_id)
            for event in physical["controlled_events"]:
                event_id = event["event_id"]
                if event_id in all_event_ids:
                    raise EvidenceValidationError(f"duplicate controlled event_id: {event_id!r}")
                all_event_ids.add(event_id)
            summary = physical["request_summary"]
            total_d_u += summary["D_u"]
            total_unknown_controlled += summary["initial_unknown_controlled_count"]
            total_unknown_uncontrolled += summary["initial_unknown_uncontrolled_count"]
            total_pending += node_result["pending_count"]
            total_logical_pending += node_result["logical_pending_count"]
            for request_class in REQUEST_CLASSES:
                total_counts[request_class] += summary["request_class_counts"][request_class]
        scenario_results[name] = scenario_result

    if not all_attempt_ids:
        raise EvidenceValidationError("Phase 2 matrix has no physical HTTP request records")
    total_summary = _summarize_request_counts(total_counts)
    node_budget_status = all(
        node["http_physical"]["request_summary"]["budget_status"] == "pass"
        for scenario in scenario_results.values()
        for node in scenario["nodes"].values()
    )
    error_budget_status = "pass" if node_budget_status else "fail"
    return {
        "aggregator_version": PHASE2_MATRIX_AGGREGATOR_VERSION,
        "http_evidence_aggregation_complete": True,
        "matrix_validation_status": "complete",
        "http_evidence_status": "complete" if error_budget_status == "pass" else "blocked",
        "matrix_aggregation_complete": False,
        "phase2_matrix_status": "blocked",
        "phase2_status": "blocked",
        "phase2_evidence_eligible": False,
        "pending_total": total_pending,
        "logical_pending_total": total_logical_pending,
        "error_budget_status": error_budget_status,
        "u_request_budget_status": (
            "pass" if node_budget_status else "fail"
        ),
        "zero_budget_status": (
            "pass" if node_budget_status else "fail"
        ),
        "sent_total": total_d_u,
        "D_u": total_summary["D_u"],
        "declared_d_u": total_summary["D_u"],
        "B_u": total_summary["B_u"],
        "E_c": total_summary["E_c"],
        "E_u": total_summary["E_u"],
        "U_unknown": total_summary["U_unknown"],
        "other_zero": total_summary["other_zero"],
        "success": total_summary["success"],
        "request_class_counts": total_counts,
        "N_success": total_summary["success"],
        "N_Ec": total_summary["E_c"],
        "N_Eu": total_summary["E_u"],
        "N_Uunknown": total_summary["U_unknown"],
        "N_other_zero": total_summary["other_zero"],
        "request_class_sum": total_summary["D_u"],
        "D_u_equality": True,
        "D_u_equals_class_sum": True,
        "equality": True,
        "equality_status": "pass",
        "initial_unknown_controlled_count": total_unknown_controlled,
        "initial_unknown_uncontrolled_count": total_unknown_uncontrolled,
        "initial_unknown_count": total_unknown_controlled + total_unknown_uncontrolled,
        "controlled_vs_uncontrolled_unknown": {
            "controlled": total_unknown_controlled,
            "uncontrolled": total_unknown_uncontrolled,
            "total": total_unknown_controlled + total_unknown_uncontrolled,
        },
        "event_validation_status": "pass",
        "run_level_zero_budget_failures": [],
        "run_level_zero_budget_status": "pass" if node_budget_status else "fail",
        "scenarios": scenario_results,
        "per_node_per_run": {
            name: result["nodes"] for name, result in scenario_results.items()
        },
    }


def _validate_phase2_scenario(name: str, value: object) -> Dict[str, object]:
    _require_non_empty_string(name, "scenario_id")
    if not isinstance(value, Mapping):
        raise EvidenceValidationError(f"scenario {name} is not a mapping")
    scenario = dict(value)
    _require_exact_keys(scenario, _SCENARIO_KEYS, _SCENARIO_KEYS, f"scenario {name}")
    scenario_id = _require_non_empty_string(scenario["scenario_id"], "scenario_id")
    if scenario_id != name:
        raise EvidenceValidationError(f"scenario {name} has an invalid scenario_id")
    run_id = _require_non_empty_string(scenario["run_id"], f"scenario {name} run_id")
    timeout = _finite_time(
        scenario["single_request_timeout_seconds"],
        f"scenario {name} single_request_timeout_seconds",
    )
    if timeout <= 0:
        raise EvidenceValidationError("single_request_timeout_seconds must be positive")
    nodes = scenario["nodes"]
    if not isinstance(nodes, Mapping):
        raise EvidenceValidationError(f"scenario {name} nodes are missing")
    for node_key in nodes:
        _require_non_empty_string(node_key, f"scenario {name} node_id")
    expected_nodes = set(PHASE2_SCENARIO_NODES[name])
    if set(nodes) != expected_nodes:
        raise EvidenceValidationError(f"scenario {name} nodes do not match the contract")
    normalized_nodes: Dict[str, Dict[str, object]] = {}
    for node_id in PHASE2_SCENARIO_NODES[name]:
        _require_non_empty_string(node_id, f"scenario {name} node_id")
        normalized_nodes[node_id] = _validate_phase2_node(
            name, run_id, node_id, nodes[node_id], timeout
        )
    if name == "dual_fault_recovery":
        for node in normalized_nodes.values():
            _validate_scenario_event_coverage(name, node, timeout)
    return {
        "scenario_id": name,
        "run_id": run_id,
        "single_request_timeout_seconds": timeout,
        "nodes": normalized_nodes,
    }


def _validate_phase2_node(
    scenario_name: str,
    run_id: str,
    node_id: str,
    value: object,
    single_timeout: float,
) -> Dict[str, object]:
    if node_id in PHASE2_REQUIRED_ENDPOINTS:
        raise EvidenceValidationError("an API endpoint_category cannot identify a node")
    if not isinstance(value, Mapping):
        raise EvidenceValidationError(f"scenario {scenario_name} node {node_id} is not a mapping")
    node = dict(value)
    _require_exact_keys(node, _NODE_KEYS, _NODE_KEYS, f"scenario {scenario_name} node {node_id}")
    if node["node_id"] != node_id:
        raise EvidenceValidationError(f"scenario {scenario_name} node_id ownership mismatch")
    _require_non_empty_string(node_id, f"scenario {scenario_name} node_id")
    logicals = _normalize_logical_probes(node["logical_probes"], scenario_name, node_id)
    if len(logicals) < NORMAL_RTT_MIN_SAMPLES:
        raise EvidenceValidationError(
            f"scenario {scenario_name} node {node_id} has insufficient logical probes"
        )

    physical = node["http_physical"]
    if not isinstance(physical, Mapping):
        raise EvidenceValidationError(f"scenario {scenario_name} node {node_id} physical audit is missing")
    physical = dict(physical)
    _require_exact_keys(
        physical,
        _HTTP_PHYSICAL_KEYS,
        _HTTP_PHYSICAL_KEYS,
        f"scenario {scenario_name} node {node_id} http_physical",
    )
    if physical["audit_level"] != "complete":
        raise EvidenceValidationError(
            f"scenario {scenario_name} node {node_id} has no complete physical HTTP audit"
        )
    records = _as_sequence(
        physical["request_records"],
        f"scenario {scenario_name} node {node_id} request_records",
    )
    events = _as_sequence(
        physical["controlled_events"],
        f"scenario {scenario_name} node {node_id} controlled_events",
    )
    if not records:
        raise EvidenceValidationError(f"scenario {scenario_name} node {node_id} has no physical records")
    declared_d_u = physical["declared_d_u"]
    if isinstance(declared_d_u, bool) or not isinstance(declared_d_u, int) or declared_d_u != len(records):
        raise EvidenceValidationError(
            f"scenario {scenario_name} node {node_id} declared_d_u does not match records"
        )
    for record in records:
        if not isinstance(record, Mapping):
            raise EvidenceValidationError("physical request record must be an object")
        for key, expected in (
            ("scenario_id", scenario_name),
            ("run_id", run_id),
            ("node_id", node_id),
        ):
            if record.get(key) != expected:
                raise EvidenceValidationError(
                    f"physical request {key} does not match node ownership"
                )
        if record.get("endpoint_category") not in PHASE2_REQUIRED_ENDPOINTS:
            raise EvidenceValidationError("physical request endpoint_category is unsupported")
    for event in events:
        if not isinstance(event, Mapping):
            raise EvidenceValidationError("controlled event must be an object")
        for key, expected in (
            ("scenario_id", scenario_name),
            ("run_id", run_id),
            ("node_id", node_id),
        ):
            if event.get(key) != expected:
                raise EvidenceValidationError(
                    f"controlled event {key} does not match node ownership"
                )
        if event.get("endpoint_category") not in PHASE2_REQUIRED_ENDPOINTS:
            raise EvidenceValidationError("controlled event endpoint_category is unsupported")
    request_summary = _AGGREGATE_REQUEST_SUMMARIZER(
        records,
        declared_d_u=declared_d_u,
        controlled_events=events,
    )
    if request_summary["request_evidence_status"] != "pass":
        raise EvidenceValidationError(
            f"scenario {scenario_name} node {node_id} request evidence did not pass"
        )
    if request_summary["budget_status"] != "pass":
        raise EvidenceValidationError(
            f"scenario {scenario_name} node {node_id} request budget did not pass"
        )
    event_ids = set(request_summary["referenced_event_ids"])
    registered_event_ids = {event["event_id"] for event in events}
    if event_ids != registered_event_ids:
        raise EvidenceValidationError(
            f"scenario {scenario_name} node {node_id} has an unreferenced controlled event"
        )
    logical_probe_ids = set(logicals)
    for record in request_summary["request_records"]:
        logical_probe_id = record.get("logical_probe_id")
        if logical_probe_id is not None and logical_probe_id not in logical_probe_ids:
            raise EvidenceValidationError(
                f"scenario {scenario_name} node {node_id} request references an unknown logical probe"
            )
    _validate_logical_probe_bindings(
        logicals,
        request_summary["request_records"],
        scenario_name,
        run_id,
        node_id,
    )
    rtt = _validate_phase2_rtt_observations(
        node["normal_rtt_observations"],
        logicals,
        request_summary["request_records"],
        request_summary["controlled_events"],
        scenario_name,
        node_id,
    )
    return {
        "scenario_id": scenario_name,
        "run_id": run_id,
        "node_id": node_id,
        "logical_probe_count": len(logicals),
        "logical_pending_count": sum(
            probe["ack_status"] != "valid" for probe in logicals.values()
        ),
        "pending_count": sum(
            record["request_class"] == "U_unknown"
            for record in request_summary["request_records"]
        ),
        "logical_probe_ids": tuple(logicals),
        "normal_rtt": rtt,
        "http_physical": {
            "audit_level": "complete",
            "request_records": request_summary["request_records"],
            "controlled_events": request_summary["controlled_events"],
            "declared_d_u": declared_d_u,
            "request_summary": request_summary,
        },
        "single_request_timeout_seconds": single_timeout,
    }


def _normalize_logical_probes(
    value: object, scenario_name: str, node_id: str
) -> Dict[str, Dict[str, object]]:
    records = _as_sequence(
        value, f"scenario {scenario_name} node {node_id} logical_probes"
    )
    if not records:
        raise EvidenceValidationError("logical_probes must not be empty")
    normalized: Dict[str, Dict[str, object]] = {}
    for position, raw in enumerate(records):
        if not isinstance(raw, Mapping):
            raise EvidenceValidationError("logical probe must be an object")
        probe = dict(raw)
        _require_exact_keys(
            probe,
            _LOGICAL_PROBE_KEYS,
            _LOGICAL_PROBE_KEYS,
            f"logical probe {position}",
        )
        probe_id = _require_non_empty_string(probe["logical_probe_id"], "logical_probe_id")
        if probe_id in normalized:
            raise EvidenceValidationError(f"duplicate logical_probe_id: {probe_id!r}")
        send_attempt_id = _require_non_empty_string(
            probe["send_attempt_id"], "logical probe send_attempt_id"
        )
        confirmation_attempt_id = _require_non_empty_string(
            probe["confirmation_attempt_id"],
            "logical probe confirmation_attempt_id",
        )
        if send_attempt_id == confirmation_attempt_id:
            raise EvidenceValidationError(
                "logical probe send and confirmation attempts must be distinct"
            )
        start = _finite_time(probe["T_probe_start"], "T_probe_start")
        status = probe["ack_status"]
        if status not in {"valid", "pending", "late", "invalid"}:
            raise EvidenceValidationError("logical probe ack_status is unsupported")
        ack = probe["T_ack_first"]
        if ack is not None:
            ack = _finite_time(ack, "T_ack_first")
            if ack < start:
                raise EvidenceValidationError("logical probe ACK precedes probe start")
        if status == "valid" and ack is None:
            raise EvidenceValidationError("valid logical probe needs a first ACK timestamp")
        normalized[probe_id] = {
            "logical_probe_id": probe_id,
            "T_probe_start": start,
            "T_ack_first": ack,
            "ack_status": status,
            "send_attempt_id": send_attempt_id,
            "confirmation_attempt_id": confirmation_attempt_id,
        }
    return normalized


def _validate_logical_probe_bindings(
    logicals: Mapping[str, Mapping[str, object]],
    records: Sequence[Mapping[str, object]],
    scenario_name: str,
    run_id: str,
    node_id: str,
) -> None:
    """Bind each logical probe to one physical upload and one ACK confirmation."""

    by_attempt = {record["attempt_id"]: record for record in records}
    used_attempts: Dict[str, Tuple[str, str]] = {}
    probe_bound_attempts = set()

    for probe_id, probe in logicals.items():
        if probe["ack_status"] != "valid":
            raise EvidenceValidationError(
                f"scenario {scenario_name} node {node_id} logical probe has no valid confirmation"
            )
        send_id = probe["send_attempt_id"]
        confirmation_id = probe["confirmation_attempt_id"]
        for attempt_id, role in ((send_id, "send"), (confirmation_id, "confirmation")):
            record = by_attempt.get(attempt_id)
            if record is None:
                raise EvidenceValidationError(
                    f"logical probe {probe_id} references an unknown {role} attempt"
                )
            if attempt_id in used_attempts:
                raise EvidenceValidationError(
                    f"physical attempt {attempt_id!r} is reused by logical probes"
                )
            used_attempts[attempt_id] = (probe_id, role)
            probe_bound_attempts.add(attempt_id)
            if record.get("logical_probe_id") != probe_id:
                raise EvidenceValidationError(
                    f"physical {role} attempt is not bound back to logical probe {probe_id!r}"
                )
            if (
                record.get("scenario_id") != scenario_name
                or record.get("run_id") != run_id
                or record.get("node_id") != node_id
            ):
                raise EvidenceValidationError(
                    f"logical probe {probe_id!r} has a physical {role} owner mismatch"
                )

        send = by_attempt[send_id]
        confirmation = by_attempt[confirmation_id]
        if (
            send["endpoint_category"] != "probe_upload"
            or not _EVIDENCE_LOGICAL_SEND_OPERATION(send["operation"])
            or send["method"] != "POST"
            or send["side_effecting"] is not True
            or not _is_success_response(send)
        ):
            raise EvidenceValidationError(
                f"logical probe {probe_id!r} send attempt is not the declared probe upload"
            )
        if send.get("T_u_success") is None:
            raise EvidenceValidationError(
                f"logical probe {probe_id!r} upload success timestamp is missing"
            )
        if send["T_u_start"] != probe["T_probe_start"]:
            raise EvidenceValidationError(
                f"logical probe {probe_id!r} start does not match its send attempt"
            )
        if send.get("T_u_status_confirm") is None or not _is_terminal_confirmation(
            send.get("status_confirm_result")
        ):
            raise EvidenceValidationError(
                f"logical probe {probe_id!r} send attempt lacks terminal confirmation"
            )
        if send["T_u_success"] > send["T_u_status_confirm"]:
            raise EvidenceValidationError(
                f"logical probe {probe_id!r} upload success is after its send confirmation"
            )

        if (
            confirmation["endpoint_category"] != "directory_list"
            or confirmation["operation"] != "directory_list"
            or confirmation["method"] != "POST"
            or confirmation["side_effecting"] is not False
            or not _is_success_response(confirmation)
        ):
            raise EvidenceValidationError(
                f"logical probe {probe_id!r} confirmation is not a directory-list read"
            )
        if confirmation["T_u_start"] < send["T_u_success"]:
            raise EvidenceValidationError(
                f"logical probe {probe_id!r} confirmation precedes upload success"
            )
        if probe["T_ack_first"] < send["T_u_success"]:
            raise EvidenceValidationError(
                f"logical probe {probe_id!r} ACK precedes upload terminal"
            )
        if (
            probe["T_ack_first"] > send["T_u_deadline"]
            or probe["T_ack_first"] > confirmation["T_u_deadline"]
        ):
            raise EvidenceValidationError(
                f"logical probe {probe_id!r} ACK is outside a physical request deadline"
            )
        if confirmation.get("T_u_status_confirm") is None or probe["T_ack_first"] > confirmation[
            "T_u_status_confirm"
        ]:
            raise EvidenceValidationError(
                f"logical probe {probe_id!r} ACK is after confirmation terminal"
            )
        if confirmation.get("T_u_status_confirm") is None or _EVIDENCE_TERMINAL_CONFIRMATION(
            confirmation.get("status_confirm_result")
        ) != "present_valid":
            raise EvidenceValidationError(
                f"logical probe {probe_id!r} confirmation is not present_valid"
            )

    for record in records:
        logical_probe_id = record.get("logical_probe_id")
        if logical_probe_id is not None and record["attempt_id"] not in probe_bound_attempts:
            raise EvidenceValidationError(
                f"physical record for logical probe {logical_probe_id!r} is not referenced"
            )


def _validate_phase2_rtt_observations(
    value: object,
    logicals: Mapping[str, Mapping[str, object]],
    physical_records: Sequence[Mapping[str, object]],
    controlled_events: Sequence[Mapping[str, object]],
    scenario_name: str,
    node_id: str,
) -> Dict[str, object]:
    observations = _as_sequence(
        value,
        f"scenario {scenario_name} node {node_id} normal_rtt_observations",
    )
    if len(observations) < NORMAL_RTT_MIN_SAMPLES:
        raise EvidenceValidationError(
            f"scenario {scenario_name} node {node_id} has insufficient RTT observations"
        )
    seen = set()
    durations: List[float] = []
    by_attempt = {record["attempt_id"]: record for record in physical_records}
    events = tuple(controlled_events)
    for position, raw in enumerate(observations):
        if not isinstance(raw, Mapping):
            raise EvidenceValidationError("RTT observation must be an object")
        observation = dict(raw)
        _require_exact_keys(
            observation,
            _RTT_OBSERVATION_KEYS,
            _RTT_OBSERVATION_KEYS,
            f"RTT observation {position}",
        )
        probe_id = _require_non_empty_string(
            observation["logical_probe_id"], "RTT logical_probe_id"
        )
        if probe_id in seen:
            raise EvidenceValidationError(f"duplicate RTT logical_probe_id: {probe_id!r}")
        seen.add(probe_id)
        probe = logicals.get(probe_id)
        if probe is None or probe["ack_status"] != "valid":
            raise EvidenceValidationError("RTT observation is not bound to a valid logical probe")
        send = by_attempt.get(probe["send_attempt_id"])
        confirmation = by_attempt.get(probe["confirmation_attempt_id"])
        if send is None or confirmation is None:
            raise EvidenceValidationError("RTT observation references missing physical evidence")
        upload = _finite_time(observation["T_upload_success"], "T_upload_success")
        ack = _finite_time(observation["T_ack_first"], "RTT T_ack_first")
        if (
            upload != send.get("T_u_success")
            or upload < probe["T_probe_start"]
            or ack != probe["T_ack_first"]
            or confirmation.get("T_u_status_confirm") is None
            or ack > confirmation.get("T_u_status_confirm")
            or ack < upload
        ):
            raise EvidenceValidationError("RTT timestamps do not match the logical probe")
        for event in events:
            if event["kind"] not in {"network_interruption", "process_crash"}:
                continue
            event_start, event_end = _controlled_event_rtt_interval(event)
            if _half_open_overlap(upload, ack, event_start, event_end):
                raise EvidenceValidationError(
                    "normal RTT observation overlaps a validated controlled event window"
                )
        durations.append(ack - upload)
    if seen != set(logicals):
        raise EvidenceValidationError(
            "normal RTT observations must cover each valid logical probe exactly once"
        )
    if len(seen) < NORMAL_RTT_MIN_SAMPLES:
        raise EvidenceValidationError("normal RTT observations are below the minimum")
    summary = summarize_normal_rtt(durations)
    # Zero-latency observations are valid: the only ordering violation is an
    # ACK that precedes the upload-success timestamp.  A zero sample still
    # contributes to the fixed nearest-rank statistics and provisional
    # budgets; it must not be treated as a malformed timestamp.
    if summary["budget_status"] != "pass":
        raise EvidenceValidationError(
            f"scenario {scenario_name} node {node_id} RTT budget did not pass"
        )
    return summary


def _controlled_event_rtt_interval(event: Mapping[str, object]) -> Tuple[float, float]:
    """Return the real fault interval used to exclude normal RTT samples."""

    kind = event["kind"]
    if kind == "network_interruption":
        return event["T_event_start"], event["T_event_external_recovery"]
    if kind == "process_crash":
        return event["T_event_start"], event["recovery_monotonic"]
    raise EvidenceValidationError("unsupported event kind for RTT exclusion")


def _half_open_overlap(
    left_start: float, left_end: float, right_start: float, right_end: float
) -> bool:
    """Return true when two half-open monotonic intervals share a point."""

    return left_start < right_end and right_start < left_end


def _validate_scenario_event_coverage(
    name: str, node: Mapping[str, object], timeout: float
) -> None:
    physical = node["http_physical"]
    events = physical["controlled_events"]
    records = physical["request_records"]
    by_event: Dict[str, List[Mapping[str, object]]] = {
        event["event_id"]: [] for event in events
    }
    for record in records:
        ref = record.get("controlled_event_ref")
        if isinstance(ref, Mapping):
            event_id = ref["event_id"]
            if event_id not in by_event:
                raise EvidenceValidationError(f"scenario {name} references an unknown event")
            by_event[event_id].append(record)
    if any(not records_for_event for records_for_event in by_event.values()):
        raise EvidenceValidationError(f"scenario {name} has an unreferenced controlled event")

    network = [event for event in events if event["kind"] == "network_interruption"]
    token = [event for event in events if event["kind"] == "token_expiry"]
    process = [event for event in events if event["kind"] == "process_crash"]
    if len(network) != 3:
        raise EvidenceValidationError(
            "dual_fault_recovery requires exactly three network events per node"
        )
    if not token:
        raise EvidenceValidationError(
            "dual_fault_recovery requires a token-expiry event per node"
        )
    if len(process) != 3:
        raise EvidenceValidationError(
            "dual_fault_recovery requires exactly three process events per node"
        )
    phases = {event["crash_phase"] for event in process}
    if phases != set(PROCESS_CRASH_PHASES):
        raise EvidenceValidationError(
            "dual_fault_recovery process events must cover all crash phases per node"
        )
    if not any(event["duration_seconds"] > timeout for event in network):
        raise EvidenceValidationError(
            "dual_fault_recovery requires a network duration longer than single request timeout per node"
        )


def _as_sequence(value: object, label: str) -> Tuple[object, ...]:
    if isinstance(value, (str, bytes, Mapping)):
        raise EvidenceValidationError(f"{label} must be a sequence")
    try:
        return tuple(value)
    except (TypeError, ValueError, OverflowError) as exc:
        raise EvidenceValidationError(f"{label} must be a sequence") from exc


# Descriptive aliases keep the public seam discoverable without a second
# implementation.
summarize_phase2_matrix = aggregate_phase2_matrix
evaluate_phase2_matrix = aggregate_phase2_matrix


@_validation_boundary
def evaluate_recovery_event(
    *,
    event_start: float,
    external_recovery: float,
    recovery_time: float,
    pending_at_deadline: int,
) -> Dict[str, object]:
    """Evaluate one controlled recovery timeline using monotonic timestamps."""

    start = _finite_time(event_start, "event_start")
    external = _finite_time(external_recovery, "external_recovery")
    recovery = _finite_time(recovery_time, "recovery_time")
    if external <= start:
        raise EvidenceValidationError(
            "external recovery must be strictly after event start"
        )
    if recovery < external:
        raise EvidenceValidationError("recovery request must follow external recovery")
    if isinstance(pending_at_deadline, bool) or not isinstance(pending_at_deadline, int):
        raise EvidenceValidationError("pending_at_deadline must be a non-negative integer")
    if pending_at_deadline < 0:
        raise EvidenceValidationError("pending_at_deadline must be a non-negative integer")

    external_deadline = start + RECOVERY_WINDOW_SECONDS
    pending_deadline = external + RECOVERY_WINDOW_SECONDS
    if not math.isfinite(external_deadline) or not math.isfinite(pending_deadline):
        raise EvidenceValidationError("recovery timestamps cannot produce a finite deadline")
    _validate_fixed_deadline(start, external_deadline, "T_event_external_deadline")
    _validate_fixed_deadline(external, pending_deadline, "T_event_deadline")
    result: Dict[str, object] = {
        "T_event_start": start,
        "T_event_external_deadline": external_deadline,
        "T_event_external_recovery": external,
        "T_event_recovery": recovery,
        "pending_drain_start": external,
        "T_event_deadline": pending_deadline,
        "T_event_observation_cutoff": pending_deadline,
        "pending_at_deadline": pending_at_deadline,
        "external_recovery_within_deadline": external <= external_deadline,
        "recovery_within_deadline": recovery <= pending_deadline,
        "pending_drained": pending_at_deadline == 0,
    }
    result["status"] = (
        "pass"
        if result["external_recovery_within_deadline"]
        and result["recovery_within_deadline"]
        and result["pending_drained"]
        else "fail"
    )
    return result


def _require_exact_keys(
    value: Mapping[str, object], required: Sequence[str], allowed: Sequence[str], label: str
) -> None:
    keys = set(value)
    required_set = set(required)
    allowed_set = set(allowed)
    missing = required_set - keys
    extra = keys - allowed_set
    if missing:
        raise EvidenceValidationError(f"{label} is missing required fields")
    if extra:
        raise EvidenceValidationError(f"{label} has unsupported fields")


def _require_non_empty_string(value: object, label: str) -> str:
    _EVIDENCE_IDENTIFIER_GUARD()
    return _EVIDENCE_SAFE_IDENTIFIER(value, label)


def _non_negative_integer(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise EvidenceValidationError(f"{label} must be a non-negative integer")
    return value


def _confirmation_is_true(value: object) -> bool:
    if value is True:
        return True
    if isinstance(value, Mapping) and value.get("confirmed") is True:
        return True
    return False


def _finite_time(value: object, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise EvidenceValidationError(f"{name} must be a finite monotonic timestamp")
    try:
        numeric = float(value)
    except (TypeError, ValueError, OverflowError) as exc:
        raise EvidenceValidationError(f"{name} must be a finite monotonic timestamp") from exc
    if not math.isfinite(numeric) or abs(numeric) > MAX_SAFE_MONOTONIC_SECONDS:
        raise EvidenceValidationError(
            f"{name} must be finite and within the safe monotonic timestamp range"
        )
    return numeric


def _validate_fixed_deadline(start: float, deadline: float, label: str) -> None:
    """Require an exactly representable, strict 600-second deadline."""

    if deadline <= start:
        raise EvidenceValidationError(f"{label} must be strictly after its start")
    expected = start + RECOVERY_WINDOW_SECONDS
    if (
        not math.isfinite(expected)
        or expected <= start
        or expected - start != RECOVERY_WINDOW_SECONDS
        or deadline != expected
        or deadline - start != RECOVERY_WINDOW_SECONDS
        or abs(expected) > MAX_SAFE_MONOTONIC_SECONDS
        or abs(deadline) > MAX_SAFE_MONOTONIC_SECONDS
    ):
        raise EvidenceValidationError(
            f"{label} must equal a representable start plus 600 seconds"
        )
