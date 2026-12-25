"""Service package: domain state machine + adapters.

Public API is re-exported from ``runner`` for compatibility.
"""
from __future__ import annotations

import time as _time

from .errors import StateMigrationError
from .runner import (  # noqa: F401
    PHYSICAL_AUDIT_COLUMNS,
    PHYSICAL_AUDIT_TABLE,
    LOGICAL_PROBE_COLUMNS,
    LOGICAL_PROBE_TABLE,
    CONTROLLED_EVENT_COLUMNS,
    CONTROLLED_EVENT_TABLE,
    PROTOCOL_NAME,
    REQUEST_CLASSES,
    REQUEST_TIMEOUT_SECONDS,
    REANCHOR_WAIT_SECONDS,
    SCHEMA_VERSION,
    SIDE_EFFECTING_OPERATIONS,
    _EVIDENCE_BOOTSTRAP_CONTRACTS,
    _EVIDENCE_CLIENT_METHODS,
    _EVIDENCE_CLIENT_PROPERTIES,
    _EVIDENCE_TRANSPORT_METHODS,
    _MANIFEST_SERVICE_CAPABILITY_CHECKER,
    _MANIFEST_SERVICE_CAPABILITY_GUARD,
    _PHYSICAL_SERVICE_CAPABILITY_CHECKER,
    _PHYSICAL_SERVICE_CAPABILITY_GUARD,
    _SERVICE_CAPABILITY_CHECKER,
    _SERVICE_CAPABILITY_GUARD,
    _SERVICE_ENTRY_REFS,
    _assert_service_route_resolver_integrity,
    _audit_snapshot_prefix_matches,
    _create_service_owned_physical_audit_sink,
    _is_service_evidence_capability,
    _is_service_owned_physical_audit_sink,
    _make_service_capabilities,
    _new_service_evidence_capability,
    _redacted_audit_projection,
    _require_exact_bound_method,
    _require_exact_evidence_binding,
    _safe_generation,
    _service_create_sink_entry,
    _service_new_capability_entry,
    _service_route_guard_entry,
    _service_sink_owner_entry,
    _service_validate_binding_entry,
    _service_validate_bindings_entry,
    _strict_finite_number,
    format_payload,
    safe_node_id,
    utc_now,
    utc_now_compact,
    utc_now_iso,
    validate_route_contract_binding,
    validate_route_contract_bindings,
    ProbeService,
)

time = _time

__all__ = [
    "PROTOCOL_NAME",
    "ProbeService",
    "REQUEST_CLASSES",
    "REQUEST_TIMEOUT_SECONDS",
    "REANCHOR_WAIT_SECONDS",
    "SCHEMA_VERSION",
    "StateMigrationError",
    "format_payload",
    "safe_node_id",
    "utc_now",
    "utc_now_compact",
    "utc_now_iso",
    "time",
]


def __getattr__(name: str):
    from . import runner as _runner

    return getattr(_runner, name)
