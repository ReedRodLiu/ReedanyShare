from __future__ import annotations

import hashlib
import json
import math
import platform
import sqlite3
import time
import uuid
import copy
from collections.abc import Mapping
from contextlib import closing, contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, TYPE_CHECKING

from . import manifest as _manifest_module
from . import physical_audit as _physical_audit_module
from .transport import Transport, decode_json, encode_json, validate_relative_path
from .manifest import (
    ManifestGate,
    ManifestGateError,
    _assert_manifest_resolver_integrity,
    _is_service_evidence_capability,
    _MANIFEST_SERVICE_CAPABILITY_CHECKER,
    _MANIFEST_SERVICE_CAPABILITY_GUARD,
    _new_service_evidence_capability,
    manifest_from_observations,
    runtime_contract_binding,
    validate_route_contract_binding,
    validate_route_contract_bindings,
    validate_contract_manifest,
)
from .physical_audit import (
    CONTROLLED_EVENT_COLUMNS,
    CONTROLLED_EVENT_TABLE,
    LOGICAL_PROBE_COLUMNS,
    LOGICAL_PROBE_TABLE,
    PHYSICAL_AUDIT_COLUMNS,
    PHYSICAL_AUDIT_TABLE,
    PhysicalAuditPersistenceError,
    StateDBPhysicalAuditSink,
    _assert_physical_route_policy_resolver_integrity,
    _create_service_owned_physical_audit_sink,
    _is_service_owned_physical_audit_sink,
    _SERVICE_CAPABILITY_CHECKER as _PHYSICAL_SERVICE_CAPABILITY_CHECKER,
    _SERVICE_CAPABILITY_GUARD as _PHYSICAL_SERVICE_CAPABILITY_GUARD,
    create_physical_audit_schema,
)

if TYPE_CHECKING:
    from .anyshare_web import AnyShareWebClient


PROTOCOL_NAME = "anyshare-probe/v1"
SCHEMA_VERSION = 5
REQUEST_TIMEOUT_SECONDS = 600.0
REANCHOR_WAIT_SECONDS = 600.0
REQUEST_CLASSES = ("success", "E_c", "E_u", "U_unknown", "other_zero")
SIDE_EFFECTING_OPERATIONS = frozenset({
    "transport.ensure_layout",
    "transport.write_bytes",
})

# Compatibility aliases are kept visible, but service code captures these
# exact helpers in the capability factory below and checks both aliases before
# issuing a token.
_SERVICE_CAPABILITY_CHECKER = _is_service_evidence_capability
_SERVICE_CAPABILITY_GUARD = _MANIFEST_SERVICE_CAPABILITY_GUARD


def _make_service_capabilities(
    route_bindings_resolver: Callable[[], Tuple[object, ...]],
    route_binding_validator: Callable[..., None],
    manifest_guard: Callable[[], None],
    physical_guard: Callable[[], None],
    sink_factory: Callable[..., StateDBPhysicalAuditSink],
    sink_owner_checker: Callable[..., bool],
    capability_factory: Callable[..., object],
    capability_checker: Callable[..., bool],
    manifest_capability_checker: Callable[..., bool],
    manifest_capability_guard: Callable[[], None],
    physical_capability_checker: Callable[..., bool],
    physical_capability_guard: Callable[[], None],
):
    """Capture the exact service route and sink capabilities.

    Service code runs in an evidence-sensitive process, so a mutable module
    alias is not a trust root.  The factory closes over the original
    capability functions and checks every public/source alias before use.
    Canonical declarations are checked by the source-module guards.
    """

    captured_codes = {
        "route_bindings": getattr(route_bindings_resolver, "__code__", None),
        "route_binding": getattr(route_binding_validator, "__code__", None),
        "manifest_guard": getattr(manifest_guard, "__code__", None),
        "physical_guard": getattr(physical_guard, "__code__", None),
        "sink_factory": getattr(sink_factory, "__code__", None),
        "sink_owner": getattr(sink_owner_checker, "__code__", None),
        "capability_factory": getattr(capability_factory, "__code__", None),
        "capability_checker": getattr(capability_checker, "__code__", None),
        "manifest_capability_checker": getattr(
            manifest_capability_checker, "__code__", None
        ),
        "manifest_capability_guard": getattr(manifest_capability_guard, "__code__", None),
        "physical_capability_checker": getattr(
            physical_capability_checker, "__code__", None
        ),
        "physical_capability_guard": getattr(physical_capability_guard, "__code__", None),
    }
    service_guard_ref = None
    validate_bindings_ref = None
    validate_binding_ref = None
    create_sink_ref = None
    owner_checker_ref = None
    issue_capability_ref = None
    capability_validator_ref = None
    alias_codes = {}
    entry_refs: Dict[str, object] = {}

    def guard() -> None:
        if (
            globals().get("validate_route_contract_bindings") is not route_bindings_resolver
            or globals().get("validate_route_contract_binding") is not route_binding_validator
            or globals().get("_assert_manifest_resolver_integrity") is not manifest_guard
            or globals().get("_create_service_owned_physical_audit_sink") is not sink_factory
            or globals().get("_is_service_owned_physical_audit_sink") is not sink_owner_checker
            or globals().get("_new_service_evidence_capability") is not capability_factory
            or globals().get("_is_service_evidence_capability") is not capability_checker
            or globals().get("_SERVICE_CAPABILITY_CHECKER") is not capability_checker
            or globals().get("_SERVICE_CAPABILITY_GUARD") is not manifest_capability_guard
            or globals().get("_MANIFEST_SERVICE_CAPABILITY_CHECKER")
            is not manifest_capability_checker
            or globals().get("_MANIFEST_SERVICE_CAPABILITY_GUARD")
            is not manifest_capability_guard
            or globals().get("_PHYSICAL_SERVICE_CAPABILITY_CHECKER")
            is not physical_capability_checker
            or globals().get("_PHYSICAL_SERVICE_CAPABILITY_GUARD")
            is not physical_capability_guard
            or getattr(route_bindings_resolver, "__code__", None)
            is not captured_codes["route_bindings"]
            or getattr(route_binding_validator, "__code__", None)
            is not captured_codes["route_binding"]
            or getattr(manifest_guard, "__code__", None)
            is not captured_codes["manifest_guard"]
            or globals().get("_assert_physical_route_policy_resolver_integrity")
            is not physical_guard
            or getattr(physical_guard, "__code__", None)
            is not captured_codes["physical_guard"]
            or getattr(sink_factory, "__code__", None)
            is not captured_codes["sink_factory"]
            or getattr(sink_owner_checker, "__code__", None)
            is not captured_codes["sink_owner"]
            or getattr(capability_factory, "__code__", None)
            is not captured_codes["capability_factory"]
            or getattr(capability_checker, "__code__", None)
            is not captured_codes["capability_checker"]
            or getattr(manifest_capability_checker, "__code__", None)
            is not captured_codes["manifest_capability_checker"]
            or getattr(manifest_capability_guard, "__code__", None)
            is not captured_codes["manifest_capability_guard"]
            or getattr(physical_capability_checker, "__code__", None)
            is not captured_codes["physical_capability_checker"]
            or getattr(physical_capability_guard, "__code__", None)
            is not captured_codes["physical_capability_guard"]
            or _manifest_module.validate_route_contract_bindings is not route_bindings_resolver
            or _manifest_module.validate_route_contract_binding is not route_binding_validator
            or getattr(_manifest_module, "_assert_manifest_resolver_integrity", None)
            is not manifest_guard
            or getattr(_manifest_module, "_new_service_evidence_capability", None)
            is not capability_factory
            or getattr(_manifest_module, "_is_service_evidence_capability", None)
            is not capability_checker
            or getattr(_manifest_module, "_MANIFEST_SERVICE_CAPABILITY_CHECKER", None)
            is not manifest_capability_checker
            or getattr(_manifest_module, "_MANIFEST_SERVICE_CAPABILITY_GUARD", None)
            is not manifest_capability_guard
            or getattr(
                _physical_audit_module,
                "_assert_physical_route_policy_resolver_integrity",
                None,
            )
            is not physical_guard
            or getattr(_physical_audit_module, "_SERVICE_CAPABILITY_CHECKER", None)
            is not physical_capability_checker
            or getattr(_physical_audit_module, "_SERVICE_CAPABILITY_GUARD", None)
            is not physical_capability_guard
            or (
                service_guard_ref is not None
                and globals().get("_SERVICE_ROUTE_GUARD") is not service_guard_ref
            )
            or (
                service_guard_ref is not None
                and getattr(globals().get("_SERVICE_ROUTE_GUARD"), "__code__", None)
                is not alias_codes["service_guard"]
            )
            or (
                validate_bindings_ref is not None
                and globals().get("_SERVICE_VALIDATE_ROUTE_BINDINGS")
                is not validate_bindings_ref
            )
            or (
                validate_bindings_ref is not None
                and getattr(
                    globals().get("_SERVICE_VALIDATE_ROUTE_BINDINGS"), "__code__", None
                )
                is not alias_codes["validate_bindings"]
            )
            or (
                validate_binding_ref is not None
                and globals().get("_SERVICE_VALIDATE_ROUTE_BINDING")
                is not validate_binding_ref
            )
            or (
                validate_binding_ref is not None
                and getattr(
                    globals().get("_SERVICE_VALIDATE_ROUTE_BINDING"), "__code__", None
                )
                is not alias_codes["validate_binding"]
            )
            or (
                create_sink_ref is not None
                and globals().get("_SERVICE_CREATE_SINK") is not create_sink_ref
            )
            or (
                create_sink_ref is not None
                and getattr(globals().get("_SERVICE_CREATE_SINK"), "__code__", None)
                is not alias_codes["create_sink"]
            )
            or (
                owner_checker_ref is not None
                and globals().get("_SERVICE_SINK_OWNER_CHECKER") is not owner_checker_ref
            )
            or (
                owner_checker_ref is not None
                and getattr(
                    globals().get("_SERVICE_SINK_OWNER_CHECKER"), "__code__", None
                )
                is not alias_codes["owner_checker"]
            )
            or (
                issue_capability_ref is not None
                and globals().get("_SERVICE_NEW_CAPABILITY") is not issue_capability_ref
            )
            or (
                issue_capability_ref is not None
                and getattr(globals().get("_SERVICE_NEW_CAPABILITY"), "__code__", None)
                is not alias_codes["issue_capability"]
            )
            or (
                capability_validator_ref is not None
                and globals().get("_SERVICE_CAPABILITY_VALIDATOR")
                is not capability_validator_ref
            )
            or (
                capability_validator_ref is not None
                and getattr(
                    globals().get("_SERVICE_CAPABILITY_VALIDATOR"), "__code__", None
                )
                is not alias_codes["capability_validator"]
            )
            or getattr(globals().get("_SERVICE_CAPABILITY_CHECKER"), "__code__", None)
            is not captured_codes["capability_checker"]
            or getattr(globals().get("_SERVICE_CAPABILITY_GUARD"), "__code__", None)
            is not captured_codes["manifest_capability_guard"]
            or any(
                globals().get(name) is not expected
                or getattr(globals().get(name), "__code__", None)
                is not getattr(expected, "__code__", None)
                for name, expected in entry_refs.items()
            )
        ):
            raise ManifestGateError("service route or sink capability was replaced")
        if (
            getattr(_physical_audit_module, "_create_service_owned_physical_audit_sink", None)
            is not sink_factory
            or getattr(_physical_audit_module, "_is_service_owned_physical_audit_sink", None)
            is not sink_owner_checker
        ):
            raise ManifestGateError("service physical-audit capability was replaced")
        try:
            manifest_guard()
            physical_guard()
            manifest_capability_guard()
            physical_capability_guard()
        except Exception as exc:
            raise ManifestGateError("service route policy source is invalid") from exc

    def validate_bindings() -> None:
        guard()
        return route_bindings_resolver()

    def validate_binding(*args, **kwargs) -> None:
        guard()
        return route_binding_validator(*args, **kwargs)

    def create_sink(*args, **kwargs):
        guard()
        return sink_factory(*args, **kwargs)

    def check_sink_owner(*args, **kwargs) -> bool:
        guard()
        return bool(sink_owner_checker(*args, **kwargs))

    def issue_capability() -> object:
        guard()
        value = capability_factory()
        if not capability_checker(value) or not manifest_capability_checker(value):
            raise ManifestGateError("service evidence capability issuance failed")
        if not physical_capability_checker(value):
            raise ManifestGateError("service evidence capability issuance failed")
        return value

    def validate_capability(value: object) -> bool:
        guard()
        return bool(capability_checker(value))

    service_guard_ref = guard
    validate_bindings_ref = validate_bindings
    validate_binding_ref = validate_binding
    create_sink_ref = create_sink
    owner_checker_ref = check_sink_owner
    issue_capability_ref = issue_capability
    capability_validator_ref = validate_capability
    alias_codes.update(
        {
            "service_guard": getattr(service_guard_ref, "__code__", None),
            "validate_bindings": getattr(validate_bindings_ref, "__code__", None),
            "validate_binding": getattr(validate_binding_ref, "__code__", None),
            "create_sink": getattr(create_sink_ref, "__code__", None),
            "owner_checker": getattr(owner_checker_ref, "__code__", None),
            "issue_capability": getattr(issue_capability_ref, "__code__", None),
            "capability_validator": getattr(capability_validator_ref, "__code__", None),
        }
    )
    return (
        guard,
        validate_bindings,
        validate_binding,
        create_sink,
        check_sink_owner,
        issue_capability,
        validate_capability,
        entry_refs,
    )


(
    _SERVICE_ROUTE_GUARD,
    _SERVICE_VALIDATE_ROUTE_BINDINGS,
    _SERVICE_VALIDATE_ROUTE_BINDING,
    _SERVICE_CREATE_SINK,
    _SERVICE_SINK_OWNER_CHECKER,
    _SERVICE_NEW_CAPABILITY,
    _SERVICE_CAPABILITY_VALIDATOR,
    _SERVICE_ENTRY_REFS,
) = _make_service_capabilities(
    validate_route_contract_bindings,
    validate_route_contract_binding,
    _assert_manifest_resolver_integrity,
    _assert_physical_route_policy_resolver_integrity,
    _create_service_owned_physical_audit_sink,
    _is_service_owned_physical_audit_sink,
    _new_service_evidence_capability,
    _is_service_evidence_capability,
    _MANIFEST_SERVICE_CAPABILITY_CHECKER,
    _MANIFEST_SERVICE_CAPABILITY_GUARD,
    _PHYSICAL_SERVICE_CAPABILITY_CHECKER,
    _PHYSICAL_SERVICE_CAPABILITY_GUARD,
)


def _service_route_guard_entry(_guard=_SERVICE_ROUTE_GUARD) -> None:
    _guard()


def _service_new_capability_entry(
    _issuer=_SERVICE_NEW_CAPABILITY, _guard=_SERVICE_ROUTE_GUARD
) -> object:
    _guard()
    return _issuer()


def _service_validate_bindings_entry(
    _resolver=_SERVICE_VALIDATE_ROUTE_BINDINGS, _guard=_SERVICE_ROUTE_GUARD
):
    _guard()
    return _resolver()


def _service_validate_binding_entry(
    *args,
    _validator=_SERVICE_VALIDATE_ROUTE_BINDING,
    _guard=_SERVICE_ROUTE_GUARD,
    **kwargs,
):
    _guard()
    return _validator(*args, **kwargs)


def _service_create_sink_entry(
    *args, _factory=_SERVICE_CREATE_SINK, _guard=_SERVICE_ROUTE_GUARD, **kwargs
):
    _guard()
    return _factory(*args, **kwargs)


def _service_sink_owner_entry(
    *args, _checker=_SERVICE_SINK_OWNER_CHECKER, _guard=_SERVICE_ROUTE_GUARD, **kwargs
) -> bool:
    _guard()
    return bool(_checker(*args, **kwargs))


def _assert_service_route_resolver_integrity() -> None:
    """Compatibility seam backed by the closure-captured capabilities."""

    _service_route_guard_entry()


_SERVICE_ENTRY_REFS.update(
    {
        "_service_route_guard_entry": _service_route_guard_entry,
        "_service_new_capability_entry": _service_new_capability_entry,
        "_service_validate_bindings_entry": _service_validate_bindings_entry,
        "_service_validate_binding_entry": _service_validate_binding_entry,
        "_service_create_sink_entry": _service_create_sink_entry,
        "_service_sink_owner_entry": _service_sink_owner_entry,
        "_assert_service_route_resolver_integrity": _assert_service_route_resolver_integrity,
    }
)

# Evidence mode is a production binding, not the generic Transport protocol
# seam used by the local test harness.  Keep the allowlist explicit so a
# same-process caller cannot replace the live probe or a method that performs
# the physical-audit cross-check with an instance attribute.
_EVIDENCE_CLIENT_METHODS = (
    "live_manifest_probe",
    "authenticate",
    "_request_json",
    "_request_json_value",
    "_request_json_value_impl",
    "_physical_request",
    "_route_spec",
    "_record_physical_audit",
    "list_dir",
    "ensure_dir",
    "upload_bytes",
    "download_file",
    "status",
    "set_manifest_gate",
    "set_physical_audit_sink",
    "begin_physical_audit_scope",
    "end_physical_audit_scope",
    "_assert_physical_audit_binding",
)
_EVIDENCE_CLIENT_PROPERTIES = (
    "physical_audit_records",
    "last_live_manifest_probe",
    "live_manifest_observations",
)
_EVIDENCE_TRANSPORT_METHODS = (
    "ensure_layout",
    "write_bytes",
    "read_bytes",
    "exists",
    "list_files",
    "doctor",
    "bind_manifest_gate",
    # These methods establish and re-check the dedicated evidence run root.
    # They are part of the same exact-bound transport capability as the
    # physical read/write methods; an instance replacement must fail before
    # the first remote operation.
    "run_root_fingerprint",
    "assert_empty_root",
    "assert_layout",
)
_EVIDENCE_BOOTSTRAP_CONTRACTS = frozenset(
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
    }
)


class StateMigrationError(RuntimeError):
    """Raised when a StateDB cannot be migrated atomically."""


def utc_now(offset_seconds: float = 0.0) -> datetime:
    return datetime.now(timezone.utc) + timedelta(seconds=offset_seconds)


def utc_now_iso(offset_seconds: float = 0.0) -> str:
    return utc_now(offset_seconds=offset_seconds).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def utc_now_compact(offset_seconds: float = 0.0) -> str:
    return utc_now(offset_seconds=offset_seconds).strftime("%Y%m%dT%H%M%SZ")


def safe_node_id(value: str) -> str:
    allowed = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_")
    if not isinstance(value, str) or not value or any(ch not in allowed for ch in value):
        raise ValueError(f"invalid node id: {value!r}")
    return value


def format_payload(message_id: str, from_node: str, to_node: str, payload_size: int) -> bytes:
    header = (
        f"protocol={PROTOCOL_NAME}\n"
        f"message_id={message_id}\n"
        f"from_node={from_node}\n"
        f"to_node={to_node}\n"
        f"payload_size={payload_size}\n"
        "content_type=text/plain\n"
        "\n"
    )
    line = f"probe payload for {message_id} from {from_node} to {to_node}\n"
    content = header
    while len(content.encode("utf-8")) < payload_size:
        content += line
    return content.encode("utf-8")[:payload_size]


def _strict_finite_number(value: object, name: str, *, nonnegative: bool = False) -> float:
    """Accept only an actual finite int/float, never bool or numeric strings."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a finite number")
    try:
        numeric = float(value)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError(f"{name} must be a finite number") from exc
    if not math.isfinite(numeric) or (nonnegative and numeric < 0):
        raise ValueError(f"{name} must be a finite number")
    return numeric


def _safe_generation(value: object) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError("clock_generation must be a non-empty string")
    return value


def _require_exact_bound_method(instance: object, cls: type, name: str) -> None:
    """Reject instance monkeypatches and non-class-bound callables."""

    try:
        instance_dict = vars(instance)
    except TypeError as exc:
        raise TypeError(f"evidence binding object has no instance dictionary: {name}") from exc
    if name in instance_dict:
        raise TypeError(f"evidence binding method is overridden on the instance: {name}")
    raw_class_member = vars(cls).get(name)
    expected_func = getattr(raw_class_member, "__func__", raw_class_member)
    bound = getattr(instance, name, None)
    actual_func = getattr(bound, "__func__", None)
    if expected_func is None or actual_func is not expected_func:
        raise TypeError(f"evidence binding method is not class-bound: {name}")


def _require_exact_evidence_binding(transport: object, client: object) -> None:
    """Validate the concrete web client/transport before any local/remote write."""

    from .anyshare_web import AnyShareWebClient, AnyShareWebTransport

    if type(client) is not AnyShareWebClient:
        raise TypeError("evidence mode requires the exact AnyShareWebClient type")
    if type(transport) is not AnyShareWebTransport:
        raise TypeError("evidence mode requires the exact AnyShareWebTransport type")
    if getattr(transport, "client", None) is not client:
        raise TypeError("evidence transport must be bound to the evidence client")
    for name in _EVIDENCE_CLIENT_METHODS:
        _require_exact_bound_method(client, AnyShareWebClient, name)
    for name in _EVIDENCE_CLIENT_PROPERTIES:
        try:
            if name in vars(client):
                raise TypeError(f"evidence binding property is overridden on the instance: {name}")
            descriptor = vars(AnyShareWebClient).get(name)
            if not isinstance(descriptor, property):
                raise TypeError(f"evidence binding property is not class-defined: {name}")
            if getattr(descriptor, "fget", None) is None:
                raise TypeError(f"evidence binding property has no class getter: {name}")
        except TypeError:
            raise
        except Exception as exc:
            raise TypeError(f"evidence binding property is invalid: {name}") from exc
    for name in _EVIDENCE_TRANSPORT_METHODS:
        _require_exact_bound_method(transport, AnyShareWebTransport, name)


def _redacted_audit_projection(
    record: object, *, allow_audit_token: bool = False
) -> Dict[str, object]:
    """Project one physical audit record to its safe, comparable shape."""

    if not isinstance(record, dict):
        raise ManifestGateError("physical audit record is not an object")
    keys = {
        "endpoint_category",
        "contract_category",
        "method",
        "path_template",
        "request_field_types",
        "status_code",
        "media_type",
        "response_field_types",
        "request_field_names",
        "response_field_names",
        "additional_fields",
        "result",
    }
    permitted_extra = {"error_kind"}
    if allow_audit_token:
        permitted_extra.add("audit_run_token")
    if set(record).difference(keys, permitted_extra):
        raise ManifestGateError("physical audit record contains an unexpected field")
    if not allow_audit_token and "audit_run_token" in record:
        raise ManifestGateError("live observations must not carry the audit token")
    missing = keys.difference(record)
    if missing:
        raise ManifestGateError("physical audit record is incomplete")
    error_kind = record.get("error_kind")
    if error_kind is not None:
        try:
            _physical_audit_module._assert_safe_outcome_enums_integrity()
            safe_error_kinds = _physical_audit_module._SAFE_ERROR_KINDS_CANONICAL
        except Exception as exc:
            raise ManifestGateError("physical audit outcome vocabulary is invalid") from exc
        if not isinstance(error_kind, str) or error_kind not in safe_error_kinds:
            raise ManifestGateError("physical audit error kind is invalid")
        if record.get("result") == "ok":
            raise ManifestGateError(
                "successful physical audit record cannot carry an error kind"
            )
    projection = {key: copy.deepcopy(record[key]) for key in sorted(keys)}
    # ``error_kind=None`` is a terminal implementation detail for successful
    # requests, not part of the structural manifest record.  Non-null kinds
    # remain visible as a closed, redacted diagnostic fact.
    if error_kind is not None:
        projection["error_kind"] = error_kind
    return projection


def _audit_snapshot_prefix_matches(
    before: Tuple[Dict[str, object], ...], after: Tuple[Dict[str, object], ...]
) -> bool:
    """Check that a probe appended records without mutating old audit state."""

    if len(after) < len(before):
        return False
    try:
        for old, current in zip(before, after[: len(before)]):
            if old != current:
                return False
    except Exception:
        return False
    return True


@dataclass
class ProbeService:
    node_id: str
    transport: Transport
    state_root: Path
    clock_offset_ms: int = 0
    clock: Optional[Callable[[], float]] = None
    clock_generation: Optional[str] = None
    wall_clock: Optional[Callable[[], datetime]] = None
    evidence_mode: bool = False
    evidence_manifest: Optional[Dict[str, object]] = None
    evidence_gate: Optional[ManifestGate] = None
    evidence_client: Optional["AnyShareWebClient"] = None
    # ``manifest_gate`` is an explicit alias for integrations that construct
    # the service from a runtime binding object.
    manifest_gate: Optional[ManifestGate] = None
    # A Phase 2 result is accepted only when an external collector has
    # produced the complete matrix through ``aggregate_phase2_matrix``.
    evidence_matrix: Optional[Mapping[str, object]] = None
    phase2_matrix: Optional[Mapping[str, object]] = None
    evidence_scenario_id: str = "phase2_local"
    evidence_run_id: Optional[str] = None

    def __post_init__(self) -> None:
        self.node_id = safe_node_id(self.node_id)
        self.state_root = self.state_root.expanduser().resolve()
        self.messages_dir = "protocol_v1/messages"
        self.acks_dir = "protocol_v1/acks"
        self.objects_dir = "protocol_v1/objects"
        self.db_path = self.state_root / "probe_state.sqlite3"
        self._terminal_message_paths = set()
        self._terminal_ack_paths = set()
        self._last_monotonic: Optional[float] = None
        self._layout_ready = False
        self._remote_layout_ready = False
        self._run_fail_closed = False
        # Evidence services are the sole owner of their gate lifecycle.  The
        # token is intentionally an unguessable process-local object and is
        # never serialized or exposed in an evidence record.
        # A single opaque capability owns the evidence gate and its durable
        # physical sink.  It can only be issued by this service module through
        # the private manifest factory; an arbitrary object or duck-typed token
        # must never authorize evidence-mode network I/O.
        self._evidence_gate_owner_token = _service_new_capability_entry()
        self._evidence_gate_started_by_service = False
        self._evidence_gate_identity = None
        self._evidence_client_identity = None
        self._evidence_transport_identity = None
        self._evidence_binding_token = self._evidence_gate_owner_token
        self._evidence_clock_identity = self.clock
        self._http_audit_sink: Optional[StateDBPhysicalAuditSink] = None
        # External-only recovery is allowed to observe only this service's
        # frozen pending logical probes.  The context is process-local and is
        # additionally persisted by the phase2 runner; it is never a caller
        # supplied ACK/count shortcut.
        self._external_recovery_frozen_pending: Optional[frozenset[str]] = None
        self._external_recovery_boundary_monotonic: Optional[float] = None
        self._external_recovery_deadline_monotonic: Optional[float] = None
        self._last_process_ack_facts: List[Dict[str, object]] = []
        self._run_root_fingerprint: Optional[str] = None
        if not isinstance(self.evidence_scenario_id, str) or not self.evidence_scenario_id:
            raise ValueError("evidence_scenario_id must be a non-empty string")
        if any(
            character not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.:-"
            for character in self.evidence_scenario_id
        ):
            raise ValueError("evidence_scenario_id contains unsafe characters")
        self._evidence_run_id_explicit = self.evidence_run_id is not None
        if self.evidence_run_id is None:
            self.evidence_run_id = uuid.uuid4().hex
        if not isinstance(self.evidence_run_id, str) or not self.evidence_run_id:
            raise ValueError("evidence_run_id must be a non-empty string")
        if any(
            character not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.:-"
            for character in self.evidence_run_id
        ):
            raise ValueError("evidence_run_id contains unsafe characters")
        if self.evidence_gate is not None and self.manifest_gate is not None:
            if self.evidence_gate is not self.manifest_gate:
                raise ValueError("evidence_gate and manifest_gate arguments disagree")
        if self.evidence_gate is None:
            self.evidence_gate = self.manifest_gate
        # Supplying either spelling of the gate enables evidence mode.  Do
        # this before validating the concrete production binding so a caller
        # cannot bypass the checks by omitting the boolean flag.
        if self.evidence_gate is not None:
            self.evidence_mode = True
        if self.evidence_mode and (self.evidence_gate is None or self.evidence_manifest is None):
            raise ValueError(
                "evidence mode requires an approved manifest and ManifestGate"
            )
        if self.evidence_mode:
            _assert_service_route_resolver_integrity()
            if type(self.evidence_gate) is not ManifestGate:
                raise TypeError("evidence mode requires the exact ManifestGate type")
            # A gate that was started before this service was constructed is
            # not attributable to this service and must never authorize its
            # first remote operation.  Fail it closed immediately so even a
            # caller that ignores the constructor exception cannot keep it
            # writable elsewhere in the process.
            if self.evidence_gate.state != "new":
                self.evidence_gate.fail_closed(
                    "evidence service requires a new, service-owned manifest gate"
                )
                raise ManifestGateError(
                    "evidence service requires a new, service-owned manifest gate"
                )
            self._evidence_gate_identity = self.evidence_gate
            _require_exact_evidence_binding(self.transport, self.evidence_client)
            self._evidence_client_identity = self.evidence_client
            self._evidence_transport_identity = self.transport
            # Lock the durable sink as part of evidence-service construction,
            # before the first StateDB or network operation.  Delaying this
            # until ensure_layout would leave a window in which a caller could
            # replace an optional client sink and have the service silently
            # adopt it.  The sink itself performs no filesystem I/O here; its
            # run_id is reconciled against an existing StateDB below.
            existing_sink = getattr(self.evidence_client, "_physical_audit_sink", None)
            if (
                existing_sink is not None
                or getattr(self.evidence_client, "_physical_audit_required", False)
                or getattr(self.evidence_client, "_physical_audit_binding_locked", False)
            ):
                raise ManifestGateError(
                    "evidence client already has a physical audit sink binding"
                )
            self._http_audit_sink = _service_create_sink_entry(
                self.db_path,
                scenario_id=str(self.evidence_scenario_id),
                run_id=str(self.evidence_run_id),
                node_id=self.node_id,
                clock=self.clock,
                capability=self._evidence_binding_token,
                service_owner=self,
                client=self.evidence_client,
            )
            self._evidence_sink_initial_run_id = str(self.evidence_run_id)
            setter = getattr(self.evidence_client, "set_physical_audit_sink", None)
            if not callable(setter):
                raise PhysicalAuditPersistenceError(
                    "evidence client has no durable physical-audit sink binding"
                )
            setter(
                self._http_audit_sink,
                required=True,
                owner_token=self._evidence_binding_token,
            )
        if self.evidence_manifest is not None and not isinstance(self.evidence_manifest, dict):
            raise ValueError("evidence_manifest must be an object")
        if self.evidence_matrix is not None and self.phase2_matrix is not None:
            if dict(self.evidence_matrix) != dict(self.phase2_matrix):
                raise ValueError("evidence_matrix and phase2_matrix arguments disagree")
        if self.evidence_matrix is None:
            self.evidence_matrix = self.phase2_matrix
        if self.evidence_matrix is not None:
            if not isinstance(self.evidence_matrix, Mapping):
                raise ValueError("evidence_matrix must be a mapping")
            self.evidence_matrix = copy.deepcopy(dict(self.evidence_matrix))
        self._evidence_finished = False
        self.clock_generation = (
            _safe_generation(self.clock_generation)
            if self.clock_generation is not None
            else uuid.uuid4().hex
        )
        if self.evidence_mode:
            binder = getattr(self.transport, "bind_manifest_gate", None)
            if callable(binder):
                binder(self.evidence_gate)
            client = self.evidence_client or getattr(self.transport, "client", None)
            setter = getattr(client, "set_manifest_gate", None)
            if callable(setter):
                # The service owns the live start/end probe lifecycle.  The
                # client validates responses against the gate once started,
                # but must not invoke a static provider for every response.
                setter(self.evidence_gate)

    def run_root_fingerprint(self) -> Optional[str]:
        """Read the canonical, service-owned remote-root binding.

        The external-only runner calls this capability through the class
        member, before local preparation can reach a remote operation.  Keep
        the instance-level check here as a second boundary: even a caller that
        invokes ``service.run_root_fingerprint()`` cannot replace the service
        capability with an instance attribute and obtain an approved-looking
        value.  Evidence mode accepts only the exact transport class method;
        compatibility/local transports simply have no remote-root binding.
        """

        try:
            if "run_root_fingerprint" in vars(self):
                raise StateMigrationError(
                    "service run-root capability is overridden on the instance"
                )
        except TypeError as exc:
            raise StateMigrationError(
                "service run-root capability has no instance dictionary"
            ) from exc

        if not self.evidence_mode:
            return None

        # The exact concrete objects captured when evidence mode was
        # constructed are part of the service-owned capability.  Checking
        # only type and bound methods would still let a caller substitute a
        # second exact transport/client pair before the first root preflight.
        if (
            self._evidence_transport_identity is not None
            and self.transport is not self._evidence_transport_identity
        ):
            raise StateMigrationError(
                "service evidence transport identity changed"
            )
        if (
            self._evidence_client_identity is not None
            and self.evidence_client is not self._evidence_client_identity
        ):
            raise StateMigrationError(
                "service evidence client identity changed"
            )

        from .anyshare_web import AnyShareWebTransport

        _require_exact_evidence_binding(self.transport, self.evidence_client)
        # Resolve the canonical class member and invoke it directly.  A
        # mutable transport instance attribute, including the compatibility
        # ``remote_root_fingerprint`` alias, is not a root capability.
        _require_exact_bound_method(
            self.transport, AnyShareWebTransport, "run_root_fingerprint"
        )
        method = vars(AnyShareWebTransport).get("run_root_fingerprint")
        if not callable(method):
            raise StateMigrationError(
                "evidence transport run-root capability is unavailable"
            )
        value = method(self.transport)
        if (
            not isinstance(value, str)
            or len(value) != 64
            or any(character not in "0123456789abcdef" for character in value)
        ):
            raise StateMigrationError("remote run-root fingerprint is invalid")
        return value

    def _transport_run_root_fingerprint(self) -> Optional[str]:
        """Compatibility wrapper for older integrations.

        Internal evidence paths deliberately use the public class-bound
        capability above.  Retaining this name avoids breaking callers that
        only inspect the old private seam, while an instance replacement can
        no longer influence runner preflight or service root checks.
        """

        return ProbeService.run_root_fingerprint(self)

    def _prepare_run_root_binding(self) -> None:
        """Persist and verify the dedicated remote root without exposing it."""

        # Call the public capability by its class member so an instance-level
        # replacement cannot forge the persisted root binding.
        fingerprint = ProbeService.run_root_fingerprint(self)
        if fingerprint is None:
            if self.evidence_mode:
                raise StateMigrationError(
                    "evidence mode requires a remote run-root fingerprint binding"
                )
            return
        self._run_root_fingerprint = fingerprint
        with self._closing_connection(immediate=True) as conn:
            existing = conn.execute(
                "SELECT value FROM state_meta WHERE key = 'run_root_fingerprint'"
            ).fetchone()
            if existing is None:
                conn.execute(
                    "INSERT INTO state_meta(key, value) VALUES ('run_root_fingerprint', ?)",
                    (fingerprint,),
                )
            elif existing["value"] != fingerprint:
                self._set_fail_closed_locked(
                    conn, "remote run-root fingerprint does not match StateDB"
                )
                raise StateMigrationError(
                    "remote run-root fingerprint does not match StateDB"
                )

    def _assert_run_root_binding(self) -> None:
        """Reject a changed remote root before any transport request."""

        if self._run_root_fingerprint is None:
            return
        # Resolve the same class-bound capability used during preparation.
        current = ProbeService.run_root_fingerprint(self)
        if current != self._run_root_fingerprint:
            self._mark_fail_closed("remote run-root fingerprint changed")
            raise RuntimeError("remote run-root fingerprint changed")
        try:
            with self._closing_connection() as conn:
                persisted = conn.execute(
                    "SELECT value FROM state_meta WHERE key = 'run_root_fingerprint'"
                ).fetchone()
        except sqlite3.Error as exc:
            raise StateMigrationError("remote run-root binding could not be read") from exc
        if persisted is None or persisted["value"] != current:
            self._mark_fail_closed("remote run-root fingerprint binding is missing")
            raise RuntimeError("remote run-root fingerprint binding is missing")

    def external_logical_probe_ids(self) -> Tuple[str, ...]:
        """Return durable logical probe IDs for external-run reconstruction."""

        if not self.db_path.exists():
            return ()
        try:
            with self._closing_connection() as conn:
                rows = conn.execute(
                    """
                    SELECT DISTINCT COALESCE(logical_message_id, message_id) AS logical_message_id
                    FROM sent_messages
                    WHERE COALESCE(attempt, 1) = 1
                    ORDER BY logical_message_id
                    """
                ).fetchall()
        except sqlite3.Error as exc:
            raise RuntimeError("logical probe progress could not be read") from exc
        values = tuple(row["logical_message_id"] for row in rows)
        if any(not isinstance(value, str) or not value for value in values):
            raise RuntimeError("logical probe progress contains an invalid identifier")
        return values

    def external_pending_logical_probe_ids(self) -> Tuple[str, ...]:
        """Return the exact durable pending logical set at a recovery boundary."""

        if not self.db_path.exists():
            return ()
        try:
            with self._closing_connection() as conn:
                rows = conn.execute(
                    """
                    SELECT COALESCE(logical_message_id, message_id) AS logical_message_id
                    FROM sent_messages
                    GROUP BY COALESCE(logical_message_id, message_id)
                    HAVING MAX(acked) = 0
                    ORDER BY logical_message_id
                    """
                ).fetchall()
        except sqlite3.Error as exc:
            raise RuntimeError("pending logical probe set could not be read") from exc
        values = tuple(row["logical_message_id"] for row in rows)
        if any(not isinstance(value, str) or not value for value in values):
            raise RuntimeError("pending logical probe set contains an invalid identifier")
        return values

    def freeze_external_pending(self, boundary_monotonic: Optional[float] = None) -> Dict[str, object]:
        """Capture a durable pending-set snapshot for external recovery."""

        boundary = self._monotonic_now() if boundary_monotonic is None else _strict_finite_number(
            boundary_monotonic, "external recovery boundary"
        )
        pending = self.external_pending_logical_probe_ids()
        return {
            "boundary_monotonic": boundary,
            "logical_message_ids": pending,
            "pending_count": len(pending),
            "run_root_fingerprint": self._run_root_fingerprint,
        }

    def begin_external_recovery_observation(
        self,
        frozen_pending: Sequence[str],
        *,
        boundary_monotonic: float,
        deadline_monotonic: float,
    ) -> None:
        """Arm ACK processing for one exact, service-owned frozen set."""

        boundary = _strict_finite_number(boundary_monotonic, "external recovery boundary")
        deadline = _strict_finite_number(deadline_monotonic, "external recovery deadline")
        if deadline != boundary + REQUEST_TIMEOUT_SECONDS:
            raise ValueError("external recovery deadline must be boundary + 600 seconds")
        if isinstance(frozen_pending, (str, bytes)):
            raise ValueError("frozen pending logical IDs must be a sequence")
        values = tuple(frozen_pending)
        if any(not isinstance(value, str) or not value for value in values):
            raise ValueError("frozen pending logical IDs are invalid")
        if len(set(values)) != len(values):
            raise ValueError("frozen pending logical IDs must be unique")
        actual = set(self.external_pending_logical_probe_ids())
        if not set(values) <= actual:
            raise ValueError("frozen pending logical IDs are not currently pending")
        self._external_recovery_frozen_pending = frozenset(values)
        self._external_recovery_boundary_monotonic = boundary
        self._external_recovery_deadline_monotonic = deadline

    def consume_external_recovery_ack_facts(self) -> Tuple[Dict[str, object], ...]:
        """Return and clear ACK facts produced by the last process pass."""

        facts = tuple(copy.deepcopy(self._last_process_ack_facts))
        self._last_process_ack_facts = []
        return facts

    def external_recovery_summary(self, frozen_pending: Sequence[str]) -> Dict[str, object]:
        """Summarize only the frozen logical set and its durable correctness facts."""

        values = tuple(frozen_pending)
        if len(set(values)) != len(values):
            raise ValueError("frozen pending logical IDs must be unique")
        if not self.db_path.exists():
            raise RuntimeError("StateDB is missing")
        with self._closing_connection() as conn:
            pending = 0
            duplicate = 0
            for logical_id in values:
                rows = conn.execute(
                    """
                    SELECT acked FROM sent_messages
                    WHERE COALESCE(logical_message_id, message_id) = ?
                    ORDER BY attempt, message_id
                    """,
                    (logical_id,),
                ).fetchall()
                if not rows:
                    raise RuntimeError("frozen logical probe disappeared from StateDB")
                acked = sum(int(row["acked"] or 0) for row in rows)
                if acked == 0:
                    pending += 1
                if acked > 1:
                    duplicate += 1
            unknown = conn.execute(
                """
                SELECT COUNT(*) AS count FROM request_attempts
                WHERE request_class = 'U_unknown'
                """
            ).fetchone()["count"]
            run_status = conn.execute(
                "SELECT value FROM state_meta WHERE key = 'run_status'"
            ).fetchone()
        return {
            "logical_pending_total": pending,
            "duplicate_acked_total": duplicate,
            "U_unknown": int(unknown or 0),
            "run_status": run_status["value"] if run_status else "open",
        }

    def quota_sample(
        self,
        sample_role: str,
        sample_time_monotonic: Optional[float] = None,
    ) -> Dict[str, object]:
        """Collect one quota sample through the bound production client."""

        client = self.evidence_client or getattr(self.transport, "client", None)
        method = getattr(client, "quota_sample", None)
        if not callable(method):
            method = getattr(self.transport, "quota_sample", None)
        if not callable(method):
            raise RuntimeError("service has no live quota sampler")
        if sample_time_monotonic is None:
            sample_time_monotonic = self._monotonic_now()
        sample = method(sample_role, sample_time_monotonic)
        if not isinstance(sample, Mapping):
            raise RuntimeError("quota sampler returned an invalid sample")
        return dict(sample)

    def ensure_layout(
        self, *, remote_layout: bool = True, reconcile_outbox: bool = True
    ) -> None:
        """Prepare local state and, unless disabled, create remote probe dirs.

        Evidence runners use ``remote_layout=False`` to finish the local
        StateDB and live manifest gate first, inspect the dedicated remote
        root, and only then create the immutable protocol layout.  Existing
        callers retain the original behavior because the defaults are true.
        External-only bootstrap methods set ``reconcile_outbox=False`` so a
        pending intent cannot be written before that dedicated-root gate.
        """
        self._assert_evidence_gate_owner()
        if self._layout_ready:
            self._assert_evidence_execution_binding()
            if remote_layout and not self._remote_layout_ready:
                if not self._run_fail_closed and not self._has_pending_unknown_outbox():
                    self._transport_call("transport.ensure_layout", self.transport.ensure_layout)
                    self._remote_layout_ready = True
            if reconcile_outbox and not self._run_fail_closed:
                self._reconcile_outbox()
            return
        self.state_root.mkdir(parents=True, exist_ok=True)
        self._init_db()
        self._prepare_clock_generation()
        self._prepare_run_root_binding()
        try:
            self._prepare_evidence_run_identity()
            self._bind_http_audit_sink()
            self._assert_evidence_execution_binding()
        except Exception:
            self._mark_fail_closed("physical HTTP audit sink could not be bound")
            self._layout_ready = True
            raise
        # The gate starts after local StateDB preparation but before the first
        # remote layout operation.  A failed start therefore leaves no remote
        # write opportunity.
        try:
            self._start_evidence_gate()
        except Exception:
            # Keep local StateDB summaries available after a blocked start,
            # while ensuring the remote transport is never reached.
            self._layout_ready = True
            raise
        self._layout_ready = True
        # StateDB is ready before this first physical operation, so its own
        # request attempt is durable even when the transport fails.
        # A restart with an unresolved side-effect outcome must not create
        # remote directories before its read-only reconciliation.  The
        # deterministic exists/read checks below work when a parent is absent
        # and therefore do not need layout creation.
        if remote_layout and not self._run_fail_closed and not self._has_pending_unknown_outbox():
            self._transport_call("transport.ensure_layout", self.transport.ensure_layout)
            self._remote_layout_ready = True
        if reconcile_outbox:
            self._reconcile_outbox()

    def prepare_local_layout(self) -> None:
        """Prepare the evidence gate and StateDB without remote writes."""

        # External-only callers perform the dedicated-root preflight in a
        # separate service-owned method.  Deferring outbox reconciliation is
        # essential: reconciliation may issue exists/read/write requests and
        # must not cross the empty-root boundary first.
        self.ensure_layout(remote_layout=False, reconcile_outbox=False)

    def prepare_remote_layout_after_empty_root(self) -> Dict[str, object]:
        """Check an empty remote root, then create the probe-only layout.

        This is the narrow handoff used by an external-only Phase 2 runner.
        The empty-root read and the subsequent directory creation are kept in
        one service-owned operation so normal callers cannot accidentally
        bypass the preflight by calling a raw client method.
        """

        self.ensure_layout(remote_layout=False, reconcile_outbox=False)
        if self._is_fail_closed():
            raise RuntimeError("run is fail-closed")
        checker = getattr(self.transport, "assert_empty_root", None)
        if not callable(checker):
            self._mark_fail_closed("remote run root empty preflight is unavailable")
            raise RuntimeError("transport cannot verify an empty remote run root")
        try:
            listing = self._transport_call("transport.assert_empty_root", checker)
        except Exception:
            # A non-empty or malformed remote root is a zero-budget safety
            # failure.  Do not leave the run open after the read-only check
            # has rejected the first-write boundary.
            self._mark_fail_closed("remote run root empty preflight failed")
            raise
        if not isinstance(listing, Mapping) or listing.get("root_empty") is not True:
            self._mark_fail_closed("remote run root empty preflight failed")
            raise RuntimeError("remote run root empty preflight failed")
        try:
            self._transport_call("transport.ensure_layout", self.transport.ensure_layout)
        except Exception:
            self._mark_fail_closed("remote probe layout creation failed")
            raise
        self._remote_layout_ready = True
        # Only after the dedicated root has passed the read-only empty check
        # may unresolved local intents be reconciled.  This may perform remote
        # reads or writes, so it must remain behind the gate above.
        self._reconcile_outbox()
        return {"root_empty": True, "remote_layout_created": True}

    def prepare_existing_remote_layout_for_resume(self) -> Dict[str, object]:
        """Verify an existing probe layout without creating remote entries."""

        self.ensure_layout(remote_layout=False, reconcile_outbox=False)
        if self._is_fail_closed():
            raise RuntimeError("run is fail-closed")
        checker = getattr(self.transport, "assert_layout", None)
        if not callable(checker):
            self._mark_fail_closed("remote probe layout resume check is unavailable")
            raise RuntimeError("transport cannot verify an existing remote probe layout")
        try:
            result = self._transport_call("transport.assert_layout", checker)
        except Exception:
            self._mark_fail_closed("remote probe layout resume check failed")
            raise
        if not isinstance(result, Mapping) or result.get("layout_verified") is not True:
            self._mark_fail_closed("remote probe layout resume check failed")
            raise RuntimeError("remote probe layout resume check failed")
        self._remote_layout_ready = True
        # Resume has its own read-only layout gate.  Reconcile only after it
        # proves that the existing dedicated layout is the approved one.
        self._reconcile_outbox()
        return {"layout_verified": True}

    def _prepare_evidence_run_identity(self) -> None:
        """Persist and recover the run identity used by physical audit rows.

        A process restart must continue the same evidence run instead of
        silently creating a new run view that hides incomplete physical
        attempts.  Conversely, reusing a StateDB for a different explicit run
        is rejected; a new run must use its own StateDB as required by the
        ticket contract.
        """
        if not self.evidence_mode:
            return
        assert isinstance(self.evidence_run_id, str)
        with self._closing_connection(immediate=True) as conn:
            existing_scenario = conn.execute(
                "SELECT value FROM state_meta WHERE key = 'evidence_scenario_id'"
            ).fetchone()
            existing_run = conn.execute(
                "SELECT value FROM state_meta WHERE key = 'evidence_run_id'"
            ).fetchone()
            if existing_scenario is None and existing_run is None:
                conn.execute(
                    "INSERT INTO state_meta(key, value) VALUES (?, ?)",
                    ("evidence_scenario_id", str(self.evidence_scenario_id)),
                )
                conn.execute(
                    "INSERT INTO state_meta(key, value) VALUES (?, ?)",
                    ("evidence_run_id", self.evidence_run_id),
                )
                sink = self._http_audit_sink
                if sink is None:
                    raise StateMigrationError("evidence physical-audit sink is missing")
                if sink.run_id != self._evidence_sink_initial_run_id:
                    raise StateMigrationError(
                        "evidence physical-audit sink run identity was altered"
                    )
                return
            if existing_scenario is None or existing_run is None:
                raise StateMigrationError(
                    "StateDB has an incomplete persisted evidence run identity"
                )
            stored_scenario = str(existing_scenario["value"])
            stored_run = str(existing_run["value"])
            if stored_scenario != str(self.evidence_scenario_id):
                raise StateMigrationError(
                    "StateDB evidence scenario identity does not match this service"
                )
            if stored_run != self.evidence_run_id:
                if self._evidence_run_id_explicit:
                    raise StateMigrationError(
                        "StateDB evidence run identity does not match this service"
                    )
                # The caller omitted a run id while restarting.  Recover the
                # persisted identity so incomplete physical attempts remain in
                # the same export rather than disappearing behind a new UUID.
                self.evidence_run_id = stored_run
            sink = self._http_audit_sink
            if sink is None:
                raise StateMigrationError("evidence physical-audit sink is missing")
            if sink.run_id != self._evidence_sink_initial_run_id:
                raise StateMigrationError(
                    "evidence physical-audit sink run identity was altered"
                )
            # A restart without an explicit run id legitimately recovers the
            # persisted run.  Update only this service-owned sink before any
            # physical row can be created; the client binding remains locked.
            sink.run_id = str(self.evidence_run_id)

    def _bind_http_audit_sink(self) -> None:
        """Bind the durable raw-HTTP sink before any evidence request."""
        if not self.evidence_mode:
            return
        if self._http_audit_sink is not None:
            return
        # Evidence mode reserves and locks this binding in __post_init__.  A
        # missing sink at this point means the service-owned binding was
        # removed or never initialized, so do not create a replacement.
        raise PhysicalAuditPersistenceError(
            "evidence physical-audit sink was removed before layout"
        )

    def _assert_evidence_execution_binding(self) -> None:
        """Recheck every service-owned object immediately before physical I/O."""

        if not self.evidence_mode:
            return
        _assert_service_route_resolver_integrity()
        self._assert_run_root_binding()
        self._assert_evidence_gate_owner()
        if self.evidence_client is not self._evidence_client_identity:
            self._reject_evidence_gate_owner("evidence client identity changed")
        if self.transport is not self._evidence_transport_identity:
            self._reject_evidence_gate_owner("evidence transport identity changed")
        if self.clock is not self._evidence_clock_identity:
            self._reject_evidence_gate_owner("evidence monotonic clock binding changed")
        _require_exact_evidence_binding(self.transport, self.evidence_client)
        sink = self._http_audit_sink
        if sink is None:
            raise ManifestGateError("durable physical HTTP audit sink is missing")
        if type(sink) is not StateDBPhysicalAuditSink:
            self._reject_evidence_gate_owner("physical audit sink type changed")
        if not _service_sink_owner_entry(
            sink,
            self._evidence_binding_token,
            db_path=self.db_path,
            scenario_id=str(self.evidence_scenario_id),
            run_id=str(self.evidence_run_id),
            node_id=self.node_id,
            service_owner=self,
            client=self.evidence_client,
        ):
            self._reject_evidence_gate_owner("physical audit sink capability changed")
        if (
            sink.db_path != self.db_path
            or sink.scenario_id != str(self.evidence_scenario_id)
            or sink.run_id != str(self.evidence_run_id)
            or sink.node_id != self.node_id
            or sink._clock is not self.clock
        ):
            self._reject_evidence_gate_owner("physical audit sink binding changed")
        _require_exact_bound_method(sink, StateDBPhysicalAuditSink, "begin")
        _require_exact_bound_method(sink, StateDBPhysicalAuditSink, "finish")
        client_sink = getattr(self.evidence_client, "_physical_audit_sink", None)
        if (
            client_sink is not sink
            or getattr(self.evidence_client, "_physical_audit_required", False) is not True
            or getattr(self.evidence_client, "_physical_audit_binding_sink", None) is not sink
            or getattr(self.evidence_client, "_physical_audit_binding_token", None)
            is not self._evidence_binding_token
            or getattr(self.evidence_client, "_physical_audit_binding_locked", False) is not True
        ):
            self._reject_evidence_gate_owner("evidence client physical sink binding changed")
        # This catches direct instance monkeypatching of the methods that own
        # preflight, route selection, audit and transport dispatch.  The
        # check intentionally runs again for every request, not just at init.
        self.evidence_client._assert_physical_audit_binding()

    def export_http_physical_evidence(self) -> Dict[str, object]:
        """Return the redacted node/run shape consumed by ``evidence.py``.

        The helper never promotes the Phase 2 result.  Incomplete attempts,
        missing logical links and absent controlled-event evidence remain
        visible to the downstream validator and therefore fail closed.
        """
        self.ensure_layout()
        if self._http_audit_sink is None:
            raise RuntimeError("durable physical HTTP audit is unavailable")
        try:
            return copy.deepcopy(self._http_audit_sink.export_node())
        except Exception as exc:
            self._mark_fail_closed("physical HTTP audit export failed")
            raise RuntimeError("physical HTTP audit export failed") from exc

    # Descriptive aliases for collectors that use the ticket vocabulary.
    export_v4_http_physical = export_http_physical_evidence
    export_phase2_node = export_http_physical_evidence

    def _link_probe_upload_attempt(
        self,
        intent_id: Optional[str],
        before_attempt_ids: Sequence[str],
        *,
        logical_probe_id: Optional[str] = None,
        candidate_attempt_ids: Optional[Sequence[str]] = None,
    ) -> None:
        """Bind the successful upload belonging to one logical probe."""
        sink = self._http_audit_sink
        if sink is None or not isinstance(intent_id, str) or not intent_id.endswith(":object"):
            return
        parts = intent_id.split(":")
        if len(parts) != 3 or parts[0] != "probe" or not parts[1]:
            raise PhysicalAuditPersistenceError("probe object intent has an unsafe logical id")
        logical = logical_probe_id or parts[1]
        if not isinstance(logical, str) or not logical:
            raise PhysicalAuditPersistenceError("logical probe id is missing")
        attempt_id = sink.latest_unbound_attempt(
            "probe_upload",
            exclude_attempt_ids=before_attempt_ids,
            candidate_attempt_ids=candidate_attempt_ids,
        )
        if attempt_id is None:
            raise PhysicalAuditPersistenceError(
                "successful logical probe write has no physical probe_upload attempt"
            )
        sink.register_logical_probe(logical, send_attempt_id=attempt_id)

    def _logical_probe_id_for_intent(self, intent_id: str) -> str:
        """Read the immutable logical ID from the matching message intent.

        Retries have a new physical message ID but retain the original
        ``logical_message_id``.  Looking it up from the already persisted
        outbox payload keeps the raw HTTP binding tied to the logical probe,
        rather than accidentally creating a second logical probe for a retry.
        """
        if not isinstance(intent_id, str) or not intent_id:
            raise PhysicalAuditPersistenceError("probe intent id is invalid")
        with self._closing_connection() as conn:
            row = conn.execute(
                "SELECT message_id FROM outbox WHERE intent_id = ?", (intent_id,)
            ).fetchone()
            if row is None or not isinstance(row["message_id"], str):
                raise PhysicalAuditPersistenceError("probe intent is not persisted")
            message_row = conn.execute(
                "SELECT payload FROM outbox WHERE message_id = ? AND kind = 'message'",
                (row["message_id"],),
            ).fetchone()
        if message_row is None:
            raise PhysicalAuditPersistenceError("probe message intent is not persisted")
        try:
            message = decode_json(bytes(message_row["payload"]))
        except Exception as exc:
            raise PhysicalAuditPersistenceError("probe message intent is malformed") from exc
        logical = message.get("logical_message_id") if isinstance(message, dict) else None
        if not isinstance(logical, str) or not logical:
            raise PhysicalAuditPersistenceError("probe logical id is missing")
        return logical

    def _link_probe_confirmation(
        self,
        logical_probe_id: str,
        observed_monotonic: float,
        *,
        candidate_attempt_ids: Optional[Sequence[str]] = None,
        status_confirm_result: str = "present_valid",
    ) -> None:
        sink = self._http_audit_sink
        if sink is None:
            return
        attempt_id = sink.latest_unbound_attempt(
            "directory_list", candidate_attempt_ids=candidate_attempt_ids
        )
        if attempt_id is None:
            raise PhysicalAuditPersistenceError(
                "logical confirmation has no physical directory_list attempt"
            )
        sink.bind_logical_confirmation(
            logical_probe_id,
            confirmation_attempt_id=attempt_id,
            T_ack_first=observed_monotonic,
            status_confirm_result=status_confirm_result,
        )

    def _confirm_probe_object(self, object_relpath: str) -> Tuple[bool, Tuple[str, ...]]:
        """Perform a scoped, read-only object listing for an ACK confirmation.

        The ACK itself is a control message and cannot stand in for the
        required directory-list confirmation.  In evidence mode the concrete
        web transport is therefore asked to inspect the immutable object
        path, and only the physical directory-list requests produced by this
        thread are eligible for the logical confirmation ref.
        """
        sink = self._http_audit_sink
        client = getattr(self.transport, "client", None)
        begin_scope = getattr(client, "begin_physical_audit_scope", None)
        end_scope = getattr(client, "end_physical_audit_scope", None)
        if sink is None or not callable(begin_scope) or not callable(end_scope):
            raise PhysicalAuditPersistenceError(
                "physical confirmation scope is unavailable"
            )
        safe_object_relpath = validate_relative_path(object_relpath)
        begin_scope()
        try:
            present = self._transport_call(
                "transport.exists",
                self.transport.exists,
                f"protocol_v1/{safe_object_relpath}",
                success_result="status_confirmation",
            )
        finally:
            candidate_attempt_ids = tuple(end_scope())
        if not isinstance(present, bool):
            raise PhysicalAuditPersistenceError(
                "physical confirmation returned a non-boolean result"
            )
        return present, candidate_attempt_ids

    def _current_evidence_manifest(self) -> Dict[str, object]:
        _assert_service_route_resolver_integrity()
        if not self.evidence_mode:
            value = self.evidence_manifest
        else:
            if self.evidence_client is None:
                raise ManifestGateError("evidence mode requires a live manifest client")
            try:
                # The route binding source is normative and must be checked
                # immediately before the live observations are collected or
                # rebuilt.  This prevents a runtime replacement, omission, or
                # duplicate from being hidden by a stale derived map.
                _service_validate_bindings_entry()
            except Exception as exc:
                raise ManifestGateError(
                    "route contract binding source is invalid"
                ) from exc
            # Snapshot the physical audit before the read-only bootstrap.  A
            # returned manifest, completion flag, or observations-only proxy
            # is not trusted until it is tied to records produced by this
            # exact class-bound client during this call.
            try:
                before = tuple(self.evidence_client.physical_audit_records)
            except Exception as exc:
                raise ManifestGateError("physical audit snapshot could not be read") from exc
            probe = self.evidence_client.live_manifest_probe(
                self.evidence_manifest,
                force_auth=True,
                return_details=True,
            )
            try:
                after = tuple(self.evidence_client.physical_audit_records)
            except Exception as exc:
                raise ManifestGateError("physical audit snapshot could not be read") from exc
            if not _audit_snapshot_prefix_matches(before, after):
                raise ManifestGateError("physical audit snapshot was mutated during live probe")

            if not isinstance(probe, dict):
                raise ManifestGateError("live manifest probe result is not an object")
            # The only accepted result fields are the redacted observations
            # and an opaque token binding them to the internal audit snapshot.
            if set(probe) != {"observations", "audit_run_token"}:
                raise ManifestGateError("live manifest probe returned untrusted fields")
            observations = probe.get("observations")
            audit_run_token = probe.get("audit_run_token")
            if (
                not isinstance(observations, (list, tuple))
                or not observations
                or not isinstance(audit_run_token, str)
                or len(audit_run_token) != 32
                or any(character not in "0123456789abcdef" for character in audit_run_token)
            ):
                raise ManifestGateError("live manifest probe omitted its audit binding")

            physical = after[len(before) :]
            if not physical or any(
                not isinstance(record, dict)
                or record.get("audit_run_token") != audit_run_token
                for record in physical
            ):
                raise ManifestGateError("live manifest probe audit token does not bind its records")
            if len(physical) != len(observations):
                raise ManifestGateError("live manifest observation count disagrees with audit")

            redacted_physical = []
            for record in physical:
                redacted_physical.append(
                    _redacted_audit_projection(record, allow_audit_token=True)
                )
            redacted_observations = []
            for observation in observations:
                redacted_observations.append(_redacted_audit_projection(observation))
            if redacted_observations != redacted_physical:
                raise ManifestGateError(
                    "live manifest observations disagree with the physical audit snapshot"
                )

            observed_contracts = []
            for record in redacted_physical:
                result = record.get("result")
                category = record.get("contract_category")
                try:
                    _service_validate_binding_entry(
                        record.get("endpoint_category"),
                        category,
                        record.get("method"),
                        record.get("path_template"),
                    )
                except Exception as exc:
                    raise ManifestGateError(
                        "live manifest audit route binding is invalid"
                    ) from exc
                if result not in {"ok", "http_error", "protocol_error", "error"}:
                    raise ManifestGateError("live manifest audit contains a non-terminal record")
                if result != "ok":
                    raise ManifestGateError("live manifest bootstrap contains a failed request")
                if not isinstance(category, str):
                    raise ManifestGateError("live manifest audit route category is invalid")
                if category in observed_contracts:
                    raise ManifestGateError("live manifest bootstrap contains duplicate routes")
                observed_contracts.append(category)
            if set(observed_contracts) != _EVIDENCE_BOOTSTRAP_CONTRACTS or len(observed_contracts) != len(
                _EVIDENCE_BOOTSTRAP_CONTRACTS
            ):
                raise ManifestGateError("live manifest bootstrap routes are incomplete")

            session = getattr(self.evidence_client, "_session", None)
            headers = getattr(session, "headers", None) if session is not None else None
            access_token = getattr(self.evidence_client, "_access_token", None)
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

            # Use current runtime policy (TLS, upload limit and retry strategy)
            # from the concrete client's configuration, while retaining code,
            # dependency and unprobed write-route contracts from the approved
            # manifest.  The returned result is rebuilt locally and never
            # copied from a client-provided manifest field.
            try:
                _service_validate_bindings_entry()
                rebuilt_base = copy.deepcopy(self.evidence_manifest)
                rebuilt_base.update(runtime_contract_binding(self.evidence_client.config))
                value = manifest_from_observations(rebuilt_base, redacted_observations)
                value = validate_contract_manifest(value, evidence_mode=True)
            except Exception as exc:
                raise ManifestGateError(
                    "live manifest observations could not rebuild the route contracts"
                ) from exc
        if not isinstance(value, dict):
            raise ManifestGateError("live manifest probe did not return an object")
        return copy.deepcopy(value)

    def _start_evidence_gate(self) -> None:
        if not self.evidence_mode:
            return
        if self.evidence_gate is None:
            raise RuntimeError("evidence mode has no manifest gate")
        if self.evidence_gate is not self._evidence_gate_identity:
            raise ManifestGateError("evidence manifest gate is not owned by this service")
        if self._evidence_gate_started_by_service:
            if (
                self.evidence_gate.state != "started"
                or not self.evidence_gate._is_owned_by(self._evidence_gate_owner_token)
            ):
                self._reject_evidence_gate_owner(
                    "evidence manifest gate ownership was lost"
                )
            return
        if self.evidence_gate.state == "started":
            self._reject_evidence_gate_owner(
                "evidence manifest gate was started outside this service"
            )
        if self.evidence_gate.state != "new":
            raise ManifestGateError("evidence manifest gate is not startable")
        try:
            self.evidence_gate.start(
                self._current_evidence_manifest(),
                owner_token=self._evidence_gate_owner_token,
            )
            if not self.evidence_gate._is_owned_by(self._evidence_gate_owner_token):
                self._reject_evidence_gate_owner(
                    "evidence manifest gate did not record this service as owner"
                )
            self._evidence_gate_started_by_service = True
        except Exception as exc:
            self._mark_fail_closed("evidence manifest start gate failed")
            self.evidence_gate.fail_closed("evidence manifest start probe failed")
            if isinstance(exc, ManifestGateError):
                raise
            raise ManifestGateError("evidence manifest start gate failed") from exc

    def _finish_evidence_gate(self) -> None:
        if not self.evidence_mode or self.evidence_gate is None:
            return
        self._assert_evidence_gate_owner()
        if self.evidence_gate.state != "started":
            raise ManifestGateError("evidence manifest gate is not running")
        try:
            self.evidence_gate.finish(self._current_evidence_manifest())
        except Exception as exc:
            self._mark_fail_closed("evidence manifest end gate failed")
            self.evidence_gate.fail_closed("evidence manifest end probe failed")
            if isinstance(exc, ManifestGateError):
                raise
            raise ManifestGateError("evidence manifest end gate failed") from exc
        self._evidence_finished = True

    def _reject_evidence_gate_owner(self, reason: str) -> None:
        """Close an unowned/invalid gate without attempting any network call."""

        # Close both the currently attached gate and the original service
        # identity when an integration has replaced one of the references.
        # The latter prevents an old gate from remaining writable after a
        # caller swaps ``service.evidence_gate`` or a client's binding.
        gates = []
        for gate in (self.evidence_gate, self._evidence_gate_identity):
            if isinstance(gate, ManifestGate) and gate not in gates:
                gates.append(gate)
        for gate in gates:
            if gate.state != "finished":
                gate.fail_closed(reason)
        # This helper is also used before the local StateDB exists (the first
        # call to ``ensure_layout``), so persistence is deliberately left to
        # the normal post-initialization failure paths.
        raise ManifestGateError(reason)

    def _assert_evidence_gate_owner(self) -> None:
        """Require the service's own live gate before local/remote work."""

        if not self.evidence_mode:
            return
        _assert_service_route_resolver_integrity()
        gate = self.evidence_gate
        if gate is None or gate is not self._evidence_gate_identity:
            self._reject_evidence_gate_owner(
                "evidence manifest gate is not owned by this service"
            )
        if (
            self.evidence_client is not self._evidence_client_identity
            or self.transport is not self._evidence_transport_identity
            or getattr(self.evidence_client, "_manifest_gate", None) is not gate
            or getattr(self.transport, "_manifest_gate", None) is not gate
        ):
            self._reject_evidence_gate_owner(
                "evidence client or transport is not bound to the service gate"
            )
        if self._evidence_gate_started_by_service:
            if (
                gate.state != "started"
                or not gate._is_owned_by(self._evidence_gate_owner_token)
            ):
                self._reject_evidence_gate_owner(
                    "evidence manifest gate is no longer service-owned and running"
                )
            return
        if gate.state == "new":
            return
        if gate.state == "started":
            self._reject_evidence_gate_owner(
                "evidence manifest gate was started outside this service"
            )
        raise ManifestGateError("evidence manifest gate is not startable")

    def finish_evidence(self) -> None:
        """Run the live end probe and close the evidence gate explicitly.

        ``summary()`` deliberately never calls this method.  The run caller
        must establish normal completion before requesting the end probe.
        """
        self._assert_evidence_execution_binding()
        self._finish_evidence_gate()

    def now_utc_iso(self) -> str:
        return self._wall_now().replace(microsecond=0).isoformat().replace("+00:00", "Z")

    def wall_time_now(self) -> float:
        """Return the service wall-clock sample as UTC epoch seconds.

        External-only continuity needs a numeric wall sample taken alongside
        the monotonic sample.  Keep the service's configured wall clock (and
        its offset) as the source instead of making the runner guess from a
        rounded audit timestamp.
        """

        value = self._wall_now().timestamp()
        try:
            numeric = _strict_finite_number(value, "wall clock")
        except ValueError as exc:
            raise RuntimeError("wall clock returned an invalid value") from exc
        return numeric

    def now_utc_compact(self) -> str:
        return self._wall_now().strftime("%Y%m%dT%H%M%SZ")

    def now_local_iso(self) -> str:
        return self._wall_now().astimezone().replace(microsecond=0).isoformat()

    def _wall_now(self) -> datetime:
        value = self.wall_clock() if self.wall_clock is not None else datetime.now(timezone.utc)
        if not isinstance(value, datetime):
            raise ValueError("wall clock must return a datetime")
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc) + timedelta(milliseconds=self.clock_offset_ms)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        return conn

    @contextmanager
    def _closing_connection(self, *, immediate: bool = False):
        conn = sqlite3.connect(self.db_path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        try:
            if immediate:
                conn.execute("BEGIN IMMEDIATE")
            yield conn
        except BaseException:
            conn.rollback()
            raise
        else:
            conn.commit()
        finally:
            conn.close()

    def _init_db(self) -> None:
        if self.db_path.exists():
            self._assert_state_db_integrity()
        conn = sqlite3.connect(self.db_path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute("BEGIN IMMEDIATE")
            version = int(conn.execute("PRAGMA user_version").fetchone()[0])
            if version > SCHEMA_VERSION:
                raise StateMigrationError(
                    f"StateDB schema version {version} is newer than supported {SCHEMA_VERSION}"
                )
            self._migrate_schema(conn, version)
            self._validate_schema(conn)
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _assert_state_db_integrity(self) -> None:
        """Require SQLite's complete integrity check to return exactly ``ok``.

        This runs before migration/schema inspection when reusing an existing
        StateDB.  Any SQLite error, non-``ok`` result, or additional result
        row is a zero-budget fail-closed condition; a partial/healthy-looking
        prefix must never be treated as sufficient.
        """

        try:
            with closing(sqlite3.connect(self.db_path, timeout=30.0)) as conn, conn:
                rows = conn.execute("PRAGMA integrity_check").fetchall()
        except Exception as exc:
            raise StateMigrationError("StateDB integrity_check failed") from exc
        if rows != [("ok",)]:
            raise StateMigrationError("StateDB integrity_check was not exactly ok")

    def _migrate_schema(self, conn: sqlite3.Connection, version: int) -> None:
        """Run each schema step in the caller's one transaction."""
        current = version
        if current < 1:
            self._migration_v1(conn)
            self._set_user_version(conn, 1)
            current = 1
        if current < 2:
            self._migration_v2(conn)
            self._set_user_version(conn, 2)
            current = 2
        if current < 3:
            self._migration_v3(conn)
            self._set_user_version(conn, 3)
            current = 3
        if current < 4:
            self._migration_v4(conn)
            self._set_user_version(conn, 4)
            current = 4
        if current < 5:
            self._migration_v5(conn)
            self._set_user_version(conn, 5)
        else:
            # Keep v5's additive compatibility columns present for StateDBs
            # created before the external-recovery ACK markers were added.
            self._migration_v5(conn)

    @staticmethod
    def _set_user_version(conn: sqlite3.Connection, version: int) -> None:
        if not isinstance(version, int) or version < 0:
            raise StateMigrationError("invalid schema version")
        conn.execute(f"PRAGMA user_version = {version}")

    def _migration_v1(self, conn: sqlite3.Connection) -> None:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS sent_messages (
                message_id TEXT PRIMARY KEY,
                to_node TEXT NOT NULL,
                created_at TEXT NOT NULL,
                object_relpath TEXT NOT NULL,
                object_sha256 TEXT NOT NULL,
                object_size INTEGER NOT NULL,
                acked INTEGER NOT NULL DEFAULT 0,
                ack_received_at TEXT,
                rtt_ms REAL,
                sent_monotonic REAL,
                ack_observed_monotonic REAL,
                logical_message_id TEXT,
                attempt INTEGER NOT NULL DEFAULT 1,
                retry_of_message_id TEXT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS observed_messages (
                message_id TEXT PRIMARY KEY,
                from_node TEXT NOT NULL,
                to_node TEXT NOT NULL,
                created_at TEXT NOT NULL,
                file_path TEXT NOT NULL,
                object_relpath TEXT NOT NULL,
                object_sha256 TEXT NOT NULL,
                object_size INTEGER NOT NULL,
                first_seen_at TEXT NOT NULL,
                processed_ok INTEGER NOT NULL DEFAULT 0,
                last_error TEXT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS emitted_acks (
                message_id TEXT PRIMARY KEY,
                ack_id TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS observed_acks (
                ack_id TEXT PRIMARY KEY,
                for_message_id TEXT NOT NULL,
                from_node TEXT NOT NULL,
                to_node TEXT NOT NULL,
                created_at TEXT NOT NULL,
                observed_at TEXT NOT NULL,
                received_at TEXT,
                object_present INTEGER NOT NULL,
                object_sha256_ok INTEGER NOT NULL,
                observed_monotonic REAL
            )
            """
        )

    def _migration_v2(self, conn: sqlite3.Connection) -> None:
        columns = {
            "sent_messages": (
                ("sent_monotonic", "REAL"),
                ("ack_observed_monotonic", "REAL"),
                ("logical_message_id", "TEXT"),
                ("attempt", "INTEGER NOT NULL DEFAULT 1"),
                ("retry_of_message_id", "TEXT"),
                ("clock_generation", "TEXT"),
                ("ack_clock_generation", "TEXT"),
                ("rtt_basis", "TEXT"),
                ("observation_recovered", "INTEGER NOT NULL DEFAULT 0"),
                ("reanchor_generation", "TEXT"),
                ("reanchor_monotonic", "REAL"),
                ("reanchor_deadline_monotonic", "REAL"),
                ("reanchor_reason", "TEXT"),
            ),
            "observed_messages": (
                ("clock_generation", "TEXT"),
                ("first_seen_monotonic", "REAL"),
            ),
            "emitted_acks": (
                ("clock_generation", "TEXT"),
                ("ack_sha256", "TEXT"),
            ),
            "observed_acks": (
                ("clock_generation", "TEXT"),
                ("remote_clock_generation", "TEXT"),
                ("rtt_basis", "TEXT"),
                ("late_observation", "INTEGER NOT NULL DEFAULT 0"),
                ("accepted_for_recovery", "INTEGER NOT NULL DEFAULT 0"),
            ),
        }
        for table_name, table_columns in columns.items():
            for column_name, column_type in table_columns:
                self._ensure_column(conn, table_name, column_name, column_type)

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS state_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS clock_reanchor_audit (
                audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
                message_id TEXT NOT NULL,
                from_generation TEXT,
                to_generation TEXT NOT NULL,
                old_monotonic REAL,
                reanchor_monotonic REAL NOT NULL,
                reanchor_deadline_monotonic REAL NOT NULL,
                created_at TEXT NOT NULL,
                reason TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            UPDATE sent_messages
            SET rtt_basis = CASE
                WHEN sent_monotonic IS NOT NULL AND ack_observed_monotonic IS NOT NULL
                    THEN 'monotonic'
                ELSE 'legacy_wall_clock'
            END
            WHERE rtt_ms IS NOT NULL AND (rtt_basis IS NULL OR rtt_basis = '')
            """
        )

    def _migration_v3(self, conn: sqlite3.Connection) -> None:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS outbox (
                intent_id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                message_id TEXT,
                ack_id TEXT,
                relative_path TEXT NOT NULL UNIQUE,
                payload BLOB NOT NULL,
                sha256 TEXT NOT NULL,
                size INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                clock_generation TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                written_monotonic REAL,
                written_generation TEXT,
                observation_recovered INTEGER NOT NULL DEFAULT 0,
                result TEXT,
                error TEXT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS request_attempts (
                attempt_id TEXT PRIMARY KEY,
                operation TEXT NOT NULL,
                intent_id TEXT,
                side_effecting INTEGER NOT NULL DEFAULT 0,
                clock_generation TEXT NOT NULL,
                T_u_start REAL NOT NULL,
                T_u_status_confirm REAL,
                T_u_deadline REAL NOT NULL,
                request_class TEXT,
                result TEXT,
                status_confirm_result TEXT,
                error_type TEXT
            )
            """
        )

    def _migration_v4(self, conn: sqlite3.Connection) -> None:
        for column_name, column_type in (
            ("intent_id", "TEXT"),
            ("side_effecting", "INTEGER NOT NULL DEFAULT 0"),
        ):
            self._ensure_column(conn, "request_attempts", column_name, column_type)

    def _migration_v5(self, conn: sqlite3.Connection) -> None:
        """Create the independent raw HTTP audit tables atomically."""
        # v5 was already released before the external-recovery ACK boundary
        # gained explicit late/accepted markers.  Add these columns here as a
        # compatible in-place migration while keeping the public schema
        # version stable for existing StateDBs.
        self._ensure_column(
            conn, "observed_acks", "late_observation", "INTEGER NOT NULL DEFAULT 0"
        )
        self._ensure_column(
            conn, "observed_acks", "accepted_for_recovery", "INTEGER NOT NULL DEFAULT 0"
        )
        create_physical_audit_schema(conn)

    def _validate_schema(self, conn: sqlite3.Connection) -> None:
        expected = {
            "state_meta": {"key", "value"},
            "sent_messages": {
                "message_id", "to_node", "created_at", "object_relpath", "object_sha256",
                "object_size", "acked", "rtt_ms", "clock_generation", "ack_clock_generation",
                "rtt_basis", "reanchor_generation", "reanchor_monotonic", "reanchor_deadline_monotonic",
            },
            "observed_messages": {"message_id", "clock_generation"},
            "emitted_acks": {"message_id", "ack_id", "clock_generation"},
            "observed_acks": {
                "ack_id", "clock_generation", "remote_clock_generation", "rtt_basis",
                "late_observation", "accepted_for_recovery",
            },
            "outbox": {"intent_id", "kind", "relative_path", "payload", "sha256", "status"},
            "request_attempts": {
                "attempt_id", "operation", "intent_id", "side_effecting", "clock_generation",
                "T_u_start", "T_u_status_confirm", "T_u_deadline", "request_class",
            },
            PHYSICAL_AUDIT_TABLE: PHYSICAL_AUDIT_COLUMNS,
            LOGICAL_PROBE_TABLE: LOGICAL_PROBE_COLUMNS,
            CONTROLLED_EVENT_TABLE: CONTROLLED_EVENT_COLUMNS,
        }
        for table_name, required in expected.items():
            columns = {row["name"] for row in conn.execute(f"PRAGMA table_info({table_name})")}
            if not required.issubset(columns):
                missing = ", ".join(sorted(required - columns))
                raise StateMigrationError(f"StateDB table {table_name} is missing columns: {missing}")

    @staticmethod
    def _ensure_column(
        conn: sqlite3.Connection, table_name: str, column_name: str, column_type: str
    ) -> None:
        rows = conn.execute(f"PRAGMA table_info({table_name})").fetchall()
        existing = {row["name"] for row in rows}
        if column_name not in existing:
            conn.execute(f"ALTER TABLE {table_name} ADD COLUMN {column_name} {column_type}")

    def _prepare_clock_generation(self) -> None:
        with self._closing_connection(immediate=True) as conn:
            current = conn.execute(
                "SELECT value FROM state_meta WHERE key = 'clock_generation'"
            ).fetchone()
            previous_generation = current["value"] if current else None
            if previous_generation is None:
                conn.execute(
                    "INSERT INTO state_meta (key, value) VALUES ('clock_generation', ?)",
                    (self.clock_generation,),
                )
                pending_count = conn.execute(
                    "SELECT COUNT(*) FROM sent_messages WHERE acked = 0"
                ).fetchone()[0]
                if pending_count:
                    # A legacy database can have pending rows but no persisted
                    # generation key.  Treat this first key creation as a
                    # process boundary and give every pending row a complete
                    # 600-second reanchor window.
                    reanchor_at = self._monotonic_now()
                    self._reanchor_pending_locked(
                        conn,
                        previous_generation=previous_generation,
                        reanchor_at=reanchor_at,
                        reason="state_meta_initialized",
                        force=True,
                    )
            elif previous_generation != self.clock_generation:
                reanchor_at = self._monotonic_now()
                conn.execute(
                    "UPDATE state_meta SET value = ? WHERE key = 'clock_generation'",
                    (self.clock_generation,),
                )
                self._reanchor_pending_locked(
                    conn,
                    previous_generation=previous_generation,
                    reanchor_at=reanchor_at,
                )
            run_status = conn.execute(
                "SELECT value FROM state_meta WHERE key = 'run_status'"
            ).fetchone()
            self._run_fail_closed = bool(
                run_status and run_status["value"] == "fail_closed"
            )

    def _reanchor_pending_locked(
        self,
        conn: sqlite3.Connection,
        *,
        previous_generation: Optional[str],
        reanchor_at: float,
        reason: str = "clock_generation_changed",
        force: bool = False,
    ) -> None:
        deadline = reanchor_at + REANCHOR_WAIT_SECONDS
        rows = conn.execute(
            """
            SELECT message_id, clock_generation, sent_monotonic, reanchor_generation
            FROM sent_messages WHERE acked = 0
            """
        ).fetchall()
        for row in rows:
            if not force and row["reanchor_generation"] == self.clock_generation:
                continue
            conn.execute(
                """
                UPDATE sent_messages
                    SET reanchor_generation = ?, reanchor_monotonic = ?,
                    reanchor_deadline_monotonic = ?, reanchor_reason = ?
                WHERE message_id = ?
                """,
                (self.clock_generation, reanchor_at, deadline, reason, row["message_id"]),
            )
            conn.execute(
                """
                INSERT INTO clock_reanchor_audit (
                    message_id, from_generation, to_generation, old_monotonic,
                    reanchor_monotonic, reanchor_deadline_monotonic, created_at, reason
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    row["message_id"], row["clock_generation"] or previous_generation,
                    self.clock_generation, row["sent_monotonic"], reanchor_at, deadline,
                    self.now_utc_iso(), reason,
                ),
            )

    @staticmethod
    def _set_fail_closed_locked(conn: sqlite3.Connection, reason: str) -> None:
        conn.execute(
            "INSERT OR IGNORE INTO state_meta (key, value) VALUES ('run_status', 'fail_closed')"
        )
        conn.execute(
            "INSERT OR IGNORE INTO state_meta (key, value) VALUES ('fail_closed_reason', ?)",
            (str(reason),),
        )

    def _mark_fail_closed(self, reason: str) -> None:
        with self._closing_connection(immediate=True) as conn:
            self._set_fail_closed_locked(conn, reason)
        self._run_fail_closed = True

    def _is_fail_closed(self) -> bool:
        if self._run_fail_closed:
            return True
        with self._closing_connection() as conn:
            row = conn.execute(
                "SELECT value FROM state_meta WHERE key = 'run_status'"
            ).fetchone()
        self._run_fail_closed = bool(row and row["value"] == "fail_closed")
        return self._run_fail_closed

    def _has_pending_unknown_outbox(self) -> bool:
        with self._closing_connection() as conn:
            row = conn.execute(
                """
                SELECT 1
                FROM outbox
                JOIN request_attempts ON request_attempts.intent_id = outbox.intent_id
                WHERE outbox.status != 'completed'
                  AND request_attempts.request_class = 'U_unknown'
                LIMIT 1
                """
            ).fetchone()
        return row is not None

    def _assert_run_open(self) -> None:
        if self._is_fail_closed():
            raise RuntimeError("run is fail-closed")
        if self.evidence_mode and (
            self.evidence_gate is None or not self.evidence_gate.can_probe_write
        ):
            raise RuntimeError("evidence manifest gate is not open")

    def send_probe(self, peer_node: str, payload_size: int) -> Dict[str, object]:
        peer_node = safe_node_id(peer_node)
        if isinstance(payload_size, bool) or not isinstance(payload_size, int) or payload_size < 256:
            raise ValueError("payload_size must be an integer >= 256")
        self.ensure_layout()
        self._assert_run_open()
        started_at = self._monotonic_now()
        created_at = self.now_utc_iso()
        # The sequence read and increment must share the same RESERVED lock as
        # the outbox insert.  A deferred transaction permits two processes to
        # observe the same next value before either writes it.
        with self._closing_connection(immediate=True) as conn:
            sequence = self._next_sequence_locked(conn, "next_message_sequence")
            message_id = f"{self.now_utc_compact()}-{self.node_id}-{sequence:08d}"
            payload = format_payload(message_id, self.node_id, peer_node, payload_size)
            self._insert_probe_intent_locked(
                conn, peer_node=peer_node, payload=payload, message_id=message_id,
                logical_message_id=message_id, attempt=1, retry_of_message_id=None,
                created_at=created_at,
            )
        return self._reconcile_probe_operation(message_id, started_at=started_at)

    def retry_probe(self, original_message_id: str) -> Dict[str, object]:
        # This preflight is intentionally before ensure_layout and every
        # transport/request-attempt call.  In particular, an ACKed original
        # must be rejected without even touching the remote layout.
        original, existing = self._retry_preflight(original_message_id)
        self._assert_run_open()
        self.ensure_layout()
        original, existing = self._retry_preflight(original_message_id)
        self._assert_run_open()
        if existing:
            with self._closing_connection() as conn:
                return self._retry_result_from_sent_locked(
                    conn, original_message_id, original, existing
                )

        original_object_path = f"protocol_v1/{original['object_relpath']}"
        payload = self._transport_call(
            "transport.read_bytes", self.transport.read_bytes, original_object_path,
            intent_id=f"probe:{original_message_id}:object",
        )
        if not isinstance(payload, bytes):
            raise RuntimeError("original probe object did not return bytes")
        if len(payload) != int(original["object_size"]):
            raise RuntimeError("original probe object size changed before retry")
        if hashlib.sha256(payload).hexdigest() != str(original["object_sha256"]):
            raise RuntimeError("original probe object hash changed before retry")
        retry_message_id = f"{original_message_id}-retry2"
        retry_created = True
        started_at = self._monotonic_now()
        created_at = self.now_utc_iso()
        with self._closing_connection(immediate=True) as conn:
            # Re-check the ACK and retry marker while holding the write lock.
            # This closes the race between two retry callers (and between a
            # retry caller and an ACK processor).
            original = conn.execute(
                """
                SELECT message_id, to_node, object_relpath, object_sha256, object_size,
                       logical_message_id, attempt, acked
                FROM sent_messages WHERE message_id = ?
                """, (original_message_id,)
            ).fetchone()
            if original is None:
                raise ValueError(f"unknown sent message: {original_message_id}")
            if int(original["attempt"] or 1) != 1:
                raise ValueError("only an original probe can be retried")
            if int(original["acked"] or 0) != 0:
                raise ValueError("cannot retry an acknowledged probe")
            existing = conn.execute(
                """
                SELECT message_id, object_relpath, logical_message_id, attempt,
                       sent_monotonic, clock_generation
                FROM sent_messages WHERE retry_of_message_id = ?
                ORDER BY attempt LIMIT 1
                """, (original_message_id,)
            ).fetchone()
            if existing:
                return self._retry_result_from_sent_locked(
                    conn, original_message_id, original, existing
                )
            existing_intent = conn.execute(
                """
                SELECT message_id FROM outbox
                WHERE intent_id = ? OR intent_id = ?
                ORDER BY intent_id LIMIT 1
                """,
                (f"probe:{retry_message_id}:object", f"probe:{retry_message_id}:message"),
            ).fetchone()
            if existing_intent:
                # A prior caller may have committed the immutable intent but
                # crashed before materialising sent_messages.  Reconcile it
                # outside this transaction and return the same artifact.
                retry_message_id = str(existing_intent["message_id"] or retry_message_id)
                retry_created = False
            else:
                self._insert_probe_intent_locked(
                    conn, peer_node=str(original["to_node"]), payload=payload,
                    message_id=retry_message_id,
                    logical_message_id=str(original["logical_message_id"] or original_message_id),
                    attempt=2, retry_of_message_id=original_message_id, created_at=created_at,
                )
        return self._reconcile_probe_operation(
            retry_message_id, started_at=started_at, created=retry_created
        )

    def _retry_preflight(
        self, original_message_id: str
    ) -> Tuple[sqlite3.Row, Optional[sqlite3.Row]]:
        """Validate a retry target before startup or any remote operation."""
        if not isinstance(original_message_id, str) or not original_message_id:
            raise ValueError(f"unknown sent message: {original_message_id}")
        if not self.db_path.exists():
            raise ValueError(f"unknown sent message: {original_message_id}")
        try:
            with self._closing_connection(immediate=True) as conn:
                original = conn.execute(
                    """
                    SELECT message_id, to_node, object_relpath, object_sha256, object_size,
                           logical_message_id, attempt, acked
                    FROM sent_messages WHERE message_id = ?
                    """, (original_message_id,)
                ).fetchone()
                if original is None:
                    raise ValueError(f"unknown sent message: {original_message_id}")
                if int(original["attempt"] or 1) != 1:
                    raise ValueError("only an original probe can be retried")
                if int(original["acked"] or 0) != 0:
                    # Retrying an already ACKed logical probe is rejected as
                    # an idempotent no-op, including after a restart.
                    raise ValueError("cannot retry an acknowledged probe")
                existing = conn.execute(
                    """
                    SELECT message_id, object_relpath, logical_message_id, attempt,
                           sent_monotonic, clock_generation
                    FROM sent_messages WHERE retry_of_message_id = ?
                    ORDER BY attempt LIMIT 1
                    """, (original_message_id,)
                ).fetchone()
                return original, existing
        except sqlite3.OperationalError as exc:
            raise RuntimeError("retry preflight could not inspect StateDB") from exc

    def _retry_result_from_sent_locked(
        self,
        conn: sqlite3.Connection,
        original_message_id: str,
        original: sqlite3.Row,
        existing: sqlite3.Row,
    ) -> Dict[str, object]:
        message_id = str(existing["message_id"])
        return {
            "message_id": message_id,
            "message_path": f"{self.messages_dir}/msg-{message_id}.json",
            "object_path": f"protocol_v1/{existing['object_relpath']}",
            "logical_message_id": existing["logical_message_id"] or original_message_id,
            "attempt": int(existing["attempt"] or 2), "created": False,
            "monotonic_sent_at": existing["sent_monotonic"],
            "clock_generation": existing["clock_generation"],
        }

    def retry_pending_probes(self, older_than_seconds: float) -> List[Dict[str, object]]:
        threshold = _strict_finite_number(
            older_than_seconds, "older_than_seconds", nonnegative=True
        )
        self.ensure_layout()
        self._assert_run_open()
        now_monotonic = self._monotonic_now()
        with self._closing_connection() as conn:
            rows = conn.execute(
                """
                SELECT original.message_id, original.sent_monotonic, original.clock_generation,
                       original.reanchor_generation, original.reanchor_monotonic,
                       original.reanchor_deadline_monotonic
                FROM sent_messages AS original
                WHERE original.acked = 0 AND COALESCE(original.attempt, 1) = 1
                  AND NOT EXISTS (
                    SELECT 1 FROM sent_messages AS retry
                    WHERE retry.retry_of_message_id = original.message_id
                  )
                ORDER BY original.message_id
                """
            ).fetchall()
        due_message_ids: List[str] = []
        for row in rows:
            if row["reanchor_generation"] is not None:
                if row["reanchor_generation"] != self.clock_generation:
                    raise RuntimeError("pending probe has an unhandled clock generation")
                base = row["reanchor_monotonic"]
                deadline = row["reanchor_deadline_monotonic"]
                if base is None or deadline is None:
                    raise RuntimeError("pending probe is missing clock reanchor observation")
                # Never compare a raw monotonic value from a previous process.
                if now_monotonic < float(deadline) or now_monotonic - float(base) < threshold:
                    continue
                due_message_ids.append(str(row["message_id"]))
                continue
            if row["clock_generation"] != self.clock_generation:
                raise RuntimeError("pending probe is missing clock reanchor")
            sent_monotonic = row["sent_monotonic"]
            if sent_monotonic is None:
                raise RuntimeError("pending probe is missing monotonic send observation")
            age = now_monotonic - float(sent_monotonic)
            if age < 0:
                raise RuntimeError("monotonic clock is earlier than persisted send observation")
            if age >= threshold:
                due_message_ids.append(str(row["message_id"]))
        return [self.retry_probe(message_id) for message_id in due_message_ids]

    def _insert_probe_intent_locked(
        self, conn: sqlite3.Connection, *, peer_node: str, payload: bytes,
        message_id: str, logical_message_id: str, attempt: int,
        retry_of_message_id: Optional[str], created_at: str,
    ) -> None:
        payload_sha256 = hashlib.sha256(payload).hexdigest()
        object_name = f"obj-{message_id}-{len(payload)}-{payload_sha256[:8]}"
        if attempt > 1:
            object_name = f"obj-{message_id}-retry{attempt}-{len(payload)}-{payload_sha256[:8]}"
        object_relpath = f"objects/{object_name}"
        message_relpath = f"{self.messages_dir}/msg-{message_id}.json"
        message: Dict[str, object] = {
            "protocol": PROTOCOL_NAME, "message_type": "probe", "message_id": message_id,
            "from_node": self.node_id, "to_node": peer_node, "created_at": created_at,
            "clock_generation": self.clock_generation, "logical_message_id": logical_message_id,
            "attempt": attempt,
            "object": {
                "relative_path": object_relpath, "sha256": payload_sha256,
                "size": len(payload), "content_type": "text/plain",
            },
        }
        message.update(self._protocol_run_identity())
        if retry_of_message_id is not None:
            message["retry_of_message_id"] = retry_of_message_id
        object_intent = f"probe:{message_id}:object"
        message_intent = f"probe:{message_id}:message"
        self._insert_outbox_locked(
            conn, intent_id=object_intent, kind="object", message_id=message_id,
            ack_id=None, relative_path=f"{self.objects_dir}/{object_name}", payload=payload,
            created_at=created_at,
        )
        self._insert_outbox_locked(
            conn, intent_id=message_intent, kind="message", message_id=message_id,
            ack_id=None, relative_path=message_relpath, payload=encode_json(message),
            created_at=created_at,
        )

    def _insert_outbox_locked(
        self, conn: sqlite3.Connection, *, intent_id: str, kind: str,
        message_id: Optional[str], ack_id: Optional[str], relative_path: str,
        payload: bytes, created_at: str,
    ) -> None:
        if kind not in ("object", "message", "ack"):
            raise ValueError(f"unsupported outbox kind: {kind}")
        digest = hashlib.sha256(payload).hexdigest()
        existing = conn.execute(
            "SELECT sha256, size FROM outbox WHERE intent_id = ?", (intent_id,)
        ).fetchone()
        if existing:
            if existing["sha256"] != digest or int(existing["size"]) != len(payload):
                raise RuntimeError(f"outbox intent conflicts with existing content: {intent_id}")
            return
        conn.execute(
            """
            INSERT INTO outbox (
                intent_id, kind, message_id, ack_id, relative_path, payload,
                sha256, size, created_at, clock_generation
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                intent_id, kind, message_id, ack_id, validate_relative_path(relative_path),
                payload, digest, len(payload), created_at, self.clock_generation,
            ),
        )

    def _reconcile_probe_operation(
        self, message_id: str, *, started_at: float, created: bool = True
    ) -> Dict[str, object]:
        self._reconcile_outbox(operation_message_id=message_id)
        with self._closing_connection() as conn:
            row = conn.execute(
                """
                SELECT message_id, object_relpath, object_sha256, logical_message_id,
                       attempt, sent_monotonic, clock_generation
                FROM sent_messages WHERE message_id = ?
                """, (message_id,)
            ).fetchone()
        if not row:
            raise RuntimeError(f"probe intent was not reconciled: {message_id}")
        return {
            "message_id": message_id,
            "message_path": f"{self.messages_dir}/msg-{message_id}.json",
            "object_path": f"protocol_v1/{row['object_relpath']}",
            "sha256": row["object_sha256"], "logical_message_id": row["logical_message_id"] or message_id,
            "attempt": int(row["attempt"] or 1), "created": created,
            "monotonic_started_at": started_at, "monotonic_sent_at": row["sent_monotonic"],
            "clock_generation": row["clock_generation"],
        }

    def _reconcile_outbox(self, operation_message_id: Optional[str] = None) -> None:
        with self._closing_connection() as conn:
            if operation_message_id is None:
                rows = conn.execute(
                    """
                    SELECT * FROM outbox WHERE status != 'completed'
                    ORDER BY CASE kind WHEN 'object' THEN 1 WHEN 'message' THEN 2 ELSE 3 END,
                             intent_id
                    """
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM outbox WHERE status != 'completed' AND message_id = ?
                    ORDER BY CASE kind WHEN 'object' THEN 1 WHEN 'message' THEN 2 ELSE 3 END,
                             intent_id
                    """, (operation_message_id,)
                ).fetchall()
        for row in rows:
            # Once this StateDB is fail-closed, never fill a different
            # pending intent.  The only exception is the intent carrying the
            # original U_unknown attempt, which is handled below using
            # read-only observation.
            if (
                self._is_fail_closed()
                and not self._intent_has_unknown_attempt(str(row["intent_id"]))
            ):
                continue
            self._reconcile_outbox_intent(row)
        with self._closing_connection() as conn:
            if operation_message_id is None:
                operation_ids = [
                    item[0] for item in conn.execute(
                        "SELECT DISTINCT message_id FROM outbox WHERE status = 'written' AND message_id IS NOT NULL"
                    ).fetchall()
                ]
            else:
                operation_ids = [operation_message_id]
        for message_id in operation_ids:
            self._finalize_probe_outbox(message_id)
            self._finalize_ack_outbox(message_id)

    def _reconcile_outbox_intent(self, row: sqlite3.Row) -> None:
        if row["status"] == "completed":
            return
        relative_path = str(row["relative_path"])
        try:
            safe_relative_path = validate_relative_path(relative_path)
        except Exception as exc:
            self._mark_fail_closed("outbox intent has an unsafe relative path")
            raise RuntimeError(f"outbox intent path is unsafe: {relative_path!r}") from exc
        if safe_relative_path != relative_path:
            self._mark_fail_closed("outbox intent path is not canonical")
            raise RuntimeError(f"outbox intent path is not canonical: {relative_path!r}")
        expected = bytes(row["payload"])
        expected_digest = str(row["sha256"])
        if len(expected) != int(row["size"]) or hashlib.sha256(expected).hexdigest() != expected_digest:
            raise RuntimeError(f"outbox intent content is corrupt: {row['intent_id']}")
        intent_id = str(row["intent_id"])
        if self._intent_has_unknown_attempt(intent_id):
            self._reconcile_unknown_outbox_intent(
                row, safe_relative_path=safe_relative_path, expected=expected,
                expected_digest=expected_digest,
            )
            return
        exists = self._transport_call(
            "transport.exists", self.transport.exists, safe_relative_path, intent_id=intent_id,
            success_result="reconciliation_probe",
        )
        recovered = int(row["observation_recovered"] or 0)
        written_monotonic = row["written_monotonic"]
        written_generation = row["written_generation"]
        if exists:
            try:
                actual = self._transport_call(
                    "transport.read_bytes", self.transport.read_bytes, safe_relative_path,
                    intent_id=intent_id, success_result="reconciliation_read",
                )
            except Exception as exc:
                raise RuntimeError(f"remote outbox item is unreadable: {relative_path}") from exc
            if not isinstance(actual, bytes):
                raise RuntimeError(f"remote outbox item is not bytes: {relative_path}")
            if len(actual) != len(expected) or hashlib.sha256(actual).hexdigest() != expected_digest:
                raise RuntimeError(f"remote outbox item conflicts with intent: {relative_path}")
            if written_monotonic is None:
                recovered = 1
                written_monotonic = self._monotonic_now()
                written_generation = self.clock_generation
        else:
            written_monotonic, written_generation, recovered = self._write_outbox_bytes(
                row, expected
            )
        with self._closing_connection() as conn:
            conn.execute(
                """
                UPDATE outbox
                SET status = 'written', written_monotonic = ?, written_generation = ?,
                    observation_recovered = ?,
                    result = ?, error = NULL
                WHERE intent_id = ? AND status != 'completed'
                """,
                (
                    written_monotonic, written_generation, recovered,
                    "remote_verified_recovered" if recovered else "remote_verified",
                    row["intent_id"],
                ),
            )

    def _intent_has_unknown_attempt(self, intent_id: str) -> bool:
        with self._closing_connection() as conn:
            row = conn.execute(
                """
                SELECT 1 FROM request_attempts
                WHERE intent_id = ? AND request_class = 'U_unknown'
                LIMIT 1
                """,
                (intent_id,),
            ).fetchone()
        return row is not None

    def _reconcile_unknown_outbox_intent(
        self,
        row: sqlite3.Row,
        *,
        safe_relative_path: str,
        expected: bytes,
        expected_digest: str,
    ) -> None:
        """Observe an unknown side-effect outcome without ever replaying it."""
        intent_id = str(row["intent_id"])
        try:
            exists = self._transport_call(
                "transport.exists", self.transport.exists, safe_relative_path,
                intent_id=intent_id, success_result="reconciliation_probe",
            )
        except Exception as exc:
            self._record_unknown_reconciliation(
                intent_id, result="remote_status_uncertain", error=exc
            )
            self._mark_fail_closed(
                f"unknown side-effecting request {intent_id} could not be confirmed"
            )
            raise RuntimeError(
                f"unknown outbox item could not be confirmed: {safe_relative_path}"
            ) from exc

        if not isinstance(exists, bool):
            error = RuntimeError("transport.exists returned a non-boolean result")
            self._record_unknown_reconciliation(
                intent_id, result="remote_status_uncertain", error=error
            )
            self._mark_fail_closed(
                f"unknown side-effecting request {intent_id} returned an uncertain status"
            )
            raise error

        if not exists:
            # False is a confirmed absence for this deterministic key.  It is
            # deliberately left pending so later restarts can re-observe it;
            # no replacement write is allowed after U_unknown.
            self._record_unknown_reconciliation(
                intent_id, result="remote_absent_confirmed", error=None
            )
            self._mark_fail_closed(
                f"unknown side-effecting request {intent_id} was confirmed absent"
            )
            return

        try:
            actual = self._transport_call(
                "transport.read_bytes", self.transport.read_bytes, safe_relative_path,
                intent_id=intent_id, success_result="reconciliation_read",
            )
        except Exception as exc:
            self._record_unknown_reconciliation(
                intent_id, result="remote_status_uncertain", error=exc
            )
            self._mark_fail_closed(
                f"unknown side-effecting request {intent_id} could not be read"
            )
            raise RuntimeError(
                f"unknown outbox item is unreadable: {safe_relative_path}"
            ) from exc

        if (
            not isinstance(actual, bytes)
            or len(actual) != len(expected)
            or hashlib.sha256(actual).hexdigest() != expected_digest
        ):
            error = RuntimeError(f"remote outbox item conflicts with intent: {safe_relative_path}")
            self._record_unknown_reconciliation(
                intent_id, result="remote_conflict", error=error
            )
            self._mark_fail_closed(
                f"unknown side-effecting request {intent_id} has conflicting content"
            )
            raise error

        written_monotonic = row["written_monotonic"]
        written_generation = row["written_generation"]
        if written_monotonic is None:
            written_monotonic = self._monotonic_now()
            written_generation = self.clock_generation
        with self._closing_connection() as conn:
            conn.execute(
                """
                UPDATE outbox
                SET status = 'written', written_monotonic = ?, written_generation = ?,
                    observation_recovered = 1,
                    result = 'remote_verified_recovered', error = NULL
                WHERE intent_id = ? AND status != 'completed'
                """,
                (written_monotonic, written_generation, intent_id),
            )
        # A confirmed present value can complete the local bookkeeping, but
        # the original unknown outcome remains a zero-budget fail-closed run.
        self._mark_fail_closed(
            f"unknown side-effecting request {intent_id} was confirmed present"
        )

    def _record_unknown_reconciliation(
        self, intent_id: str, *, result: str, error: Optional[BaseException]
    ) -> None:
        with self._closing_connection() as conn:
            conn.execute(
                """
                UPDATE outbox
                SET result = ?, error = ?
                WHERE intent_id = ? AND status != 'completed'
                """,
                (result, type(error).__name__ if error is not None else None, intent_id),
            )

    def _write_outbox_bytes(
        self, row: sqlite3.Row, expected: bytes
    ) -> Tuple[float, str, int]:
        """Write one immutable intent and audit a same-name race safely."""
        intent_id = str(row["intent_id"])
        relative_path = str(row["relative_path"])
        attempt_id, _ = self._begin_request_attempt(
            "transport.write_bytes", intent_id=intent_id, side_effecting=True
        )
        before_http_attempts: Tuple[str, ...] = ()
        physical_attempt_ids: Tuple[str, ...] = ()
        physical_scope_started = False
        if self._http_audit_sink is not None:
            try:
                # ``write_bytes`` is the logical probe's side-effecting
                # boundary.  Snapshot the durable HTTP IDs immediately
                # before it so the subsequent successful upload can be
                # bound to exactly the physical attempt(s) it produced.
                before_http_attempts = self._http_audit_sink.attempt_ids()
            except Exception as exc:
                if self.evidence_mode:
                    self._finish_request_attempt(
                        attempt_id, request_class="other_zero", error=exc
                    )
                    self._mark_fail_closed("physical HTTP audit snapshot failed")
                    raise RuntimeError("physical HTTP audit snapshot failed") from exc
        if self.evidence_mode:
            client = getattr(self.transport, "client", None)
            begin_scope = getattr(client, "begin_physical_audit_scope", None)
            if not callable(begin_scope):
                self._finish_request_attempt(
                    attempt_id,
                    request_class="other_zero",
                    error=RuntimeError("physical HTTP audit scope is unavailable"),
                )
                self._mark_fail_closed("physical HTTP audit scope is unavailable")
                raise RuntimeError("physical HTTP audit scope is unavailable")
            try:
                begin_scope()
                physical_scope_started = True
            except Exception as exc:
                self._finish_request_attempt(
                    attempt_id, request_class="other_zero", error=exc
                )
                self._mark_fail_closed("physical HTTP audit scope could not start")
                raise RuntimeError("physical HTTP audit scope could not start") from exc
        try:
            self.transport.write_bytes(relative_path, expected)
        except FileExistsError as exc:
            if physical_scope_started:
                try:
                    physical_attempt_ids = tuple(
                        getattr(self.transport.client, "end_physical_audit_scope")()
                    )
                except Exception as scope_exc:
                    self._mark_fail_closed("physical HTTP audit scope could not close")
                    raise RuntimeError("physical HTTP audit scope could not close") from scope_exc
            # A remote writer can win the exists-then-write race.  Only an
            # exact immutable-content match is a recovery observation; any
            # other result remains a zero-budget failure.
            try:
                actual = self._transport_call(
                    "transport.read_bytes", self.transport.read_bytes, relative_path,
                    intent_id=intent_id, success_result="reconciliation_read",
                )
            except Exception as read_exc:
                self._finish_request_attempt(
                    attempt_id,
                    request_class="other_zero",
                    result="remote_conflict_unverified",
                    error=exc,
                )
                self._mark_fail_closed("same-name write race could not be reconciled")
                raise RuntimeError(
                    f"remote outbox item race could not be reconciled: {relative_path}"
                ) from read_exc
            if (
                not isinstance(actual, bytes)
                or len(actual) != len(expected)
                or hashlib.sha256(actual).hexdigest() != hashlib.sha256(expected).hexdigest()
            ):
                self._finish_request_attempt(
                    attempt_id,
                    request_class="other_zero",
                    result="remote_conflict",
                    error=exc,
                )
                self._mark_fail_closed("same-name write race has conflicting content")
                raise RuntimeError(f"remote outbox item conflicts with intent: {relative_path}")
            written_at = self._monotonic_now()
            self._finish_request_attempt(
                attempt_id,
                request_class="success",
                result="recovered_observation",
                status_confirm_result="present_valid",
            )
            return written_at, self.clock_generation, 1
        except Exception as exc:
            if physical_scope_started:
                try:
                    physical_attempt_ids = tuple(
                        getattr(self.transport.client, "end_physical_audit_scope")()
                    )
                except Exception as scope_exc:
                    self._mark_fail_closed("physical HTTP audit scope could not close")
                    raise RuntimeError("physical HTTP audit scope could not close") from scope_exc
            request_class = self._classify_exception(exc, side_effecting=True)
            self._finish_request_attempt(
                attempt_id, request_class=request_class, error=exc
            )
            if request_class == "U_unknown":
                self._mark_fail_closed(
                    f"side-effecting request {intent_id} ended without a confirmed response"
                )
            raise
        else:
            if physical_scope_started:
                try:
                    physical_attempt_ids = tuple(
                        getattr(self.transport.client, "end_physical_audit_scope")()
                    )
                except Exception as scope_exc:
                    self._finish_request_attempt(
                        attempt_id, request_class="other_zero", error=scope_exc
                    )
                    self._mark_fail_closed("physical HTTP audit scope could not close")
                    raise RuntimeError("physical HTTP audit scope could not close") from scope_exc
            written_at = self._monotonic_now()
            if self.evidence_mode:
                try:
                    logical_probe_id = self._logical_probe_id_for_intent(intent_id)
                    self._link_probe_upload_attempt(
                        intent_id,
                        before_http_attempts,
                        logical_probe_id=logical_probe_id,
                        candidate_attempt_ids=physical_attempt_ids,
                    )
                except Exception as exc:
                    self._finish_request_attempt(
                        attempt_id, request_class="other_zero", error=exc
                    )
                    self._mark_fail_closed("logical probe upload binding failed")
                    raise RuntimeError("logical probe upload binding failed") from exc
            self._finish_request_attempt(
                attempt_id,
                request_class="success",
                result="remote_verified",
                status_confirm_result="completed",
            )
            return written_at, self.clock_generation, 0

    def _finalize_probe_outbox(self, message_id: str) -> None:
        if not message_id:
            return
        with self._closing_connection(immediate=True) as conn:
            rows = conn.execute(
                "SELECT * FROM outbox WHERE message_id = ? ORDER BY kind", (message_id,)
            ).fetchall()
            if not rows or any(row["kind"] not in ("object", "message") for row in rows):
                return
            if any(row["status"] != "written" for row in rows):
                return
            message_row = next((row for row in rows if row["kind"] == "message"), None)
            object_row = next((row for row in rows if row["kind"] == "object"), None)
            if message_row is None or object_row is None:
                return
            message = decode_json(bytes(message_row["payload"]))
            obj = message.get("object")
            if not isinstance(obj, dict):
                raise RuntimeError(f"probe message intent is malformed: {message_id}")
            sent_existing = conn.execute(
                "SELECT * FROM sent_messages WHERE message_id = ?", (message_id,)
            ).fetchone()
            sent_monotonic = message_row["written_monotonic"]
            sent_generation = message_row["written_generation"] or message_row["clock_generation"]
            recovered = int(message_row["observation_recovered"] or 0)
            values = (
                str(message["to_node"]), str(message["created_at"]), str(obj["relative_path"]),
                str(obj["sha256"]), int(obj["size"]),
                str(message.get("logical_message_id") or message_id), int(message.get("attempt") or 1),
                message.get("retry_of_message_id"), sent_generation, sent_monotonic, recovered,
            )
            if sent_existing is None:
                conn.execute(
                    """
                    INSERT INTO sent_messages (
                        message_id, to_node, created_at, object_relpath, object_sha256,
                        object_size, logical_message_id, attempt, retry_of_message_id,
                        clock_generation, sent_monotonic, observation_recovered
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """, (message_id,) + values
                )
            elif (
                sent_existing["object_relpath"] != values[2]
                or sent_existing["object_sha256"] != values[3]
                or int(sent_existing["object_size"]) != values[4]
            ):
                raise RuntimeError(f"sent message conflicts with outbox intent: {message_id}")
            conn.execute(
                "UPDATE outbox SET status = 'completed', result = 'state_committed' WHERE message_id = ?",
                (message_id,),
            )

    def _finalize_ack_outbox(self, message_id: str) -> None:
        if not message_id:
            return
        with self._closing_connection(immediate=True) as conn:
            rows = conn.execute(
                "SELECT * FROM outbox WHERE message_id = ? AND kind = 'ack'", (message_id,)
            ).fetchall()
            for row in rows:
                if row["status"] != "written":
                    continue
                ack = decode_json(bytes(row["payload"]))
                existing = conn.execute(
                    "SELECT ack_id FROM emitted_acks WHERE message_id = ?", (message_id,)
                ).fetchone()
                if existing is not None and existing["ack_id"] != row["ack_id"]:
                    raise RuntimeError(f"emitted ACK conflicts with outbox intent: {message_id}")
                if existing is None:
                    conn.execute(
                        """
                        INSERT INTO emitted_acks (
                            message_id, ack_id, created_at, clock_generation, ack_sha256
                        ) VALUES (?, ?, ?, ?, ?)
                        """,
                        (
                            message_id, row["ack_id"], ack["created_at"],
                            row["clock_generation"], row["sha256"],
                        ),
                    )
                conn.execute(
                    "UPDATE observed_messages SET processed_ok = 1, last_error = NULL WHERE message_id = ?",
                    (message_id,),
                )
                conn.execute(
                    "UPDATE outbox SET status = 'completed', result = 'state_committed' WHERE intent_id = ?",
                    (row["intent_id"],),
                )

    def _create_ack_intent(self, message: Dict[str, object], from_node: str) -> str:
        message_id = str(message["message_id"])
        ack_id = f"ack-{message_id}-{self.node_id}"
        created_at = self.now_utc_iso()
        ack = {
            "protocol": PROTOCOL_NAME, "ack_type": "probe_ack", "ack_id": ack_id,
            "for_message_id": message_id, "from_node": self.node_id, "to_node": from_node,
            "created_at": created_at, "received_at": created_at,
            "clock_generation": self.clock_generation,
            "object_present": True, "object_sha256_ok": True,
        }
        ack.update(self._protocol_run_identity())
        with self._closing_connection() as conn:
            self._insert_outbox_locked(
                conn, intent_id=f"ack:{message_id}:{self.node_id}", kind="ack",
                message_id=message_id, ack_id=ack_id,
                relative_path=f"{self.acks_dir}/{ack_id}.json", payload=encode_json(ack),
                created_at=created_at,
            )
        self._reconcile_outbox(operation_message_id=message_id)
        return ack_id

    def process_once(self) -> Dict[str, object]:
        self.ensure_layout()
        self._last_process_ack_facts = []
        messages_seen = 0
        acks_seen = 0
        message_paths = self._transport_call(
            "transport.list_files", self.transport.list_files, self.messages_dir, ".json"
        )
        for message_path in message_paths:
            if message_path in self._terminal_message_paths:
                continue
            if self._handle_message(message_path):
                messages_seen += 1
        ack_paths = self._transport_call(
            "transport.list_files", self.transport.list_files, self.acks_dir, ".json"
        )
        ack_observed_monotonic = self._monotonic_now() if ack_paths else None
        for ack_path in ack_paths:
            if ack_path in self._terminal_ack_paths:
                continue
            if self._handle_ack(ack_path, observed_monotonic=ack_observed_monotonic):
                acks_seen += 1
        return {
            "messages_seen": messages_seen,
            "acks_seen": acks_seen,
            # This is a derived, service-owned fact stream.  External-only
            # recovery must use it instead of trusting a caller-provided ACK
            # count or boolean.
            "ack_facts": tuple(copy.deepcopy(self._last_process_ack_facts)),
        }

    def summary(self) -> Dict[str, object]:
        try:
            self.ensure_layout()
        except ManifestGateError:
            # A failed evidence start/end or a running-gate failure must be
            # inspectable through the local summary, while operational calls
            # such as ``ensure_layout``/``process_once`` still reject it.  The
            # StateDB exists whenever this is a post-failure inspection.
            if not self.db_path.exists():
                raise
        with self._closing_connection() as conn:
            counts = conn.execute(
                """
                SELECT COUNT(*) AS sent_total,
                       SUM(CASE WHEN acked = 1 THEN 1 ELSE 0 END) AS acked_total,
                       SUM(CASE WHEN acked = 0 THEN 1 ELSE 0 END) AS pending_total,
                       MIN(CASE WHEN rtt_basis = 'monotonic' THEN rtt_ms END) AS min_rtt_ms,
                       AVG(CASE WHEN rtt_basis = 'monotonic' THEN rtt_ms END) AS avg_rtt_ms,
                       MAX(CASE WHEN rtt_basis = 'monotonic' THEN rtt_ms END) AS max_rtt_ms,
                       SUM(CASE WHEN rtt_basis = 'monotonic' AND rtt_ms IS NOT NULL THEN 1 ELSE 0 END)
                           AS rtt_sample_count,
                       SUM(CASE WHEN rtt_basis = 'legacy_wall_clock'
                                      OR (rtt_ms IS NOT NULL AND rtt_basis IS NULL)
                                THEN 1 ELSE 0 END)
                           AS legacy_rtt_count
                FROM sent_messages
                """
            ).fetchone()
            inbox = conn.execute(
                """
                SELECT COUNT(*) AS observed_messages,
                       SUM(CASE WHEN processed_ok = 1 THEN 1 ELSE 0 END) AS processed_messages
                FROM observed_messages
                """
            ).fetchone()
            attempts = conn.execute(
                """
                SELECT SUM(CASE WHEN COALESCE(attempt, 1) = 1 THEN 1 ELSE 0 END) AS original_sent_total,
                       SUM(CASE WHEN COALESCE(attempt, 1) > 1 THEN 1 ELSE 0 END) AS retry_sent_total
                FROM sent_messages
                """
            ).fetchone()
            logical = conn.execute(
                """
                SELECT COUNT(*) AS logical_sent_total,
                       SUM(any_acked) AS logical_acked_total,
                       SUM(CASE WHEN original_acked = 0 AND retry_acked = 1 THEN 1 ELSE 0 END)
                           AS retry_only_acked_total,
                       SUM(CASE WHEN original_acked = 1 AND retry_acked = 1 THEN 1 ELSE 0 END)
                           AS duplicate_acked_total
                FROM (
                    SELECT COALESCE(logical_message_id, message_id) AS logical_message_id,
                           MAX(acked) AS any_acked,
                           MAX(CASE WHEN COALESCE(attempt, 1) = 1 THEN acked ELSE 0 END) AS original_acked,
                           MAX(CASE WHEN COALESCE(attempt, 1) > 1 THEN acked ELSE 0 END) AS retry_acked
                    FROM sent_messages GROUP BY COALESCE(logical_message_id, message_id)
                )
                """
            ).fetchone()
            request_rows = conn.execute(
                """
                SELECT attempt_id, operation, intent_id, side_effecting, clock_generation, T_u_start,
                       T_u_status_confirm, T_u_deadline, request_class, result,
                       status_confirm_result, error_type
                FROM request_attempts ORDER BY T_u_start, attempt_id
                """
            ).fetchall()
            run_status_row = conn.execute(
                "SELECT value FROM state_meta WHERE key = 'run_status'"
            ).fetchone()
            fail_closed_reason_row = conn.execute(
                "SELECT value FROM state_meta WHERE key = 'fail_closed_reason'"
            ).fetchone()
            request_class_counts = {name: 0 for name in REQUEST_CLASSES}
            request_records: List[Dict[str, object]] = []
            request_audit_complete = bool(request_rows)
            status_confirmation_complete = bool(request_rows)
            for row in request_rows:
                if row["request_class"] in request_class_counts:
                    request_class_counts[row["request_class"]] += 1
                else:
                    request_audit_complete = False
                attempt_id = row["attempt_id"]
                start = row["T_u_start"]
                deadline = row["T_u_deadline"]
                if not isinstance(attempt_id, str) or not attempt_id:
                    request_audit_complete = False
                try:
                    start_number = float(start)
                    deadline_number = float(deadline)
                    if not math.isfinite(start_number) or not math.isfinite(deadline_number):
                        raise ValueError
                    if deadline_number != start_number + REQUEST_TIMEOUT_SECONDS:
                        raise ValueError
                except (TypeError, ValueError, OverflowError):
                    request_audit_complete = False
                request_class = row["request_class"]
                confirmation = row["T_u_status_confirm"]
                if request_class == "success":
                    if confirmation is None:
                        status_confirmation_complete = False
                    else:
                        try:
                            confirmation_number = float(confirmation)
                            if (
                                not math.isfinite(confirmation_number)
                                or confirmation_number < float(start)
                                or confirmation_number > float(deadline)
                            ):
                                raise ValueError
                        except (TypeError, ValueError, OverflowError):
                            status_confirmation_complete = False
                    if not isinstance(row["status_confirm_result"], str) or not row["status_confirm_result"]:
                        status_confirmation_complete = False
                elif request_class == "U_unknown" and confirmation is not None:
                    status_confirmation_complete = False
                try:
                    side_effecting = int(row["side_effecting"] or 0)
                except (TypeError, ValueError, OverflowError):
                    side_effecting = 0
                    request_audit_complete = False
                if side_effecting and request_class == "E_u":
                    # E_u is reserved for transient read failures.  A write
                    # that lost its response must remain U_unknown.
                    request_audit_complete = False
                request_records.append(
                    {
                        "attempt_id": row["attempt_id"], "operation": row["operation"],
                        "intent_id": row["intent_id"],
                        "side_effecting": bool(side_effecting),
                        "clock_generation": row["clock_generation"], "T_u_start": row["T_u_start"],
                        "T_u_status_confirm": row["T_u_status_confirm"],
                        "T_u_deadline": row["T_u_deadline"], "request_class": row["request_class"],
                        "result": row["result"], "status_confirm_result": row["status_confirm_result"],
                        "error_type": row["error_type"],
                    }
                )
            d_u = len(request_rows)
            b_u = min(3, d_u // 100)
            request_coverage_complete = (
                bool(request_rows)
                and sum(request_class_counts.values()) == d_u
                and all(row["request_class"] for row in request_rows)
            )
            request_audit_complete = request_audit_complete and request_coverage_complete
            request_evidence_status = (
                "pass" if request_audit_complete and status_confirmation_complete else "fail"
            )
            logical_sent_total = logical["logical_sent_total"] or 0
            logical_acked_total = logical["logical_acked_total"] or 0
            run_status = run_status_row["value"] if run_status_row else "open"
            retry_experiment_enabled = bool(attempts["retry_sent_total"] or 0)
            budget_status = (
                "pass"
                if request_evidence_status == "pass"
                and run_status == "open"
                and request_class_counts["E_u"] <= b_u
                and request_class_counts["U_unknown"] == 0
                and request_class_counts["other_zero"] == 0
                and not retry_experiment_enabled
                else "fail"
            )
            # The complete cross-scenario matrix collector is intentionally a
            # later independent component.  A local StateDB summary, even one
            # with zero pending probes, can never open the Phase 2 gate.
            phase2_matrix, phase2_matrix_gap = self._aggregate_phase2_matrix(
                sent_total=int(counts["sent_total"] or 0),
                pending_total=int(counts["pending_total"] or 0),
                logical_pending_total=int(logical_sent_total - logical_acked_total),
                rtt_sample_count=int(counts["rtt_sample_count"] or 0),
                d_u=d_u,
            )
            # Do not derive eligibility from the optional matrix input or any
            # local pass-looking fields.  This value is unconditionally false
            # until the independent aggregator is implemented and reviewed.
            phase2_matrix_pass = False
            phase2_evidence_eligible = False
            end_status = "end_pass" if self._evidence_finished else "blocked"
            phase2_precheck = {
                "status": "blocked",
                "eligible": False,
                "complete_matrix_aggregator_available": False,
                "local_summary_available": True,
                "reason": phase2_matrix_gap,
            }
            phase2_run_candidate = {
                "status": "blocked",
                "eligible": False,
                "reason": phase2_matrix_gap,
            }
            http_physical_export: Optional[Dict[str, object]] = None
            http_physical_audit_complete = False
            if self._http_audit_sink is not None:
                try:
                    http_physical_export = self._http_audit_sink.export_node()
                    physical = http_physical_export.get("http_physical", {})
                    http_physical_audit_complete = (
                        isinstance(physical, Mapping)
                        and physical.get("audit_level") == "complete"
                    )
                except Exception:
                    http_physical_export = None
                    http_physical_audit_complete = False
            return {
                "node_id": self.node_id, "state_db": str(self.db_path),
                "evidence_scenario_id": self.evidence_scenario_id if self.evidence_mode else None,
                "evidence_run_id": self.evidence_run_id if self.evidence_mode else None,
                "clock_offset_ms": self.clock_offset_ms, "clock_generation": self.clock_generation,
                "request_timeout_seconds": REQUEST_TIMEOUT_SECONDS,
                "reanchor_wait_seconds": REANCHOR_WAIT_SECONDS,
                "sent_total": counts["sent_total"] or 0, "acked_total": counts["acked_total"] or 0,
                "pending_total": counts["pending_total"] or 0,
                "success_rate": round((counts["acked_total"] or 0) / counts["sent_total"], 4)
                if counts["sent_total"] else 0.0,
                "min_rtt_ms": self._round_or_none(counts["min_rtt_ms"]),
                "avg_rtt_ms": self._round_or_none(counts["avg_rtt_ms"]),
                "max_rtt_ms": self._round_or_none(counts["max_rtt_ms"]),
                "rtt_sample_count": counts["rtt_sample_count"] or 0,
                "legacy_rtt_count": counts["legacy_rtt_count"] or 0,
                "original_sent_total": attempts["original_sent_total"] or 0,
                "retry_sent_total": attempts["retry_sent_total"] or 0,
                "logical_sent_total": logical_sent_total, "logical_acked_total": logical_acked_total,
                "logical_pending_total": logical_sent_total - logical_acked_total,
                "retry_only_acked_total": logical["retry_only_acked_total"] or 0,
                "duplicate_acked_total": logical["duplicate_acked_total"] or 0,
                "observed_messages": inbox["observed_messages"] or 0,
                "processed_messages": inbox["processed_messages"] or 0,
                "D_u": d_u, "E_u": request_class_counts["E_u"], "B_u": b_u,
                "E_c": request_class_counts["E_c"], "U_unknown": request_class_counts["U_unknown"],
                "other_zero": request_class_counts["other_zero"], "success": request_class_counts["success"],
                "request_class_counts": request_class_counts, "request_records": request_records,
                # These are the legacy transport-operation bookkeeping rows.
                # Keep them available for Phase 1 diagnostics, but name the
                # provenance explicitly so callers cannot treat caller-level
                # request_class values as v4 raw HTTP evidence.  Phase 2
                # consumers must use ``http_physical_evidence`` below.
                "transport_request_class_counts": request_class_counts,
                "transport_request_records": request_records,
                "request_records_schema": "transport_operation_legacy",
                "request_coverage_complete": request_coverage_complete,
                "request_audit_complete": request_audit_complete,
                "status_confirmation_complete": status_confirmation_complete,
                "request_evidence_status": request_evidence_status,
                "u_request_budget_status":
                    "pass"
                    if request_evidence_status == "pass" and request_class_counts["E_u"] <= b_u
                    else "fail",
                "zero_budget_status": "pass"
                if request_evidence_status == "pass"
                and request_class_counts["U_unknown"] == 0
                and request_class_counts["other_zero"] == 0
                else "fail",
                "budget_status": budget_status,
                "run_status": run_status,
                "fail_closed_reason": fail_closed_reason_row["value"] if fail_closed_reason_row else None,
                "retry_experiment_enabled": retry_experiment_enabled,
                # Keep the historical field for consumers that display it,
                # but do not let a Phase 1 summary imply Phase 2 evidence.
                "ticket08_eligible": False,
                "phase2_evidence_mode": self.evidence_mode,
                "phase2_evidence_eligible": False,
                "phase2_matrix_status": "blocked",
                "phase2_matrix_aggregation_complete": False,
                "phase2_matrix_gap": phase2_matrix_gap,
                "phase2_matrix": None,
                "phase2_precheck": phase2_precheck,
                "phase2_run_candidate": phase2_run_candidate,
                "evidence_end_status": end_status,
                "end_pass": end_status == "end_pass",
                "manifest_gate_state": self.evidence_gate.state
                if self.evidence_gate is not None
                else "not_applicable",
                "request_audit_scope":
                    "http_physical" if self._http_audit_sink is not None else "transport_operation",
                "http_physical_audit_complete": http_physical_audit_complete,
                "http_physical_evidence": http_physical_export,
                "request_audit_gap": (
                    "complete independent Phase 2 matrix aggregator is not implemented; "
                    "durable HTTP audit is incomplete or lacks the complete logical/event evidence"
                    if self._http_audit_sink is not None
                    else "complete independent Phase 2 matrix aggregator is not implemented; "
                    "local transport-operation D_u cannot establish ticket03 HTTP evidence"
                ),
            }

    def doctor(self) -> Dict[str, object]:
        self.ensure_layout()
        transport_status = self._transport_call("transport.doctor", self.transport.doctor)
        state_status = self._probe_directory(self.state_root, "state")
        run_status = "fail_closed" if self._is_fail_closed() else "open"
        return {
            "protocol": PROTOCOL_NAME, "node_id": self.node_id,
            "python_version": platform.python_version(), "platform": platform.platform(),
            "clock_offset_ms": self.clock_offset_ms, "clock_generation": self.clock_generation,
            "current_local_time": self.now_local_iso(), "current_utc_time": self.now_utc_iso(),
            "state_root": str(self.state_root), "transport_probe": transport_status,
            "state_probe": state_status, "request_audit_scope": "transport_operation",
            "run_status": run_status,
            "http_physical_audit_complete": False,
        }

    def run_loop(
        self, peer_node: str, probe_interval: float, payload_size: int,
        max_probes: Optional[int] = None, sleep_interval: float = 2.0,
        ack_wait_timeout: float = 300.0, retry_pending_after: Optional[float] = None,
    ) -> bool:
        peer_node = safe_node_id(peer_node)
        probe_interval = _strict_finite_number(probe_interval, "probe_interval", nonnegative=True)
        sleep_interval = _strict_finite_number(sleep_interval, "sleep_interval", nonnegative=True)
        ack_wait_timeout = _strict_finite_number(ack_wait_timeout, "ack_wait_timeout", nonnegative=True)
        if max_probes is not None and (
            isinstance(max_probes, bool) or not isinstance(max_probes, int) or max_probes < 0
        ):
            raise ValueError("max_probes must be a non-negative integer")
        if retry_pending_after is not None:
            retry_pending_after = _strict_finite_number(
                retry_pending_after, "retry_pending_after", nonnegative=True
            )
        self.ensure_layout()
        if self._is_fail_closed():
            return False
        sent = 0
        next_probe_at = 0.0
        last_local_write_at: Optional[float] = None
        while True:
            if self._is_fail_closed():
                return False
            now = self._monotonic_now()
            if now >= next_probe_at and (max_probes is None or sent < max_probes):
                result = self.send_probe(peer_node=peer_node, payload_size=payload_size)
                sent += 1
                next_probe_at = now + probe_interval
                if max_probes is not None and sent >= max_probes:
                    last_local_write_at = float(result["monotonic_sent_at"])
            self.process_once()
            if self._is_fail_closed():
                return False
            if retry_pending_after is not None:
                retries = self.retry_pending_probes(retry_pending_after)
                if retries:
                    last_local_write_at = max(
                        float(retry["monotonic_sent_at"])
                        for retry in retries if retry.get("monotonic_sent_at") is not None
                    )
            if max_probes is not None and sent >= max_probes:
                observation_now = self._monotonic_now()
                if (
                    last_local_write_at is not None
                    and observation_now - last_local_write_at >= ack_wait_timeout
                ):
                    summary = self.summary()
                    pending_key = "logical_pending_total" if retry_pending_after is not None else "pending_total"
                    return summary[pending_key] == 0
            time.sleep(sleep_interval)

    def _protocol_run_identity(self) -> Dict[str, str]:
        """Return only the safe run/root bindings carried by protocol facts."""

        if not self.evidence_mode:
            return {}
        if not isinstance(self.evidence_run_id, str) or not self.evidence_run_id:
            raise RuntimeError("evidence run identity is unavailable")
        if not isinstance(self._run_root_fingerprint, str):
            raise RuntimeError("evidence run-root identity is unavailable")
        return {
            "run_id": self.evidence_run_id,
            "run_root_fingerprint": self._run_root_fingerprint,
        }

    def _protocol_identity_matches(self, value: Mapping[str, object]) -> bool:
        """Require exact run/root identity for evidence-mode messages/ACKs."""

        if not self.evidence_mode:
            return True
        expected = self._protocol_run_identity()
        return all(value.get(key) == expected_value for key, expected_value in expected.items())

    def _handle_message(self, message_path: str) -> bool:
        try:
            message_bytes = self._transport_call(
                "transport.read_bytes", self.transport.read_bytes, message_path
            )
            message = decode_json(message_bytes)
        except Exception:
            return False
        if message.get("protocol") != PROTOCOL_NAME or message.get("message_type") != "probe":
            return False
        if not self._protocol_identity_matches(message):
            # A stale message from another run/root is an observed control
            # fact, never an instruction to read or write its object.
            self._terminal_message_paths.add(message_path)
            return True
        message_id = message["message_id"]
        from_node = safe_node_id(message["from_node"])
        to_node = safe_node_id(message["to_node"])
        created_at = message["created_at"]
        obj = message["object"]
        if from_node == self.node_id:
            self._terminal_message_paths.add(message_path)
            return True
        relpath = validate_relative_path(obj["relative_path"])
        object_sha256 = obj["sha256"]
        object_size = int(obj["size"])
        first_seen_monotonic = self._monotonic_now()
        with self._closing_connection() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO observed_messages (
                    message_id, from_node, to_node, created_at, file_path, object_relpath,
                    object_sha256, object_size, first_seen_at, clock_generation, first_seen_monotonic
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    message_id, from_node, to_node, created_at, message_path, relpath,
                    object_sha256, object_size, self.now_utc_iso(), self.clock_generation,
                    first_seen_monotonic,
                ),
            )
        if to_node != self.node_id:
            self._terminal_message_paths.add(message_path)
            return True
        object_path = f"protocol_v1/{relpath}"
        if not self._transport_call("transport.exists", self.transport.exists, object_path):
            self._update_message_error(message_id, "object_missing")
            return True
        object_data = self._transport_call(
            "transport.read_bytes", self.transport.read_bytes, object_path
        )
        if not isinstance(object_data, bytes):
            self._update_message_error(message_id, "object_not_bytes")
            return True
        actual_size = len(object_data)
        actual_sha256 = hashlib.sha256(object_data).hexdigest()
        if actual_size != object_size:
            self._update_message_error(message_id, f"object_size_mismatch:{actual_size}")
            return True
        if actual_sha256 != object_sha256:
            self._update_message_error(message_id, "object_sha256_mismatch")
            return True
        with self._closing_connection() as conn:
            existing = conn.execute(
                "SELECT ack_id FROM emitted_acks WHERE message_id = ?", (message_id,)
            ).fetchone()
            if existing:
                conn.execute(
                    "UPDATE observed_messages SET processed_ok = 1, last_error = NULL WHERE message_id = ?",
                    (message_id,),
                )
                self._terminal_message_paths.add(message_path)
                return True
        self._create_ack_intent(message, from_node)
        self._terminal_message_paths.add(message_path)
        return True

    def _handle_ack(self, ack_path: str, observed_monotonic: Optional[float] = None) -> bool:
        try:
            ack_bytes = self._transport_call(
                "transport.read_bytes", self.transport.read_bytes, ack_path
            )
            ack = decode_json(ack_bytes)
        except Exception:
            return False
        if not isinstance(ack, dict):
            return False
        if ack.get("protocol") != PROTOCOL_NAME or ack.get("ack_type") != "probe_ack":
            return False
        ack_id = ack["ack_id"]
        for_message_id = ack["for_message_id"]
        from_node = safe_node_id(ack["from_node"])
        to_node = safe_node_id(ack["to_node"])
        identity_valid = self._protocol_identity_matches(ack)
        if ack.get("object_present") is not True or ack.get("object_sha256_ok") is not True:
            raise RuntimeError("ACK object verification flags are not true")
        if observed_monotonic is None:
            observed_monotonic = self._monotonic_now()
        observed_at = self.now_utc_iso()
        if from_node == self.node_id:
            self._terminal_ack_paths.add(ack_path)
            return True
        accepted = False
        late = False
        duplicate = False
        logical_message_id: Optional[str] = None
        object_relpath: Optional[str] = None
        rtt_basis: Optional[str] = None
        with self._closing_connection() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO observed_acks (
                    ack_id, for_message_id, from_node, to_node, created_at, observed_at,
                    received_at, object_present, object_sha256_ok, observed_monotonic,
                    clock_generation, remote_clock_generation, rtt_basis,
                    late_observation, accepted_for_recovery
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ack_id, for_message_id, from_node, to_node, ack["created_at"], observed_at,
                    ack.get("received_at"), 1, 1, observed_monotonic, self.clock_generation,
                    ack.get("clock_generation"), None, 0, 0,
                ),
            )
            if to_node != self.node_id:
                self._terminal_ack_paths.add(ack_path)
                return True
            sent = conn.execute(
                """
                SELECT sent_monotonic, acked, clock_generation, observation_recovered,
                       reanchor_generation, logical_message_id, object_relpath
                FROM sent_messages WHERE message_id = ?
                """, (for_message_id,)
            ).fetchone()
            if not sent:
                self._last_process_ack_facts.append(
                    {
                        "ack_id": ack_id,
                        "for_message_id": for_message_id,
                        "logical_message_id": None,
                        "observed_monotonic": observed_monotonic,
                        "accepted": False,
                        "run_identity_valid": identity_valid,
                        "physical_confirmation": False,
                        "late": False,
                        "reason": "unknown_message",
                    }
                )
                self._terminal_ack_paths.add(ack_path)
                return True
            logical_message_id = sent["logical_message_id"] or for_message_id
            object_relpath = sent["object_relpath"]
            if not identity_valid:
                self._last_process_ack_facts.append(
                    {
                        "ack_id": ack_id,
                        "for_message_id": for_message_id,
                        "logical_message_id": logical_message_id,
                        "observed_monotonic": observed_monotonic,
                        "accepted": False,
                        "run_identity_valid": False,
                        "physical_confirmation": False,
                        "late": False,
                        "reason": "run_identity_mismatch",
                    }
                )
                self._terminal_ack_paths.add(ack_path)
                return True
            if sent["acked"]:
                duplicate = True
                self._last_process_ack_facts.append(
                    {
                        "ack_id": ack_id,
                        "for_message_id": for_message_id,
                        "logical_message_id": logical_message_id,
                        "observed_monotonic": observed_monotonic,
                        "accepted": False,
                        "run_identity_valid": True,
                        "physical_confirmation": False,
                        "late": False,
                        "reason": "duplicate_ack",
                    }
                )
                self._terminal_ack_paths.add(ack_path)
                return True
            if self._external_recovery_frozen_pending is not None:
                deadline = self._external_recovery_deadline_monotonic
                late = deadline is not None and observed_monotonic > deadline
                if logical_message_id not in self._external_recovery_frozen_pending or late:
                    conn.execute(
                        """
                        UPDATE observed_acks
                        SET late_observation = ?, accepted_for_recovery = 0
                        WHERE ack_id = ?
                        """,
                        (int(late), ack_id),
                    )
                    self._last_process_ack_facts.append(
                        {
                            "ack_id": ack_id,
                            "for_message_id": for_message_id,
                            "logical_message_id": logical_message_id,
                            "observed_monotonic": observed_monotonic,
                            "accepted": False,
                            "run_identity_valid": True,
                            "physical_confirmation": False,
                            "late": late,
                            "reason": "late_ack" if late else "not_frozen_pending",
                        }
                    )
                    self._terminal_ack_paths.add(ack_path)
                    return True
            rtt_ms: Optional[float] = None
            if sent["clock_generation"] != self.clock_generation:
                rtt_basis = "generation_mismatch"
            elif sent["observation_recovered"] or sent["reanchor_generation"] is not None:
                rtt_basis = "recovered_observation"
            elif sent["sent_monotonic"] is None:
                rtt_basis = "unavailable"
            else:
                rtt_seconds = observed_monotonic - float(sent["sent_monotonic"])
                if rtt_seconds < 0:
                    raise RuntimeError("monotonic ACK observation precedes send observation")
                rtt_ms = round(rtt_seconds * 1000.0, 3)
                rtt_basis = "monotonic"
            accepted = True
            conn.execute(
                """
                UPDATE sent_messages
                SET acked = 1, ack_received_at = ?, rtt_ms = ?, ack_observed_monotonic = ?,
                    ack_clock_generation = ?, rtt_basis = ?
                WHERE message_id = ?
                """, (observed_at, rtt_ms, observed_monotonic, self.clock_generation, rtt_basis, for_message_id)
            )
            conn.execute(
                """
                UPDATE observed_acks
                SET rtt_basis = ?, accepted_for_recovery = 1
                WHERE ack_id = ?
                """,
                (rtt_basis, ack_id),
            )
        physical_confirmation = self._http_audit_sink is None
        if accepted and self._http_audit_sink is not None and self.evidence_mode and to_node == self.node_id:
            try:
                present, confirmation_attempt_ids = self._confirm_probe_object(
                    str(object_relpath)
                )
                self._link_probe_confirmation(
                    str(logical_message_id),
                    observed_monotonic,
                    candidate_attempt_ids=confirmation_attempt_ids,
                    status_confirm_result="present_valid"
                    if present
                    else "absent_confirmed",
                )
                if not present:
                    raise PhysicalAuditPersistenceError(
                        "ACK claims an object that the physical confirmation did not find"
                    )
                physical_confirmation = True
            except Exception as exc:
                if self.evidence_mode:
                    self._mark_fail_closed("logical probe confirmation binding failed")
                    raise RuntimeError("logical probe confirmation binding failed") from exc
        if accepted:
            self._last_process_ack_facts.append(
                {
                    "ack_id": ack_id,
                    "for_message_id": for_message_id,
                    "logical_message_id": logical_message_id,
                    "observed_monotonic": observed_monotonic,
                    "accepted": True,
                    "run_identity_valid": True,
                    "physical_confirmation": physical_confirmation,
                    "late": False,
                    "duplicate": duplicate,
                    "reason": "frozen_pending_ack"
                    if self._external_recovery_frozen_pending is not None
                    else "ack",
                }
            )
        self._terminal_ack_paths.add(ack_path)
        return True

    def _aggregate_phase2_matrix(
        self,
        *,
        sent_total: int,
        pending_total: int,
        logical_pending_total: int,
        rtt_sample_count: int,
        d_u: int,
    ) -> Tuple[Optional[Dict[str, object]], Optional[str]]:
        """Keep the positive eligibility path closed until matrix support exists.

        ``evidence_matrix`` is deliberately not interpreted here.  A caller
        cannot turn a hand-written local summary or fixture into a Phase 2
        pass; a later independent collector must own cross-scenario validation.
        """

        del sent_total, pending_total, logical_pending_total, rtt_sample_count, d_u
        return None, "complete independent Phase 2 matrix aggregator is not implemented"

    def _probe_directory(self, path: Path, label: str) -> Dict[str, object]:
        info: Dict[str, object] = {"path": str(path)}
        try:
            path.mkdir(parents=True, exist_ok=True)
            info["exists"] = path.exists()
            probe_path = path / f".probe-write-{label}-{uuid.uuid4().hex[:8]}.tmp"
            probe_path.write_text("probe\n", encoding="utf-8")
            info["writable"] = True
            probe_path.unlink()
        except Exception as exc:
            info["exists"] = path.exists()
            info["writable"] = False
            info["error"] = str(exc)
        return info

    def _update_message_error(self, message_id: str, error: str) -> None:
        with self._closing_connection() as conn:
            conn.execute(
                "UPDATE observed_messages SET last_error = ? WHERE message_id = ?", (error, message_id)
            )

    def _transport_call(
        self,
        operation: str,
        function: Callable[..., Any],
        *args: Any,
        intent_id: Optional[str] = None,
        side_effecting: Optional[bool] = None,
        success_result: str = "ok",
    ) -> Any:
        self._assert_evidence_execution_binding()
        if side_effecting is None:
            side_effecting = operation in SIDE_EFFECTING_OPERATIONS
        attempt_id, _ = self._begin_request_attempt(
            operation, intent_id=intent_id, side_effecting=side_effecting
        )
        try:
            result = function(*args)
        except Exception as exc:
            if isinstance(exc, ManifestGateError):
                self._finish_request_attempt(
                    attempt_id, request_class="other_zero", error=exc
                )
                self._mark_fail_closed(f"manifest gate rejected {operation}")
                raise
            request_class = self._classify_exception(exc, side_effecting=side_effecting)
            self._finish_request_attempt(
                attempt_id, request_class=request_class, error=exc
            )
            if request_class == "U_unknown":
                self._mark_fail_closed(
                    f"side-effecting request {intent_id or operation} ended without a confirmed response"
                )
            raise
        else:
            self._finish_request_attempt(
                attempt_id,
                request_class="success",
                result=success_result,
                status_confirm_result="completed",
            )
            return result

    def _begin_request_attempt(
        self,
        operation: str,
        *,
        intent_id: Optional[str] = None,
        side_effecting: bool = False,
    ) -> Tuple[str, float]:
        started = self._monotonic_now()
        with self._closing_connection(immediate=True) as conn:
            sequence = self._next_sequence_locked(conn, "next_attempt_sequence")
            attempt_id = f"{self.node_id}-attempt-{sequence:08d}"
            conn.execute(
                """
                INSERT INTO request_attempts (
                    attempt_id, operation, intent_id, side_effecting, clock_generation,
                    T_u_start, T_u_deadline
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    attempt_id, operation, intent_id, int(side_effecting), self.clock_generation,
                    started, started + REQUEST_TIMEOUT_SECONDS,
                ),
            )
        return attempt_id, started

    def _finish_request_attempt(
        self, attempt_id: str, *, request_class: str, result: str = "error",
        error: Optional[BaseException] = None,
        status_confirm_result: Optional[str] = None,
    ) -> None:
        if request_class not in REQUEST_CLASSES:
            raise ValueError(f"unsupported request class: {request_class}")
        confirmed = self._monotonic_now()
        with self._closing_connection() as conn:
            conn.execute(
                """
                UPDATE request_attempts
                SET T_u_status_confirm = ?, request_class = ?, result = ?,
                    status_confirm_result = ?, error_type = ?
                WHERE attempt_id = ? AND request_class IS NULL
                """,
                (
                    confirmed if request_class == "success" else None, request_class,
                    result if request_class == "success" else "error",
                    status_confirm_result
                    if request_class == "success" and status_confirm_result is not None
                    else "completed" if request_class == "success" else "not_confirmed",
                    type(error).__name__ if error is not None else None, attempt_id,
                ),
            )

    @staticmethod
    def _classify_exception(exc: BaseException, *, side_effecting: bool = False) -> str:
        if side_effecting:
            # A side-effecting request has no safe retry classification when
            # its response is lost.  Keep it as an independent zero-budget
            # unknown even if the remote write may already have committed.
            return "U_unknown"
        if isinstance(exc, (TimeoutError, ConnectionError)):
            return "E_u"
        return "other_zero"

    @staticmethod
    def _next_sequence_locked(conn: sqlite3.Connection, key: str) -> int:
        existing = conn.execute("SELECT value FROM state_meta WHERE key = ?", (key,)).fetchone()
        sequence = int(existing["value"]) if existing else 0
        sequence += 1
        if existing:
            conn.execute("UPDATE state_meta SET value = ? WHERE key = ?", (str(sequence), key))
        else:
            conn.execute("INSERT INTO state_meta (key, value) VALUES (?, ?)", (key, str(sequence)))
        return sequence

    def _monotonic_now(self) -> float:
        value = self.clock() if self.clock is not None else time.monotonic()
        try:
            numeric = _strict_finite_number(value, "monotonic clock")
        except ValueError as exc:
            raise RuntimeError("monotonic clock returned an invalid value") from exc
        if self._last_monotonic is not None and numeric < self._last_monotonic:
            raise RuntimeError("monotonic clock moved backwards")
        self._last_monotonic = numeric
        return numeric

    def monotonic_now(self) -> float:
        """Return the service-owned monotonic observation time."""

        return self._monotonic_now()

    @staticmethod
    def _round_or_none(value: Optional[float]) -> Optional[float]:
        return round(value, 3) if value is not None else None
