from __future__ import annotations

import base64
import copy
import html
import json
import math
import re
import time
import uuid
import zlib
from hashlib import md5
from pathlib import Path
from threading import RLock, local
from collections.abc import Mapping
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, urljoin, urlparse

from ..manifest import (
    ManifestGate,
    ManifestGateError,
    REFRESH_RESPONSE_FIELD_TYPES,
    manifest_from_observations,
    validate_contract_manifest,
    validate_endpoint_request,
    validate_endpoint_response,
)
from ._util import _canonical_https_origin, _canonical_https_url_origin, compute_run_root_fingerprint
from .auth import _AUTH_RECOVERY_ROUTES, _AUTH_RECOVERY_STATES, _BOOTSTRAP_READ_ONLY_ROUTES
from .config import AnyShareWebConfig
from .models import (
    OPAQUE_STORAGE_PATH_TEMPLATE,
    _HTTPStatusError,
    _PreparedPhysicalRequest,
    _ProtocolResponseError,
    _freeze_request_value,
    _is_authrequest_descriptor,
    _is_authrequest_value,
    _prepared_descriptor_digest,
    _thaw_request_value,
    _url_contract,
)
from . import runtime


from ..manifest import APPROVED_ENDPOINT_PATHS, route_contract_bindings, validate_route_contract_binding, _assert_manifest_resolver_integrity
from .. import manifest as _manifest_module
from .. import physical_audit as _physical_audit_module
from ..physical_audit import _assert_physical_route_policy_resolver_integrity, _is_service_owned_physical_audit_sink, physical_route_policy

def _web_capability_guard():
    return runtime.capability_guard()

def _web_route_specs_entry():
    return runtime.route_specs_entry()

def _web_validate_route_binding_entry(*args, **kwargs):
    return runtime.validate_route_binding_entry(*args, **kwargs)

def _web_physical_route_policy_entry(*args, **kwargs):
    return runtime.physical_route_policy_entry(*args, **kwargs)

def _web_sink_owner_entry(*args, **kwargs):
    return runtime.sink_owner_entry(*args, **kwargs)

def _route_by_path(method: Optional[str] = None) -> Dict[str, str]:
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
        for alias in APPROVED_ENDPOINT_PATHS.get(contract_category, ()):
            if isinstance(alias, str) and alias.startswith("/"):
                paths.add(alias)
        for candidate_path in paths:
            candidates.setdefault(candidate_path, []).append(route)
    return {path: routes[0] for path, routes in candidates.items() if len(routes) == 1}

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
        self._physical_request_descriptor_registry: Dict[str, Tuple[int, str]] = {}
        self._physical_request_descriptor_scope = local()
        self._physical_attempt_scope = local()
        self._physical_audit_records: List[Dict[str, object]] = []
        self._preflight_audit_records: List[Dict[str, object]] = []
        self._audit_records: List[Dict[str, object]] = []
        self._auth_recovery_permit: Optional[object] = None
        self._auth_recovery_state = "idle"

    def set_manifest_gate(self, gate: ManifestGate) -> None:
        """Attach the evidence gate used for mid-response contract checks."""
        if not isinstance(gate, ManifestGate):
            raise TypeError("manifest gate is invalid")
        self._manifest_gate = gate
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

        if not self._physical_evidence_mode():
            return
        gate = self._manifest_gate
        sink_bound = self._physical_audit_sink is not None and self._physical_audit_required is True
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
        if self._auth_recovery_permit is None:
            raise RuntimeError("authentication recovery permit is not available")
        self._auth_recovery_permit = None
        self._auth_recovery_state = "idle"

    def _discard_auth_recovery_permit(self) -> None:
        self._auth_recovery_permit = None
        self._auth_recovery_state = "idle"

    def _fail_auth_recovery(self, reason: str) -> None:
        gate = self._manifest_gate
        self._discard_auth_recovery_permit()
        if isinstance(gate, ManifestGate) and gate.state == "started":
            gate.fail_closed(reason)

    def _observe_manifest_mid_run(self) -> None:
        return

    def _close_response_gate(
        self, reason: str, result: str, *, route: object = None
    ) -> bool:

        gate = self._manifest_gate
        if gate is None or gate.state != "started" or result not in {
            "protocol_error",
            "error",
            "http_error",
        }:
            return False
        if self._auth_recovery_refresh_allowed(route):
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

        gate_closed = self._close_response_gate(reason, result)
        finish(result, error_kind=self._physical_error_kind(exc, result))
        if gate_closed and result == "protocol_error":
            raise ManifestGateError(reason) from exc
        raise exc

    def _assert_route_access(self, route: str, *, bootstrap: bool = False) -> None:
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

    def _record_preflight_audit(
        self,
        *,
        endpoint_category: object,
        method: object,
        path_template: object,
        request_fields: object,
        error: BaseException,
    ) -> None:
        route = endpoint_category if isinstance(endpoint_category, str) else None
        contract_category = None
        safe_path = None
        try:
            specs = _web_route_specs_entry()
            if route in specs:
                _method, safe_path, contract_category = specs[route]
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
            self._observe_manifest_mid_run()
            if self._auth_recovery_refresh_allowed(endpoint_category):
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

    def _semantic_contract_fields(
        self,
        contract_category: str,
        value: object,
        *,
        request: bool = False,
    ) -> Dict[str, object]:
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

        for args, kwargs in candidates:
            bindable = AnyShareWebClient._hook_candidate_bindable(callback, args, kwargs)
            if bindable is not False:
                return args, kwargs
        raise TypeError("contract gate hook does not implement an approved contract")

    @staticmethod
    def _hook_callable_code(callback: object):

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
        if self._active_manifest_audit_token is not None:
            record["audit_run_token"] = self._active_manifest_audit_token
        with self._readonly_audit_lock:
            self._physical_audit_records.append(record)
            self._audit_records.append(record)

    def _route_spec(self, endpoint_category: str, path: str, method: str):
        _web_capability_guard()
        if not isinstance(endpoint_category, str):
            raise ManifestGateError("AnyShare endpoint category is invalid")
        route = endpoint_category
        specs = _web_route_specs_entry()
        if route not in specs:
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
                    result = "protocol_error"
                    error_kind = "protocol_error"
                terminal_result = result
                terminal_error_kind = error_kind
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

            details = {
                "observations": list(observations),
                "audit_run_token": audit_run_token,
            }
            with self._readonly_audit_lock:
                self._last_live_manifest_probe = copy.deepcopy(details)

            try:
                manifest_from_observations(expected, observations)
            except Exception as exc:
                raise ManifestGateError(
                    "live manifest observations could not rebuild the route contracts"
                ) from exc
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
        session = self._new_session()
        for attribute in ("headers", "cookies"):
            value = getattr(session, attribute, None)
            if hasattr(value, "clear"):
                value.clear()
        if hasattr(session, "auth"):
            session.auth = None
        return session

    def _new_session(self):
        session = self._requests().Session()
        session.verify = self.config.verify
        return session

    def read_only(self, audit_log=None):
        """Return the Phase 2 façade without exposing this client's write API."""
        from ..readonly import AnyShareReadOnlyAdapter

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
                finish("http_error")
                self._mark_original_auth_failure()
                try:
                    self._refresh_or_reauthenticate()
                except Exception:
                    self._fail_auth_recovery(
                        "AnyShare authentication recovery failed"
                    )
                    raise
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
            self._discard_auth_recovery_permit()

    @staticmethod
    def _endpoint_category_for_path(path: str, method: Optional[str] = None) -> str:
        if not isinstance(path, str):
            raise ManifestGateError("AnyShare endpoint path is invalid")
        parsed = urlparse(path)
        normalized = parsed.path if parsed.scheme else path.split("?", 1)[0]
        try:
            return _route_by_path(method)[normalized]
        except KeyError as exc:
            raise ManifestGateError("AnyShare endpoint path is not approved") from exc

    def _refresh_or_reauthenticate(self) -> None:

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
                raise
            except Exception:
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
                    finish("protocol_error")
                else:
                    finish("ok")
                    self._mark_recovery_ready_for_retry()
                    return

            self._mark_reauth_started()
            self.authenticate()
            self._mark_recovery_ready_for_retry()
        finally:
            if temporary_permit:
                self._discard_auth_recovery_permit()

    @staticmethod
    def _validate_refresh_body(value: object) -> None:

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
