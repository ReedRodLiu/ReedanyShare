"""Deterministic local controlled-fault run controller for ticket 08.

This module is deliberately not a new transport or evidence engine.  It is a
narrow, local, single-side runner controller that sits in front of the
existing durable raw-fact sink (``StateDBPhysicalAuditSink``) and the existing
raw-fact evaluator (``evidence.summarize_request_records``).  A real
controlled run will pre-register exact ticket-03 events before the run and
fire them at their declared monotonic windows.  The controller here performs
exactly those bookkeeping and fail-closed checks that neither layer owns:

* the pre-registration plan must be registered *before* the run starts and
  must remain authoritative (owner, ``pre_registered=true``, 64-hex evidence
  hash, exact per-kind shape, and temporal consistency validated by the same
  canonical event validator the final evidence import uses);
* external network recovery must be an explicit runner event at the declared
  monotonic instant -- it is never inferred from a successful request;
* every controlled physical attempt started through this controller carries
  the exact pre-registered ``controlled_event_ref`` and no episode may attach
  an unowned, unknown, duplicate or post-deadline reference;
* at run close every pre-registered event must have been fired/satisfied, all
  physical rows must be terminal, and the exported raw facts must import
  through the evidence evaluator without fabricated terminal classes.

Nothing here performs network I/O, reads credentials, touches business or
``记录/`` directories, or fabricates Phase 2 results.  ``verify`` never
reports ``phase2_evidence_eligible=true``; the fixed Phase 2 markers remain
``blocked`` / ``blocked`` / ``false``.
"""

from __future__ import annotations

import math
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Dict, Iterable, Mapping, Optional, Sequence, Tuple

from . import evidence as _evidence_module
from . import physical_audit as _physical_audit_module
from .evidence import EvidenceValidationError, summarize_request_records
from .physical_audit import (
    REQUEST_TIMEOUT_SECONDS,
    StateDBPhysicalAuditSink,
    PhysicalAuditPersistenceError,
    _sanitize_controlled_event,
)


class ControlledRunError(ValueError):
    """Raised when a local controlled run violates the ticket-03 contract."""


class ControlledClockError(ControlledRunError):
    """Raised when a deterministic monotonic clock would move backwards."""


def _finite_time(value: object, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ControlledRunError(f"{name} must be a finite number")
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ControlledRunError(f"{name} must be a finite number") from exc
    if not math.isfinite(number) or abs(number) > _physical_audit_module.MAX_SAFE_MONOTONIC_SECONDS:
        raise ControlledRunError(f"{name} must be a finite number")
    return number


class ControlledClock:
    """A deterministic, injectable monotonic clock for local controlled runs.

    The service and durable sink receive this callable as their monotonic
    clock.  It only moves forward and rejects non-finite or backwards values,
    so window arithmetic and deadline checks are reproducible.  It never
    consults a wall clock and never talks to a remote service.
    """

    def __init__(self, value: float = 0.0) -> None:
        self._value = _finite_time(value, "clock start")

    def __call__(self) -> float:
        return self._value

    def now(self) -> float:
        return self._value

    def advance(self, seconds: float) -> float:
        delta = _finite_time(seconds, "advance")
        if delta < 0:
            raise ControlledClockError("controlled clock cannot move backwards")
        if not math.isfinite(self._value + delta):
            raise ControlledClockError("controlled clock overflow")
        self._value += delta
        return self._value

    def set(self, value: float) -> float:
        target = _finite_time(value, "clock value")
        if target < self._value:
            raise ControlledClockError("controlled clock cannot move backwards")
        self._value = target
        return self._value


def _require_exact_owner(
    value: Mapping[str, object], *, scenario_id: str, run_id: str, node_id: str
) -> None:
    if (
        value.get("scenario_id") != scenario_id
        or value.get("run_id") != run_id
        or value.get("node_id") != node_id
    ):
        raise ControlledRunError(
            "controlled event owner does not match the local run"
        )


def normalize_controlled_event(event: Mapping[str, object]) -> Dict[str, object]:
    """Canonicalize one event through the sink and evidence validators.

    The sink owns the exact-key redacted event schema; the evidence module
    owns the ticket-03 temporal window/deadline semantics.  Delegating to both
    keeps this controller from independently re-implementing either contract
    and guarantees that anything accepted before a run can later be imported
    by the same evaluator.
    """
    if not isinstance(event, Mapping):
        raise ControlledRunError("controlled event must be an object")
    try:
        sanitized = _sanitize_controlled_event(dict(event))
        normalized, _event_index = _evidence_module._normalize_controlled_events(
            [sanitized]
        )
    except (PhysicalAuditPersistenceError, EvidenceValidationError) as exc:
        raise ControlledRunError(str(exc)) from exc
    if not normalized:
        raise ControlledRunError("controlled event could not be normalized")
    return dict(normalized[0])


def controlled_event_ref(event: Mapping[str, object]) -> Dict[str, object]:
    """Build the exact four-key reference for a canonical pre-registered event."""
    normalized = normalize_controlled_event(event)
    return {
        "event_id": normalized["event_id"],
        "kind": normalized["kind"],
        "pre_registered": True,
        "injection_evidence_sha256": normalized["injection_evidence_sha256"],
    }


def network_interruption_event(
    *,
    event_id: str,
    scenario_id: str,
    run_id: str,
    node_id: str,
    injection_evidence_sha256: str,
    endpoint_category: str = "directory_list",
    T_event_start: float,
    T_event_external_recovery: float,
    T_event_recovery: Optional[float] = None,
    status_confirmation_monotonic: Optional[float] = None,
    pending_at_deadline: int = 0,
) -> Dict[str, object]:
    """Construct a ticket-03 network interruption event.

    ``T_event_external_recovery`` is the *explicitly recorded* external
    recovery instant, never an inference from a successful request.  The
    pending-drain deadline is fixed at external recovery plus 600 seconds.
    """
    start = _finite_time(T_event_start, "T_event_start")
    external = _finite_time(T_event_external_recovery, "T_event_external_recovery")
    if pending_at_deadline != 0:
        raise ControlledRunError("network pending_at_deadline must be zero")
    if external <= start:
        raise ControlledRunError("network external recovery must be after T_event_start")
    if external > start + REQUEST_TIMEOUT_SECONDS:
        raise ControlledRunError(
            "network external recovery is after T_event_start + 600"
        )
    recovery = (
        external
        if T_event_recovery is None
        else _finite_time(T_event_recovery, "T_event_recovery")
    )
    if recovery < external or recovery > external + REQUEST_TIMEOUT_SECONDS:
        raise ControlledRunError(
            "network first-success recovery is outside the pending-drain deadline"
        )
    confirmation = (
        recovery
        if status_confirmation_monotonic is None
        else _finite_time(
            status_confirmation_monotonic, "status_confirmation_monotonic"
        )
    )
    if confirmation < start or confirmation > external + REQUEST_TIMEOUT_SECONDS:
        raise ControlledRunError(
            "network status confirmation is outside the event deadline"
        )
    return normalize_controlled_event(
        {
            "event_id": event_id,
            "kind": "network_interruption",
            "scenario_id": scenario_id,
            "run_id": run_id,
            "node_id": node_id,
            "endpoint_category": endpoint_category,
            "pre_registered": True,
            "injection_evidence_sha256": injection_evidence_sha256,
            "T_event_start": start,
            "window_start": start,
            "window_end": external,
            "T_event_deadline": external + REQUEST_TIMEOUT_SECONDS,
            "status_confirmation_monotonic": confirmation,
            "T_event_external_deadline": start + REQUEST_TIMEOUT_SECONDS,
            "T_event_external_recovery": external,
            "T_event_recovery": recovery,
            "pending_drain_start": external,
            "T_event_observation_cutoff": external + REQUEST_TIMEOUT_SECONDS,
            "pending_at_deadline": 0,
            "duration_seconds": external - start,
        }
    )


def token_expiry_event(
    *,
    event_id: str,
    scenario_id: str,
    run_id: str,
    node_id: str,
    injection_evidence_sha256: str,
    endpoint_category: str,
    first401_attempt_ref: str,
    T_event_start: float,
    window_end: float,
    recovery_monotonic: float,
    status_confirmation_monotonic: float,
    refresh_attempts: int = 1,
    reauth_attempts: int = 0,
    original_retries: int = 1,
) -> Dict[str, object]:
    """Construct a ticket-03 token expiry event with an exact first-401 ref."""
    start = _finite_time(T_event_start, "T_event_start")
    window_finish = _finite_time(window_end, "window_end")
    recovery = _finite_time(recovery_monotonic, "recovery_monotonic")
    confirmation = _finite_time(
        status_confirmation_monotonic, "status_confirmation_monotonic"
    )
    if window_finish <= start:
        raise ControlledRunError("token injection window must have positive duration")
    deadline = start + REQUEST_TIMEOUT_SECONDS
    if recovery < start or recovery > deadline:
        raise ControlledRunError("token recovery is outside T_u_start + 600")
    if confirmation < start or confirmation > deadline:
        raise ControlledRunError(
            "token status confirmation is outside T_u_start + 600"
        )
    return normalize_controlled_event(
        {
            "event_id": event_id,
            "kind": "token_expiry",
            "scenario_id": scenario_id,
            "run_id": run_id,
            "node_id": node_id,
            "endpoint_category": endpoint_category,
            "pre_registered": True,
            "injection_evidence_sha256": injection_evidence_sha256,
            "T_event_start": start,
            "window_start": start,
            "window_end": window_finish,
            "T_event_deadline": deadline,
            "status_confirmation_monotonic": confirmation,
            "refresh_attempts": refresh_attempts,
            "reauth_attempts": reauth_attempts,
            "original_retries": original_retries,
            "recovery_succeeded": True,
            "recovery_monotonic": recovery,
            "first401_attempt_ref": first401_attempt_ref,
        }
    )


def process_crash_event(
    *,
    event_id: str,
    scenario_id: str,
    run_id: str,
    node_id: str,
    injection_evidence_sha256: str,
    crash_phase: str,
    request_attempt_ref: str,
    T_event_start: float,
    recovery_monotonic: float,
    status_confirmation_monotonic: float,
    status_confirm_result: str = "present_valid",
) -> Dict[str, object]:
    """Construct a ticket-03 process-crash event bound to one physical request."""
    if crash_phase not in _physical_audit_module._PROCESS_CRASH_PHASES:
        raise ControlledRunError("crash_phase is unsupported")
    start = _finite_time(T_event_start, "T_event_start")
    recovery = _finite_time(recovery_monotonic, "recovery_monotonic")
    confirmation = _finite_time(
        status_confirmation_monotonic, "status_confirmation_monotonic"
    )
    deadline = start + REQUEST_TIMEOUT_SECONDS
    if recovery <= start or recovery > deadline:
        raise ControlledRunError("process recovery is outside the crash interval")
    if confirmation < start or confirmation > deadline:
        raise ControlledRunError(
            "process status confirmation is outside T_u_start + 600"
        )
    if status_confirm_result not in {"present_valid", "absent_confirmed"}:
        raise ControlledRunError(
            "process status_confirm_result must be present_valid or absent_confirmed"
        )
    return normalize_controlled_event(
        {
            "event_id": event_id,
            "kind": "process_crash",
            "scenario_id": scenario_id,
            "run_id": run_id,
            "node_id": node_id,
            "endpoint_category": "probe_upload",
            "pre_registered": True,
            "injection_evidence_sha256": injection_evidence_sha256,
            "T_event_start": start,
            "window_start": start,
            "window_end": recovery,
            "T_event_deadline": deadline,
            "status_confirmation_monotonic": confirmation,
            "crash_phase": crash_phase,
            "state_db_integrity": True,
            "outbox_reconciled": True,
            "no_replay": True,
            "no_duplicate": True,
            "status_confirm": True,
            "status_confirm_result": status_confirm_result,
            "recovery_succeeded": True,
            "recovery_monotonic": recovery,
            "request_attempt_ref": request_attempt_ref,
        }
    )


class ControlledLocalRun:
    """Local deterministic controller over one durable raw-fact run.

    All controlled physical episodes in a run go through :meth:`begin` /
    :meth:`finish`, which bind the exact pre-registered reference.  Events
    must be pre-registered before :meth:`start`; any later registration,
    duplicate firing, unowned reference, out-of-window episode or late
    terminal fails closed with :class:`ControlledRunError`.
    """

    def __init__(
        self,
        *,
        clock: ControlledClock,
        sink: StateDBPhysicalAuditSink,
        scenario_id: Optional[str] = None,
        run_id: Optional[str] = None,
        node_id: Optional[str] = None,
    ) -> None:
        if not isinstance(clock, ControlledClock):
            raise ControlledRunError("controlled run requires a ControlledClock")
        if type(sink) is not StateDBPhysicalAuditSink:
            raise ControlledRunError(
                "controlled run requires the durable StateDBPhysicalAuditSink"
            )
        if scenario_id is None:
            scenario_id = sink.scenario_id
        if run_id is None:
            run_id = sink.run_id
        if node_id is None:
            node_id = sink.node_id
        if (
            scenario_id != sink.scenario_id
            or run_id != sink.run_id
            or node_id != sink.node_id
        ):
            raise ControlledRunError(
                "controlled run owner does not match its durable sink"
            )
        self.clock = clock
        self.sink = sink
        self.scenario_id = scenario_id
        self.run_id = run_id
        self.node_id = node_id
        self._events: Dict[str, Dict[str, object]] = {}
        self._started = False
        self._closed = False
        self._external_recovery_fired: Dict[str, float] = {}
        self._open_episodes: Dict[str, str] = {}
        self._terminal_episodes: Dict[str, str] = {}
        self.fail_closed = False
        self.failure_reasons: list[str] = []

    @property
    def started(self) -> bool:
        return self._started

    @property
    def closed(self) -> bool:
        return self._closed

    def pre_register(self, events: Iterable[Mapping[str, object]]) -> Tuple[Dict[str, object], ...]:
        """Register canonical events before the run starts and re-read them."""
        if self._started or self._closed:
            raise ControlledRunError(
                "controlled events must be pre-registered before the run starts"
            )
        normalized_events = []
        for position, event in enumerate(events):
            if not isinstance(event, Mapping):
                raise ControlledRunError(
                    f"controlled event {position} must be an object"
                )
            normalized = normalize_controlled_event(event)
            event_id = str(normalized["event_id"])
            if event_id in self._events:
                raise ControlledRunError(
                    f"duplicate pre-registered controlled event_id: {event_id!r}"
                )
            _require_exact_owner(
                normalized,
                scenario_id=self.scenario_id,
                run_id=self.run_id,
                node_id=self.node_id,
            )
            try:
                self.sink.register_controlled_event(normalized)
            except PhysicalAuditPersistenceError as exc:
                raise ControlledRunError(
                    f"controlled event {event_id!r} could not be pre-registered"
                ) from exc
            self._events[event_id] = normalized
            normalized_events.append(normalized)
        self.assert_registry_authoritative()
        return tuple(normalized_events)

    def assert_registry_authoritative(self) -> Dict[str, object]:
        """Verify the durable registry still holds the exact planned events."""
        try:
            exported = self.sink.export_node()
        except PhysicalAuditPersistenceError as exc:
            self._fail(f"durable event registry export failed: {exc}")
        durable_events = exported["http_physical"]["controlled_events"]
        durable_by_id = {item["event_id"]: item for item in durable_events}
        for event_id, planned in self._events.items():
            durable = durable_by_id.get(event_id)
            if durable is None:
                self._fail(f"pre-registered event {event_id!r} is missing from the registry")
            if dict(durable) != dict(planned):
                self._fail(f"pre-registered event {event_id!r} changed in the registry")
        for event_id in sorted(durable_by_id):
            if event_id not in self._events:
                self._fail(
                    f"durable registry contains unplanned controlled event {event_id!r}"
                )
        for record in exported["http_physical"]["request_records"]:
            ref = record.get("controlled_event_ref")
            if ref is None:
                continue
            ref_id = ref.get("event_id")
            if ref_id not in durable_by_id:
                self._fail(f"physical record references unknown event {ref_id!r}")
        return exported

    def start(self) -> None:
        if self._started:
            raise ControlledRunError("controlled run has already started")
        if self._closed:
            raise ControlledRunError("controlled run is closed")
        self.assert_registry_authoritative()
        self._started = True

    def fire_external_recovery(self, event_id: str) -> float:
        """Explicitly record a network event's external recovery instant.

        The recovery instant comes from the runner clock and must equal the
        pre-registered ``T_event_external_recovery``.  A successful request is
        never allowed to stand in for this marker.
        """
        if not self._started or self._closed:
            raise ControlledRunError(
                "external recovery requires a started, open controlled run"
            )
        event = self._planned(event_id)
        if event["kind"] != "network_interruption":
            raise ControlledRunError("external recovery applies only to network events")
        if event_id in self._external_recovery_fired:
            raise ControlledRunError(
                f"external recovery for {event_id!r} was fired more than once"
            )
        recovery = _finite_time(self.clock.now(), "external recovery clock")
        expected = float(event["T_event_external_recovery"])
        if recovery != expected:
            raise ControlledRunError(
                "external recovery must be recorded at the declared monotonic instant"
            )
        deadline = float(event["T_event_external_deadline"])
        if recovery <= float(event["T_event_start"]) or recovery > deadline:
            raise ControlledRunError(
                "external recovery is outside the pre-registered deadline"
            )
        self._external_recovery_fired[event_id] = recovery
        return recovery

    def begin(
        self,
        *,
        endpoint_category: str,
        operation: str,
        method: str,
        side_effecting: bool,
        controlled_event_id: Optional[str] = None,
        T_u_start: Optional[float] = None,
    ) -> str:
        """Start a physical episode, binding an optional controlled event."""
        if not self._started or self._closed:
            raise ControlledRunError(
                "physical episodes require a started, open controlled run"
            )
        started_at = self.clock.now() if T_u_start is None else _finite_time(
            T_u_start, "T_u_start"
        )
        event = None
        if controlled_event_id is not None:
            event = self._planned(controlled_event_id)
            self._validate_episode_start(
                event,
                started_at,
                endpoint_category=endpoint_category,
            )
        try:
            attempt_id = self.sink.begin(
                endpoint_category=endpoint_category,
                operation=operation,
                method=method,
                side_effecting=side_effecting,
                T_u_start=started_at,
            )
        except PhysicalAuditPersistenceError as exc:
            self._fail(f"physical episode could not begin: {exc}")
        if controlled_event_id is not None:
            self._open_episodes[attempt_id] = str(controlled_event_id)
        return attempt_id

    def finish(
        self,
        handle: str,
        *,
        result: str,
        status_code: Optional[int],
        error_kind: Optional[str] = None,
        T_u_success: Optional[float] = None,
        T_u_status_confirm: Optional[float] = None,
        status_confirm_result: Optional[str] = None,
        outcome_pending: object = None,
        logical_probe_id: Optional[str] = None,
        probe_role: Optional[str] = None,
        polling_records: object = None,
    ) -> None:
        """Close one physical episode with its exact pre-registered ref."""
        if not self._started or self._closed:
            raise ControlledRunError(
                "physical episodes require a started, open controlled run"
            )
        event_id = self._open_episodes.pop(handle, None)
        event = self._events.get(event_id) if event_id is not None else None
        ref = None
        if event_id is not None and event is not None:
            ref = controlled_event_ref(event)
            if float(event["T_event_deadline"]) < self.clock.now():
                self._fail(
                    f"controlled episode for {event_id!r} finished after its deadline"
                )
        try:
            self.sink.finish(
                handle,
                result=result,
                status_code=status_code,
                error_kind=error_kind,
                T_u_success=T_u_success,
                T_u_status_confirm=T_u_status_confirm,
                status_confirm_result=status_confirm_result,
                controlled_event_ref=ref,
                outcome_pending=outcome_pending,
                logical_probe_id=logical_probe_id,
                probe_role=probe_role,
                polling_records=polling_records,
            )
        except PhysicalAuditPersistenceError as exc:
            self._fail(f"physical episode could not finish: {exc}")
        self._terminal_episodes[handle] = str(event_id) if event_id is not None else ""

    def verify(self) -> Dict[str, object]:
        """Close the run and validate the durable export end to end."""
        if self._open_episodes:
            self._fail("controlled run has incomplete physical episodes")
        self._closed = True
        exported = self.assert_registry_authoritative()
        records = exported["http_physical"]["request_records"]
        events = exported["http_physical"]["controlled_events"]
        if not records:
            self._fail("controlled run exported no physical records")
        referenced: set[str] = set()
        for record in records:
            ref = record.get("controlled_event_ref")
            if isinstance(ref, Mapping):
                referenced.add(str(ref.get("event_id")))
        for event_id, event in self._events.items():
            if event_id not in referenced:
                self._fail(
                    f"pre-registered controlled event {event_id!r} was never referenced"
                )
            if event["kind"] == "network_interruption":
                if event_id not in self._external_recovery_fired:
                    self._fail(
                        f"network event {event_id!r} has no explicit external recovery"
                    )
        try:
            summary = summarize_request_records(
                records,
                declared_d_u=len(records),
                controlled_events=events,
            )
        except EvidenceValidationError as exc:
            self._fail(f"controlled run raw facts did not import: {exc}")
        failed_summary_statuses: list[str] = []
        for status_name in (
            "zero_budget_status",
            "budget_status",
            "request_evidence_status",
            "run_level_zero_budget_status",
        ):
            if summary.get(status_name) != "pass":
                failed_summary_statuses.append(
                    f"{status_name}={summary.get(status_name)!r}"
                )
        if failed_summary_statuses:
            counts = summary.get("request_class_counts", {})
            self._fail(
                "controlled run evidence summary failed closed: "
                + ", ".join(failed_summary_statuses)
                + f" (other_zero={counts.get('other_zero')}, "
                + f"U_unknown={counts.get('U_unknown')}, "
                + "run_level_failures="
                + repr(summary.get("run_level_zero_budget_failures"))
                + ")"
            )
        if self.fail_closed:
            raise ControlledRunError(
                "controlled run failed closed: "
                + "; ".join(self.failure_reasons)
            )
        summary = dict(summary)
        summary["controlled_run_status"] = "pass"
        summary["controlled_run_failure_reasons"] = []
        summary["exported_node"] = exported
        summary.update(self.final_markers())
        return summary

    def final_markers(self) -> Dict[str, object]:
        """Fixed local Phase 2 markers; never eligible for real evidence."""
        return {
            "phase2_matrix_status": "blocked",
            "phase2_status": "blocked",
            "phase2_evidence_eligible": False,
        }

    def _planned(self, event_id: str) -> Dict[str, object]:
        event = self._events.get(event_id)
        if event is None:
            raise ControlledRunError(
                f"controlled event {event_id!r} is not pre-registered in this run"
            )
        return event

    def _validate_episode_start(
        self,
        event: Mapping[str, object],
        started_at: float,
        *,
        endpoint_category: str,
    ) -> None:
        if event.get("pre_registered") is not True:
            self._fail("controlled event is not pre-registered")
        kind = str(event["kind"])
        if kind != "token_expiry" and endpoint_category != event["endpoint_category"]:
            self._fail(
                "controlled episode endpoint does not match the pre-registered event"
            )
        start = float(event["T_event_start"])
        deadline = float(event["T_event_deadline"])
        if started_at < start or started_at > deadline:
            self._fail("controlled episode starts outside the event deadline")
        if kind == "network_interruption":
            if started_at < float(event["T_event_external_recovery"]):
                return
            self._fail(
                "network episode must start strictly before external recovery"
            )
        if kind == "process_crash":
            if started_at < float(event["recovery_monotonic"]):
                return
            self._fail("process episode must start inside the crash interval")
        # token episodes are valid anywhere inside the event deadline; the
        # first-401 position is verified by the raw-fact evaluator.
        if kind == "token_expiry" and start <= started_at <= deadline:
            return
        self._fail("controlled episode start is outside the event window")

    def _fail(self, reason: str) -> None:
        if reason not in self.failure_reasons:
            self.failure_reasons.append(reason)
        self.fail_closed = True
        raise ControlledRunError(reason)


def reserved_attempt_id(sink: StateDBPhysicalAuditSink) -> str:
    """Return the deterministic next durable attempt id for a local fixture.

    This is a local-fixture reservation helper: a controlled run that must
    pre-register a token/process event before its first physical attempt uses
    the sink's own sequence counter so the event's exact attempt reference is
    known up front.  The sink remains the only authority that creates rows;
    a mismatch between this reservation and a later ``begin`` fails closed at
    registry/evidence validation.
    """
    if type(sink) is not StateDBPhysicalAuditSink:
        raise ControlledRunError("attempt reservation requires the durable sink")
    # ``export_node`` publicly ensures the durable tables exist without
    # creating any physical row or advancing the attempt sequence.
    try:
        sink.export_node()
    except PhysicalAuditPersistenceError as exc:
        raise ControlledRunError(
            "attempt reservation could not prepare the durable sink"
        ) from exc
    path = Path(sink.db_path)
    try:
        with closing(sqlite3.connect(str(path), timeout=30.0)) as conn, conn:
            row = conn.execute(
                "SELECT value FROM state_meta WHERE key = 'next_http_attempt_sequence'"
            ).fetchone()
    except sqlite3.Error as exc:
        raise ControlledRunError(
            "attempt reservation could not read the durable sink sequence"
        ) from exc
    sequence = int(row["value"]) + 1 if row is not None else 1
    return f"{sink.node_id}-http-attempt-{sequence:08d}"


__all__ = [
    "ControlledClock",
    "ControlledClockError",
    "ControlledLocalRun",
    "ControlledRunError",
    "controlled_event_ref",
    "network_interruption_event",
    "normalize_controlled_event",
    "process_crash_event",
    "reserved_attempt_id",
    "token_expiry_event",
]
