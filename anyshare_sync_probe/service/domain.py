from __future__ import annotations

import copy
import hashlib
import math
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import PurePosixPath
from typing import Dict, Optional

from ..state import OutboxStatus, RunStatus, RequestClass

PROTOCOL_NAME = "anyshare-probe/v1"


class ServiceDomainError(ValueError):
    """Pure domain/state-machine violation."""


@dataclass(frozen=True)
class Transition:
    before: RunStatus
    after: RunStatus
    reason: str


def transition_run_status(before: RunStatus, after: RunStatus, reason: str) -> Transition:
    if before is RunStatus.FAIL_CLOSED and after is RunStatus.FAIL_CLOSED:
        return Transition(before=before, after=after, reason=reason)
    if before is RunStatus.FAIL_CLOSED and after is not RunStatus.FAIL_CLOSED:
        raise ServiceDomainError("fail-closed run cannot transition to open")
    if after is RunStatus.FAIL_CLOSED:
        return Transition(before=before, after=RunStatus.FAIL_CLOSED, reason=reason)
    if before is RunStatus.OPEN and after is RunStatus.OPEN:
        return Transition(before=before, after=after, reason=reason)
    raise ServiceDomainError(f"unsupported run transition: {before.value}->{after.value}")


def mark_fail_closed(current: RunStatus, reason: str) -> Transition:
    return transition_run_status(current, RunStatus.FAIL_CLOSED, reason)


def error_class_name(error: Optional[object]) -> str:
    """Classify transport/probe error into the stable request-class vocabulary."""
    if not error:
        return RequestClass.OTHER_ZERO.value
    text = str(error)
    if (
        "timed out" in text
        or "timeout" in text
        or "temporarily unavailable" in text
        or "connection aborted" in text
        or "connection reset" in text
    ):
        return RequestClass.E_C.value
    if (
        "http 5" in text
        or "conflict" in text
        or "429" in text
        or "unknown local write result" in text
    ):
        return RequestClass.E_U.value
    return RequestClass.OTHER_ZERO.value


def next_outbox_after_write_error(current: OutboxStatus) -> OutboxStatus:
    if current is OutboxStatus.COMPLETED:
        return OutboxStatus.COMPLETED
    return OutboxStatus.PENDING


def can_issue_network_write(current: OutboxStatus) -> bool:
    return current is not OutboxStatus.PENDING


def utc_now(offset_seconds: float = 0.0) -> datetime:
    return datetime.now(timezone.utc) + timedelta(seconds=offset_seconds)


def utc_now_iso(offset_seconds: float = 0.0) -> str:
    return (
        utc_now(offset_seconds)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def utc_now_compact(offset_seconds: float = 0.0) -> str:
    return utc_now(offset_seconds).strftime("%Y%m%dT%H%M%SZ")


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


def _redacted_audit_projection(
    record: object, *, allow_audit_token: bool = False
) -> Dict[str, object]:

    if not isinstance(record, dict):
        from ..manifest import ManifestGateError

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
        from ..manifest import ManifestGateError

        raise ManifestGateError("physical audit record contains an unexpected field")
    if not allow_audit_token and "audit_run_token" in record:
        from ..manifest import ManifestGateError

        raise ManifestGateError("live observations must not carry the audit token")
    missing = keys.difference(record)
    if missing:
        from ..manifest import ManifestGateError

        raise ManifestGateError("physical audit record is incomplete")
    error_kind = record.get("error_kind")
    if error_kind is not None:
        from .. import physical_audit as _physical_audit_module

        try:
            _physical_audit_module._assert_safe_outcome_enums_integrity()
            safe_error_kinds = _physical_audit_module._SAFE_ERROR_KINDS_CANONICAL
        except Exception as exc:
            from ..manifest import ManifestGateError

            raise ManifestGateError("physical audit outcome vocabulary is invalid") from exc
        if not isinstance(error_kind, str) or error_kind not in safe_error_kinds:
            from ..manifest import ManifestGateError

            raise ManifestGateError("physical audit error kind is invalid")
        if record.get("result") == "ok":
            from ..manifest import ManifestGateError

            raise ManifestGateError(
                "successful physical audit record cannot carry an error kind"
            )
    projection = {key: copy.deepcopy(record[key]) for key in sorted(keys)}
    if error_kind is not None:
        projection["error_kind"] = error_kind
    return projection


def _audit_snapshot_prefix_matches(
    before: tuple[Dict[str, object], ...], after: tuple[Dict[str, object], ...]
) -> bool:

    if len(after) < len(before):
        return False
    try:
        for old, current in zip(before, after[: len(before)]):
            if old != current:
                return False
    except Exception:
        return False
    return True
