"""Fail-closed local accounting checks for the Phase 2 quota contract.

This module implements ticket 03's "配额增长与容量" checks as pure local
validation: an exact-key numeric quota sample, startup budget preconditions,
monotonic cadence/ordering over start/before-send/periodic/end samples,
growth reconciliation and the 64 MiB end reserve.  It never makes a quota
request, never runs the 8-hour runner and never changes Phase 2 eligibility.
Even a locally valid chain still reports ``phase2_matrix_status=blocked``,
``phase2_status=blocked`` and ``phase2_evidence_eligible=false``.

Quota capacity/audit failures are zero-budget: each failure raises
:class:`QuotaValidationError` instead of returning a reconciliation status.
"""

from __future__ import annotations

import math
from collections.abc import Mapping
from functools import wraps
from typing import Dict, Optional

# The fixed reserve and end-of-round margin from ticket 03 (64 MiB).
QUOTA_RESERVE_BYTES = 64 * 1024 * 1024
# Numeric quota samples must be taken at least once per 15 minutes.
QUOTA_MAX_PERIOD_SECONDS = 15.0 * 60.0
# Match the evidence module's safe monotonic double range.
MAX_SAFE_MONOTONIC_SECONDS = 1_000_000_000_000_000.0

QUOTA_SAMPLE_ROLES = ("start", "before_send", "periodic", "end")
_QUOTA_SAMPLE_ALLOWED_ROLES = frozenset(QUOTA_SAMPLE_ROLES)
_QUOTA_SAMPLE_KEYS = frozenset(
    {"sample_role", "sample_time_monotonic", "quota_used", "quota_free"}
)

PHASE2_MATRIX_STATUS_BLOCKED = "blocked"
PHASE2_STATUS_BLOCKED = "blocked"
PHASE2_EVIDENCE_ELIGIBLE_FALSE = False


class QuotaValidationError(ValueError):
    """Raised when quota accounting evidence cannot be validated safely."""


def _validation_boundary(function):
    """Keep malformed quota evidence from leaking implementation exceptions."""

    @wraps(function)
    def wrapped(*args, **kwargs):
        try:
            return function(*args, **kwargs)
        except QuotaValidationError:
            raise
        except Exception as exc:
            raise QuotaValidationError("quota evidence contains an invalid value") from exc

    return wrapped


def _declared_budget(value: object) -> int:
    """Require a non-negative integer storage budget declared for one round."""

    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise QuotaValidationError("declared budget must be a non-negative integer")
    return value


def _quota_number(value: object, label: str):
    """Require a finite, non-negative numeric quota byte value."""

    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise QuotaValidationError(f"{label} must be a finite non-negative number")
    try:
        numeric = float(value)
    except (TypeError, ValueError, OverflowError) as exc:
        raise QuotaValidationError(f"{label} must be a finite non-negative number") from exc
    if not math.isfinite(numeric) or numeric < 0:
        raise QuotaValidationError(f"{label} must be a finite non-negative number")
    return value


def _monotonic_time(value: object, position: int) -> float:
    """Require a finite monotonic timestamp within the safe double range."""

    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise QuotaValidationError(
            f"quota sample {position} time must be a finite monotonic timestamp"
        )
    try:
        numeric = float(value)
    except (TypeError, ValueError, OverflowError) as exc:
        raise QuotaValidationError(
            f"quota sample {position} time must be a finite monotonic timestamp"
        ) from exc
    if not math.isfinite(numeric) or abs(numeric) > MAX_SAFE_MONOTONIC_SECONDS:
        raise QuotaValidationError(
            f"quota sample {position} time is outside the safe monotonic range"
        )
    return numeric


def _quota_sample(value: object, position: int) -> Dict[str, object]:
    """Validate one exact-key quota sample and return normalized facts."""

    if not isinstance(value, Mapping):
        raise QuotaValidationError(f"quota sample {position} must be a mapping")
    record = dict(value)
    if set(record) != _QUOTA_SAMPLE_KEYS:
        missing = _QUOTA_SAMPLE_KEYS - set(record)
        extra = set(record) - _QUOTA_SAMPLE_KEYS
        if missing:
            raise QuotaValidationError(
                f"quota sample {position} is missing required fields"
            )
        if extra:
            raise QuotaValidationError(f"quota sample {position} has unsupported fields")
    role = record["sample_role"]
    if role not in _QUOTA_SAMPLE_ALLOWED_ROLES:
        raise QuotaValidationError(f"quota sample {position} role is unsupported")
    return {
        "sample_role": role,
        "sample_time_monotonic": _monotonic_time(
            record["sample_time_monotonic"], position
        ),
        "quota_used": _quota_number(record["quota_used"], f"quota sample {position} used"),
        "quota_free": _quota_number(record["quota_free"], f"quota sample {position} free"),
    }


@_validation_boundary
def quota_budget_precondition(
    declared_budget_bytes: object, start_free_bytes: object
) -> Dict[str, object]:
    """Validate startup quota for one declared round and return the minimum.

    The start ``quota_free`` must be at least ``max(64 MiB, 2 * budget)``.
    Any malformed budget, non-numeric free value, negative value, or free
    value below that minimum fails closed.
    """

    budget = _declared_budget(declared_budget_bytes)
    start_free = _quota_number(start_free_bytes, "start quota_free")
    minimum_start_free = max(QUOTA_RESERVE_BYTES, 2 * budget)
    if start_free < minimum_start_free:
        raise QuotaValidationError(
            f"start quota_free is below the required minimum {minimum_start_free}"
        )
    return {
        "declared_budget_bytes": budget,
        "minimum_start_free_bytes": minimum_start_free,
        "quota_free_start_bytes": start_free,
        "start_precondition_status": "pass",
    }


@_validation_boundary
def validate_quota_chain(
    samples: object,
    *,
    declared_budget_bytes: object,
) -> Dict[str, object]:
    """Validate one ordered local quota sample chain for a probe round.

    A chain must begin with one ``start`` sample, contain at least one
    ``before_send`` sample, keep every consecutive monotonic gap at or below
    15 minutes, and finish with exactly one ``end`` sample.  Every sample
    must carry exact keys with finite non-negative numeric used/free values.
    The start free value must satisfy ``max(64 MiB, 2 * budget)``; any later
    sample below the 64 MiB reserve, any negative value, any missing required
    sampling point, any cadence longer than 15 minutes, or any used growth
    beyond the declared budget fails closed.

    The returned summary describes local fixture/static validation only.  It
    always keeps Phase 2 eligibility blocked, so no path in this module can
    report real quota evidence, long-running completion or Phase 2 approval.
    """

    budget = _declared_budget(declared_budget_bytes)
    if isinstance(samples, (str, bytes, Mapping)):
        raise QuotaValidationError("quota samples must be a sequence")
    try:
        values = tuple(samples)
    except (TypeError, ValueError, OverflowError) as exc:
        raise QuotaValidationError("quota samples must be a sequence") from exc
    if not values:
        raise QuotaValidationError("quota samples must not be empty")

    normalized: list = []
    previous_time: Optional[float] = None
    maximum_gap = 0
    for position, item in enumerate(values):
        sample = _quota_sample(item, position)
        sample_time = sample["sample_time_monotonic"]
        if previous_time is not None:
            if sample_time < previous_time:
                raise QuotaValidationError(
                    "quota sample times must be non-decreasing"
                )
            gap = sample_time - previous_time
            if gap > QUOTA_MAX_PERIOD_SECONDS:
                raise QuotaValidationError(
                    "quota sample cadence exceeds the 15 minute maximum period"
                )
            if gap > maximum_gap:
                maximum_gap = gap
        previous_time = sample_time
        normalized.append(sample)

    roles = [sample["sample_role"] for sample in normalized]
    if roles[0] != "start":
        raise QuotaValidationError("quota chain must begin with a start sample")
    if roles.count("start") != 1:
        raise QuotaValidationError("quota chain must contain exactly one start sample")
    if "before_send" not in roles:
        raise QuotaValidationError("quota chain is missing a before-send sample")
    if roles.count("end") != 1 or roles[-1] != "end":
        raise QuotaValidationError("quota chain must end with exactly one end sample")

    start_sample = normalized[0]
    minimum_start_free = max(QUOTA_RESERVE_BYTES, 2 * budget)
    if start_sample["quota_free"] < minimum_start_free:
        raise QuotaValidationError(
            f"start quota_free is below the required minimum {minimum_start_free}"
        )

    used_start = start_sample["quota_used"]
    for position, sample in enumerate(normalized):
        if sample["quota_free"] < QUOTA_RESERVE_BYTES:
            raise QuotaValidationError(
                f"quota sample {position} free quota is below the 64 MiB reserve"
            )
        growth_so_far = sample["quota_used"] - used_start
        if growth_so_far > budget:
            raise QuotaValidationError(
                "quota usage growth exceeds the declared budget for this round"
            )

    end_sample = normalized[-1]
    actual_growth = max(0, end_sample["quota_used"] - used_start)
    return {
        "declared_budget_bytes": budget,
        "minimum_start_free_bytes": minimum_start_free,
        "quota_sample_count": len(normalized),
        "quota_sample_role_counts": {
            role: roles.count(role) for role in QUOTA_SAMPLE_ROLES
        },
        "quota_free_start_bytes": start_sample["quota_free"],
        "quota_free_end_bytes": end_sample["quota_free"],
        "maximum_sample_gap_seconds": maximum_gap,
        "sample_cadence_within_period": True,
        "budget_reconciliation": {
            "declared_budget_bytes": budget,
            "quota_used_start_bytes": used_start,
            "quota_used_end_bytes": end_sample["quota_used"],
            "actual_growth_bytes": actual_growth,
            "growth_within_declared_budget": True,
            "quota_free_end_bytes": end_sample["quota_free"],
            "end_free_above_reserve": True,
        },
        "quota_local_validation_status": "pass",
        "phase2_matrix_status": PHASE2_MATRIX_STATUS_BLOCKED,
        "phase2_status": PHASE2_STATUS_BLOCKED,
        "phase2_evidence_eligible": PHASE2_EVIDENCE_ELIGIBLE_FALSE,
    }


__all__ = [
    "MAX_SAFE_MONOTONIC_SECONDS",
    "QUOTA_MAX_PERIOD_SECONDS",
    "QUOTA_RESERVE_BYTES",
    "QUOTA_SAMPLE_ROLES",
    "QuotaValidationError",
    "quota_budget_precondition",
    "validate_quota_chain",
]
