"""Small, fail-closed entry seam for a real external-only Phase 2 run.

This module intentionally does not start an eight-hour process.  It validates
the production parameters and performs the only safe bootstrap step that can
be completed without inventing external evidence: prepare the local StateDB
and live manifest gate, verify that the manually assigned remote run root is
empty, and create only the probe protocol directories.  A later runner can
use this seam before scheduling probes and recording the explicit peer
recovery event required by ticket 03.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Dict


MIN_RUN_SECONDS = 8 * 60 * 60
MIN_LOGICAL_PROBES = 100
MAX_PROBE_INTERVAL_SECONDS = 5 * 60
REQUEST_DEADLINE_SECONDS = 600
_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9_.:-]+$")


class ExternalOnlyRunError(ValueError):
    """Raised when an external-only production bootstrap is unsafe."""


def _finite_positive(value: object, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ExternalOnlyRunError(f"{name} must be a finite positive number")
    number = float(value)
    if not math.isfinite(number) or number <= 0:
        raise ExternalOnlyRunError(f"{name} must be a finite positive number")
    return number


def _safe_id(value: object, name: str) -> str:
    if not isinstance(value, str) or not value or not _IDENTIFIER_RE.fullmatch(value):
        raise ExternalOnlyRunError(f"{name} contains unsafe characters")
    return value


@dataclass(frozen=True)
class ExternalOnlyRunConfig:
    """Production parameters for one external-only node and run root."""

    run_id: str
    scenario_id: str = "single_external"
    node_id: str = "external"
    duration_seconds: float = MIN_RUN_SECONDS
    logical_probe_count: int = MIN_LOGICAL_PROBES
    probe_interval_seconds: float = 240.0
    payload_size_bytes: int = 4096
    ack_wait_timeout_seconds: float = REQUEST_DEADLINE_SECONDS

    def __post_init__(self) -> None:
        _safe_id(self.run_id, "run_id")
        _safe_id(self.scenario_id, "scenario_id")
        _safe_id(self.node_id, "node_id")
        duration = _finite_positive(self.duration_seconds, "duration_seconds")
        interval = _finite_positive(
            self.probe_interval_seconds, "probe_interval_seconds"
        )
        timeout = _finite_positive(
            self.ack_wait_timeout_seconds, "ack_wait_timeout_seconds"
        )
        if duration < MIN_RUN_SECONDS:
            raise ExternalOnlyRunError("duration_seconds must be at least 8 hours")
        if interval > MAX_PROBE_INTERVAL_SECONDS:
            raise ExternalOnlyRunError("probe interval must not exceed 300 seconds")
        if isinstance(self.logical_probe_count, bool) or not isinstance(
            self.logical_probe_count, int
        ) or self.logical_probe_count < MIN_LOGICAL_PROBES:
            raise ExternalOnlyRunError("logical_probe_count must be at least 100")
        if duration < (self.logical_probe_count - 1) * interval:
            raise ExternalOnlyRunError(
                "duration does not contain the requested probe schedule"
            )
        if (
            isinstance(self.payload_size_bytes, bool)
            or not isinstance(self.payload_size_bytes, int)
            or self.payload_size_bytes <= 0
        ):
            raise ExternalOnlyRunError("payload_size_bytes must be a positive integer")
        if timeout > REQUEST_DEADLINE_SECONDS:
            raise ExternalOnlyRunError("ack wait timeout must not exceed 600 seconds")

    def redacted_metadata(self) -> Dict[str, object]:
        """Return control-plane-safe parameters; no server/root/path values."""

        return {
            "run_id": self.run_id,
            "scenario_id": self.scenario_id,
            "node_id": self.node_id,
            "duration_seconds": float(self.duration_seconds),
            "logical_probe_count": self.logical_probe_count,
            "probe_interval_seconds": float(self.probe_interval_seconds),
            "payload_size_bytes": self.payload_size_bytes,
            "ack_wait_timeout_seconds": float(self.ack_wait_timeout_seconds),
            "retry_new_name": False,
            "phase2_evidence_eligible": False,
        }


def prepare_external_only_run(service: object, config: ExternalOnlyRunConfig) -> Dict[str, object]:
    """Perform the safe bootstrap before an external-only run may write.

    The service must be an evidence-mode ``ProbeService`` configured with the
    exact run/scenario identity.  No credentials, server URL, root ID or
    local filesystem path is returned.  This function does not claim that a
    long-running run happened or passed.
    """

    if not isinstance(config, ExternalOnlyRunConfig):
        raise ExternalOnlyRunError("config must be ExternalOnlyRunConfig")
    if not getattr(service, "evidence_mode", False):
        raise ExternalOnlyRunError("external-only run requires evidence mode")
    if getattr(service, "evidence_scenario_id", None) != config.scenario_id:
        raise ExternalOnlyRunError("service scenario_id does not match run config")
    if getattr(service, "evidence_run_id", None) != config.run_id:
        raise ExternalOnlyRunError("service run_id does not match run config")
    prepare_local = getattr(service, "prepare_local_layout", None)
    prepare_remote = getattr(service, "prepare_remote_layout_after_empty_root", None)
    if not callable(prepare_local) or not callable(prepare_remote):
        raise ExternalOnlyRunError("service lacks the external-only bootstrap seam")
    prepare_local()
    remote = prepare_remote()
    if not isinstance(remote, dict) or remote.get("root_empty") is not True:
        raise ExternalOnlyRunError("remote run-root preflight did not pass")
    metadata = config.redacted_metadata()
    metadata["bootstrap_status"] = "ready_for_external_scheduler"
    metadata["remote_layout_created"] = remote.get("remote_layout_created") is True
    return metadata


__all__ = [
    "ExternalOnlyRunConfig",
    "ExternalOnlyRunError",
    "MAX_PROBE_INTERVAL_SECONDS",
    "MIN_LOGICAL_PROBES",
    "MIN_RUN_SECONDS",
    "prepare_external_only_run",
]
