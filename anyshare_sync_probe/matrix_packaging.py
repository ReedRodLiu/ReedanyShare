"""Fail-closed local packaging for the raw Phase 2 HTTP evidence matrix.

This module is the production entry point that turns per-scenario durable
``StateDBPhysicalAuditSink.export_node()`` artifacts into the exact-key full
matrix accepted by ``evidence.aggregate_phase2_matrix``.  It deliberately
does not re-implement the evidence evaluator: after its own exact-shape and
ownership checks it delegates the deep request/RTT/budget/event validation to
the aggregator and relays only the aggregator output.

Packaging-level checks here cover the container the durable artifacts live
in: the exact six-scenario set, exact per-scenario node sets, the export
shape of every node artifact, explicit complete-audit policy and
scenario/run/node ownership claims inside each artifact.  The aggregator is
the sole authority for per-record structure, duplicate id sets, logical/RTT
coverage, deadlines, controlled-event semantics and error budgets.

No input can make this layer introduce Phase 2 eligibility: the packaged
matrix always carries ``aggregator_version=2`` and the delegated output
always keeps ``phase2_matrix_status=blocked``, ``phase2_status=blocked`` and
``phase2_evidence_eligible=false``.
"""

from __future__ import annotations

import copy
import math
from collections.abc import Mapping
from functools import wraps
from typing import Dict

from .evidence import (
    PHASE2_MATRIX_AGGREGATOR_VERSION,
    PHASE2_REQUIRED_SCENARIOS,
    PHASE2_SCENARIO_NODES,
    EvidenceValidationError,
    aggregate_phase2_matrix,
)


class MatrixPackagingError(ValueError):
    """Raised when local run artifacts cannot be packaged into the matrix."""


_SCENARIO_KEYS = frozenset(
    {"scenario_id", "run_id", "single_request_timeout_seconds", "nodes"}
)
_NODE_KEYS = frozenset(
    {"node_id", "logical_probes", "normal_rtt_observations", "http_physical"}
)
_HTTP_PHYSICAL_KEYS = frozenset(
    {"audit_level", "request_records", "controlled_events", "declared_d_u"}
)


def _validation_boundary(function):
    """Keep malformed packaging input from leaking implementation errors."""

    @wraps(function)
    def wrapped(*args, **kwargs):
        try:
            return function(*args, **kwargs)
        except MatrixPackagingError:
            raise
        except EvidenceValidationError as exc:
            raise MatrixPackagingError(str(exc)) from exc
        except Exception as exc:
            raise MatrixPackagingError(
                "Phase 2 packaging input contains an invalid value"
            ) from exc

    return wrapped


def _exact_keys(value: Mapping[str, object], allowed: Sequence[str], label: str) -> None:
    keys = set(value)
    allowed_set = set(allowed)
    missing = allowed_set - keys
    extra = keys - allowed_set
    if missing:
        raise MatrixPackagingError(f"{label} is missing required fields")
    if extra:
        raise MatrixPackagingError(f"{label} has unsupported fields")


def _finite_positive_timeout(value: object, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise MatrixPackagingError(f"{label} must be a finite positive number")
    try:
        numeric = float(value)
    except (TypeError, ValueError, OverflowError) as exc:
        raise MatrixPackagingError(f"{label} must be a finite positive number") from exc
    if not math.isfinite(numeric) or numeric <= 0:
        raise MatrixPackagingError(f"{label} must be a finite positive number")
    return numeric


def _validate_artifact_ownership(
    scenario_id: str,
    run_id: str,
    node_id: str,
    node: Mapping[str, object],
    label: str,
) -> None:
    """Reject durable artifacts whose raw claims disagree with the container.

    ``export_node()`` embeds scenario/run/node ownership in every raw request
    record and controlled event.  A container entry is authoritative for the
    position it occupies, so any present-but-different or missing owner claim
    fails closed before the matrix is built.  Deep per-record structure is
    still delegated to the aggregator.
    """

    physical = node.get("http_physical")
    if not isinstance(physical, Mapping):
        raise MatrixPackagingError(f"{label} http_physical is not a mapping")
    for field in ("request_records", "controlled_events"):
        values = physical.get(field)
        if isinstance(values, (str, bytes, Mapping)):
            raise MatrixPackagingError(f"{label} {field} must be a sequence")
        try:
            items = tuple(values)
        except (TypeError, ValueError, OverflowError) as exc:
            raise MatrixPackagingError(
                f"{label} {field} must be a sequence"
            ) from exc
        for position, item in enumerate(items):
            if not isinstance(item, Mapping):
                raise MatrixPackagingError(f"{label} {field} item is not a mapping")
            for owner_key, expected in (
                ("scenario_id", scenario_id),
                ("run_id", run_id),
                ("node_id", node_id),
            ):
                if item.get(owner_key) != expected:
                    raise MatrixPackagingError(
                        f"{label} {field} item {position} {owner_key} "
                        f"does not match packaging ownership"
                    )


def _validate_scenario_entry(
    scenario_id: str, value: object
) -> Dict[str, object]:
    if not isinstance(value, Mapping):
        raise MatrixPackagingError(f"scenario {scenario_id!r} is not a mapping")
    scenario = dict(value)
    _exact_keys(scenario, _SCENARIO_KEYS, f"scenario {scenario_id}")
    if scenario["scenario_id"] != scenario_id:
        raise MatrixPackagingError(
            f"scenario {scenario_id!r} has a non-matching scenario_id"
        )
    run_id = scenario["run_id"]
    if not isinstance(run_id, str) or not run_id:
        raise MatrixPackagingError(f"scenario {scenario_id} run_id is invalid")
    _finite_positive_timeout(
        scenario["single_request_timeout_seconds"],
        f"scenario {scenario_id} single_request_timeout_seconds",
    )
    nodes = scenario["nodes"]
    if not isinstance(nodes, Mapping):
        raise MatrixPackagingError(f"scenario {scenario_id} nodes are not a mapping")
    expected_nodes = frozenset(PHASE2_SCENARIO_NODES[scenario_id])
    if frozenset(nodes) != expected_nodes:
        raise MatrixPackagingError(
            f"scenario {scenario_id} nodes do not match the contract"
        )
    normalized_nodes: Dict[str, Dict[str, object]] = {}
    for node_id in PHASE2_SCENARIO_NODES[scenario_id]:
        raw_node = nodes[node_id]
        if not isinstance(raw_node, Mapping):
            raise MatrixPackagingError(
                f"scenario {scenario_id} node {node_id} is not a mapping"
            )
        node = dict(raw_node)
        _exact_keys(
            node,
            _NODE_KEYS,
            f"scenario {scenario_id} node {node_id} artifact",
        )
        if node["node_id"] != node_id:
            raise MatrixPackagingError(
                f"scenario {scenario_id} node_id ownership mismatch"
            )
        physical = node["http_physical"]
        if not isinstance(physical, Mapping):
            raise MatrixPackagingError(
                f"scenario {scenario_id} node {node_id} http_physical is not a mapping"
            )
        physical = dict(physical)
        _exact_keys(
            physical,
            _HTTP_PHYSICAL_KEYS,
            f"scenario {scenario_id} node {node_id} http_physical",
        )
        if physical["audit_level"] != "complete":
            raise MatrixPackagingError(
                f"scenario {scenario_id} node {node_id} has an incomplete "
                "physical HTTP audit; only complete exports can be packaged"
            )
        _validate_artifact_ownership(
            scenario_id,
            run_id,
            node_id,
            node,
            f"scenario {scenario_id} node {node_id}",
        )
        normalized_nodes[node_id] = copy.deepcopy(node)
    return {
        "scenario_id": scenario_id,
        "run_id": run_id,
        "single_request_timeout_seconds": scenario[
            "single_request_timeout_seconds"
        ],
        "nodes": normalized_nodes,
    }


@_validation_boundary
def package_phase2_http_matrix(
    scenarios: object,
) -> Dict[str, object]:
    """Package export-shaped run artifacts and delegate to the aggregator.

    ``scenarios`` is an explicit mapping keyed by the six required Phase 2
    scenario ids.  Every scenario value carries ``scenario_id``, ``run_id``,
    ``single_request_timeout_seconds`` and a ``nodes`` mapping whose keys are
    the scenario's exact node set and whose values are node artifacts in the
    exact shape ``StateDBPhysicalAuditSink.export_node()`` returns.

    Returns the delegated aggregator result unchanged; never a packaging
    eligibility verdict.
    """

    if not isinstance(scenarios, Mapping):
        raise MatrixPackagingError("Phase 2 packaging input is not a mapping")
    if frozenset(scenarios) != frozenset(PHASE2_REQUIRED_SCENARIOS):
        raise MatrixPackagingError(
            "Phase 2 packaging input does not contain exactly the required scenarios"
        )
    normalized_scenarios: Dict[str, Dict[str, object]] = {}
    for scenario_id in PHASE2_REQUIRED_SCENARIOS:
        normalized_scenarios[scenario_id] = _validate_scenario_entry(
            scenario_id, scenarios[scenario_id]
        )
    matrix: Dict[str, object] = {
        "aggregator_version": PHASE2_MATRIX_AGGREGATOR_VERSION,
        "scenarios": normalized_scenarios,
    }
    return aggregate_phase2_matrix(matrix)


__all__ = [
    "MatrixPackagingError",
    "package_phase2_http_matrix",
]
