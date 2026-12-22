from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

from .anyshare_web import AnyShareWebClient, AnyShareWebConfig, AnyShareWebTransport
from .manifest import (
    load_manifest_source,
    prepare_evidence_binding,
)
from .phase2_runner import (
    ExternalOnlyRunConfig,
    recover_external_only,
    record_external_recovery_event,
    run_external_only,
)
from .service import ProbeService


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="AnyShare web API reliability probe")
    subparsers = parser.add_subparsers(dest="command", required=True)

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--node-id", required=True)
    common.add_argument("--state-root", required=True)
    common.add_argument("--server-url", required=True)
    common.add_argument("--root-docid", required=True, help="dedicated remote run directory gns:// id")
    common.add_argument("--signin-public-key", required=True, help="PEM public key used by the sign-in page")
    common.add_argument("--username-env", default="ANYSHARE_USERNAME")
    common.add_argument("--password-env", default="ANYSHARE_PASSWORD")
    common.add_argument(
        "--env-file",
        default=".secrets/anyshare.env",
        help="local ignored KEY=VALUE file; process environment takes precedence",
    )
    common.add_argument("--ca-bundle", help="CA bundle for the AnyShare server and storage gateway")
    common.add_argument("--insecure", action="store_true", help="disable TLS verification (required by current deployment)")
    common.add_argument("--timeout", type=float, default=20.0)
    common.add_argument("--min-free-mib", type=int, default=64)
    common.add_argument(
        "--evidence-mode",
        action="store_true",
        help="enable the Phase 2 evidence gate (requires controlled local inputs)",
    )
    common.add_argument(
        "--contract-manifest",
        "--manifest",
        dest="contract_manifest",
        help="controlled JSON contract manifest used by evidence mode",
    )
    common.add_argument(
        "--approved-contract-fingerprint",
        "--approved-fingerprint",
        dest="approved_fingerprint",
        help="approved SHA-256 fingerprint for the complete contract manifest",
    )
    common.add_argument(
        "--resolved-lock",
        help="exact resolved dependency lock with artifact hashes",
    )
    common.add_argument(
        "--repo-root",
        help="trusted Git repository root used to bind evidence to HEAD",
    )
    common.add_argument(
        "--phase2-matrix",
        "--evidence-matrix",
        dest="phase2_matrix",
        help="complete, externally aggregated Phase 2 evidence matrix JSON",
    )
    common.add_argument(
        "--approve-signed-storage",
        action="store_true",
        help="explicitly approve the configured signed storage origin/header/form allowlists",
    )
    common.add_argument(
        "--storage-origin",
        action="append",
        default=[],
        help="approved HTTPS origin for signed storage (repeatable; evidence mode only)",
    )
    common.add_argument(
        "--signed-header",
        action="append",
        default=[],
        help="approved signed-download header name (repeatable; evidence mode only)",
    )
    common.add_argument(
        "--signed-form-field-name",
        action="append",
        default=[],
        help="approved signed-upload multipart field name (repeatable; evidence mode only)",
    )

    doctor = subparsers.add_parser("doctor", parents=[common], help="check authentication, quota, and run root")
    doctor.set_defaults(handler=handle_doctor)

    send = subparsers.add_parser("send-probe", parents=[common], help="send one probe")
    send.add_argument("--peer-node", required=True)
    send.add_argument("--payload-size", type=int, default=4096)
    send.set_defaults(handler=handle_send_probe)

    run = subparsers.add_parser("run", parents=[common], help="run probe loop")
    run.add_argument("--peer-node", required=True)
    run.add_argument("--payload-size", type=int, default=4096)
    run.add_argument("--probe-interval", type=float, default=30.0)
    run.add_argument("--sleep-interval", type=float, default=2.0)
    run.add_argument("--max-probes", type=int, required=True)
    run.add_argument("--ack-wait-timeout", type=float, default=300.0)
    run.add_argument(
        "--retry-pending-after",
        type=float,
        help="experimental: retry each still-pending original once with new immutable names",
    )
    run.set_defaults(handler=handle_run)

    external = subparsers.add_parser(
        "external-only", aliases=["run-external"], parents=[common],
        help="run the Phase 2 external-only stage (evidence mode required)",
    )
    external.add_argument("--run-id", required=True)
    external.add_argument("--peer-node", default="internal")
    external.add_argument("--duration-seconds", type=float, default=8 * 60 * 60)
    external.add_argument("--probe-count", type=int, default=100)
    external.add_argument("--probe-interval", type=float, default=240.0)
    external.add_argument("--payload-size", type=int, default=4096)
    external.add_argument("--poll-interval", type=float, default=2.0)
    external.add_argument("--ack-wait-timeout", type=float, default=600.0)
    external.add_argument("--quota-budget-bytes", type=int)
    external.add_argument(
        "--approved-run-root-fingerprint", "--run-root-fingerprint",
        dest="run_root_fingerprint", required=True,
        help="manual approval SHA-256 fingerprint for this dedicated remote run root",
    )
    external.add_argument(
        "--clock-generation", "--runner-clock-generation",
        dest="clock_generation",
        help="StateDB clock generation recorded by a prior run (optional on resume)",
    )
    external.add_argument("--resume", action="store_true")
    external.set_defaults(handler=handle_external_only, evidence_scenario_id="single_external")

    recover = subparsers.add_parser(
        "external-only-recover", aliases=["recover-external-only"], parents=[common],
        help="resume an external-only stage after the internal peer returns",
    )
    recover.add_argument("--run-id", required=True)
    recover.add_argument("--peer-node", default="internal")
    recover.add_argument("--duration-seconds", type=float, default=8 * 60 * 60)
    recover.add_argument("--probe-count", type=int, default=100)
    recover.add_argument("--probe-interval", type=float, default=240.0)
    recover.add_argument("--payload-size", type=int, default=4096)
    recover.add_argument("--poll-interval", type=float, default=2.0)
    recover.add_argument("--ack-wait-timeout", type=float, default=600.0)
    recover.add_argument("--quota-budget-bytes", type=int)
    recover.add_argument(
        "--approved-run-root-fingerprint", "--run-root-fingerprint",
        dest="run_root_fingerprint", required=True,
        help="manual approval SHA-256 fingerprint for this dedicated remote run root",
    )
    recover.add_argument(
        "--clock-generation", "--runner-clock-generation",
        dest="clock_generation",
        help="StateDB clock generation recorded by the external stage (optional)",
    )
    recover.set_defaults(handler=handle_external_only_recovery, evidence_scenario_id="single_external")

    record_recovery = subparsers.add_parser(
        "external-only-record-recovery", aliases=["record-external-recovery"],
        parents=[common],
        help="record the explicit T_external_recovery event before recovery polling",
    )
    record_recovery.add_argument("--run-id", required=True)
    record_recovery.add_argument("--peer-node", default="internal")
    record_recovery.add_argument("--duration-seconds", type=float, default=8 * 60 * 60)
    record_recovery.add_argument("--probe-count", type=int, default=100)
    record_recovery.add_argument("--probe-interval", type=float, default=240.0)
    record_recovery.add_argument("--payload-size", type=int, default=4096)
    record_recovery.add_argument("--poll-interval", type=float, default=2.0)
    record_recovery.add_argument("--ack-wait-timeout", type=float, default=600.0)
    record_recovery.add_argument("--quota-budget-bytes", type=int)
    record_recovery.add_argument(
        "--approved-run-root-fingerprint", "--run-root-fingerprint",
        dest="run_root_fingerprint", required=True,
        help="manual approval SHA-256 fingerprint for this dedicated remote run root",
    )
    record_recovery.add_argument(
        "--clock-generation", "--runner-clock-generation",
        dest="clock_generation",
        help="StateDB clock generation recorded by the external stage (optional)",
    )
    record_recovery.add_argument("--external-recovery-event-id", required=True)
    record_recovery.add_argument("--external-recovery-monotonic", type=float)
    record_recovery.set_defaults(
        handler=handle_external_only_recovery_event,
        evidence_scenario_id="single_external",
    )

    summary = subparsers.add_parser("summary", parents=[common], help="show local summary")
    summary.set_defaults(handler=handle_summary)

    process = subparsers.add_parser("process-once", parents=[common], help="scan messages and acks once")
    process.set_defaults(handler=handle_process_once)

    return parser


def make_service(args: argparse.Namespace) -> ProbeService:
    load_env_file(Path(args.env_file))
    if os.environ.get("ANYSHARE_INSECURE", "").strip().lower() in {"1", "true", "yes"}:
        args.insecure = True
    if args.insecure and args.ca_bundle:
        raise ValueError("--insecure and --ca-bundle are mutually exclusive")
    username = os.environ.get(args.username_env)
    password = os.environ.get(args.password_env)
    if not username or not password:
        raise ValueError(
            f"set username/password in {args.username_env} and {args.password_env}; "
            "credentials are intentionally not accepted as command-line values"
        )
    verify = False if args.insecure else (args.ca_bundle or True)
    config = AnyShareWebConfig(
        server_url=args.server_url,
        root_docid=args.root_docid,
        username=username,
        password=password,
        signin_public_key=Path(args.signin_public_key).expanduser().resolve(),
        verify=verify,
        timeout_seconds=args.timeout,
        min_free_bytes=args.min_free_mib * 1024 * 1024,
        storage_origin_allowlist=tuple(getattr(args, "storage_origin", ()) or ()),
        signed_header_allowlist=tuple(getattr(args, "signed_header", ()) or ()),
        signed_form_field_name_allowlist=tuple(
            getattr(args, "signed_form_field_name", ()) or ()
        ),
        storage_allowlist_approved=getattr(args, "approve_signed_storage", False),
    )
    client = AnyShareWebClient(config)
    evidence_kwargs = {}
    if getattr(args, "evidence_mode", False):
        required = {
            "contract_manifest": getattr(args, "contract_manifest", None),
            "approved_fingerprint": getattr(args, "approved_fingerprint", None),
            "resolved_lock": getattr(args, "resolved_lock", None),
            "repo_root": getattr(args, "repo_root", None),
        }
        if any(value in (None, "") for value in required.values()):
            raise ValueError(
                "evidence mode requires --contract-manifest, --approved-fingerprint, "
                "--resolved-lock, and --repo-root"
            )
        controlled_manifest = load_manifest_source(required["contract_manifest"])
        approved_fingerprint = _load_approved_fingerprint(required["approved_fingerprint"])
        binding = prepare_evidence_binding(
            controlled_manifest,
            approved_fingerprint=approved_fingerprint,
            resolved_lock=required["resolved_lock"],
            repo_root=required["repo_root"],
            runtime_config=config,
        )
        # The service owns the explicit live-probe lifecycle and holds the
        # exact client used by the transport.  No callable/provider seam is
        # accepted: the gate can open only from a real AnyShare response set.
        client.set_manifest_gate(binding.gate)

        evidence_kwargs = {
            "evidence_mode": True,
            "evidence_manifest": binding.manifest,
            "evidence_gate": binding.gate,
            "evidence_client": client,
        }
        matrix_source = getattr(args, "phase2_matrix", None)
        if matrix_source:
            evidence_kwargs["evidence_matrix"] = _load_json_mapping(matrix_source)
    transport = AnyShareWebTransport(client, manifest_gate=evidence_kwargs.get("evidence_gate"))
    return ProbeService(
        node_id=args.node_id,
        transport=transport,
        state_root=Path(args.state_root),
        evidence_scenario_id=(
            getattr(args, "evidence_scenario_id", None)
            or getattr(args, "scenario_id", None)
            or "phase2_local"
        ),
        evidence_run_id=(
            getattr(args, "evidence_run_id", None)
            or getattr(args, "run_id", None)
        ),
        clock_generation=getattr(args, "clock_generation", None),
        **evidence_kwargs,
    )


def handle_doctor(args: argparse.Namespace) -> int:
    _reject_non_run_evidence(args)
    service = make_service(args)
    result = service.doctor()
    print(json.dumps(result, ensure_ascii=False, indent=2))
    ready = (
        result["transport_probe"].get("quota_ok")
        and result["state_probe"].get("writable")
        and result.get("run_status") == "open"
    )
    return 0 if ready else 2


def handle_send_probe(args: argparse.Namespace) -> int:
    _reject_non_run_evidence(args)
    service = make_service(args)
    require_ready(service)
    result = service.send_probe(peer_node=args.peer_node, payload_size=args.payload_size)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def handle_run(args: argparse.Namespace) -> int:
    if args.max_probes <= 0:
        raise ValueError("--max-probes must be positive")
    if args.retry_pending_after is not None and args.retry_pending_after <= 0:
        raise ValueError("--retry-pending-after must be positive")
    if getattr(args, "evidence_mode", False) and args.retry_pending_after is not None:
        raise ValueError("evidence mode does not permit --retry-pending-after")
    service = None
    completed = False
    end_pass = False
    run_error = None
    result = None
    try:
        service = make_service(args)
        require_ready(service)
        completed = service.run_loop(
            peer_node=args.peer_node,
            probe_interval=args.probe_interval,
            payload_size=args.payload_size,
            max_probes=args.max_probes,
            sleep_interval=args.sleep_interval,
            ack_wait_timeout=args.ack_wait_timeout,
            retry_pending_after=args.retry_pending_after,
        )
        # Only a normally completed evidence run may request the live end
        # probe.  Early returns and exceptions leave the gate blocked.
        if completed and getattr(args, "evidence_mode", False):
            finisher = getattr(service, "finish_evidence", None)
            if not callable(finisher):
                raise RuntimeError("evidence service has no explicit end probe")
            finisher()
            end_pass = True
    except Exception as exc:
        run_error = exc
    finally:
        # A summary is observational only.  It must never finish the gate or
        # turn an early/exceptional run into an end_pass result.
        if service is not None:
            try:
                result = service.summary()
            except Exception as exc:
                if run_error is None:
                    run_error = exc
                result = {
                    "phase2_evidence_mode": bool(getattr(args, "evidence_mode", False)),
                    "phase2_evidence_eligible": False,
                    "ticket08_eligible": False,
                    "phase2_matrix_status": "blocked",
                    "phase2_matrix_aggregation_complete": False,
                    "budget_status": "fail",
                    "request_evidence_status": "fail",
                    "request_coverage_complete": False,
                    "run_status": "fail_closed",
                    "manifest_gate_state": "fail_closed",
                }
    if result is None:
        if run_error is not None:
            raise run_error
        raise RuntimeError("run did not produce a summary")
    if not isinstance(result, dict):
        result = {"run_status": "fail_closed", "phase2_evidence_eligible": False}
    result["ack_wait_completed"] = completed
    result["retry_experiment_enabled"] = args.retry_pending_after is not None
    # No local or caller-supplied matrix is allowed to open the current CLI.
    result["ticket08_eligible"] = False
    result["phase2_evidence_eligible"] = False
    result["phase2_matrix_status"] = "blocked"
    result["phase2_matrix_aggregation_complete"] = False
    result["http_physical_audit_complete"] = False
    result["evidence_end_status"] = (
        "end_pass"
        if end_pass and run_error is None
        else "blocked"
        if getattr(args, "evidence_mode", False)
        else "not_applicable"
    )
    result["end_pass"] = result["evidence_end_status"] == "end_pass"
    result["retry_pending_after_seconds"] = args.retry_pending_after
    result["observation_window_seconds"] = args.ack_wait_timeout
    print(json.dumps(result, ensure_ascii=False, indent=2))
    if run_error is not None:
        raise run_error
    return 0 if completed and _evidence_pass(result) else 2


def _external_config(args: argparse.Namespace) -> ExternalOnlyRunConfig:
    approved_root = getattr(args, "run_root_fingerprint", None)
    if approved_root is not None:
        approved_root = _load_approved_fingerprint(approved_root)
    return ExternalOnlyRunConfig(
        run_id=args.run_id,
        node_id=args.node_id,
        peer_node=args.peer_node,
        duration_seconds=args.duration_seconds,
        logical_probe_count=args.probe_count,
        probe_interval_seconds=args.probe_interval,
        payload_size_bytes=args.payload_size,
        poll_interval_seconds=args.poll_interval,
        ack_wait_timeout_seconds=args.ack_wait_timeout,
        run_root_fingerprint=approved_root,
        quota_budget_bytes=getattr(args, "quota_budget_bytes", None),
        clock_generation=getattr(args, "clock_generation", None),
    )


def handle_external_only(args: argparse.Namespace) -> int:
    """Run only the ticket-03 external-only state machine."""
    if not getattr(args, "evidence_mode", False):
        raise ValueError("external-only requires --evidence-mode")
    service = make_service(args)
    result = run_external_only(service, _external_config(args), resume=args.resume)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    # Reaching the peer-recovery boundary is a successful handoff, not Phase 2
    # eligibility.  A fully converged run remains blocked until matrix review.
    return 0 if result.get("stage_status") == "awaiting_internal_peer_recovery" else 2


def handle_external_only_recovery(args: argparse.Namespace) -> int:
    """Observe internal recovery and drain the same run without new sends."""
    if not getattr(args, "evidence_mode", False):
        raise ValueError("external-only recovery requires --evidence-mode")
    service = make_service(args)
    result = recover_external_only(service, _external_config(args))
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 2


def handle_external_only_recovery_event(args: argparse.Namespace) -> int:
    """Persist T_external_recovery without making a remote request."""
    if not getattr(args, "evidence_mode", False):
        raise ValueError("external-only recovery event requires --evidence-mode")
    service = make_service(args)
    result = record_external_recovery_event(
        service,
        _external_config(args),
        event_id=args.external_recovery_event_id,
        recovery_monotonic=getattr(args, "external_recovery_monotonic", None),
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def handle_summary(args: argparse.Namespace) -> int:
    _reject_non_run_evidence(args)
    service = make_service(args)
    result = service.summary()
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if _evidence_pass(result) else 2


def handle_process_once(args: argparse.Namespace) -> int:
    _reject_non_run_evidence(args)
    service = make_service(args)
    require_ready(service)
    print(json.dumps(service.process_once(), ensure_ascii=False, indent=2))
    return 0


def require_ready(service: ProbeService) -> None:
    result = service.doctor()
    if result.get("run_status") != "open":
        raise RuntimeError("run is fail-closed")
    if not result["transport_probe"].get("quota_ok"):
        raise RuntimeError("AnyShare free quota is below the configured minimum")
    if not result["state_probe"].get("writable"):
        raise RuntimeError("local state directory is not writable")


def _evidence_pass(result: dict) -> bool:
    """Return false until an independent complete matrix is implemented."""
    del result
    return False


def _load_approved_fingerprint(value: object) -> object:
    """Read a fingerprint literal or a controlled one-line approval file."""
    if isinstance(value, str) and len(value) == 64:
        return value
    try:
        path = Path(value).expanduser().resolve()
        if not path.is_file():
            raise ValueError("approved fingerprint is not a valid SHA-256 value")
        text = path.read_text(encoding="ascii").strip()
    except (OSError, UnicodeError, TypeError, ValueError) as exc:
        if isinstance(exc, ValueError) and str(exc) == "approved fingerprint is not a valid SHA-256 value":
            raise
        raise ValueError("approved fingerprint could not be read") from exc
    if len(text) != 64:
        raise ValueError("approved fingerprint is not a valid SHA-256 value")
    return text


def _load_json_mapping(value: object) -> dict:
    """Load a controlled local JSON mapping without accepting arbitrary code."""
    try:
        path = Path(value).expanduser().resolve()
        if not path.is_file():
            raise ValueError("Phase 2 matrix is not a regular file")
        parsed = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, TypeError, ValueError) as exc:
        if isinstance(exc, ValueError) and str(exc) == "Phase 2 matrix is not a regular file":
            raise
        raise ValueError("Phase 2 matrix could not be read") from exc
    if not isinstance(parsed, dict):
        raise ValueError("Phase 2 matrix must contain an object")
    return parsed


def _reject_non_run_evidence(args: argparse.Namespace) -> None:
    if getattr(args, "evidence_mode", False):
        raise ValueError("evidence mode only permits the complete run command")


def load_env_file(path: Path) -> None:
    """Load simple KEY=VALUE pairs without shell evaluation or logging values."""
    if not path.exists():
        return
    if not path.is_file():
        raise ValueError(f"env file is not a regular file: {path}")
    for line_number, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise ValueError(f"invalid env file line {line_number}: expected KEY=VALUE")
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if not key or not key.replace("_", "a").isalnum() or key[0].isdigit():
            raise ValueError(f"invalid env file key on line {line_number}")
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
            value = value[1:-1]
        os.environ.setdefault(key, value)


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    try:
        allowed_evidence_commands = {
            "external-only", "run-external",
            "external-only-recover", "recover-external-only",
            "external-only-record-recovery", "record-external-recovery",
        }
        if getattr(args, "evidence_mode", False) and args.command not in allowed_evidence_commands:
            parser.exit(
                2,
                "error: evidence mode only permits external-only and external-only-recover commands\n",
            )
        return args.handler(args)
    except (OSError, RuntimeError, ValueError) as exc:
        parser.exit(2, f"error: {exc}\n")


if __name__ == "__main__":
    raise SystemExit(main())
