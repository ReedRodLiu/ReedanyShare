"""Fail-closed orchestration for the Phase 2 external-only stage.

The external-only scenario is split into two commands/states: the external
node runs for the complete monotonic observation window while the internal
peer is absent, then the same run can be resumed to observe the peer's real
ACKs.  The second phase never accepts a caller supplied ``peer_ready`` flag;
it records recovery only after a physical ACK from the same remote run root
has been observed.

This module does not lower the Phase 2 gate and does not claim eligibility.
It is an execution seam around the existing ``ProbeService`` state machine.
"""

from __future__ import annotations

import math
import json
import hashlib
import ctypes
import ctypes.util
import platform
import re
import sqlite3
import time
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, Mapping, Optional

from . import quota as _quota


MIN_RUN_SECONDS = 8 * 60 * 60
MIN_LOGICAL_PROBES = 100
MAX_PROBE_INTERVAL_SECONDS = 5 * 60
REQUEST_DEADLINE_SECONDS = 600
MAX_WALL_ORIGIN_DRIFT_SECONDS = 5.0
DEFAULT_POLL_INTERVAL_SECONDS = 2.0
_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9_.:-]+$")
_RUN_TABLE = "phase2_external_run"
_RECOVERY_EVENT_TABLE = "phase2_external_recovery_event"
_LATE_ACK_TABLE = "phase2_external_late_ack_fact"
_CONTINUITY_META_KEY = "phase2_external_runner_continuity"
_CONTINUITY_ORIGIN_META_KEY = "clock_origin_wall_seconds"
_CONTINUITY_MONOTONIC_META_KEY = "clock_origin_monotonic_seconds"
_CONTINUITY_BOOT_META_KEY = "clock_origin_boot_id"
_CONTINUITY_SCHEMA_VERSION = 2
_BOOT_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,256}$")
_BOOT_ID_SENTINELS = frozenset({"", "none", "null", "unknown", "unavailable", "invalid"})
_CONTINUITY_KEYS = frozenset(
    {
        "schema_version",
        "boot_id",
        "wall_seconds",
        "monotonic_seconds",
        "wall_minus_monotonic",
    }
)
_RUN_COLUMNS = (
    "run_id", "scenario_id", "node_id", "peer_node", "phase",
    "stage_start_monotonic", "duration_seconds", "probe_count",
    "probe_interval_seconds", "payload_size_bytes", "next_probe_monotonic",
    "sent_count", "external_recovery_monotonic", "recovery_deadline_monotonic",
    "created_at", "updated_at",
    "run_root_fingerprint", "boundary_monotonic", "frozen_pending_json",
    "peer_recovery_observed_monotonic", "first_recovery_request_monotonic",
    "late_ack_count", "clock_generation", "external_recovery_event_id",
    "clock_origin_wall_seconds", "clock_origin_monotonic_seconds",
    "clock_origin_wall_minus_monotonic",
)
_RECOVERY_EVENT_COLUMNS = (
    "run_id", "event_id", "scenario_id", "node_id", "run_root_fingerprint",
    "clock_generation", "T_external_recovery", "created_at",
)
_PHASE_EXTERNAL_ACTIVE = "external_active"
_PHASE_AWAITING = "awaiting_internal_peer_recovery"
_PHASE_RECOVERING = "recovering_pending"
_PHASE_CLOSED = "closed_blocked"
_PHASE_FAIL_CLOSED = "fail_closed"


class ExternalOnlyRunError(ValueError):
    """Raised when an external-only run cannot proceed safely."""


def _finite_positive(value: object, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ExternalOnlyRunError(f"{name} must be a finite positive number")
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ExternalOnlyRunError(f"{name} must be a finite positive number") from exc
    if not math.isfinite(number) or number <= 0:
        raise ExternalOnlyRunError(f"{name} must be a finite positive number")
    return number


def _finite_time(value: object, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ExternalOnlyRunError(f"{name} must be a finite monotonic timestamp")
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ExternalOnlyRunError(
            f"{name} must be a finite monotonic timestamp"
        ) from exc
    if not math.isfinite(number) or abs(number) > _quota.MAX_SAFE_MONOTONIC_SECONDS:
        raise ExternalOnlyRunError(f"{name} must be a finite monotonic timestamp")
    return number


def _safe_id(value: object, name: str) -> str:
    if not isinstance(value, str) or not value or not _IDENTIFIER_RE.fullmatch(value):
        raise ExternalOnlyRunError(f"{name} contains unsafe characters")
    return value


def _safe_generation(value: object, name: str = "clock_generation") -> str:
    """Validate the opaque, non-secret StateDB clock generation identifier."""

    if (
        not isinstance(value, str)
        or not value
        or len(value) > 128
        or not _IDENTIFIER_RE.fullmatch(value)
    ):
        raise ExternalOnlyRunError(f"{name} is invalid")
    return value


class _DarwinTimeval(ctypes.Structure):
    """The stable kernel boot-time value returned by ``kern.boottime``."""

    _fields_ = [("tv_sec", ctypes.c_long), ("tv_usec", ctypes.c_int)]


class _WindowsGuid(ctypes.Structure):
    """The native Windows ``GUID`` layout used by the boot environment API."""

    _fields_ = [
        ("data1", ctypes.c_uint32),
        ("data2", ctypes.c_uint16),
        ("data3", ctypes.c_uint16),
        ("data4", ctypes.c_ubyte * 8),
    ]


class _SystemBootEnvironmentInformation(ctypes.Structure):
    """Native ``SYSTEM_BOOT_ENVIRONMENT_INFORMATION`` ABI (SystemInformationClass 90)."""

    _fields_ = [
        ("boot_identifier", _WindowsGuid),
        ("firmware_type", ctypes.c_uint32),
        ("boot_flags", ctypes.c_uint64),
    ]


def _darwin_sysctl_bytes(name: str) -> Optional[bytes]:
    """Read one Darwin sysctl value without invoking a shell command."""

    try:
        libc_name = ctypes.util.find_library("c") or "/usr/lib/libc.dylib"
        libc = ctypes.CDLL(libc_name, use_errno=True)
        query = getattr(libc, "sysctlbyname")
        query.argtypes = [
            ctypes.c_char_p,
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_size_t),
            ctypes.c_void_p,
            ctypes.c_size_t,
        ]
        query.restype = ctypes.c_int
        size = ctypes.c_size_t(0)
        encoded_name = name.encode("ascii")
        if query(encoded_name, None, ctypes.byref(size), None, 0) != 0:
            return None
        requested_size = int(size.value)
        if requested_size <= 0 or requested_size > 4096:
            raise ExternalOnlyRunError("Darwin boot identity has an invalid size")
        buffer = ctypes.create_string_buffer(requested_size)
        if query(encoded_name, buffer, ctypes.byref(size), None, 0) != 0:
            return None
        # sysctlbyname writes the actual result length back through ``size``.
        # The second query must agree exactly with the sizing query.  In
        # particular, do not trim trailing zeroes here: ``kern.boottime`` is
        # a binary timeval whose ABI padding can be zero.
        returned_size = int(size.value)
        if returned_size != requested_size:
            raise ExternalOnlyRunError("Darwin boot identity returned an invalid size")
        return bytes(buffer.raw[:returned_size])
    except ExternalOnlyRunError:
        raise
    except Exception as exc:
        raise ExternalOnlyRunError("Darwin boot identity is unavailable") from exc


def _darwin_boot_id() -> str:
    """Return a kernel-provided identity for the current macOS boot."""

    # Newer Darwin versions may expose a UUID.  If that sysctl is absent,
    # ``kern.boottime`` is still a kernel-owned boot identity (not an uptime
    # estimate or a wall-minus-monotonic calculation).
    session_raw = _darwin_sysctl_bytes("kern.bootsessionuuid")
    if session_raw is not None:
        # Keep the existing fixed-width binary UUID form intact, including a
        # legitimate zero in its final byte.  Only the textual form below is
        # NUL-trimmed.
        if len(session_raw) == 16 and any(session_raw):
            return f"darwin-session:{session_raw.hex()}"
        # The UUID sysctl is a NUL-terminated string.  Keep this text-only
        # cleanup outside the raw reader so binary sysctl structures retain
        # their complete ABI shape.
        session_raw = session_raw.rstrip(b"\x00")
        try:
            session_text = session_raw.decode("ascii").strip().lower()
        except UnicodeDecodeError as exc:
            raise ExternalOnlyRunError("Darwin boot session identity is invalid") from exc
        if re.fullmatch(r"[0-9a-f]{32}", session_text) or re.fullmatch(
            r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", session_text
        ):
            return f"darwin-session:{session_text}"
        raise ExternalOnlyRunError("Darwin boot session identity is invalid")

    boot_raw = _darwin_sysctl_bytes("kern.boottime")
    if boot_raw is None:
        raise ExternalOnlyRunError("Darwin boot identity is unavailable")
    if len(boot_raw) != ctypes.sizeof(_DarwinTimeval):
        raise ExternalOnlyRunError("Darwin boot time identity has an invalid shape")
    try:
        boot_time = _DarwinTimeval.from_buffer_copy(boot_raw)
    except (TypeError, ValueError, BufferError) as exc:
        raise ExternalOnlyRunError("Darwin boot time identity is invalid") from exc
    seconds = int(boot_time.tv_sec)
    microseconds = int(boot_time.tv_usec)
    if seconds <= 0 or not 0 <= microseconds < 1_000_000:
        raise ExternalOnlyRunError("Darwin boot time identity is invalid")
    return f"darwin-boottime:{seconds}:{microseconds}"


def _windows_boot_id() -> str:
    """Return Windows' kernel boot GUID when the native query is available."""

    # SystemBootEnvironmentInformation (90) exposes BootIdentifier, a GUID
    # generated for this Windows boot.  It is stronger than GetTickCount64
    # (uptime) and does not depend on wall-clock arithmetic.
    win_dll = getattr(ctypes, "WinDLL", None)
    if not callable(win_dll):
        raise ExternalOnlyRunError("Windows boot identity is unavailable")

    # The Windows ABI is GUID at offset 0, FIRMWARE_TYPE at offset 16, four
    # bytes of natural alignment padding, and ULONG64 BootFlags at offset 24.
    # Refuse to parse if ctypes is running with a layout that cannot represent
    # this fixed native structure safely.
    expected_size = 32
    if (
        ctypes.sizeof(_SystemBootEnvironmentInformation) != expected_size
        or _SystemBootEnvironmentInformation.boot_identifier.offset != 0
        or _SystemBootEnvironmentInformation.firmware_type.offset != 16
        or _SystemBootEnvironmentInformation.boot_flags.offset != 24
    ):
        raise ExternalOnlyRunError("Windows boot environment ABI is unavailable")

    try:
        ntdll = win_dll("ntdll")
        query = getattr(ntdll, "NtQuerySystemInformation")
        query.argtypes = [
            ctypes.c_int,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint32),
        ]
        query.restype = ctypes.c_int32
        info = _SystemBootEnvironmentInformation()
        returned = ctypes.c_uint32(0)
        status = query(
            90,
            ctypes.byref(info),
            expected_size,
            ctypes.byref(returned),
        )
    except Exception as exc:
        raise ExternalOnlyRunError("Windows boot identity is unavailable") from exc
    try:
        status_value = int(getattr(status, "value", status))
        returned_size = int(returned.value)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ExternalOnlyRunError("Windows boot identity is unavailable") from exc
    # SystemBootEnvironmentInformation has a fixed-size result.  NT_SUCCESS
    # alone is insufficient: zero, short, or overlong ReturnLength values do
    # not prove that the buffer contains one complete native structure.
    if status_value != 0 or returned_size != expected_size:
        raise ExternalOnlyRunError("Windows boot identity is unavailable")
    guid = info.boot_identifier
    data4 = bytes(guid.data4)
    if guid.data1 == 0 and guid.data2 == 0 and guid.data3 == 0 and not any(data4):
        raise ExternalOnlyRunError("Windows boot identity is invalid")
    return (
        "windows-boot:"
        f"{guid.data1:08x}-{guid.data2:04x}-{guid.data3:04x}-"
        f"{data4[:2].hex()}-{data4[2:].hex()}"
    )


def _linux_boot_id() -> str:
    """Read Linux's kernel boot UUID for test/portable host support."""

    try:
        value = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
    except (OSError, UnicodeError) as exc:
        raise ExternalOnlyRunError("Linux boot identity is unavailable") from exc
    if not re.fullmatch(
        r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", value
    ):
        raise ExternalOnlyRunError("Linux boot identity is invalid")
    return f"linux-boot:{value.lower()}"


def _os_boot_id() -> str:
    """Read a verifiable OS boot identity; never synthesize one per process."""

    system = platform.system()
    if system == "Darwin":
        return _darwin_boot_id()
    if system == "Windows":
        return _windows_boot_id()
    if system == "Linux":
        return _linux_boot_id()
    raise ExternalOnlyRunError(
        f"external-only runner has no verifiable boot identity for {system or 'unknown'}"
    )


def _validate_boot_id(value: object, name: str = "boot_id") -> str:
    if not isinstance(value, str):
        raise ExternalOnlyRunError(f"{name} is unavailable or invalid")
    value = value.strip()
    identity_payload = value.rsplit(":", 1)[-1].replace("-", "")
    if (
        not _BOOT_ID_RE.fullmatch(value)
        or value.casefold() in _BOOT_ID_SENTINELS
        or (identity_payload and set(identity_payload) == {"0"})
    ):
        raise ExternalOnlyRunError(f"{name} is unavailable or invalid")
    return value


def _service_boot_id(service: object) -> str:
    """Resolve the service's OS boot identity, failing closed if absent."""

    if _is_concrete_probe_service(service):
        # ProbeService must use the host kernel source.  Do not accept a
        # caller-installed instance attribute as an evidence identity.
        return _validate_boot_id(_os_boot_id())
    for name in ("boot_id", "boot_session_id", "os_boot_id", "boot_identity"):
        try:
            value = getattr(service, name, None)
        except Exception as exc:
            raise ExternalOnlyRunError(f"service {name} is unavailable") from exc
        if callable(value):
            try:
                value = value()
            except Exception as exc:
                raise ExternalOnlyRunError(f"service {name} is unavailable") from exc
        if value is not None:
            return _validate_boot_id(value, f"service {name}")
    raise ExternalOnlyRunError("external-only service has no verifiable OS boot identity")


def _runner_boot_id(service: object) -> str:
    """Return the verifiable OS boot identity used by runner continuity."""

    return _service_boot_id(service)


@dataclass(frozen=True)
class ExternalOnlyRunConfig:
    """Immutable production parameters for one external node."""

    run_id: str
    scenario_id: str = "single_external"
    node_id: str = "external"
    peer_node: str = "internal"
    duration_seconds: float = MIN_RUN_SECONDS
    logical_probe_count: int = MIN_LOGICAL_PROBES
    probe_interval_seconds: float = 240.0
    payload_size_bytes: int = 4096
    poll_interval_seconds: float = DEFAULT_POLL_INTERVAL_SECONDS
    ack_wait_timeout_seconds: float = REQUEST_DEADLINE_SECONDS
    run_root_fingerprint: Optional[str] = None
    quota_budget_bytes: Optional[int] = None
    # An explicit value is useful for operators that carry the StateDB
    # generation between CLI invocations.  When omitted on resume, the
    # runner adopts the generation already persisted in the same checked
    # StateDB; it never silently starts a new runner timeline.
    clock_generation: Optional[str] = None

    def __post_init__(self) -> None:
        _safe_id(self.run_id, "run_id")
        _safe_id(self.scenario_id, "scenario_id")
        _safe_id(self.node_id, "node_id")
        _safe_id(self.peer_node, "peer_node")
        duration = _finite_positive(self.duration_seconds, "duration_seconds")
        interval = _finite_positive(self.probe_interval_seconds, "probe_interval_seconds")
        _finite_positive(self.poll_interval_seconds, "poll_interval_seconds")
        timeout = _finite_positive(self.ack_wait_timeout_seconds, "ack_wait_timeout_seconds")
        if self.scenario_id != "single_external":
            raise ExternalOnlyRunError("external-only runner requires scenario_id=single_external")
        if duration < MIN_RUN_SECONDS:
            raise ExternalOnlyRunError("duration_seconds must be at least 8 hours")
        if interval > MAX_PROBE_INTERVAL_SECONDS:
            raise ExternalOnlyRunError("probe interval must not exceed 300 seconds")
        if isinstance(self.logical_probe_count, bool) or not isinstance(
            self.logical_probe_count, int
        ) or self.logical_probe_count < MIN_LOGICAL_PROBES:
            raise ExternalOnlyRunError("logical_probe_count must be at least 100")
        # The window is a half-open send window: a probe whose scheduled start
        # is exactly at the end boundary would be a post-window send.
        if duration <= (self.logical_probe_count - 1) * interval:
            raise ExternalOnlyRunError("duration does not contain the requested probe schedule")
        if (
            isinstance(self.payload_size_bytes, bool)
            or not isinstance(self.payload_size_bytes, int)
            or self.payload_size_bytes <= 0
        ):
            raise ExternalOnlyRunError("payload_size_bytes must be a positive integer")
        if timeout != REQUEST_DEADLINE_SECONDS:
            raise ExternalOnlyRunError("ack wait timeout must be exactly 600 seconds")
        if float(self.poll_interval_seconds) > MAX_PROBE_INTERVAL_SECONDS:
            raise ExternalOnlyRunError("poll interval must not exceed 300 seconds")
        for field_name in ("run_root_fingerprint",):
            fingerprint = getattr(self, field_name)
            if fingerprint is not None and (
                not isinstance(fingerprint, str)
                or len(fingerprint) != 64
                or any(character not in "0123456789abcdef" for character in fingerprint)
            ):
                raise ExternalOnlyRunError(f"{field_name} must be a lowercase SHA-256 fingerprint")
        if self.quota_budget_bytes is not None and (
            isinstance(self.quota_budget_bytes, bool)
            or not isinstance(self.quota_budget_bytes, int)
            or self.quota_budget_bytes < 0
        ):
            raise ExternalOnlyRunError("quota_budget_bytes must be a non-negative integer")
        if self.clock_generation is not None:
            _safe_generation(self.clock_generation)

    @property
    def effective_quota_budget_bytes(self) -> int:
        if self.quota_budget_bytes is not None:
            return self.quota_budget_bytes
        return self.logical_probe_count * self.payload_size_bytes

    def redacted_metadata(self) -> Dict[str, object]:
        """Return parameters safe for control-plane output."""

        return {
            "run_id": self.run_id,
            "scenario_id": self.scenario_id,
            "node_id": self.node_id,
            "peer_node": self.peer_node,
            "duration_seconds": float(self.duration_seconds),
            "logical_probe_count": self.logical_probe_count,
            "probe_interval_seconds": float(self.probe_interval_seconds),
            "payload_size_bytes": self.payload_size_bytes,
            "poll_interval_seconds": float(self.poll_interval_seconds),
            "ack_wait_timeout_seconds": float(self.ack_wait_timeout_seconds),
            "run_root_fingerprint": self.run_root_fingerprint,
            "quota_budget_bytes": self.effective_quota_budget_bytes,
            "clock_generation": self.clock_generation,
            "retry_new_name": False,
            "phase2_evidence_eligible": False,
        }


def _service_now(service: object) -> float:
    method = getattr(service, "monotonic_now", None)
    if not callable(method):
        method = getattr(service, "_monotonic_now", None)
    if not callable(method):
        raise ExternalOnlyRunError("service has no monotonic clock")
    value = method()
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ExternalOnlyRunError("service monotonic clock returned an invalid value")
    value = float(value)
    if not math.isfinite(value) or abs(value) > _quota.MAX_SAFE_MONOTONIC_SECONDS:
        raise ExternalOnlyRunError("service monotonic clock returned an invalid value")
    return value


def _service_db(service: object) -> Path:
    value = getattr(service, "db_path", None)
    if not isinstance(value, Path):
        raise ExternalOnlyRunError("service does not expose its StateDB")
    if value.is_symlink():
        raise ExternalOnlyRunError("StateDB path must not be a symlink")
    return value


def _assert_state_db_integrity(service: object, *, required: bool = False) -> None:
    """Require a complete SQLite integrity result before trusting old state."""

    db_path = _service_db(service)
    if not db_path.exists():
        if required:
            raise ExternalOnlyRunError("external-only resume requires an existing StateDB")
        return
    if not db_path.is_file():
        raise ExternalOnlyRunError("external-only StateDB is not a regular file")
    try:
        with closing(sqlite3.connect(str(db_path), timeout=30.0)) as conn, conn:
            rows = conn.execute("PRAGMA integrity_check").fetchall()
    # The integrity probe itself is part of the trust boundary.  Do not let a
    # replacement connector, malformed connection wrapper, or another
    # non-SQLite failure escape as an ordinary runner error after which the
    # caller might continue.  Every abnormal result must remain a blocked
    # external-only run.
    except Exception as exc:
        raise ExternalOnlyRunError("external-only StateDB integrity_check failed") from exc
    # Do not accept a healthy prefix, a warning, or any multi-row diagnostic.
    if rows != [("ok",)]:
        raise ExternalOnlyRunError(
            "external-only StateDB integrity_check was not exactly ok"
        )


def _read_state_meta_value(service: object, key: str) -> Optional[str]:
    _assert_state_db_integrity(service, required=True)
    try:
        with closing(sqlite3.connect(str(_service_db(service)), timeout=30.0)) as conn, conn:
            row = conn.execute(
                "SELECT value FROM state_meta WHERE key = ?", (key,)
            ).fetchone()
    except sqlite3.Error as exc:
        raise ExternalOnlyRunError("external-only StateDB metadata could not be read") from exc
    return None if row is None else row[0]


def _coerce_wall_seconds(value: object) -> float:
    """Normalize a service or process wall-clock sample to finite epoch seconds."""

    # ProbeService exposes epoch seconds, while small deterministic doubles
    # sometimes return a datetime from their wall_now seam.  Both are safe to
    # normalize here; rounded UTC strings are intentionally not accepted.
    if hasattr(value, "timestamp") and callable(getattr(value, "timestamp", None)):
        try:
            value = value.timestamp()
        except (TypeError, ValueError, OverflowError) as exc:
            raise ExternalOnlyRunError(
                "external-only wall clock returned an invalid value"
            ) from exc
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ExternalOnlyRunError("external-only wall clock returned an invalid value")
    try:
        value = float(value)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ExternalOnlyRunError(
            "external-only wall clock returned an invalid value"
        ) from exc
    if not math.isfinite(value) or abs(value) > _quota.MAX_SAFE_MONOTONIC_SECONDS:
        raise ExternalOnlyRunError("external-only wall clock returned an invalid value")
    return value


def _wall_seconds() -> float:
    """Read a finite UTC wall-clock sample for the continuity marker."""

    try:
        value = time.time()
    except Exception as exc:
        raise ExternalOnlyRunError(
            "external-only wall clock returned an invalid value"
        ) from exc
    return _coerce_wall_seconds(value)


def _service_wall_seconds(service: object) -> float:
    """Read the wall sample owned by the service when one is available."""

    if _is_concrete_probe_service(service):
        # The real service's wall source is a class-bound capability too.  A
        # caller-installed instance method must not become the continuity
        # source used to adopt an old runner generation.
        from .service import ProbeService

        try:
            if "wall_time_now" in vars(service):
                raise ExternalOnlyRunError(
                    "service wall-clock capability is overridden on the instance"
                )
        except TypeError as exc:
            raise ExternalOnlyRunError(
                "service wall-clock capability has no instance dictionary"
            ) from exc
        method = getattr(type(service), "wall_time_now", None)
        expected = getattr(ProbeService, "wall_time_now", None)
        if (
            not callable(method)
            or getattr(method, "__func__", method)
            is not getattr(expected, "__func__", expected)
        ):
            raise ExternalOnlyRunError(
                "service wall-clock capability is not class-bound"
            )
        return _coerce_wall_seconds(method(service))

    for name in ("wall_time_now", "wall_now", "time_now"):
        method = getattr(service, name, None)
        if callable(method):
            return _coerce_wall_seconds(method())
    return _wall_seconds()


def _continuity_sample(
    service: object, *, monotonic_seconds: Optional[float] = None
) -> Dict[str, object]:
    """Sample and validate one runner wall-minus-monotonic origin."""

    monotonic = (
        _service_now(service)
        if monotonic_seconds is None
        else _finite_time(monotonic_seconds, "runner continuity monotonic time")
    )
    wall = _service_wall_seconds(service)
    origin = wall - monotonic
    if not math.isfinite(origin) or abs(origin) > _quota.MAX_SAFE_MONOTONIC_SECONDS:
        raise ExternalOnlyRunError("external-only continuity origin is invalid")
    return {
        "schema_version": _CONTINUITY_SCHEMA_VERSION,
        "boot_id": _runner_boot_id(service),
        "wall_seconds": wall,
        "monotonic_seconds": monotonic,
        "wall_minus_monotonic": origin,
    }


def _decode_continuity_marker(value: object) -> Dict[str, object]:
    """Decode the exact persisted marker shape without accepting extensions."""

    if not isinstance(value, str):
        raise ExternalOnlyRunError("external-only continuity marker is invalid")
    try:
        marker = json.loads(value)
    except (TypeError, ValueError, json.JSONDecodeError) as exc:
        raise ExternalOnlyRunError("external-only continuity marker is invalid") from exc
    if not isinstance(marker, Mapping) or set(marker) != _CONTINUITY_KEYS:
        raise ExternalOnlyRunError("external-only continuity marker is invalid")
    if marker.get("schema_version") != _CONTINUITY_SCHEMA_VERSION:
        raise ExternalOnlyRunError("external-only continuity marker version is invalid")
    _validate_boot_id(marker.get("boot_id"), "persisted runner boot_id")
    numbers = {}
    for key in ("wall_seconds", "monotonic_seconds", "wall_minus_monotonic"):
        raw = marker.get(key)
        if isinstance(raw, bool) or not isinstance(raw, (int, float)):
            raise ExternalOnlyRunError("external-only continuity marker number is invalid")
        try:
            number = float(raw)
        except (TypeError, ValueError, OverflowError) as exc:
            raise ExternalOnlyRunError(
                "external-only continuity marker number is invalid"
            ) from exc
        if not math.isfinite(number) or abs(number) > _quota.MAX_SAFE_MONOTONIC_SECONDS:
            raise ExternalOnlyRunError("external-only continuity marker number is invalid")
        numbers[key] = number
    if not math.isclose(
        numbers["wall_minus_monotonic"],
        numbers["wall_seconds"] - numbers["monotonic_seconds"],
        rel_tol=0.0,
        abs_tol=1e-6,
    ):
        raise ExternalOnlyRunError("external-only continuity origin is inconsistent")
    return {
        "schema_version": _CONTINUITY_SCHEMA_VERSION,
        "boot_id": marker["boot_id"],
        **numbers,
    }


def _read_runner_continuity(service: object) -> Optional[Dict[str, object]]:
    """Read the runner-owned continuity marker from the checked StateDB."""

    _assert_state_db_integrity(service, required=True)
    try:
        with closing(sqlite3.connect(str(_service_db(service)), timeout=30.0)) as conn, conn:
            row = conn.execute(
                "SELECT value FROM state_meta WHERE key = ?",
                (_CONTINUITY_META_KEY,),
            ).fetchone()
            origin_row = conn.execute(
                "SELECT value FROM state_meta WHERE key = ?",
                (_CONTINUITY_ORIGIN_META_KEY,),
            ).fetchone()
            monotonic_row = conn.execute(
                "SELECT value FROM state_meta WHERE key = ?",
                (_CONTINUITY_MONOTONIC_META_KEY,),
            ).fetchone()
            boot_row = conn.execute(
                "SELECT value FROM state_meta WHERE key = ?",
                (_CONTINUITY_BOOT_META_KEY,),
            ).fetchone()
    except sqlite3.Error as exc:
        raise ExternalOnlyRunError(
            "external-only continuity marker could not be read"
        ) from exc
    if row is None:
        if origin_row is None and monotonic_row is None and boot_row is None:
            return None
        raise ExternalOnlyRunError("external-only continuity marker is incomplete")
    marker = _decode_continuity_marker(row[0])
    if origin_row is None or monotonic_row is None or boot_row is None:
        raise ExternalOnlyRunError("external-only continuity marker is incomplete")
    try:
        persisted_origin = float(origin_row[0])
        persisted_monotonic = float(monotonic_row[0])
    except (TypeError, ValueError, OverflowError) as exc:
        raise ExternalOnlyRunError("external-only continuity marker is invalid") from exc
    if (
        not math.isfinite(persisted_origin)
        or not math.isfinite(persisted_monotonic)
        or persisted_origin != marker["wall_minus_monotonic"]
        or persisted_monotonic != marker["monotonic_seconds"]
        or boot_row[0] != marker["boot_id"]
    ):
        raise ExternalOnlyRunError("external-only continuity marker is inconsistent")
    return marker


def _preflight_runner_state(
    service: object, *, resume: bool
) -> Optional[Dict[str, object]]:
    """Validate existing runner state before resolving any remote capability.

    A StateDB left by an older runner, or a partially-created runner DB with
    no continuity marker, must not reach root fingerprint resolution or a
    layout/preflight operation.  A genuinely new run may still start from a
    service-created StateDB that has no external-run tables yet; the marker is
    written when the first runner row is committed.
    """

    db_path = _service_db(service)
    if not db_path.exists():
        if resume:
            _assert_state_db_integrity(service, required=True)
        return None
    _assert_state_db_integrity(service, required=True)
    try:
        with closing(sqlite3.connect(str(db_path), timeout=30.0)) as conn, conn:
            tables = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master "
                    "WHERE type = 'table' AND name IN (?, ?, ?, ?)",
                    (_RUN_TABLE, _RECOVERY_EVENT_TABLE, _LATE_ACK_TABLE,
                     "phase2_external_quota_sample"),
                ).fetchall()
            }
            has_state_meta = conn.execute(
                "SELECT 1 FROM sqlite_master "
                "WHERE type = 'table' AND name = 'state_meta'"
            ).fetchone() is not None
    except sqlite3.Error as exc:
        raise ExternalOnlyRunError(
            "external-only StateDB runner state could not be inspected"
        ) from exc
    if not has_state_meta:
        raise ExternalOnlyRunError(
            "external-only StateDB has no runner continuity metadata table"
        )
    marker = _read_runner_continuity(service)
    has_runner_state = bool(tables)
    if marker is None:
        if resume or has_runner_state:
            raise ExternalOnlyRunError(
                "external-only StateDB is missing its continuity marker"
            )
    elif not has_runner_state:
        # A marker without the runner tables can only be an interrupted or
        # stale external-run bootstrap.  Do not reinterpret it as a new run.
        raise ExternalOnlyRunError(
            "external-only StateDB continuity marker has no runner state"
        )
    return marker


def _persist_runner_continuity(
    service: object, *, monotonic_seconds: Optional[float] = None
) -> Dict[str, object]:
    """Persist one latest runner continuity sample atomically."""

    marker = _continuity_sample(service, monotonic_seconds=monotonic_seconds)
    encoded = json.dumps(marker, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
    # Never move the runner's durable clock anchor backwards.  This matters
    # when an explicit recovery event is recorded after the active stage has
    # already persisted a later observation.
    previous = _read_runner_continuity(service)
    if previous is not None:
        if float(marker["monotonic_seconds"]) < float(previous["monotonic_seconds"]):
            raise ExternalOnlyRunError(
                "external-only continuity monotonic time moved backwards"
            )
        if marker["boot_id"] != previous["boot_id"]:
            raise ExternalOnlyRunError(
                "external-only OS boot identity changed"
            )
        origin_drift = float(marker["wall_minus_monotonic"]) - float(
            previous["wall_minus_monotonic"]
        )
        if (
            not math.isfinite(origin_drift)
            or abs(origin_drift) > MAX_WALL_ORIGIN_DRIFT_SECONDS
        ):
            raise ExternalOnlyRunError(
                "external-only wall-minus-monotonic origin drift exceeds 5 seconds"
            )
    try:
        with closing(sqlite3.connect(str(_service_db(service)), timeout=30.0)) as conn, conn:
            conn.execute(
                """
                INSERT INTO state_meta(key, value) VALUES (?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value
                """,
                (_CONTINUITY_META_KEY, encoded),
            )
            conn.execute(
                """
                INSERT INTO state_meta(key, value) VALUES (?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value
                """,
                (
                    _CONTINUITY_ORIGIN_META_KEY,
                    repr(float(marker["wall_minus_monotonic"])),
                ),
            )
            conn.execute(
                """
                INSERT INTO state_meta(key, value) VALUES (?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value
                """,
                (
                    _CONTINUITY_MONOTONIC_META_KEY,
                    repr(float(marker["monotonic_seconds"])),
                ),
            )
            conn.execute(
                """
                INSERT INTO state_meta(key, value) VALUES (?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value
                """,
                (_CONTINUITY_BOOT_META_KEY, marker["boot_id"]),
            )
    except sqlite3.Error as exc:
        raise ExternalOnlyRunError(
            "external-only continuity marker could not be persisted"
        ) from exc
    return marker


def _assert_runner_continuity(
    service: object, row: Optional[Mapping[str, object]] = None
) -> Optional[Dict[str, object]]:
    """Reject an unproven reboot/reset before adopting a runner generation."""

    marker = _read_runner_continuity(service)
    if marker is None:
        if _strict_external_scheduler(service):
            raise ExternalOnlyRunError(
                "strict external-only resume requires a continuity marker"
            )
        return None
    current = _continuity_sample(service)
    current_monotonic = float(current["monotonic_seconds"])
    if current_monotonic < float(marker["monotonic_seconds"]):
        raise ExternalOnlyRunError(
            "external-only monotonic clock regressed across the runner boundary"
        )
    if current["boot_id"] != marker["boot_id"]:
        raise ExternalOnlyRunError(
            "external-only OS boot identity changed across the runner boundary"
        )
    current_origin = float(current["wall_minus_monotonic"])
    marker_origin = float(marker["wall_minus_monotonic"])
    origin_drift = current_origin - marker_origin
    if (
        not math.isfinite(origin_drift)
        or abs(origin_drift) > MAX_WALL_ORIGIN_DRIFT_SECONDS
    ):
        raise ExternalOnlyRunError(
            "external-only wall-minus-monotonic origin drift exceeds 5 seconds"
        )
    if row is not None:
        origin_keys = (
            "clock_origin_wall_seconds",
            "clock_origin_monotonic_seconds",
            "clock_origin_wall_minus_monotonic",
        )
        origin_values = [row.get(key) for key in origin_keys]
        if any(value is not None for value in origin_values):
            if any(value is None for value in origin_values):
                raise ExternalOnlyRunError(
                    "external-only runner clock origin is incomplete"
                )
            try:
                row_wall, row_monotonic, row_origin = (
                    float(value) for value in origin_values
                )
            except (TypeError, ValueError, OverflowError) as exc:
                raise ExternalOnlyRunError(
                    "external-only runner clock origin is invalid"
                ) from exc
            if any(
                not math.isfinite(value)
                or abs(value) > _quota.MAX_SAFE_MONOTONIC_SECONDS
                for value in (row_wall, row_monotonic, row_origin)
            ) or not math.isclose(
                row_origin,
                row_wall - row_monotonic,
                rel_tol=0.0,
                abs_tol=1e-6,
            ):
                raise ExternalOnlyRunError(
                    "external-only runner clock origin is invalid"
                )
            row_origin_drift = current_origin - row_origin
            if (
                not math.isfinite(row_origin_drift)
                or abs(row_origin_drift) > MAX_WALL_ORIGIN_DRIFT_SECONDS
            ):
                raise ExternalOnlyRunError(
                    "external-only runner wall-minus-monotonic origin drift exceeds 5 seconds"
                )
            if current_monotonic < row_monotonic:
                raise ExternalOnlyRunError(
                    "external-only monotonic clock precedes the persisted run origin"
                )
        elif _strict_external_scheduler(service):
            raise ExternalOnlyRunError(
                "strict external-only StateDB run is missing its clock origin"
            )
        # These are timestamps that have already occurred.  A recovery
        # deadline is intentionally excluded because it may still be in the
        # future when a legitimate CLI resume starts.
        past_time_keys = (
            "stage_start_monotonic",
            "boundary_monotonic",
            "external_recovery_monotonic",
            "peer_recovery_observed_monotonic",
            "first_recovery_request_monotonic",
        )
        for key in past_time_keys:
            value = row.get(key)
            if value is None:
                continue
            try:
                value = float(value)
            except (TypeError, ValueError, OverflowError) as exc:
                raise ExternalOnlyRunError(
                    f"external-only StateDB {key} is invalid"
                ) from exc
            if not math.isfinite(value) or abs(value) > _quota.MAX_SAFE_MONOTONIC_SECONDS:
                raise ExternalOnlyRunError(f"external-only StateDB {key} is invalid")
            if current_monotonic < value:
                raise ExternalOnlyRunError(
                    "external-only monotonic clock precedes a persisted runner timestamp"
                )
    return current


def _service_clock_generation(service: object) -> Optional[str]:
    value = getattr(service, "clock_generation", None)
    if value is None:
        value = getattr(service, "_clock_generation", None)
    if value is None:
        if _strict_external_scheduler(service):
            raise ExternalOnlyRunError(
                "strict external-only runs require a service clock generation"
            )
        return None
    return _safe_generation(value)


def _is_concrete_probe_service(service: object) -> bool:
    try:
        from .service import ProbeService

        return isinstance(service, ProbeService)
    except Exception:
        return False


def _assert_new_run_clock_generation(
    service: object, config: ExternalOnlyRunConfig
) -> Optional[str]:
    current = _service_clock_generation(service)
    if config.clock_generation is not None and config.clock_generation != current:
        raise ExternalOnlyRunError(
            "run config clock_generation does not match the service generation"
        )
    return current


def _assert_runner_clock_generation(
    row: Mapping[str, object],
    service: object,
    config: ExternalOnlyRunConfig,
    *,
    adopt_persisted: bool = False,
) -> Optional[str]:
    """Bind the runner timeline to the exact StateDB/service generation."""

    expected = row.get("clock_generation")
    if expected is None:
        if _strict_external_scheduler(service):
            raise ExternalOnlyRunError(
                "external-only StateDB runner clock_generation is missing"
            )
        return None
    expected = _safe_generation(expected, "persisted clock_generation")
    if config.clock_generation is not None and config.clock_generation != expected:
        raise ExternalOnlyRunError(
            "run config clock_generation does not match the persisted runner generation"
        )
    # A generation string is only an opaque label.  Before a new service
    # instance is allowed to adopt it, prove that the persisted monotonic
    # timeline belongs to the same boot/session and has not been reset.
    _assert_runner_continuity(service, row)
    current = _service_clock_generation(service)
    if current != expected and adopt_persisted:
        # ProbeService creates a fresh UUID by default.  Resume is still the
        # same StateDB generation only after the continuity marker above has
        # passed.  This changes an opaque label, never the runner timestamps,
        # and never creates a new wall/monotonic anchor.
        if _is_concrete_probe_service(service):
            service.clock_generation = expected
            current = _service_clock_generation(service)
    if current != expected:
        raise ExternalOnlyRunError(
            "external-only service clock_generation does not match the runner"
        )
    state_generation = _read_state_meta_value(service, "clock_generation")
    if state_generation != expected:
        raise ExternalOnlyRunError(
            "external-only StateDB clock_generation does not match the runner"
        )
    return expected


def _utc_now(service: object) -> str:
    method = getattr(service, "now_utc_iso", None)
    if callable(method):
        value = method()
        if isinstance(value, str):
            return value
    return "unknown"


def _init_run_table(service: object) -> None:
    db_path = _service_db(service)
    try:
        # A fresh CLI run is allowed to create its independent StateDB, while
        # resume callers have already passed ``required=True`` integrity and
        # existence checks before reaching this helper.  Create only the
        # missing local parent here so a first run does not fail merely because
        # its requested state directory has not been created yet.
        if not db_path.exists():
            db_path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(str(db_path), timeout=30.0)) as conn, conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS phase2_external_run (
                    run_id TEXT PRIMARY KEY,
                    scenario_id TEXT NOT NULL,
                    node_id TEXT NOT NULL,
                    peer_node TEXT NOT NULL,
                    phase TEXT NOT NULL,
                    stage_start_monotonic REAL NOT NULL,
                    duration_seconds REAL NOT NULL,
                    probe_count INTEGER NOT NULL,
                    probe_interval_seconds REAL NOT NULL,
                    payload_size_bytes INTEGER NOT NULL,
                    next_probe_monotonic REAL NOT NULL,
                    sent_count INTEGER NOT NULL,
                    external_recovery_monotonic REAL,
                    recovery_deadline_monotonic REAL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    run_root_fingerprint TEXT,
                    boundary_monotonic REAL,
                    frozen_pending_json TEXT,
                    peer_recovery_observed_monotonic REAL,
                    first_recovery_request_monotonic REAL,
                    late_ack_count INTEGER NOT NULL DEFAULT 0,
                    clock_generation TEXT,
                    external_recovery_event_id TEXT,
                    clock_origin_wall_seconds REAL,
                    clock_origin_monotonic_seconds REAL,
                    clock_origin_wall_minus_monotonic REAL
                )
                """
            )
            conn.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {_RECOVERY_EVENT_TABLE} (
                    run_id TEXT PRIMARY KEY,
                    event_id TEXT NOT NULL UNIQUE,
                    scenario_id TEXT NOT NULL,
                    node_id TEXT NOT NULL,
                    run_root_fingerprint TEXT NOT NULL,
                    clock_generation TEXT NOT NULL,
                    T_external_recovery REAL NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {_LATE_ACK_TABLE} (
                    run_id TEXT NOT NULL,
                    fact_key TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (run_id, fact_key)
                )
                """
            )
            # Concrete ProbeService StateDBs already own this table.  Keeping
            # the tiny declaration here also makes the runner's generation
            # binding explicit for controlled service doubles without
            # changing the service schema contract.
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS state_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                )
                """
            )
            existing_columns = {
                row[1] for row in conn.execute("PRAGMA table_info(phase2_external_run)")
            }
            additive_columns = {
                "run_root_fingerprint": "TEXT",
                "boundary_monotonic": "REAL",
                "frozen_pending_json": "TEXT",
                "peer_recovery_observed_monotonic": "REAL",
                "first_recovery_request_monotonic": "REAL",
                "late_ack_count": "INTEGER NOT NULL DEFAULT 0",
                "clock_generation": "TEXT",
                "external_recovery_event_id": "TEXT",
                "clock_origin_wall_seconds": "REAL",
                "clock_origin_monotonic_seconds": "REAL",
                "clock_origin_wall_minus_monotonic": "REAL",
            }
            for column_name, column_type in additive_columns.items():
                if column_name not in existing_columns:
                    conn.execute(
                        f"ALTER TABLE {_RUN_TABLE} ADD COLUMN {column_name} {column_type}"
                    )
    except sqlite3.Error as exc:
        raise ExternalOnlyRunError("external-only StateDB table could not be prepared") from exc


def _read_run(service: object, config: ExternalOnlyRunConfig) -> Optional[Dict[str, object]]:
    # This check intentionally precedes table creation and any runner-state
    # read.  A corrupt old StateDB must not be made to look recoverable by an
    # additive migration.
    _assert_state_db_integrity(service)
    _init_run_table(service)
    try:
        with closing(sqlite3.connect(str(_service_db(service)), timeout=30.0)) as conn, conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute(
                "SELECT " + ",".join(_RUN_COLUMNS) + " FROM phase2_external_run WHERE run_id = ?",
                (config.run_id,),
            ).fetchone()
    except sqlite3.Error as exc:
        raise ExternalOnlyRunError("external-only StateDB could not be read") from exc
    return dict(row) if row is not None else None


def _read_recovery_event(
    service: object, run_id: str
) -> Optional[Dict[str, object]]:
    _assert_state_db_integrity(service, required=True)
    _init_run_table(service)
    try:
        with closing(sqlite3.connect(str(_service_db(service)), timeout=30.0)) as conn, conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute(
                "SELECT " + ",".join(_RECOVERY_EVENT_COLUMNS)
                + f" FROM {_RECOVERY_EVENT_TABLE} WHERE run_id = ?",
                (run_id,),
            ).fetchone()
    except sqlite3.Error as exc:
        raise ExternalOnlyRunError(
            "external-only recovery event could not be read"
        ) from exc
    return dict(row) if row is not None else None


def _late_ack_fact_key(fact: Mapping[str, object]) -> str:
    """Derive a stable, non-sensitive identity for one late ACK fact."""

    for field_name in ("ack_id", "message_id", "logical_message_id"):
        value = fact.get(field_name)
        if isinstance(value, str) and value:
            identity = {field_name: value}
            break
    else:
        identity = dict(fact)
    try:
        encoded = json.dumps(
            identity,
            ensure_ascii=True,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, OverflowError) as exc:
        raise ExternalOnlyRunError(
            "service returned an unidentifiable late ACK fact"
        ) from exc
    return hashlib.sha256(encoded).hexdigest()


def _persist_late_ack_fact(
    service: object, config: ExternalOnlyRunConfig, fact: Mapping[str, object]
) -> int:
    """Persist one late ACK before any later recovery decision.

    The unique fact key makes retries or re-observation idempotent while the
    runner-owned count is updated in the same transaction.  Only a digest is
    retained here; the service's safe audit records retain the structural fact.
    """

    if not isinstance(fact, Mapping) or fact.get("late") is not True:
        raise ExternalOnlyRunError("late ACK fact is invalid")
    fact_key = _late_ack_fact_key(fact)
    # Recovery has already passed the read-only StateDB integrity and runner
    # state gates.  Do not initialize a missing/partial database here: a
    # late-ACK fact is evidence attached to an existing run only.
    _assert_state_db_integrity(service, required=True)
    try:
        with closing(sqlite3.connect(str(_service_db(service)), timeout=30.0)) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                f"INSERT OR IGNORE INTO {_LATE_ACK_TABLE} "
                "(run_id, fact_key, created_at) VALUES (?, ?, ?)",
                (config.run_id, fact_key, _utc_now(service)),
            )
            count_row = conn.execute(
                f"SELECT COUNT(*) FROM {_LATE_ACK_TABLE} WHERE run_id = ?",
                (config.run_id,),
            ).fetchone()
            current_row = conn.execute(
                f"SELECT late_ack_count FROM {_RUN_TABLE} WHERE run_id = ?",
                (config.run_id,),
            ).fetchone()
            if count_row is None or current_row is None:
                raise ExternalOnlyRunError(
                    "external-only late ACK fact runner state is missing"
                )
            current_count = current_row[0]
            if (
                isinstance(current_count, bool)
                or not isinstance(current_count, int)
                or current_count < 0
            ):
                raise ExternalOnlyRunError("external-only late ACK count is invalid")
            count = max(int(count_row[0]), current_count)
            updated = conn.execute(
                f"UPDATE {_RUN_TABLE} SET late_ack_count = ?, updated_at = ? "
                "WHERE run_id = ?",
                (count, _utc_now(service), config.run_id),
            )
            if updated.rowcount != 1:
                raise ExternalOnlyRunError(
                    "external-only late ACK fact runner state is missing"
                )
    except sqlite3.Error as exc:
        if isinstance(exc, ExternalOnlyRunError):
            raise
        raise ExternalOnlyRunError(
            "external-only late ACK fact could not be persisted"
        ) from exc
    return count


def _service_root_fingerprint(service: object) -> Optional[str]:
    # A real ProbeService owns the production root capability.  Resolve the
    # public class member directly after rejecting any instance-level
    # replacement; calling an instance helper (especially the historical
    # private transport seam) would let a monkeypatch turn a false approved
    # value into the root binding before the first /dir/create.
    if _is_concrete_probe_service(service):
        from .service import ProbeService

        try:
            if "run_root_fingerprint" in vars(service):
                raise ExternalOnlyRunError(
                    "ProbeService run-root capability is overridden on the instance"
                )
        except TypeError as exc:
            raise ExternalOnlyRunError(
                "ProbeService run-root capability has no instance dictionary"
            ) from exc
        method = getattr(type(service), "run_root_fingerprint", None)
        expected = getattr(ProbeService, "run_root_fingerprint", None)
        if (
            not callable(method)
            or getattr(method, "__func__", method)
            is not getattr(expected, "__func__", expected)
        ):
            raise ExternalOnlyRunError(
                "ProbeService run-root capability is unavailable"
            )
        value = method(service)
    else:
        method = getattr(service, "run_root_fingerprint", None)
        if not callable(method):
            method = getattr(service, "remote_root_fingerprint", None)
        if not callable(method):
            # Ordinary/local test doubles retain their historical attribute
            # seam.  Strict production evidence uses the concrete branch
            # above and cannot be routed through this fallback.
            method = getattr(service, "_transport_run_root_fingerprint", None)
        if not callable(method):
            value = getattr(service, "_run_root_fingerprint", None)
            if value is None:
                return None
        else:
            value = method()
    if value is None:
        return None
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise ExternalOnlyRunError("service run-root fingerprint is invalid")
    return value


def _runner_metadata(service: object, config: ExternalOnlyRunConfig) -> Dict[str, object]:
    metadata = config.redacted_metadata()
    fingerprint = _service_root_fingerprint(service)
    if fingerprint is not None:
        metadata["run_root_fingerprint"] = fingerprint
    generation = _service_clock_generation(service)
    if generation is not None:
        metadata["clock_generation"] = generation
    return metadata


def _insert_run(service: object, config: ExternalOnlyRunConfig, now: float) -> Dict[str, object]:
    root_fingerprint = _service_root_fingerprint(service)
    strict = _strict_external_scheduler(service)
    if strict and root_fingerprint is None:
        raise ExternalOnlyRunError(
            "strict external-only runs require a run-root fingerprint binding"
        )
    if strict and config.run_root_fingerprint is None:
        raise ExternalOnlyRunError(
            "strict external-only runs require an approved run-root fingerprint"
        )
    if config.run_root_fingerprint is not None and config.run_root_fingerprint != root_fingerprint:
        raise ExternalOnlyRunError("run config root fingerprint does not match service root")
    generation = _assert_new_run_clock_generation(service, config)
    if generation is not None:
        try:
            with closing(sqlite3.connect(str(_service_db(service)), timeout=30.0)) as conn, conn:
                current = conn.execute(
                    "SELECT value FROM state_meta WHERE key = 'clock_generation'"
                ).fetchone()
                if current is None:
                    conn.execute(
                        "INSERT INTO state_meta(key, value) VALUES ('clock_generation', ?)",
                        (generation,),
                    )
                elif current[0] != generation:
                    raise ExternalOnlyRunError(
                        "external-only StateDB clock_generation does not match the service"
                    )
        except sqlite3.Error as exc:
            raise ExternalOnlyRunError(
                "external-only StateDB clock_generation could not be persisted"
            ) from exc
    # The runner's own timeline marker is separate from the service's opaque
    # generation label.  Persist it before exposing the newly inserted run to
    # a later CLI invocation, and retain the first synchronized sample in the
    # runner row as an auditable clock-origin fact.
    continuity = _persist_runner_continuity(service, monotonic_seconds=now)
    record = {
        "run_id": config.run_id, "scenario_id": config.scenario_id, "node_id": config.node_id,
        "peer_node": config.peer_node, "phase": _PHASE_EXTERNAL_ACTIVE,
        "stage_start_monotonic": now, "duration_seconds": float(config.duration_seconds),
        "probe_count": config.logical_probe_count,
        "probe_interval_seconds": float(config.probe_interval_seconds),
        "payload_size_bytes": config.payload_size_bytes, "next_probe_monotonic": now,
        "sent_count": 0, "external_recovery_monotonic": None,
        "recovery_deadline_monotonic": None, "created_at": _utc_now(service),
        "updated_at": _utc_now(service),
        "run_root_fingerprint": root_fingerprint,
        "boundary_monotonic": None,
        "frozen_pending_json": None,
        "peer_recovery_observed_monotonic": None,
        "first_recovery_request_monotonic": None,
        "late_ack_count": 0,
        "clock_generation": generation,
        "external_recovery_event_id": None,
        "clock_origin_wall_seconds": continuity["wall_seconds"],
        "clock_origin_monotonic_seconds": continuity["monotonic_seconds"],
        "clock_origin_wall_minus_monotonic": continuity["wall_minus_monotonic"],
    }
    columns = ",".join(_RUN_COLUMNS)
    placeholders = ",".join("?" for _ in _RUN_COLUMNS)
    try:
        with closing(sqlite3.connect(str(_service_db(service)), timeout=30.0)) as conn, conn:
            conn.execute(
                f"INSERT INTO {_RUN_TABLE} ({columns}) VALUES ({placeholders})",
                tuple(record[column] for column in _RUN_COLUMNS),
            )
    except sqlite3.IntegrityError as exc:
        raise ExternalOnlyRunError("external-only run already exists; use resume") from exc
    except sqlite3.Error as exc:
        raise ExternalOnlyRunError("external-only run could not be persisted") from exc
    return record


def _update_run(service: object, run_id: str, **changes: object) -> Dict[str, object]:
    allowed = set(_RUN_COLUMNS) - {"run_id", "created_at"}
    if not changes or not set(changes) <= allowed:
        raise ExternalOnlyRunError("invalid external-only StateDB update")
    changes.setdefault("updated_at", _utc_now(service))
    assignments = ",".join(f"{key} = ?" for key in changes)
    try:
        with closing(sqlite3.connect(str(_service_db(service)), timeout=30.0)) as conn, conn:
            conn.execute(
                f"UPDATE {_RUN_TABLE} SET {assignments} WHERE run_id = ?",
                tuple(changes.values()) + (run_id,),
            )
            if conn.total_changes != 1:
                raise ExternalOnlyRunError("external-only StateDB run is missing")
    except sqlite3.Error as exc:
        if isinstance(exc, ExternalOnlyRunError):
            raise
        raise ExternalOnlyRunError("external-only StateDB could not be updated") from exc
    row = _read_run(service, ExternalOnlyRunConfig(run_id=run_id))
    if row is None:
        raise ExternalOnlyRunError("external-only StateDB run disappeared")
    return row


def _assert_identity(row: Mapping[str, object], config: ExternalOnlyRunConfig) -> None:
    expected = {
        "run_id": config.run_id, "scenario_id": config.scenario_id, "node_id": config.node_id,
        "peer_node": config.peer_node, "duration_seconds": float(config.duration_seconds),
        "probe_count": config.logical_probe_count,
        "probe_interval_seconds": float(config.probe_interval_seconds),
        "payload_size_bytes": config.payload_size_bytes,
    }
    for key, value in expected.items():
        actual = row.get(key)
        if key in {"duration_seconds", "probe_interval_seconds"}:
            try:
                matches = float(actual) == value
            except (TypeError, ValueError, OverflowError):
                matches = False
            if not matches:
                raise ExternalOnlyRunError(
                    f"external-only StateDB {key} does not match run config"
                )
        elif actual != value:
            raise ExternalOnlyRunError(f"external-only StateDB {key} does not match run config")


def _assert_root_identity(
    row: Mapping[str, object], config: ExternalOnlyRunConfig, service: object
) -> Optional[str]:
    current = _service_root_fingerprint(service)
    stored = row.get("run_root_fingerprint")
    if stored is not None and (
        not isinstance(stored, str)
        or len(stored) != 64
        or any(character not in "0123456789abcdef" for character in stored)
    ):
        raise ExternalOnlyRunError("external-only StateDB run-root fingerprint is invalid")
    if _strict_external_scheduler(service) and (stored is None or current is None):
        raise ExternalOnlyRunError(
            "strict external-only runs require a persisted run-root fingerprint"
        )
    if _strict_external_scheduler(service) and config.run_root_fingerprint is None:
        raise ExternalOnlyRunError(
            "strict external-only runs require an approved run-root fingerprint"
        )
    if stored != current:
        raise ExternalOnlyRunError("external-only StateDB run-root fingerprint does not match")
    if config.run_root_fingerprint is not None and config.run_root_fingerprint != current:
        raise ExternalOnlyRunError("run config root fingerprint does not match service root")
    return current


def _assert_run_record(
    row: Mapping[str, object], config: ExternalOnlyRunConfig
) -> None:
    """Validate persisted scheduler state before using it as a clock/input."""

    _assert_identity(row, config)
    phase = row.get("phase")
    if phase not in {
        _PHASE_EXTERNAL_ACTIVE,
        _PHASE_AWAITING,
        _PHASE_RECOVERING,
        _PHASE_CLOSED,
        _PHASE_FAIL_CLOSED,
    }:
        raise ExternalOnlyRunError("external-only StateDB phase is invalid")
    sent = row.get("sent_count")
    if isinstance(sent, bool) or not isinstance(sent, int):
        raise ExternalOnlyRunError("external-only StateDB sent_count is invalid")
    if sent < 0 or sent > config.logical_probe_count:
        raise ExternalOnlyRunError("external-only StateDB sent_count is out of range")
    for key in (
        "stage_start_monotonic",
        "duration_seconds",
        "probe_interval_seconds",
        "next_probe_monotonic",
    ):
        value = row.get(key)
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ExternalOnlyRunError(f"external-only StateDB {key} is invalid")
        try:
            finite = math.isfinite(float(value))
        except (TypeError, ValueError, OverflowError):
            finite = False
        if not finite:
            raise ExternalOnlyRunError(f"external-only StateDB {key} is invalid")
    if phase == _PHASE_AWAITING and sent != config.logical_probe_count:
        raise ExternalOnlyRunError(
            "external-only StateDB awaiting state has incomplete probe count"
        )
    boundary = row.get("boundary_monotonic")
    frozen_json = row.get("frozen_pending_json")
    if phase == _PHASE_EXTERNAL_ACTIVE and (boundary is not None or frozen_json is not None):
        raise ExternalOnlyRunError(
            "external-only active state contains a recovery boundary"
        )
    event_id = row.get("external_recovery_event_id")
    if event_id is not None:
        _safe_id(event_id, "persisted external recovery event_id")
    if phase in {_PHASE_AWAITING, _PHASE_RECOVERING, _PHASE_CLOSED}:
        if boundary is None or frozen_json is None:
            raise ExternalOnlyRunError(
                "external-only recovery state is missing its frozen boundary"
            )
        try:
            boundary_number = float(boundary)
            if not math.isfinite(boundary_number) or abs(boundary_number) > _quota.MAX_SAFE_MONOTONIC_SECONDS:
                raise ValueError
        except (TypeError, ValueError, OverflowError) as exc:
            raise ExternalOnlyRunError(
                "external-only StateDB boundary is invalid"
            ) from exc
    recovery = row.get("external_recovery_monotonic")
    deadline = row.get("recovery_deadline_monotonic")
    if phase in {_PHASE_AWAITING, _PHASE_RECOVERING, _PHASE_CLOSED} and (
        event_id is not None or phase in {_PHASE_RECOVERING, _PHASE_CLOSED}
    ):
        if (
            isinstance(recovery, bool)
            or not isinstance(recovery, (int, float))
            or isinstance(deadline, bool)
            or not isinstance(deadline, (int, float))
        ):
            raise ExternalOnlyRunError("external-only StateDB recovery timing is invalid")
        try:
            valid_timing = (
                math.isfinite(float(recovery))
                and math.isfinite(float(deadline))
                and float(deadline) == float(recovery) + REQUEST_DEADLINE_SECONDS
            )
        except (TypeError, ValueError, OverflowError):
            valid_timing = False
        if not valid_timing:
            raise ExternalOnlyRunError("external-only StateDB recovery timing is invalid")
    elif recovery is not None or deadline is not None or event_id is not None:
        raise ExternalOnlyRunError(
            "external-only StateDB has recovery timing before peer recovery"
        )
    generation = row.get("clock_generation")
    if generation is not None:
        _safe_generation(generation, "persisted clock_generation")
    late_count = row.get("late_ack_count", 0)
    if isinstance(late_count, bool) or not isinstance(late_count, int) or late_count < 0:
        raise ExternalOnlyRunError("external-only StateDB late ACK count is invalid")
    if frozen_json is not None:
        if not isinstance(frozen_json, str):
            raise ExternalOnlyRunError("external-only StateDB frozen pending set is invalid")
        try:
            frozen = json.loads(frozen_json)
        except (TypeError, ValueError, json.JSONDecodeError) as exc:
            raise ExternalOnlyRunError("external-only StateDB frozen pending set is invalid") from exc
        if (
            not isinstance(frozen, list)
            or any(not isinstance(value, str) or not value for value in frozen)
            or len(set(frozen)) != len(frozen)
        ):
            raise ExternalOnlyRunError("external-only StateDB frozen pending set is invalid")
        if row.get("boundary_monotonic") is None:
            raise ExternalOnlyRunError("external-only StateDB frozen boundary is missing")
    if phase in {_PHASE_RECOVERING, _PHASE_CLOSED}:
        for key in ("peer_recovery_observed_monotonic", "first_recovery_request_monotonic"):
            value = row.get(key)
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise ExternalOnlyRunError(f"external-only StateDB {key} is invalid")
            if not math.isfinite(float(value)):
                raise ExternalOnlyRunError(f"external-only StateDB {key} is invalid")


def _validate_service_identity(
    service: object, config: ExternalOnlyRunConfig
) -> None:
    if not getattr(service, "evidence_mode", False):
        raise ExternalOnlyRunError("external-only run requires evidence mode")
    if getattr(service, "evidence_scenario_id", None) != config.scenario_id:
        raise ExternalOnlyRunError("service scenario_id does not match run config")
    if getattr(service, "evidence_run_id", None) != config.run_id:
        raise ExternalOnlyRunError("service run_id does not match run config")
    if getattr(service, "node_id", None) != config.node_id:
        raise ExternalOnlyRunError("service node_id does not match run config")


def _assert_external_recovery_event(
    row: Mapping[str, object],
    event: Optional[Mapping[str, object]],
    service: object,
    config: ExternalOnlyRunConfig,
) -> Dict[str, object]:
    """Validate the durable explicit recovery event and its runner binding."""

    if event is None:
        raise ExternalOnlyRunError(
            "external-only recovery requires an explicit T_external_recovery event"
        )
    event = dict(event)
    event_id = event.get("event_id")
    if not isinstance(event_id, str):
        raise ExternalOnlyRunError("external recovery event_id is invalid")
    _safe_id(event_id, "external recovery event_id")
    if row.get("external_recovery_event_id") != event_id:
        raise ExternalOnlyRunError(
            "external-only runner event reference does not match the durable event"
        )
    for key in ("run_id", "scenario_id", "node_id"):
        if event.get(key) != row.get(key) or event.get(key) != getattr(
            config, key if key != "run_id" else "run_id"
        ):
            raise ExternalOnlyRunError(
                f"external recovery event {key} does not match the run"
            )
    current_root = _service_root_fingerprint(service)
    if (
        not isinstance(event.get("run_root_fingerprint"), str)
        or event.get("run_root_fingerprint") != row.get("run_root_fingerprint")
        or event.get("run_root_fingerprint") != current_root
        or (
            _strict_external_scheduler(service)
            and config.run_root_fingerprint != current_root
        )
        or (
            config.run_root_fingerprint is not None
            and config.run_root_fingerprint != current_root
        )
    ):
        raise ExternalOnlyRunError(
            "external recovery event run-root fingerprint does not match"
        )
    expected_generation = row.get("clock_generation")
    if event.get("clock_generation") != expected_generation:
        raise ExternalOnlyRunError(
            "external recovery event clock_generation does not match the runner"
        )
    recovery = event.get("T_external_recovery")
    try:
        recovery = float(recovery)
        boundary = float(row.get("boundary_monotonic"))
        deadline = recovery + REQUEST_DEADLINE_SECONDS
    except (TypeError, ValueError, OverflowError) as exc:
        raise ExternalOnlyRunError("external recovery event timing is invalid") from exc
    if (
        not math.isfinite(recovery)
        or not math.isfinite(boundary)
        or abs(recovery) > _quota.MAX_SAFE_MONOTONIC_SECONDS
        or recovery < boundary
        or row.get("external_recovery_monotonic") != recovery
        or row.get("recovery_deadline_monotonic") != deadline
    ):
        raise ExternalOnlyRunError(
            "external recovery event timing is not the runner's fixed deadline"
        )
    if recovery > _service_now(service):
        raise ExternalOnlyRunError(
            "external recovery event is later than the current monotonic clock"
        )
    return event


def record_external_recovery_event(
    service: object,
    config: ExternalOnlyRunConfig,
    *,
    event_id: str,
    recovery_monotonic: Optional[float] = None,
) -> Dict[str, object]:
    """Persist an explicit external recovery event before recovery polling.

    This operation is deliberately local-only: it validates the existing
    StateDB and service-owned root binding, then writes the small controlled
    event record.  It does not call ``process_once`` or any remote transport
    method, so an operator can run it immediately after the peer is made
    available and invoke recovery as a separate command.
    """

    if not isinstance(config, ExternalOnlyRunConfig):
        raise ExternalOnlyRunError("config must be ExternalOnlyRunConfig")
    _validate_service_identity(service, config)
    _preflight_runner_state(service, resume=True)
    row = _read_run(service, config)
    if row is None:
        raise ExternalOnlyRunError("external-only StateDB run is missing")
    _assert_run_record(row, config)
    _assert_runner_clock_generation(
        row, service, config, adopt_persisted=True
    )
    _assert_root_identity(row, config, service)
    if row.get("phase") != _PHASE_AWAITING:
        raise ExternalOnlyRunError(
            "external recovery event requires an awaiting external-only run"
        )
    frozen = _frozen_pending_ids(row)
    if frozen is None:
        raise ExternalOnlyRunError("external-only recovery has no frozen pending set")
    event_id = _safe_id(event_id, "external recovery event_id")
    current_root = _service_root_fingerprint(service)
    generation = _service_clock_generation(service)
    if (
        current_root is None
        or (
            _strict_external_scheduler(service)
            and config.run_root_fingerprint != current_root
        )
        or (
            config.run_root_fingerprint is not None
            and config.run_root_fingerprint != current_root
        )
    ):
        raise ExternalOnlyRunError(
            "external recovery event requires the approved run-root fingerprint"
        )
    if generation != row.get("clock_generation"):
        raise ExternalOnlyRunError(
            "external recovery event clock_generation does not match the runner"
        )
    now = _service_now(service)
    event_time = now if recovery_monotonic is None else _finite_time(
        recovery_monotonic, "T_external_recovery"
    )
    boundary = _finite_time(row.get("boundary_monotonic"), "external recovery boundary")
    if event_time < boundary:
        raise ExternalOnlyRunError(
            "T_external_recovery must not precede the frozen external boundary"
        )
    if event_time > now:
        raise ExternalOnlyRunError(
            "T_external_recovery cannot be later than the current monotonic clock"
        )
    _init_run_table(service)
    existing = _read_recovery_event(service, config.run_id)
    if existing is not None:
        if (
            existing.get("event_id") == event_id
            and existing.get("scenario_id") == config.scenario_id
            and existing.get("node_id") == config.node_id
            and existing.get("run_root_fingerprint") == current_root
            and existing.get("clock_generation") == generation
            and float(existing.get("T_external_recovery")) == event_time
        ):
            _assert_external_recovery_event(row, existing, service, config)
            return {
                **_runner_metadata(service, config),
                "external_recovery_event_id": event_id,
                "T_external_recovery": event_time,
                "T_deadline": event_time + REQUEST_DEADLINE_SECONDS,
                "external_recovery_event_recorded": True,
                "remote_requests": 0,
                "phase2_evidence_eligible": False,
            }
        raise ExternalOnlyRunError("external recovery event already exists with different binding")
    # ``recovery_monotonic`` may be an explicitly supplied historical event
    # time.  It is not a new continuity sample: sampling wall time now
    # against that old value would manufacture an origin jump equal to the
    # elapsed time since recovery.  Persist the current sample instead.
    _persist_runner_continuity(service, monotonic_seconds=now)
    event = {
        "run_id": config.run_id,
        "event_id": event_id,
        "scenario_id": config.scenario_id,
        "node_id": config.node_id,
        "run_root_fingerprint": current_root,
        "clock_generation": generation,
        "T_external_recovery": event_time,
        "created_at": _utc_now(service),
    }
    try:
        with closing(sqlite3.connect(str(_service_db(service)), timeout=30.0)) as conn, conn:
            conn.execute(
                "INSERT INTO " + _RECOVERY_EVENT_TABLE + " ("
                + ",".join(_RECOVERY_EVENT_COLUMNS)
                + ") VALUES (" + ",".join("?" for _ in _RECOVERY_EVENT_COLUMNS) + ")",
                tuple(event[key] for key in _RECOVERY_EVENT_COLUMNS),
            )
            conn.execute(
                f"""UPDATE {_RUN_TABLE}
                    SET external_recovery_event_id = ?,
                        external_recovery_monotonic = ?,
                        recovery_deadline_monotonic = ?,
                        updated_at = ?
                    WHERE run_id = ? AND phase = ?
                """,
                (
                    event_id,
                    event_time,
                    event_time + REQUEST_DEADLINE_SECONDS,
                    _utc_now(service),
                    config.run_id,
                    _PHASE_AWAITING,
                ),
            )
            if conn.total_changes != 2:
                raise ExternalOnlyRunError(
                    "external-only recovery event runner state changed during recording"
                )
    except sqlite3.IntegrityError as exc:
        raise ExternalOnlyRunError(
            "external recovery event could not be persisted uniquely"
        ) from exc
    except sqlite3.Error as exc:
        if isinstance(exc, ExternalOnlyRunError):
            raise
        raise ExternalOnlyRunError("external recovery event could not be persisted") from exc
    row = _read_run(service, config)
    if row is None:
        raise ExternalOnlyRunError("external-only StateDB run disappeared after event recording")
    event = _read_recovery_event(service, config.run_id)
    _assert_run_record(row, config)
    _assert_runner_clock_generation(row, service, config)
    if event is None:
        raise ExternalOnlyRunError("external recovery event disappeared after recording")
    _assert_external_recovery_event(row, event, service, config)
    return {
        **_runner_metadata(service, config),
        "external_recovery_event_id": event_id,
        "T_external_recovery": event_time,
        "T_deadline": event_time + REQUEST_DEADLINE_SECONDS,
        "external_recovery_event_recorded": True,
        "remote_requests": 0,
        "phase2_evidence_eligible": False,
    }


def _fail_run(service: object, config: ExternalOnlyRunConfig, reason: str) -> None:
    # A failed resume/recovery must never turn a missing StateDB into a new
    # empty runner database or fail-closed marker.  Probe the path and the
    # existing runner table read-only before calling any helper that can
    # initialize schema or write state.
    try:
        db_path = _service_db(service)
        if db_path.is_symlink() or not db_path.exists() or not db_path.is_file():
            return
        _assert_state_db_integrity(service, required=True)
        with closing(sqlite3.connect(str(db_path), timeout=30.0)) as conn, conn:
            runner_table = conn.execute(
                "SELECT 1 FROM sqlite_master "
                "WHERE type = 'table' AND name = ?",
                (_RUN_TABLE,),
            ).fetchone()
        if runner_table is None:
            return
        row = _read_run(service, config)
        if row is not None and row.get("phase") != _PHASE_CLOSED:
            _update_run(service, config.run_id, phase=_PHASE_FAIL_CLOSED)
    except Exception:
        pass
    marker = getattr(service, "_mark_fail_closed", None)
    if callable(marker):
        marker(reason)


def prepare_external_only_run(
    service: object, config: ExternalOnlyRunConfig, *, resume: bool = False
) -> Dict[str, object]:
    """Prepare local state and the remote layout in the only safe order."""

    if not isinstance(config, ExternalOnlyRunConfig):
        raise ExternalOnlyRunError("config must be ExternalOnlyRunConfig")
    _validate_service_identity(service, config)
    # Check any old database and its continuity marker before reading runner
    # state or asking the service to resolve a root/layout capability.  Resume
    # is never allowed to create an empty DB.
    _preflight_runner_state(service, resume=resume)
    existing_row = _read_run(service, config)
    if existing_row is not None:
        _assert_run_record(existing_row, config)
        _assert_runner_clock_generation(
            existing_row, service, config, adopt_persisted=resume
        )
        _assert_root_identity(existing_row, config, service)
        if not resume:
            raise ExternalOnlyRunError("external-only run already exists; use resume")
    else:
        _assert_new_run_clock_generation(service, config)
    # Resolve the OS boot identity before root binding or any local/remote
    # layout preparation.  A missing/invalid identity must never reach a
    # remote preflight, even for a brand-new run with no continuity marker.
    _service_boot_id(service)
    if _strict_external_scheduler(service) and config.run_root_fingerprint is None:
        # This is the manually checked evidence binding.  It is intentionally
        # required before any remote preflight/write call; a computed service
        # hash alone is not an operator approval record.
        raise ExternalOnlyRunError(
            "strict external-only runs require an approved run-root fingerprint"
        )
    # Resolve the non-secret remote-root binding before the first remote
    # operation.  A strict evidence run must never create its protocol layout
    # and only then discover that the root identity is unavailable or wrong.
    root_fingerprint = _service_root_fingerprint(service)
    if _strict_external_scheduler(service) and root_fingerprint is None:
        raise ExternalOnlyRunError(
            "strict external-only runs require a run-root fingerprint binding"
        )
    if (
        config.run_root_fingerprint is not None
        and config.run_root_fingerprint != root_fingerprint
    ):
        raise ExternalOnlyRunError("run config root fingerprint does not match service root")
    prepare_local = getattr(service, "prepare_local_layout", None)
    prepare_remote = getattr(service, "prepare_remote_layout_after_empty_root", None)
    prepare_resume = getattr(service, "prepare_existing_remote_layout_for_resume", None)
    if not callable(prepare_local):
        raise ExternalOnlyRunError("service lacks local evidence preparation")
    prepare_local()
    row = _read_run(service, config)
    if row is not None:
        _assert_run_record(row, config)
        _assert_root_identity(row, config, service)
        if not resume:
            raise ExternalOnlyRunError("external-only run already exists; use resume")
        if row.get("phase") == _PHASE_FAIL_CLOSED:
            raise ExternalOnlyRunError("external-only run is fail-closed")
        _assert_runner_clock_generation(row, service, config, adopt_persisted=resume)
        _assert_root_identity(row, config, service)
        if not callable(prepare_resume):
            raise ExternalOnlyRunError("service lacks read-only remote resume preparation")
        prepare_resume()
        metadata = _runner_metadata(service, config)
        metadata.update({"bootstrap_status": "resumed", "stage_status": row.get("phase")})
        return metadata
    if resume:
        raise ExternalOnlyRunError("cannot resume an external-only run that has no StateDB record")
    if not callable(prepare_remote):
        raise ExternalOnlyRunError("service lacks empty-root remote preparation")
    remote = prepare_remote()
    if not isinstance(remote, Mapping) or remote.get("root_empty") is not True:
        raise ExternalOnlyRunError("remote run-root preflight did not pass")
    _insert_run(service, config, _service_now(service))
    row = _read_run(service, config)
    if row is None:
        raise ExternalOnlyRunError("external-only StateDB run could not be read after insert")
    _assert_run_record(row, config)
    _assert_runner_clock_generation(row, service, config)
    _assert_root_identity(row, config, service)
    metadata = _runner_metadata(service, config)
    metadata.update(
        {
            "bootstrap_status": "ready_for_external_scheduler",
            "stage_status": _PHASE_EXTERNAL_ACTIVE,
        }
    )
    return metadata


def _strict_external_scheduler(service: object) -> bool:
    """Identify the concrete service path that must enforce wall boundaries."""

    try:
        from .service import ProbeService

        if isinstance(service, ProbeService):
            return True
    except Exception:
        pass
    return getattr(service, "strict_external_runner", False) is True


def _durable_logical_probe_count(service: object) -> Optional[int]:
    method = getattr(service, "external_logical_probe_ids", None)
    if not callable(method):
        return None
    values = method()
    if isinstance(values, (str, bytes)):
        raise ExternalOnlyRunError("service logical probe progress is invalid")
    try:
        values = tuple(values)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ExternalOnlyRunError("service logical probe progress is invalid") from exc
    if any(not isinstance(value, str) or not value for value in values):
        raise ExternalOnlyRunError("service logical probe progress is invalid")
    if len(set(values)) != len(values):
        raise ExternalOnlyRunError("service logical probe progress is not unique")
    return len(values)


def _frozen_pending_ids(row: Mapping[str, object]) -> Optional[Tuple[str, ...]]:
    raw = row.get("frozen_pending_json")
    if raw is None:
        return None
    if not isinstance(raw, str):
        raise ExternalOnlyRunError("external-only frozen pending set is invalid")
    try:
        values = json.loads(raw)
    except (TypeError, ValueError, json.JSONDecodeError) as exc:
        raise ExternalOnlyRunError("external-only frozen pending set is invalid") from exc
    if (
        not isinstance(values, list)
        or any(not isinstance(value, str) or not value for value in values)
        or len(set(values)) != len(values)
    ):
        raise ExternalOnlyRunError("external-only frozen pending set is invalid")
    return tuple(values)


def _ensure_quota_table(service: object) -> None:
    try:
        with closing(sqlite3.connect(str(_service_db(service)), timeout=30.0)) as conn, conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS phase2_external_quota_sample (
                    run_id TEXT NOT NULL,
                    sample_index INTEGER NOT NULL,
                    sample_role TEXT NOT NULL,
                    sample_time_monotonic REAL NOT NULL,
                    quota_used REAL NOT NULL,
                    quota_free REAL NOT NULL,
                    PRIMARY KEY (run_id, sample_index)
                )
                """
            )
    except sqlite3.Error as exc:
        raise ExternalOnlyRunError("external-only quota sample table could not be prepared") from exc


def _read_quota_samples(service: object, run_id: str) -> list:
    _ensure_quota_table(service)
    try:
        with closing(sqlite3.connect(str(_service_db(service)), timeout=30.0)) as conn, conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                """
                SELECT sample_role, sample_time_monotonic, quota_used, quota_free
                FROM phase2_external_quota_sample
                WHERE run_id = ? ORDER BY sample_index
                """,
                (run_id,),
            ).fetchall()
    except sqlite3.Error as exc:
        raise ExternalOnlyRunError("external-only quota samples could not be read") from exc
    return [dict(row) for row in rows]


def _append_quota_sample(
    service: object,
    config: ExternalOnlyRunConfig,
    sample: Mapping[str, object],
) -> Dict[str, object]:
    # Import the canonical single-sample validator through quota.py.  This is
    # intentionally not a caller-provided request classification seam.
    normalized = _quota._quota_sample(sample, len(_read_quota_samples(service, config.run_id)))
    samples = _read_quota_samples(service, config.run_id)
    if samples:
        previous = samples[-1]
        previous_time = float(previous["sample_time_monotonic"])
        current_time = float(normalized["sample_time_monotonic"])
        if current_time < previous_time:
            raise ExternalOnlyRunError("quota sample time moved backwards")
        if current_time - previous_time > _quota.QUOTA_MAX_PERIOD_SECONDS:
            raise ExternalOnlyRunError("quota sample cadence exceeds 15 minutes")
        if float(normalized["quota_free"]) < _quota.QUOTA_RESERVE_BYTES:
            raise ExternalOnlyRunError("quota free capacity fell below the reserve")
        if float(normalized["quota_used"]) - float(samples[0]["quota_used"]) > config.effective_quota_budget_bytes:
            raise ExternalOnlyRunError("quota usage growth exceeds the declared budget")
    else:
        precondition = _quota.quota_budget_precondition(
            config.effective_quota_budget_bytes, normalized["quota_free"]
        )
        del precondition
    _ensure_quota_table(service)
    try:
        with closing(sqlite3.connect(str(_service_db(service)), timeout=30.0)) as conn, conn:
            index = conn.execute(
                "SELECT COALESCE(MAX(sample_index), -1) + 1 FROM phase2_external_quota_sample WHERE run_id = ?",
                (config.run_id,),
            ).fetchone()[0]
            conn.execute(
                """
                INSERT INTO phase2_external_quota_sample (
                    run_id, sample_index, sample_role, sample_time_monotonic,
                    quota_used, quota_free
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    config.run_id, int(index), normalized["sample_role"],
                    normalized["sample_time_monotonic"], normalized["quota_used"],
                    normalized["quota_free"],
                ),
            )
    except sqlite3.Error as exc:
        raise ExternalOnlyRunError("external-only quota sample could not be persisted") from exc
    return normalized


def _sample_quota(
    service: object,
    config: ExternalOnlyRunConfig,
    role: str,
    now: float,
    *,
    required: bool,
) -> Optional[Dict[str, object]]:
    sampler = getattr(service, "quota_sample", None)
    if not callable(sampler):
        sampler = getattr(service, "sample_quota", None)
    if not callable(sampler):
        if required:
            raise ExternalOnlyRunError("external-only run requires a live quota sampler")
        return None
    try:
        sample = sampler(role, now)
    except TypeError:
        try:
            sample = sampler(sample_role=role, sample_time_monotonic=now)
        except TypeError as exc:
            raise ExternalOnlyRunError("quota sampler signature is invalid") from exc
    if not isinstance(sample, Mapping):
        raise ExternalOnlyRunError("quota sampler returned an invalid sample")
    sample = dict(sample)
    if sample.get("sample_role") != role or sample.get("sample_time_monotonic") != now:
        raise ExternalOnlyRunError("quota sampler changed the runner-owned sample identity")
    return _append_quota_sample(service, config, sample)


def _quota_status(service: object, config: ExternalOnlyRunConfig) -> Dict[str, object]:
    samples = _read_quota_samples(service, config.run_id)
    if not samples:
        return {"quota_sampling_status": "unavailable", "quota_sample_count": 0}
    try:
        summary = _quota.validate_quota_chain(
            samples, declared_budget_bytes=config.effective_quota_budget_bytes
        )
    except _quota.QuotaValidationError as exc:
        raise ExternalOnlyRunError("external-only quota validation failed") from exc
    return {
        "quota_sampling_status": "active",
        "quota_sample_count": len(samples),
        "quota_local_validation_status": summary["quota_local_validation_status"],
        "quota_free_start_bytes": summary["quota_free_start_bytes"],
        "quota_free_end_bytes": summary["quota_free_end_bytes"],
        "quota_budget_reconciliation": summary["budget_reconciliation"],
    }


def _capture_external_boundary(
    service: object,
    config: ExternalOnlyRunConfig,
    *,
    sent: int,
    boundary: float,
) -> Dict[str, object]:
    """Freeze the exact pending logical set before exposing the handoff."""

    freezer = getattr(service, "freeze_external_pending", None)
    if not callable(freezer):
        pending_method = getattr(service, "external_pending_logical_probe_ids", None)
        if _strict_external_scheduler(service) and not callable(pending_method):
            raise ExternalOnlyRunError(
                "external-only recovery requires a service-owned pending-set freezer"
            )
        frozen = ()
        if callable(pending_method):
            frozen = tuple(pending_method())
        record: Mapping[str, object] = {
            "boundary_monotonic": boundary,
            "logical_message_ids": frozen,
        }
    else:
        try:
            record = freezer(boundary)
        except TypeError:
            record = freezer(boundary_monotonic=boundary)
        if not isinstance(record, Mapping):
            raise ExternalOnlyRunError("external pending-set freezer returned an invalid record")
    frozen_values = record.get("logical_message_ids")
    if frozen_values is None:
        frozen_values = record.get("frozen_pending")
    if isinstance(frozen_values, (str, bytes)):
        raise ExternalOnlyRunError("external pending-set freezer returned an invalid set")
    try:
        frozen = tuple(frozen_values or ())
    except (TypeError, ValueError, OverflowError) as exc:
        raise ExternalOnlyRunError("external pending-set freezer returned an invalid set") from exc
    if any(not isinstance(value, str) or not value for value in frozen):
        raise ExternalOnlyRunError("external pending-set freezer returned an invalid identifier")
    if len(set(frozen)) != len(frozen):
        raise ExternalOnlyRunError("external pending-set freezer returned duplicate identifiers")
    if _strict_external_scheduler(service) and not frozen:
        raise ExternalOnlyRunError(
            "external-only recovery requires at least one frozen pending logical probe"
        )
    returned_boundary = record.get("boundary_monotonic", boundary)
    try:
        if float(returned_boundary) != boundary:
            raise ExternalOnlyRunError("external pending-set boundary does not match the runner clock")
    except (TypeError, ValueError, OverflowError) as exc:
        raise ExternalOnlyRunError("external pending-set boundary is invalid") from exc
    root = _service_root_fingerprint(service)
    if record.get("run_root_fingerprint") not in (None, root):
        raise ExternalOnlyRunError("external pending-set root binding does not match")
    frozen_json = json.dumps(list(frozen), ensure_ascii=True, separators=(",", ":"))
    _persist_runner_continuity(service, monotonic_seconds=boundary)
    _update_run(
        service,
        config.run_id,
        phase=_PHASE_AWAITING,
        sent_count=sent,
        boundary_monotonic=boundary,
        frozen_pending_json=frozen_json,
        late_ack_count=0,
    )
    return {
        "boundary_monotonic": boundary,
        "frozen_pending": frozen,
        # No recovery window exists until the operator records the explicit
        # external-recovery event.  Keep this key for metadata compatibility,
        # but do not expose a boundary-derived deadline as if it were fixed.
        "recovery_observation_deadline": None,
    }


def _validate_recovery_state(
    service: object, config: ExternalOnlyRunConfig
) -> Tuple[Dict[str, object], Dict[str, object]]:
    """Validate event/generation/integrity before any recovery I/O."""

    _validate_service_identity(service, config)
    _preflight_runner_state(service, resume=True)
    row = _read_run(service, config)
    if row is None:
        raise ExternalOnlyRunError("external-only StateDB run is missing")
    _assert_run_record(row, config)
    _assert_runner_clock_generation(row, service, config, adopt_persisted=True)
    _assert_root_identity(row, config, service)
    if row.get("phase") != _PHASE_AWAITING:
        raise ExternalOnlyRunError("external-only run is not awaiting peer recovery")
    event = _read_recovery_event(service, config.run_id)
    return row, _assert_external_recovery_event(row, event, service, config)


def _run_active_stage(
    service: object,
    config: ExternalOnlyRunConfig,
    row: Dict[str, object],
    *,
    sleep_fn: Callable[[float], None],
    max_iterations: int,
) -> Dict[str, object]:
    start = float(row["stage_start_monotonic"])
    _assert_runner_clock_generation(row, service, config)
    sent = int(row["sent_count"])
    next_probe = float(row["next_probe_monotonic"])
    end = start + float(row["duration_seconds"])
    strict = _strict_external_scheduler(service)
    quota_required = strict
    quota_samples = _read_quota_samples(service, config.run_id)
    if not quota_samples:
        _sample_quota(
            service,
            config,
            "start",
            _service_now(service),
            required=quota_required,
        )
        quota_samples = _read_quota_samples(service, config.run_id)
    last_quota_sample = (
        float(quota_samples[-1]["sample_time_monotonic"]) if quota_samples else None
    )
    periodic_sample_threshold = (
        _quota.QUOTA_MAX_PERIOD_SECONDS - MAX_PROBE_INTERVAL_SECONDS
    )
    durable_count = _durable_logical_probe_count(service)
    if durable_count is not None:
        if durable_count < sent:
            raise ExternalOnlyRunError("durable logical probe progress regressed")
        if durable_count > config.logical_probe_count:
            raise ExternalOnlyRunError("durable logical probe progress exceeds the run plan")
        if durable_count != sent:
            sent = durable_count
            _update_run(service, config.run_id, sent_count=sent)
    iterations = 0
    previous_now: Optional[float] = None
    while True:
        iterations += 1
        if iterations > max_iterations:
            raise ExternalOnlyRunError("external-only scheduler exceeded its iteration guard")
        _assert_runner_clock_generation(row, service, config)
        now = _service_now(service)
        if strict and previous_now is not None and now - previous_now > MAX_PROBE_INTERVAL_SECONDS:
            raise ExternalOnlyRunError("external-only scheduler missed a monotonic tick")
        previous_now = now
        if strict and now >= end and sent < config.logical_probe_count:
            raise ExternalOnlyRunError("external-only scheduler reached the window with missing probes")
        if sent >= config.logical_probe_count and now >= end:
            if (
                strict
                and last_quota_sample is not None
                and now - last_quota_sample >= periodic_sample_threshold
            ):
                _sample_quota(service, config, "periodic", now, required=quota_required)
                last_quota_sample = now
                quota_samples = _read_quota_samples(service, config.run_id)
            boundary = now
            frozen = _capture_external_boundary(
                service, config, sent=sent, boundary=boundary
            )
            quota_info = {
                "quota_sampling_status": "active",
                "quota_sample_count": len(quota_samples),
            } if quota_samples else {
                "quota_sampling_status": "unavailable", "quota_sample_count": 0
            }
            return {
                **_runner_metadata(service, config),
                "bootstrap_status": "running",
                "stage_status": _PHASE_AWAITING,
                "sent_count": sent,
                "external_active_elapsed_seconds": now - start,
                "minimum_external_window_satisfied": now - start >= MIN_RUN_SECONDS,
                "awaiting_internal_peer_recovery": True,
                "frozen_pending_logical_message_ids": list(frozen["frozen_pending"]),
                "external_recovery_boundary_monotonic": boundary,
                **quota_info,
            }
        if sent < config.logical_probe_count and now >= next_probe:
            if strict:
                if now >= end:
                    raise ExternalOnlyRunError("external-only scheduler attempted a post-window send")
                if now - next_probe > MAX_PROBE_INTERVAL_SECONDS:
                    raise ExternalOnlyRunError("external-only scheduler missed a probe tick")
            _sample_quota(
                service,
                config,
                "before_send",
                now,
                required=quota_required,
            )
            sender = getattr(service, "send_probe", None)
            if not callable(sender):
                raise ExternalOnlyRunError("service lacks probe send operation")
            sender(peer_node=config.peer_node, payload_size=config.payload_size_bytes)
            _assert_runner_clock_generation(row, service, config)
            sent += 1
            durable_after = _durable_logical_probe_count(service)
            if durable_after is not None:
                if durable_after < sent:
                    raise ExternalOnlyRunError("durable logical probe progress did not commit")
                if durable_after > config.logical_probe_count:
                    raise ExternalOnlyRunError("durable logical probe progress exceeds the run plan")
                sent = durable_after
            # The strict path keeps the configured schedule anchored to the
            # original monotonic start; a missed tick fails closed instead of
            # silently shifting the run or sending a catch-up burst.
            next_probe = (
                next_probe + config.probe_interval_seconds
                if strict
                else now + config.probe_interval_seconds
            )
            _update_run(service, config.run_id, sent_count=sent, next_probe_monotonic=next_probe)
        processor = getattr(service, "process_once", None)
        if not callable(processor):
            raise ExternalOnlyRunError("service lacks process operation")
        processor()
        _assert_runner_clock_generation(row, service, config)
        now = _service_now(service)
        if strict and previous_now is not None and now - previous_now > MAX_PROBE_INTERVAL_SECONDS:
            raise ExternalOnlyRunError("external-only scheduler missed a monotonic tick")
        previous_now = now
        # Sample before the next possible scheduler tick would push the
        # interval past the 15-minute evidence limit.  Strict scheduling
        # bounds one tick by MAX_PROBE_INTERVAL_SECONDS, so a 600-second
        # trigger leaves at most a 900-second persisted gap even when the
        # configured probe cadence is 240 seconds.
        if (
            last_quota_sample is not None
            and now - last_quota_sample >= periodic_sample_threshold
        ):
            _sample_quota(service, config, "periodic", now, required=quota_required)
            last_quota_sample = now
            quota_samples = _read_quota_samples(service, config.run_id)
        if strict and now >= end and sent < config.logical_probe_count:
            raise ExternalOnlyRunError("external-only scheduler reached the window with missing probes")
        if sent >= config.logical_probe_count and now >= end:
            if (
                strict
                and last_quota_sample is not None
                and now - last_quota_sample >= periodic_sample_threshold
            ):
                _sample_quota(service, config, "periodic", now, required=quota_required)
                last_quota_sample = now
                quota_samples = _read_quota_samples(service, config.run_id)
            boundary = now
            frozen = _capture_external_boundary(
                service, config, sent=sent, boundary=boundary
            )
            quota_info = {
                "quota_sampling_status": "active",
                "quota_sample_count": len(quota_samples),
            } if quota_samples else {
                "quota_sampling_status": "unavailable", "quota_sample_count": 0
            }
            return {
                **_runner_metadata(service, config),
                "bootstrap_status": "running",
                "stage_status": _PHASE_AWAITING,
                "sent_count": sent,
                "external_active_elapsed_seconds": now - start,
                "minimum_external_window_satisfied": now - start >= MIN_RUN_SECONDS,
                "awaiting_internal_peer_recovery": True,
                "frozen_pending_logical_message_ids": list(frozen["frozen_pending"]),
                "external_recovery_boundary_monotonic": boundary,
                **quota_info,
            }
        # Keep the latest runner origin alongside the durable schedule.  A
        # later CLI resume then compares against the most recent observation,
        # not merely the start of an already long-running stage.
        _persist_runner_continuity(service, monotonic_seconds=now)
        remaining = max(0.01, min(config.poll_interval_seconds, max(end - now, 0.01)))
        sleep_fn(remaining)


def run_external_only(
    service: object,
    config: ExternalOnlyRunConfig,
    *,
    resume: bool = False,
    sleep_fn: Callable[[float], None] = time.sleep,
    max_iterations: int = 1_000_000,
) -> Dict[str, object]:
    """Run/continue the external-absent phase until peer recovery is needed."""

    if (
        isinstance(max_iterations, bool)
        or not isinstance(max_iterations, int)
        or max_iterations <= 0
    ):
        raise ExternalOnlyRunError("max_iterations must be a positive integer")
    try:
        prepare_external_only_run(service, config, resume=resume)
        row = _read_run(service, config)
        if row is None:
            raise ExternalOnlyRunError("external-only StateDB run was not created")
        _assert_run_record(row, config)
        _assert_runner_clock_generation(row, service, config)
        _assert_root_identity(row, config, service)
        if row["phase"] == _PHASE_AWAITING:
            frozen = _frozen_pending_ids(row) or ()
            return {
                **_runner_metadata(service, config),
                "bootstrap_status": "resumed",
                "stage_status": _PHASE_AWAITING,
                "awaiting_internal_peer_recovery": True,
                "sent_count": int(row["sent_count"]),
                "frozen_pending_logical_message_ids": list(frozen),
                "external_recovery_boundary_monotonic": row.get("boundary_monotonic"),
                "external_recovery_event_id": row.get("external_recovery_event_id"),
                "T_external_recovery": row.get("external_recovery_monotonic"),
                "T_deadline": row.get("recovery_deadline_monotonic"),
                "quota_sampling_status": (
                    "active" if _read_quota_samples(service, config.run_id) else "unavailable"
                ),
                "quota_sample_count": len(_read_quota_samples(service, config.run_id)),
            }
        if row["phase"] != _PHASE_EXTERNAL_ACTIVE:
            raise ExternalOnlyRunError(f"external-only run is not active: {row['phase']}")
        return _run_active_stage(
            service, config, row, sleep_fn=sleep_fn, max_iterations=max_iterations
        )
    except Exception as exc:
        _fail_run(service, config, str(exc))
        if isinstance(exc, ExternalOnlyRunError):
            raise
        raise ExternalOnlyRunError("external-only run failed closed") from exc


def recover_external_only(
    service: object,
    config: ExternalOnlyRunConfig,
    *,
    sleep_fn: Callable[[float], None] = time.sleep,
    max_iterations: int = 100_000,
) -> Dict[str, object]:
    """Observe real peer recovery and drain pending without new sends."""

    if (
        isinstance(max_iterations, bool)
        or not isinstance(max_iterations, int)
        or max_iterations <= 0
    ):
        raise ExternalOnlyRunError("max_iterations must be a positive integer")
    try:
        # This preflight is intentionally before prepare_resume(): a missing
        # or mismatched explicit event must not even trigger the read-only
        # remote layout request, let alone process_once/pending recovery.
        preflight_row, recovery_event = _validate_recovery_state(service, config)
        prepare_external_only_run(service, config, resume=True)
        row = _read_run(service, config)
        if row is None:
            raise ExternalOnlyRunError("external-only StateDB run is missing")
        _assert_run_record(row, config)
        _assert_runner_clock_generation(row, service, config)
        _assert_root_identity(row, config, service)
        recovery_event = _assert_external_recovery_event(
            row,
            _read_recovery_event(service, config.run_id),
            service,
            config,
        )
        if row["phase"] != _PHASE_AWAITING:
            raise ExternalOnlyRunError("external-only run is not awaiting peer recovery")
        strict = _strict_external_scheduler(service)
        frozen = _frozen_pending_ids(row)
        if frozen is None:
            if strict:
                raise ExternalOnlyRunError("external-only recovery has no frozen pending set")
            frozen = ()
        stage_boundary = row.get("boundary_monotonic")
        if stage_boundary is None:
            if strict:
                raise ExternalOnlyRunError("external-only recovery has no boundary timestamp")
            stage_boundary = float(row["stage_start_monotonic"]) + float(row["duration_seconds"])
        try:
            stage_boundary = float(stage_boundary)
            if (
                not math.isfinite(stage_boundary)
                or abs(stage_boundary) > _quota.MAX_SAFE_MONOTONIC_SECONDS
            ):
                raise ValueError
        except (TypeError, ValueError, OverflowError) as exc:
            raise ExternalOnlyRunError("external-only recovery boundary is invalid") from exc
        # T_external_recovery is a separately persisted operator event.  The
        # first successful same-root dir/list request below is T_recovery and
        # can never move this deadline.
        external_recovery = float(recovery_event["T_external_recovery"])
        observation_deadline = external_recovery + REQUEST_DEADLINE_SECONDS
        if external_recovery < stage_boundary:
            raise ExternalOnlyRunError(
                "external recovery event precedes the frozen external boundary"
            )
        if _service_now(service) < external_recovery:
            raise ExternalOnlyRunError(
                "external recovery event is later than the current monotonic clock"
            )
        observer = getattr(service, "begin_external_recovery_observation", None)
        if strict and not callable(observer):
            raise ExternalOnlyRunError("service lacks frozen ACK recovery observation")
        if callable(observer):
            try:
                observer(
                    frozen,
                    boundary_monotonic=external_recovery,
                    deadline_monotonic=observation_deadline,
                )
            except TypeError as exc:
                raise ExternalOnlyRunError("service recovery observation seam is invalid") from exc
        quota_samples = _read_quota_samples(service, config.run_id)
        if strict and not quota_samples:
            raise ExternalOnlyRunError("external-only recovery has no quota samples")
        last_quota_sample = (
            float(quota_samples[-1]["sample_time_monotonic"])
            if quota_samples
            else None
        )
        periodic_sample_threshold = (
            _quota.QUOTA_MAX_PERIOD_SECONDS - MAX_PROBE_INTERVAL_SECONDS
        )
        processor = getattr(service, "process_once", None)
        if not callable(processor):
            raise ExternalOnlyRunError("service lacks process operation")
        recovery_time = None
        first_recovery_request = None
        late_ack_count = int(row.get("late_ack_count") or 0)
        iterations = 0
        while recovery_time is None:
            iterations += 1
            if iterations > max_iterations:
                raise ExternalOnlyRunError("peer recovery observation exceeded its iteration guard")
            _assert_runner_clock_generation(row, service, config)
            before_request = _service_now(service)
            if before_request > observation_deadline:
                raise ExternalOnlyRunError("internal peer recovery was not observed before the deadline")
            observation = processor()
            _assert_runner_clock_generation(row, service, config)
            after_request = _service_now(service)
            if (
                strict
                and last_quota_sample is not None
                and after_request - last_quota_sample >= periodic_sample_threshold
            ):
                _sample_quota(
                    service, config, "periodic", after_request, required=True
                )
                last_quota_sample = after_request
                quota_samples = _read_quota_samples(service, config.run_id)
            facts = observation.get("ack_facts") if isinstance(observation, Mapping) else None
            if facts is None:
                consume = getattr(service, "consume_external_recovery_ack_facts", None)
                if callable(consume):
                    facts = consume()
            if isinstance(facts, (str, bytes)):
                raise ExternalOnlyRunError("service returned an invalid ACK fact stream")
            try:
                facts_tuple = tuple(facts or ())
            except (TypeError, ValueError, OverflowError) as exc:
                raise ExternalOnlyRunError("service returned an invalid ACK fact stream") from exc
            valid_facts = []
            for fact in facts_tuple:
                if not isinstance(fact, Mapping):
                    raise ExternalOnlyRunError("service returned an invalid ACK fact")
                # Persist this observation before validating any subsequent
                # fields: a malformed/duplicate fact must not erase a late
                # ACK already seen by the recovery loop.
                if fact.get("late") is True:
                    late_ack_count = _persist_late_ack_fact(service, config, fact)
                if fact.get("duplicate") is True:
                    raise ExternalOnlyRunError("duplicate ACK observed during recovery")
                if strict:
                    if (
                        fact.get("accepted") is True
                        and fact.get("run_identity_valid") is True
                        and fact.get("physical_confirmation") is True
                        and fact.get("logical_message_id") in frozen
                    ):
                        try:
                            fact_time = float(fact.get("observed_monotonic"))
                        except (TypeError, ValueError, OverflowError) as exc:
                            raise ExternalOnlyRunError("service ACK fact has an invalid timestamp") from exc
                        if (
                            not math.isfinite(fact_time)
                            or fact_time < external_recovery
                            or fact_time > observation_deadline
                        ):
                            raise ExternalOnlyRunError("service ACK fact is outside the recovery window")
                        valid_facts.append((fact_time, fact))
                else:
                    if fact.get("accepted") is True and fact.get("logical_message_id") in frozen:
                        valid_facts.append((_service_now(service), fact))
            _persist_runner_continuity(service, monotonic_seconds=after_request)
            if strict:
                # A strict concrete service must never use ``acks_seen`` as an
                # authorization signal.  A fact is accepted only after normal
                # ACK parsing and physical object confirmation.
                if valid_facts:
                    valid_facts.sort(key=lambda item: item[0])
                    recovery_time = valid_facts[0][0]
            else:
                # Preserve the historical fixture seam, but only when there
                # is no service-owned frozen ACK capability.  Production
                # ProbeService instances always take the strict branch.
                if not callable(observer):
                    acks_seen = (
                        observation.get("acks_seen")
                        if isinstance(observation, Mapping)
                        else None
                    )
                    if isinstance(acks_seen, int) and not isinstance(acks_seen, bool) and acks_seen > 0:
                        recovery_time = after_request
                elif valid_facts:
                    recovery_time = valid_facts[0][0]
            if recovery_time is not None:
                first_recovery_request = before_request
                deadline = observation_deadline
                _update_run(
                    service, config.run_id, phase=_PHASE_RECOVERING,
                    external_recovery_monotonic=external_recovery,
                    recovery_deadline_monotonic=deadline,
                    peer_recovery_observed_monotonic=recovery_time,
                    first_recovery_request_monotonic=first_recovery_request,
                    late_ack_count=late_ack_count,
                )
                break
            if after_request >= observation_deadline:
                raise ExternalOnlyRunError("internal peer recovery was not observed")
            sleep_fn(min(config.poll_interval_seconds, 2.0))
        row = _read_run(service, config)
        assert row is not None
        deadline = float(row["recovery_deadline_monotonic"])
        while True:
            iterations += 1
            if iterations > max_iterations:
                raise ExternalOnlyRunError("pending drain exceeded its iteration guard")
            _assert_runner_clock_generation(row, service, config)
            observation = processor()
            _assert_runner_clock_generation(row, service, config)
            facts = observation.get("ack_facts") if isinstance(observation, Mapping) else None
            if facts is None:
                consume = getattr(service, "consume_external_recovery_ack_facts", None)
                if callable(consume):
                    facts = consume()
            if facts is not None:
                try:
                    for fact in tuple(facts):
                        if not isinstance(fact, Mapping):
                            raise ExternalOnlyRunError("service returned an invalid ACK fact")
                        if fact.get("late") is True:
                            late_ack_count = _persist_late_ack_fact(service, config, fact)
                        if fact.get("duplicate") is True:
                            raise ExternalOnlyRunError(
                                "duplicate ACK observed during recovery"
                            )
                except (TypeError, ValueError, OverflowError) as exc:
                    raise ExternalOnlyRunError("service returned an invalid ACK fact stream") from exc
            now = _service_now(service)
            _persist_runner_continuity(service, monotonic_seconds=now)
            if (
                strict
                and last_quota_sample is not None
                and now - last_quota_sample >= periodic_sample_threshold
            ):
                _sample_quota(service, config, "periodic", now, required=True)
                last_quota_sample = now
                quota_samples = _read_quota_samples(service, config.run_id)
            if now >= deadline:
                break
            sleep_fn(min(config.poll_interval_seconds, max(0.01, deadline - now)))
        summary_method = getattr(service, "external_recovery_summary", None)
        if strict and not callable(summary_method):
            raise ExternalOnlyRunError("service lacks frozen pending convergence summary")
        if callable(summary_method):
            summary = summary_method(frozen)
        else:
            summary_method = getattr(service, "summary", None)
            summary = summary_method() if callable(summary_method) else {}
        pending = (
            int(summary.get("logical_pending_total", summary.get("pending_total", 1)) or 0)
            if isinstance(summary, Mapping)
            else 1
        )
        duplicate = (
            int(summary.get("duplicate_acked_total", 0) or 0)
            if isinstance(summary, Mapping)
            else 1
        )
        unknown = int(summary.get("U_unknown", 0) or 0) if isinstance(summary, Mapping) else 1
        run_status = (
            summary.get("run_status", "fail_closed")
            if isinstance(summary, Mapping)
            else "fail_closed"
        )
        if pending != 0 or duplicate != 0 or unknown != 0 or run_status != "open":
            raise ExternalOnlyRunError("peer recovery pending drain did not converge")
        end_now = _service_now(service)
        if quota_samples:
            _sample_quota(service, config, "end", end_now, required=strict)
        elif strict:
            raise ExternalOnlyRunError("external-only recovery has no quota samples")
        quota_info = _quota_status(service, config) if quota_samples else {
            "quota_sampling_status": "unavailable", "quota_sample_count": 0
        }
        finisher = getattr(service, "finish_evidence", None)
        if not callable(finisher):
            raise ExternalOnlyRunError("service lacks evidence end probe")
        finisher()
        _assert_runner_clock_generation(row, service, config)
        _update_run(service, config.run_id, phase=_PHASE_CLOSED, late_ack_count=late_ack_count)
        return {
            **_runner_metadata(service, config),
            "stage_status": _PHASE_CLOSED,
            "external_recovery_observed": True,
            "pending_drain_completed": True,
            "frozen_pending_logical_message_ids": list(frozen),
            "external_recovery_event_id": recovery_event["event_id"],
            "T_external_recovery": external_recovery,
            "T_recovery": recovery_time,
            "peer_recovery_observed_monotonic": recovery_time,
            "first_recovery_request_monotonic": first_recovery_request,
            "recovery_deadline_monotonic": deadline,
            "late_ack_count": late_ack_count,
            "phase2_evidence_eligible": False,
            **quota_info,
        }
    except Exception as exc:
        _fail_run(service, config, str(exc))
        if isinstance(exc, ExternalOnlyRunError):
            raise
        raise ExternalOnlyRunError("external-only recovery failed closed") from exc


__all__ = [
    "ExternalOnlyRunConfig", "ExternalOnlyRunError", "MAX_PROBE_INTERVAL_SECONDS",
    "MAX_WALL_ORIGIN_DRIFT_SECONDS", "MIN_LOGICAL_PROBES", "MIN_RUN_SECONDS",
    "prepare_external_only_run",
    "record_external_recovery_event", "run_external_only", "recover_external_only",
]
