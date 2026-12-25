"""Typed state vocabularies for the sync probe dataplane.

This module centralizes closed-string vocabularies used at service/CLI/DB
boundaries so callers parse once and internal code can compare typed enums.
Values are intentionally stable: they match persisted DB values and public
summary strings.
"""

from __future__ import annotations

from enum import Enum
from typing import Any


class RequestClass(str, Enum):
    SUCCESS = "success"
    E_C = "E_c"
    E_U = "E_u"
    U_UNKNOWN = "U_unknown"
    OTHER_ZERO = "other_zero"


class RunStatus(str, Enum):
    OPEN = "open"
    FAIL_CLOSED = "fail_closed"


class OutboxStatus(str, Enum):
    PENDING = "pending"
    WRITTEN = "written"
    COMPLETED = "completed"


class StatusConfirmResult(str, Enum):
    PRESENT_VALID = "present_valid"
    ABSENT_CONFIRMED = "absent_confirmed"
    COMPLETED = "completed"
    NOT_CONFIRMED = "not_confirmed"


def _reject(name: str, value: Any) -> ValueError:
    return ValueError(f"unsupported {name}: {value!r}")


def parse_request_class(value: Any) -> RequestClass:
    if isinstance(value, RequestClass):
        return value
    if isinstance(value, str):
        try:
            return RequestClass(value)
        except ValueError:
            pass
    raise _reject("request class", value)


def parse_run_status(value: Any) -> RunStatus:
    if isinstance(value, RunStatus):
        return value
    if isinstance(value, str):
        try:
            return RunStatus(value)
        except ValueError:
            pass
    raise _reject("run status", value)


def parse_outbox_status(value: Any) -> OutboxStatus:
    if isinstance(value, OutboxStatus):
        return value
    if isinstance(value, str):
        try:
            return OutboxStatus(value)
        except ValueError:
            pass
    raise _reject("outbox status", value)


def parse_status_confirm_result(value: Any) -> StatusConfirmResult:
    if isinstance(value, StatusConfirmResult):
        return value
    if isinstance(value, str):
        try:
            return StatusConfirmResult(value)
        except ValueError:
            pass
    raise _reject("status confirmation result", value)
