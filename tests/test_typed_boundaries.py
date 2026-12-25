from __future__ import annotations

import pytest

from anyshare_sync_probe.state import (
    OutboxStatus,
    RequestClass,
    RunStatus,
    StatusConfirmResult,
    parse_outbox_status,
    parse_request_class,
    parse_run_status,
    parse_status_confirm_result,
)


def test_request_class_enum_values_match_service_vocabulary() -> None:
    assert [item.value for item in RequestClass] == [
        "success",
        "E_c",
        "E_u",
        "U_unknown",
        "other_zero",
    ]


def test_parse_request_class_accepts_known_and_rejects_unknown() -> None:
    assert parse_request_class("success") is RequestClass.SUCCESS
    assert parse_request_class("U_unknown") is RequestClass.U_UNKNOWN
    with pytest.raises(ValueError):
        parse_request_class("bogus")


def test_parse_outbox_status() -> None:
    assert parse_outbox_status("written") is OutboxStatus.WRITTEN
    assert parse_outbox_status("completed") is OutboxStatus.COMPLETED
    with pytest.raises(ValueError):
        parse_outbox_status("nope")


def test_parse_run_status() -> None:
    assert parse_run_status("open") is RunStatus.OPEN
    assert parse_run_status("fail_closed") is RunStatus.FAIL_CLOSED
    with pytest.raises(ValueError):
        parse_run_status("closed")


def test_parse_status_confirm_result() -> None:
    assert parse_status_confirm_result("present_valid") is StatusConfirmResult.PRESENT_VALID
    assert parse_status_confirm_result("completed") is StatusConfirmResult.COMPLETED
    assert parse_status_confirm_result("not_confirmed") is StatusConfirmResult.NOT_CONFIRMED
    with pytest.raises(ValueError):
        parse_status_confirm_result("maybe")


def test_parse_outbox_status_accepts_pending() -> None:
    assert parse_outbox_status("pending") is OutboxStatus.PENDING
