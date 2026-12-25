import ast
from datetime import datetime, timezone
from pathlib import Path
import unittest
from unittest import mock

from anyshare_sync_probe.service import domain
from anyshare_sync_probe.service import utc_now_compact, utc_now_iso
from anyshare_sync_probe.service.domain import (
    ServiceDomainError,
    can_issue_network_write,
    error_class_name,
    mark_fail_closed,
    next_outbox_after_write_error,
    transition_run_status,
)
from anyshare_sync_probe.state import OutboxStatus, RunStatus


class ServiceDomainStateMachineTestCase(unittest.TestCase):
    def test_transition_run_status_allows_fail_closed(self) -> None:
        transition = transition_run_status(RunStatus.OPEN, RunStatus.FAIL_CLOSED, "boom")
        self.assertEqual(transition.before, RunStatus.OPEN)
        self.assertEqual(transition.after, RunStatus.FAIL_CLOSED)
        self.assertEqual(transition.reason, "boom")

    def test_transition_run_status_rejects_reopening(self) -> None:
        with self.assertRaises(ServiceDomainError):
            transition_run_status(RunStatus.FAIL_CLOSED, RunStatus.OPEN, "bad")

    def test_mark_fail_closed_is_idempotent(self) -> None:
        transition = mark_fail_closed(RunStatus.FAIL_CLOSED, "already")
        self.assertEqual(transition.after, RunStatus.FAIL_CLOSED)

    def test_error_class_name_maps_timeout_to_ec(self) -> None:
        self.assertEqual(error_class_name(Exception("request timed out")), "E_c")
        self.assertEqual(error_class_name(Exception("http 500")), "E_u")
        self.assertEqual(error_class_name(Exception("boom")), "other_zero")
        self.assertEqual(error_class_name(None), "other_zero")

    def test_outbox_write_error_keeps_completed_terminal(self) -> None:
        self.assertEqual(
            next_outbox_after_write_error(OutboxStatus.COMPLETED),
            OutboxStatus.COMPLETED,
        )
        self.assertEqual(
            next_outbox_after_write_error(OutboxStatus.PENDING),
            OutboxStatus.PENDING,
        )

    def test_can_issue_network_write_blocks_pending_only(self) -> None:
        self.assertFalse(can_issue_network_write(OutboxStatus.PENDING))
        self.assertTrue(can_issue_network_write(OutboxStatus.WRITTEN))
        self.assertTrue(can_issue_network_write(OutboxStatus.COMPLETED))

    def test_utc_helpers_preserve_second_precision(self) -> None:
        fixed = datetime(2026, 1, 2, 3, 4, 5, 123456, tzinfo=timezone.utc)
        with mock.patch.object(domain, "utc_now", lambda offset_seconds=0.0: fixed):
            self.assertEqual(utc_now_iso(), "2026-01-02T03:04:05Z")
            self.assertEqual(utc_now_compact(), "20260102T030405Z")

    def test_probe_modules_avoid_python_gt_39_dataclass_slots(self) -> None:
        root = Path(__file__).resolve().parents[1] / "anyshare_sync_probe"
        offenders: list[str] = []
        for path in sorted(root.rglob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                func = node.func
                if isinstance(func, ast.Name):
                    name = func.id
                elif isinstance(func, ast.Attribute):
                    name = func.attr
                else:
                    continue
                if name == "dataclass" and any(
                    keyword.arg == "slots" for keyword in node.keywords
                ):
                    offenders.append(f"{path.relative_to(root.parent)}:{node.lineno}")
        self.assertEqual(offenders, [])


if __name__ == "__main__":
    unittest.main()
