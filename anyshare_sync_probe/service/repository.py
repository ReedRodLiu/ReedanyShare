from __future__ import annotations

import sqlite3
from typing import Optional

from ..state import RunStatus
from .errors import StateMigrationError


class ServiceRepository:
    """StateDB query/command helpers."""

    @staticmethod
    def get_run_status(conn: sqlite3.Connection) -> Optional[str]:
        row = conn.execute("SELECT value FROM state_meta WHERE key = 'run_status'").fetchone()
        return None if row is None else str(row["value"])

    @staticmethod
    def is_fail_closed(conn: sqlite3.Connection) -> bool:
        value = ServiceRepository.get_run_status(conn)
        return value == RunStatus.FAIL_CLOSED.value

    @staticmethod
    def mark_fail_closed(conn: sqlite3.Connection, reason: str) -> None:
        conn.execute(
            "INSERT OR IGNORE INTO state_meta (key, value) VALUES ('run_status', ?)",
            (RunStatus.FAIL_CLOSED.value,),
        )
        conn.execute(
            "INSERT OR IGNORE INTO state_meta (key, value) VALUES ('fail_closed_reason', ?)",
            (str(reason),),
        )

    @staticmethod
    def read_run_root_fingerprint(conn: sqlite3.Connection) -> Optional[str]:
        row = conn.execute(
            "SELECT value FROM state_meta WHERE key = 'run_root_fingerprint'"
        ).fetchone()
        return None if row is None else str(row["value"])

    @staticmethod
    def write_run_root_fingerprint(conn: sqlite3.Connection, fingerprint: str) -> None:
        existing = ServiceRepository.read_run_root_fingerprint(conn)
        if existing is None:
            conn.execute(
                "INSERT INTO state_meta(key, value) VALUES ('run_root_fingerprint', ?)",
                (fingerprint,),
            )
        elif existing != fingerprint:
            ServiceRepository.mark_fail_closed(
                conn, "remote run-root fingerprint does not match StateDB"
            )
            raise StateMigrationError("remote run-root fingerprint does not match StateDB")
