"""Durable baseline and conflict journal for the bidirectional sync core."""

from __future__ import annotations

import os
import sqlite3
import stat
import uuid
from contextlib import closing, contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from .endpoint import (
    SyncError,
    validate_endpoint_identity,
    validate_relative_path,
    validate_sha256,
)


_SCHEMA_VERSION = 1
_REPARSE_POINT = 0x0400


class StateError(SyncError):
    """The persisted sync journal is invalid or bound to other endpoints."""


class UnresolvedRemoteWriteError(StateError):
    """A previously issued remote write cannot yet be reconciled safely."""


def _is_reparse(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & _REPARSE_POINT
    )


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class SyncState:
    """Versioned SQLite state; no file-content deletion is represented here."""

    def __init__(self, database_path: str | os.PathLike[str]) -> None:
        candidate = Path(database_path).expanduser()
        if not candidate.is_absolute():
            candidate = Path.cwd() / candidate
        self.database_path = Path(os.path.abspath(os.fspath(candidate)))
        self._prepare_path(create_parent=True)
        self._initialize()

    @contextmanager
    def cycle(self, local_identity: str, remote_identity: str) -> Iterator["SyncStateCycle"]:
        local = validate_endpoint_identity(local_identity)
        remote = validate_endpoint_identity(remote_identity)
        self._prepare_path(create_parent=False)
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            self._bind_endpoint(connection, "local_identity", local)
            self._bind_endpoint(connection, "remote_identity", remote)
            yield SyncStateCycle(connection)
            connection.commit()
        except BaseException:
            connection.rollback()
            raise
        finally:
            connection.close()

    def baseline_for(self, relative_path: str) -> str | None:
        path = validate_relative_path(relative_path)
        connection = self._connect()
        try:
            row = connection.execute(
                "SELECT baseline_sha256 FROM sync_files WHERE relative_path = ?", (path,)
            ).fetchone()
            return str(row["baseline_sha256"]) if row is not None else None
        finally:
            connection.close()

    def version_base_for(self, relative_path: str) -> str | None:
        path = validate_relative_path(relative_path)
        connection = self._connect()
        try:
            row = connection.execute(
                "SELECT value FROM sync_meta WHERE key = ?", ("version.base." + path,)
            ).fetchone()
            return str(row["value"]) if row is not None and row["value"] is not None else None
        finally:
            connection.close()

    def set_version_base(self, relative_path: str, record_id: str) -> None:
        path = validate_relative_path(relative_path)
        value = validate_sha256(record_id)
        if value is None:
            raise ValueError("record_id must be a SHA-256 hex digest")
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                "INSERT INTO sync_meta (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                ("version.base." + path, value),
            )
            connection.commit()
        except BaseException:
            connection.rollback()
            raise
        finally:
            connection.close()

    def conflicts(self, *, status: str | None = None) -> list[dict[str, object]]:
        if status is not None and status not in {"frozen", "resolved"}:
            raise ValueError("status must be 'frozen', 'resolved', or None")
        connection = self._connect()
        try:
            if status is None:
                rows = connection.execute(
                    "SELECT * FROM sync_conflicts ORDER BY conflict_id"
                ).fetchall()
            else:
                rows = connection.execute(
                    "SELECT * FROM sync_conflicts WHERE status = ? ORDER BY conflict_id",
                    (status,),
                ).fetchall()
            return [dict(row) for row in rows]
        finally:
            connection.close()

    def _connect(self) -> sqlite3.Connection:
        self._prepare_path(create_parent=False)
        connection = sqlite3.connect(str(self.database_path), timeout=30.0)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 30000")
        connection.execute("PRAGMA synchronous = FULL")
        return connection

    def _prepare_path(self, *, create_parent: bool) -> None:
        chain = list(reversed((self.database_path.parent, *self.database_path.parent.parents)))
        for directory in chain:
            try:
                info = directory.lstat()
            except FileNotFoundError:
                if not create_parent:
                    raise StateError("sync state directory disappeared") from None
                try:
                    directory.mkdir()
                except FileExistsError:
                    pass
                info = directory.lstat()
            if _is_reparse(info) or not stat.S_ISDIR(info.st_mode):
                raise StateError("sync state path contains a reparse point or non-directory")
        try:
            info = self.database_path.lstat()
        except FileNotFoundError:
            return
        if _is_reparse(info) or not stat.S_ISREG(info.st_mode):
            raise StateError("sync state database must be a regular non-reparse file")

    def _initialize(self) -> None:
        existing = self.database_path.exists()
        if existing:
            try:
                with closing(self._connect()) as connection:
                    integrity = connection.execute("PRAGMA integrity_check").fetchall()
                    version = int(connection.execute("PRAGMA user_version").fetchone()[0])
                    tables = {
                        str(row[0])
                        for row in connection.execute(
                            "SELECT name FROM sqlite_master WHERE type='table'"
                        )
                    }
            except sqlite3.Error as exc:
                raise StateError("sync state database integrity check failed") from exc
            if len(integrity) != 1 or tuple(integrity[0]) != ("ok",):
                raise StateError("sync state database integrity check was not exactly ok")
            if version > _SCHEMA_VERSION:
                raise StateError("sync state database schema is newer than this program")
            if version == 0 and tables:
                raise StateError("unversioned non-empty SQLite file is not a sync state database")
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            version = int(connection.execute("PRAGMA user_version").fetchone()[0])
            if version == 0:
                connection.execute(
                    """CREATE TABLE sync_meta (
                        key TEXT PRIMARY KEY,
                        value TEXT NOT NULL
                    )"""
                )
                connection.execute(
                    """CREATE TABLE sync_files (
                        relative_path TEXT PRIMARY KEY,
                        baseline_sha256 TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    )"""
                )
                connection.execute(
                    """CREATE TABLE sync_conflicts (
                        conflict_id INTEGER PRIMARY KEY AUTOINCREMENT,
                        relative_path TEXT NOT NULL,
                        baseline_sha256 TEXT,
                        local_sha256 TEXT NOT NULL,
                        remote_sha256 TEXT NOT NULL,
                        conflict_copy_path TEXT NOT NULL,
                        detected_at TEXT NOT NULL,
                        status TEXT NOT NULL CHECK (status IN ('frozen', 'resolved')),
                        resolved_sha256 TEXT,
                        resolved_at TEXT
                    )"""
                )
                connection.execute(
                    "CREATE UNIQUE INDEX one_frozen_conflict_per_path "
                    "ON sync_conflicts(relative_path) WHERE status = 'frozen'"
                )
                connection.execute(
                    "CREATE INDEX sync_conflicts_by_path "
                    "ON sync_conflicts(relative_path, conflict_id)"
                )
                connection.execute(f"PRAGMA user_version = {_SCHEMA_VERSION}")
            elif version != _SCHEMA_VERSION:
                raise StateError("unsupported sync state database schema")
            connection.commit()
        except BaseException:
            connection.rollback()
            raise
        finally:
            connection.close()

    @staticmethod
    def _bind_endpoint(connection: sqlite3.Connection, key: str, value: str) -> None:
        row = connection.execute("SELECT value FROM sync_meta WHERE key = ?", (key,)).fetchone()
        if row is None:
            connection.execute("INSERT INTO sync_meta (key, value) VALUES (?, ?)", (key, value))
        elif row["value"] != value:
            raise StateError("sync state is already bound to different endpoints")


@dataclass(frozen=True)
class RemoteWriteIntent:
    intent_id: str
    desired_sha256: str
    expected_sha256: str | None
    created_at: str


class RemoteWriteIntents:
    """A separate durable journal survives rollback of the sync cycle."""

    def __init__(self, state: SyncState, local_identity: str, remote_identity: str) -> None:
        self.local_identity = validate_endpoint_identity(local_identity)
        self.remote_identity = validate_endpoint_identity(remote_identity)
        self._state = SyncState(str(state.database_path) + ".remote-intents.sqlite3")
        with closing(self._state._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    """CREATE TABLE IF NOT EXISTS remote_write_intents (
                        relative_path TEXT PRIMARY KEY,
                        intent_id TEXT NOT NULL,
                        desired_sha256 TEXT NOT NULL,
                        expected_sha256 TEXT,
                        created_at TEXT NOT NULL
                    )"""
                )
                conn.commit()
            except BaseException:
                conn.rollback()
                raise

    def pending(self) -> dict[str, RemoteWriteIntent]:
        with closing(self._state._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                self._bind(conn)
                rows = conn.execute(
                    "SELECT relative_path, intent_id, desired_sha256, expected_sha256, created_at FROM remote_write_intents"
                ).fetchall()
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
        result: dict[str, RemoteWriteIntent] = {}
        for row in rows:
            path = validate_relative_path(row[0])
            intent_id = str(row[1])
            try:
                if uuid.UUID(hex=intent_id).hex != intent_id:
                    raise ValueError
            except ValueError:
                raise StateError("invalid remote write intent identifier") from None
            desired = validate_sha256(row[2])
            expected = validate_sha256(row[3])
            assert desired is not None
            result[path] = RemoteWriteIntent(intent_id, desired, expected, str(row[4]))
        return result

    def begin(self, path: str, desired: str, expected: str | None) -> str:
        path = validate_relative_path(path)
        desired = validate_sha256(desired)
        if expected is not None:
            expected = validate_sha256(expected)
        intent_id = uuid.uuid4().hex
        with closing(self._state._connect()) as conn:
            try:
                conn.execute("BEGIN IMMEDIATE")
                self._bind(conn)
                conn.execute(
                    "INSERT INTO remote_write_intents (relative_path, intent_id, desired_sha256, expected_sha256, created_at) VALUES (?, ?, ?, ?, ?)",
                    (path, intent_id, desired, expected, _utc_now()),
                )
                conn.commit()
            except sqlite3.IntegrityError as exc:
                conn.rollback()
                raise StateError("unresolved remote write intent already exists") from exc
            except BaseException:
                conn.rollback()
                raise
        return intent_id

    def clear_confirmed(self, confirmed: dict[str, tuple[str, str]]) -> None:
        if not confirmed:
            return
        with closing(self._state._connect()) as conn:
            try:
                conn.execute("BEGIN IMMEDIATE")
                self._bind(conn)
                for path, (intent_id, desired) in confirmed.items():
                    conn.execute(
                        "DELETE FROM remote_write_intents WHERE relative_path = ? AND intent_id = ? AND desired_sha256 = ?",
                        (validate_relative_path(path), intent_id, validate_sha256(desired)),
                    )
                conn.commit()
            except BaseException:
                conn.rollback()
                raise

    def _bind(self, conn: sqlite3.Connection) -> None:
        SyncState._bind_endpoint(conn, "local_identity", self.local_identity)
        SyncState._bind_endpoint(conn, "remote_identity", self.remote_identity)


class SyncStateCycle:
    """Transaction-scoped read/write view used by one sync cycle."""

    def __init__(self, connection: sqlite3.Connection) -> None:
        self._connection = connection

    def baseline_for(self, relative_path: str) -> str | None:
        path = validate_relative_path(relative_path)
        row = self._connection.execute(
            "SELECT baseline_sha256 FROM sync_files WHERE relative_path = ?", (path,)
        ).fetchone()
        return str(row["baseline_sha256"]) if row is not None else None

    def set_baseline(self, relative_path: str, sha256: str) -> None:
        path = validate_relative_path(relative_path)
        digest = validate_sha256(sha256)
        assert digest is not None
        self._connection.execute(
            """
            INSERT INTO sync_files (relative_path, baseline_sha256, updated_at)
            VALUES (?, ?, ?)
            ON CONFLICT(relative_path) DO UPDATE SET
                baseline_sha256 = excluded.baseline_sha256,
                updated_at = excluded.updated_at
            """,
            (path, digest, _utc_now()),
        )

    def active_conflict(self, relative_path: str) -> dict[str, object] | None:
        path = validate_relative_path(relative_path)
        row = self._connection.execute(
            """
            SELECT conflict_id, relative_path, baseline_sha256, local_sha256,
                   remote_sha256, conflict_copy_path, detected_at
            FROM sync_conflicts
            WHERE relative_path = ? AND status = 'frozen'
            """,
            (path,),
        ).fetchone()
        return dict(row) if row is not None else None

    def record_conflict(
        self,
        relative_path: str,
        *,
        baseline_sha256: str | None,
        local_sha256: str,
        remote_sha256: str,
        conflict_copy_path: str,
    ) -> bool:
        path = validate_relative_path(relative_path)
        copy_path = validate_relative_path(conflict_copy_path)
        baseline = validate_sha256(baseline_sha256)
        local = validate_sha256(local_sha256)
        remote = validate_sha256(remote_sha256)
        assert local is not None and remote is not None
        existing = self.active_conflict(path)
        if existing is not None:
            return False
        self._connection.execute(
            """
            INSERT INTO sync_conflicts (
                relative_path, baseline_sha256, local_sha256, remote_sha256,
                conflict_copy_path, detected_at, status
            ) VALUES (?, ?, ?, ?, ?, ?, 'frozen')
            """,
            (path, baseline, local, remote, copy_path, _utc_now()),
        )
        return True

    def resolve_conflict(self, relative_path: str, shared_sha256: str) -> bool:
        path = validate_relative_path(relative_path)
        digest = validate_sha256(shared_sha256)
        assert digest is not None
        cursor = self._connection.execute(
            """
            UPDATE sync_conflicts
            SET status = 'resolved', resolved_sha256 = ?, resolved_at = ?
            WHERE relative_path = ? AND status = 'frozen'
            """,
            (digest, _utc_now(), path),
        )
        if cursor.rowcount:
            self.set_baseline(path, digest)
            return True
        return False


@dataclass(frozen=True)
class VersionPublishIntent:
    relative_path: str
    record_id: str
    parent_record_id: str | None
    sha256: str
    size: int
    phase: str
    created_at: str
    updated_at: str


_VALID_INTENT_PHASES = frozenset({"pending", "content_uploaded", "record_published"})


class VersionPublishIntents:
    """Durable journal for multi-step immutable version publication & resume."""

    def __init__(self, state: SyncState, local_identity: str, remote_identity: str) -> None:
        self.local_identity = validate_endpoint_identity(local_identity)
        self.remote_identity = validate_endpoint_identity(remote_identity)
        self._state = SyncState(str(state.database_path) + ".version-intents.sqlite3")
        with closing(self._state._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    """CREATE TABLE IF NOT EXISTS version_publish_intents (
                        relative_path TEXT PRIMARY KEY,
                        record_id TEXT NOT NULL,
                        parent_record_id TEXT,
                        sha256 TEXT NOT NULL,
                        size INTEGER NOT NULL CHECK (size >= 0),
                        phase TEXT NOT NULL CHECK (phase IN ('pending', 'content_uploaded', 'record_published')),
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    )"""
                )
                conn.commit()
            except BaseException:
                conn.rollback()
                raise

    def pending(self) -> dict[str, VersionPublishIntent]:
        with closing(self._state._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                self._bind(conn)
                rows = conn.execute(
                    """SELECT relative_path, record_id, parent_record_id, sha256,
                              size, phase, created_at, updated_at
                       FROM version_publish_intents"""
                ).fetchall()
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
        result: dict[str, VersionPublishIntent] = {}
        for row in rows:
            path = validate_relative_path(row[0])
            record_id = validate_sha256(row[1])
            parent = validate_sha256(row[2])
            digest = validate_sha256(row[3])
            size = int(row[4])
            phase = str(row[5])
            assert record_id is not None and digest is not None
            if size < 0 or phase not in _VALID_INTENT_PHASES:
                raise StateError("invalid version publish intent row")
            result[path] = VersionPublishIntent(
                relative_path=path,
                record_id=record_id,
                parent_record_id=parent,
                sha256=digest,
                size=size,
                phase=phase,
                created_at=str(row[6]),
                updated_at=str(row[7]),
            )
        return result

    def begin(
        self,
        *,
        relative_path: str,
        record_id: str,
        parent_record_id: str | None,
        sha256: str,
        size: int,
    ) -> None:
        path = validate_relative_path(relative_path)
        rec = validate_sha256(record_id)
        parent = validate_sha256(parent_record_id)
        digest = validate_sha256(sha256)
        assert rec is not None and digest is not None
        if isinstance(size, bool) or size < 0:
            raise ValueError("intent size must be a non-negative integer")
        now = _utc_now()
        with closing(self._state._connect()) as conn:
            try:
                conn.execute("BEGIN IMMEDIATE")
                self._bind(conn)
                conn.execute(
                    """INSERT INTO version_publish_intents (
                        relative_path, record_id, parent_record_id, sha256,
                        size, phase, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, 'pending', ?, ?)
                    ON CONFLICT(relative_path) DO UPDATE SET
                        record_id = excluded.record_id,
                        parent_record_id = excluded.parent_record_id,
                        sha256 = excluded.sha256,
                        size = excluded.size,
                        phase = 'pending',
                        updated_at = excluded.updated_at""",
                    (path, rec, parent, digest, size, now, now),
                )
                conn.commit()
            except BaseException:
                conn.rollback()
                raise

    def mark_phase(self, relative_path: str, record_id: str, phase: str) -> None:
        if phase not in _VALID_INTENT_PHASES:
            raise ValueError("unsupported publish intent phase")
        path = validate_relative_path(relative_path)
        rec = validate_sha256(record_id)
        assert rec is not None
        with closing(self._state._connect()) as conn:
            try:
                conn.execute("BEGIN IMMEDIATE")
                self._bind(conn)
                conn.execute(
                    """UPDATE version_publish_intents
                       SET phase = ?, updated_at = ?
                       WHERE relative_path = ? AND record_id = ?""",
                    (phase, _utc_now(), path, rec),
                )
                conn.commit()
            except BaseException:
                conn.rollback()
                raise

    def clear(self, relative_path: str, record_id: str) -> None:
        path = validate_relative_path(relative_path)
        rec = validate_sha256(record_id)
        assert rec is not None
        with closing(self._state._connect()) as conn:
            try:
                conn.execute("BEGIN IMMEDIATE")
                self._bind(conn)
                conn.execute(
                    "DELETE FROM version_publish_intents WHERE relative_path = ? AND record_id = ?",
                    (path, rec),
                )
                conn.commit()
            except BaseException:
                conn.rollback()
                raise

    def _bind(self, conn: sqlite3.Connection) -> None:
        SyncState._bind_endpoint(conn, "local_identity", self.local_identity)
        SyncState._bind_endpoint(conn, "remote_identity", self.remote_identity)
