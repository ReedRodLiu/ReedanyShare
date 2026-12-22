"""One transport-neutral, no-delete bidirectional synchronization cycle."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Mapping, Sequence

from .endpoint import (
    ConcurrentModificationError,
    EndpointVerificationError,
    SyncEndpoint,
    SyncError,
    is_conflict_path,
    sha256_bytes,
    validate_endpoint_identity,
    validate_relative_path,
)
from .state import RemoteWriteIntents, SyncState, SyncStateCycle, UnresolvedRemoteWriteError


@dataclass(frozen=True)
class SyncCycleResult:
    uploaded: tuple[str, ...] = ()
    downloaded: tuple[str, ...] = ()
    new_conflicts: tuple[str, ...] = ()
    frozen_conflicts: tuple[str, ...] = ()
    resolved_conflicts: tuple[str, ...] = ()
    unchanged: tuple[str, ...] = ()


class SyncEngine:
    """Compare two endpoints against a persisted common-content baseline.

    Existing deletions are interpreted as missing copies and are repaired from
    the surviving endpoint. Deletion is never sent to either endpoint. When
    both sides changed independently, the originals are left untouched and a
    deterministic local copy of the remote bytes is written under
    ``.anyshare-sync-conflicts``. That path is excluded from ordinary scans.
    """

    def __init__(
        self,
        local: SyncEndpoint,
        remote: SyncEndpoint,
        state: SyncState,
    ) -> None:
        self.local = local
        self.remote = remote
        self.state = state
        self.local_identity = validate_endpoint_identity(local.identity)
        self.remote_identity = validate_endpoint_identity(remote.identity)
        if self.local_identity == self.remote_identity:
            raise ValueError("local and remote endpoint identities must differ")
        local_root = getattr(local, "root", None)
        if local_root is not None:
            try:
                state_path = state.database_path.absolute()
                root = local_root.absolute()
                if state_path == root or root in state_path.parents:
                    raise ValueError("sync state database must be outside the local sync root")
            except AttributeError:
                pass
        self._remote_intents = RemoteWriteIntents(state, self.local_identity, self.remote_identity)
        self._confirmed_remote_writes: dict[str, tuple[str, str]] = {}

    def sync_once(self) -> SyncCycleResult:
        self._confirmed_remote_writes = {}
        uploaded: list[str] = []
        downloaded: list[str] = []
        new_conflicts: list[str] = []
        frozen_conflicts: list[str] = []
        resolved_conflicts: list[str] = []
        unchanged: list[str] = []

        with self.state.cycle(self.local_identity, self.remote_identity) as journal:
            local_hashes = self._snapshot(self.local)
            remote_hashes = self._snapshot(self.remote)
            # A previous process may have stopped after issuing a remote write
            # but before committing the local baseline. Never replay an
            # unresolved write merely because a listing shows it as absent.
            reconciled: set[str] = set()
            for path, intent in self._remote_intents.pending().items():
                desired = intent.desired_sha256
                if remote_hashes.get(path) != desired:
                    raise UnresolvedRemoteWriteError("unresolved remote write requires investigation")
                self._assert_hash(self.remote, path, desired)
                journal.set_baseline(path, desired)
                self._confirmed_remote_writes[path] = (intent.intent_id, desired)
                reconciled.add(path)
            folded_paths: dict[str, str] = {}
            for path in sorted(set(local_hashes) | set(remote_hashes)):
                folded = path.casefold()
                prior = folded_paths.get(folded)
                if prior is not None and prior != path:
                    raise SyncError("endpoint paths collide case-insensitively across roots")
                folded_paths[folded] = path
            all_paths = sorted(set(local_hashes) | set(remote_hashes))

            for path in all_paths:
                if path in reconciled:
                    if local_hashes.get(path) == remote_hashes.get(path):
                        unchanged.append(path)
                    continue
                local_hash = local_hashes.get(path)
                remote_hash = remote_hashes.get(path)
                active = journal.active_conflict(path)
                if active is not None:
                    if local_hash is not None and local_hash == remote_hash:
                        self._assert_hash(self.local, path, local_hash)
                        self._assert_hash(self.remote, path, remote_hash)
                        self._ensure_existing_conflict_copy(active, remote_hash)
                        self._assert_hash(self.local, path, local_hash)
                        self._assert_hash(self.remote, path, remote_hash)
                        if journal.resolve_conflict(path, local_hash):
                            resolved_conflicts.append(path)
                        else:
                            frozen_conflicts.append(path)
                        continue

                    if local_hash is None and remote_hash is not None:
                        self._ensure_existing_conflict_copy(active, remote_hash)
                        self._copy_and_confirm(
                            source=self.remote,
                            destination=self.local,
                            path=path,
                            source_hash=remote_hash,
                            destination_hash=None,
                        )
                        downloaded.append(path)
                        if journal.resolve_conflict(path, remote_hash):
                            resolved_conflicts.append(path)
                        else:
                            frozen_conflicts.append(path)
                        continue

                    if remote_hash is None and local_hash is not None:
                        self._ensure_existing_conflict_copy(active, remote_hash)
                        self._copy_and_confirm(
                            source=self.local,
                            destination=self.remote,
                            path=path,
                            source_hash=local_hash,
                            destination_hash=None,
                        )
                        uploaded.append(path)
                        if journal.resolve_conflict(path, local_hash):
                            resolved_conflicts.append(path)
                        else:
                            frozen_conflicts.append(path)
                        continue

                    self._ensure_existing_conflict_copy(active, remote_hash)
                    frozen_conflicts.append(path)
                    continue

                baseline = journal.baseline_for(path)
                if local_hash is None and remote_hash is None:
                    # Keep the last common state. There is no delete marker.
                    unchanged.append(path)
                    continue

                if local_hash is None:
                    assert remote_hash is not None
                    self._copy_and_confirm(
                        source=self.remote,
                        destination=self.local,
                        path=path,
                        source_hash=remote_hash,
                        destination_hash=None,
                    )
                    journal.set_baseline(path, remote_hash)
                    downloaded.append(path)
                    continue

                if remote_hash is None:
                    self._copy_and_confirm(
                        source=self.local,
                        destination=self.remote,
                        path=path,
                        source_hash=local_hash,
                        destination_hash=None,
                    )
                    journal.set_baseline(path, local_hash)
                    uploaded.append(path)
                    continue

                if local_hash == remote_hash:
                    self._assert_hash(self.local, path, local_hash)
                    self._assert_hash(self.remote, path, remote_hash)
                    journal.set_baseline(path, local_hash)
                    unchanged.append(path)
                    continue

                if baseline is None:
                    self._create_conflict(
                        journal,
                        path,
                        baseline=None,
                        local_hash=local_hash,
                        remote_hash=remote_hash,
                    )
                    new_conflicts.append(path)
                    continue

                local_changed = local_hash != baseline
                remote_changed = remote_hash != baseline
                if local_changed and remote_changed:
                    self._create_conflict(
                        journal,
                        path,
                        baseline=baseline,
                        local_hash=local_hash,
                        remote_hash=remote_hash,
                    )
                    new_conflicts.append(path)
                elif local_changed:
                    self._copy_and_confirm(
                        source=self.local,
                        destination=self.remote,
                        path=path,
                        source_hash=local_hash,
                        destination_hash=remote_hash,
                    )
                    journal.set_baseline(path, local_hash)
                    uploaded.append(path)
                elif remote_changed:
                    self._copy_and_confirm(
                        source=self.remote,
                        destination=self.local,
                        path=path,
                        source_hash=remote_hash,
                        destination_hash=local_hash,
                    )
                    journal.set_baseline(path, remote_hash)
                    downloaded.append(path)
                else:
                    # Two different hashes cannot both equal one baseline;
                    # fail closed if a corrupted journal ever makes that true.
                    raise SyncError("divergent endpoint state is inconsistent with its baseline")

        # Clearing is deliberately after the primary SQLite commit. If a
        # crash occurs between the commits, the next cycle reconciles again.
        self._remote_intents.clear_confirmed(self._confirmed_remote_writes)
        return SyncCycleResult(
            uploaded=tuple(uploaded),
            downloaded=tuple(downloaded),
            new_conflicts=tuple(new_conflicts),
            frozen_conflicts=tuple(frozen_conflicts),
            resolved_conflicts=tuple(resolved_conflicts),
            unchanged=tuple(unchanged),
        )

    @staticmethod
    def _snapshot(endpoint: SyncEndpoint) -> dict[str, str]:
        paths = endpoint.list_files()
        result: dict[str, str] = {}
        folded: dict[str, str] = {}
        for raw_path in paths:
            path = validate_relative_path(raw_path)
            if is_conflict_path(path):
                continue
            folded_path = path.casefold()
            prior = folded.get(folded_path)
            if prior is not None and prior != path:
                raise SyncError("endpoint contains paths that collide case-insensitively")
            if path in result:
                raise SyncError("endpoint returned a duplicate file path")
            payload = endpoint.read_bytes(path)
            if not isinstance(payload, bytes):
                raise SyncError("endpoint read did not return bytes")
            result[path] = sha256_bytes(payload)
            folded[folded_path] = path
        return result

    def _copy_and_confirm(
        self,
        *,
        source: SyncEndpoint,
        destination: SyncEndpoint,
        path: str,
        source_hash: str,
        destination_hash: str | None,
    ) -> None:
        payload = source.read_bytes(path)
        if sha256_bytes(payload) != source_hash:
            raise ConcurrentModificationError("source changed after its initial scan")
        if self._hash_if_present(destination, path) != destination_hash:
            raise ConcurrentModificationError("destination changed after its initial scan")

        intent_id = None
        if destination is self.remote:
            intent_id = self._remote_intents.begin(path, source_hash, destination_hash)
        destination.write_bytes(
            path,
            payload,
            expected_sha256=destination_hash,
        )

        # Verify both ends before the SQLite baseline can advance. If a source
        # changed while a copy was in flight, leave the old baseline in place;
        # the next cycle will reconcile the observed result.
        self._assert_hash(source, path, source_hash)
        self._assert_hash(destination, path, source_hash)
        if destination is self.remote:
            assert intent_id is not None
            self._confirmed_remote_writes[path] = (intent_id, source_hash)

    def _create_conflict(
        self,
        journal: SyncStateCycle,
        path: str,
        *,
        baseline: str | None,
        local_hash: str,
        remote_hash: str,
    ) -> None:
        self._assert_hash(self.local, path, local_hash)
        self._assert_hash(self.remote, path, remote_hash)
        remote_bytes = self.remote.read_bytes(path)
        if sha256_bytes(remote_bytes) != remote_hash:
            raise ConcurrentModificationError("remote content changed before conflict preservation")
        self._assert_hash(self.local, path, local_hash)
        self._assert_hash(self.remote, path, remote_hash)

        conflict_path = _conflict_copy_path(path, remote_hash)
        self._write_or_verify_conflict_copy(conflict_path, remote_bytes, remote_hash)

        self._assert_hash(self.local, path, local_hash)
        self._assert_hash(self.remote, path, remote_hash)
        journal.record_conflict(
            path,
            baseline_sha256=baseline,
            local_sha256=local_hash,
            remote_sha256=remote_hash,
            conflict_copy_path=conflict_path,
        )

    def _write_or_verify_conflict_copy(
        self,
        conflict_path: str,
        expected_bytes: bytes,
        expected_hash: str,
    ) -> None:
        try:
            current = self.local.read_bytes(conflict_path)
        except FileNotFoundError:
            self.local.write_bytes(
                conflict_path,
                expected_bytes,
                expected_sha256=None,
            )
            current = self.local.read_bytes(conflict_path)
        if sha256_bytes(current) != expected_hash:
            raise EndpointVerificationError(
                "the deterministic conflict copy path contains different bytes"
            )

    def _ensure_existing_conflict_copy(
        self,
        conflict: Mapping[str, object],
        current_remote_hash: str | None,
    ) -> None:
        path = str(conflict["conflict_copy_path"])
        expected_hash = str(conflict["remote_sha256"])
        try:
            existing = self.local.read_bytes(path)
        except FileNotFoundError:
            if current_remote_hash != expected_hash:
                raise EndpointVerificationError(
                    "the original conflict copy is missing and the remote snapshot changed"
                )
            payload = self.remote.read_bytes(str(conflict["relative_path"]))
            if sha256_bytes(payload) != expected_hash:
                raise EndpointVerificationError("remote bytes no longer match the conflict snapshot")
            self.local.write_bytes(path, payload, expected_sha256=None)
            existing = self.local.read_bytes(path)
        if sha256_bytes(existing) != expected_hash:
            raise EndpointVerificationError("the preserved conflict copy changed")

    @staticmethod
    def _hash_if_present(endpoint: SyncEndpoint, path: str) -> str | None:
        try:
            return sha256_bytes(endpoint.read_bytes(path))
        except FileNotFoundError:
            return None

    @staticmethod
    def _assert_hash(endpoint: SyncEndpoint, path: str, expected_hash: str) -> None:
        try:
            current = endpoint.read_bytes(path)
        except FileNotFoundError as exc:
            raise ConcurrentModificationError("a file disappeared during synchronization") from exc
        if sha256_bytes(current) != expected_hash:
            raise ConcurrentModificationError("a file changed during synchronization")


def _conflict_copy_path(relative_path: str, remote_hash: str) -> str:
    safe = validate_relative_path(relative_path)
    digest = hashlib.sha256(safe.encode("utf-8")).hexdigest()
    return f".anyshare-sync-conflicts/{digest[:2]}/{digest}/{remote_hash}.conflict"
