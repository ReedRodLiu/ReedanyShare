"""Repository contract tests for mechanically enforceable invariants.

These tests codify rules that were previously only described in prose. They
assert external/observable contracts (policy surface, lockfile identity,
evidence artifact contract) rather than implementation details.
"""

from __future__ import annotations

from pathlib import Path
import re

from anyshare_sync_probe.manifest import REQUIRED_ENDPOINTS, ManifestGate, canonicalize_manifest
from anyshare_sync_probe.readonly import AnyShareReadOnlyAdapter, ReadOnlyRequestPolicy


REPO_ROOT = Path(__file__).resolve().parents[1]


def _minimal_manifest() -> dict:
    from tests.test_manifest import _manifest  # type: ignore

    return _manifest()


class TestReadOnlySurfaceContract:
    def test_adapter_exposes_only_read_operations(self) -> None:
        # The read-only facade must not expose generic request/write methods.
        public = {
            name
            for name in dir(AnyShareReadOnlyAdapter)
            if not name.startswith("_")
        }
        forbidden = {
            "request",
            "upload",
            "delete",
            "move",
            "rename",
            "create_directory",
            "write",
            "put",
            "post",
        }
        assert public.isdisjoint(forbidden)
        # Allowed operations are the documented read-only set.
        assert public >= {"list_directory", "read_metadata", "download_content", "audit_log", "policy"}

    def test_policy_blocks_non_read_operations(self) -> None:
        policy = ReadOnlyRequestPolicy()
        # allowed read calls
        policy.authorize("directory_list", "POST", "directory_list", "/api/efast/v1/dir/list")
        policy.authorize("content_download", "POST", "content_download", "/api/efast/v1/file/osdownload")
        policy.authorize("metadata_read", "POST", "metadata_from_directory_list", "/api/efast/v1/dir/list")
        policy.authorize("content_read", "GET", "signed_content_read", "https://storage.example/x")

        # writes / unknown must be blocked
        blocked = [
            ("file_upload", "POST", "file_upload", None),
            ("delete", "DELETE", "delete", None),
            ("directory_create", "POST", "dir_create", None),
            ("directory_list", "PUT", "directory_list", "/api/efast/v1/dir/list"),
        ]
        for op, method, category, target in blocked:
            try:
                policy.authorize(op, method, category, target)
            except Exception as exc:
                assert "blocked" in str(exc).lower() or exc.__class__.__name__ == "ReadOnlyPolicyError"
            else:
                raise AssertionError(f"expected blocked: {op} {method} {category}")


class TestManifestGuardContract:
    def test_guard_rejects_replaced_route_helper(self) -> None:
        # The manifest gate relies on a route-contract source-integrity guard.
        # Replacing that guard must fail closed.
        import anyshare_sync_probe.manifest as manifest_mod

        original = manifest_mod._assert_route_contract_source_integrity
        try:
            # break: replace guard with a no-op
            manifest_mod._assert_route_contract_source_integrity = lambda: None  # type: ignore[assignment]
            try:
                # Rebuilding/validating bindings must consult the guard.
                manifest_mod._manifest_route_bindings_capability()
            except Exception as exc:
                assert "replaced" in str(exc).lower() or "integrity" in str(exc).lower()
            else:
                raise AssertionError("expected failure when route source guard is replaced")
        finally:
            manifest_mod._assert_route_contract_source_integrity = original  # type: ignore[assignment]
            # restored guard allows normal validation
            manifest_mod._manifest_route_bindings_capability()


class TestLockfilePlatformContract:
    def test_lockfile_doc_declares_platform_specific_locks(self) -> None:
        doc = (REPO_ROOT / "requirements.lock.md").read_text(encoding="utf-8")
        # must declare platform-specific mapping (mechanized rule: no cross-platform substitution)
        for name in [
            "requirements.macos-arm64.lock",
            "requirements.windows-amd64.lock",
            "requirements.windows-amd64-py312.lock",
        ]:
            assert name in doc, name
        assert "must not be substituted" in doc.lower() or "must not" in doc

    def test_platform_lockfiles_exist_and_match_declared_runtime(self) -> None:
        expected = {
            "requirements.macos-arm64.lock": "macOS arm64",
            "requirements.windows-amd64.lock": "Windows amd64",
            "requirements.windows-amd64-py312.lock": "Windows amd64",
        }
        for filename, platform_marker in expected.items():
            path = REPO_ROOT / filename
            assert path.exists(), filename
            head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:3])
            assert platform_marker in head, (filename, head)
            assert "--hash=sha256:" in path.read_text(encoding="utf-8")


class TestEvidenceDirectoryContract:
    def test_localfs_verifier_expected_artifacts_are_fixed_contract(self) -> None:
        from audit_tools.localfs_evidence_verifier import EXPECTED_ARTIFACTS

        assert EXPECTED_ARTIFACTS == (
            "snapshot-1.jsonl",
            "snapshot-2.jsonl",
            "stability.json",
            "api-audit.jsonl",
            "summary.json",
            "manifest.json",
        )

    def test_localfs_evidence_verifier_test_has_no_scratch_dependency(self) -> None:
        # Mechanized form of the open-source sync rule: keep this test free of
        # references to the private scratch workspace and handoff report.
        private_workspace = "." + "scratch"
        text = (REPO_ROOT / "tests" / "test_localfs_evidence_verifier.py").read_text(encoding="utf-8")
        assert private_workspace not in text
        assert "交接报告" not in text


class TestAuditToolsBoundaryContract:
    MOVED_MODULES = (
        "controlled_runner",
        "evidence",
        "pilot_collector",
        "localfs_collector",
        "localfs_evidence_verifier",
        "matrix_packaging",
    )

    def test_data_plane_does_not_import_audit_tools(self) -> None:
        probe_root = REPO_ROOT / "anyshare_sync_probe"
        offenders: list[str] = []
        for path in probe_root.rglob("*.py"):
            text = path.read_text(encoding="utf-8")
            if re.search(r"(^|\n)\s*(from|import)\s+audit_tools\b", text):
                offenders.append(str(path.relative_to(REPO_ROOT)))
        assert offenders == []

    def test_old_audit_module_paths_are_absent(self) -> None:
        probe_root = REPO_ROOT / "anyshare_sync_probe"
        for name in self.MOVED_MODULES:
            assert not (probe_root / f"{name}.py").exists(), name

    def test_code_and_tests_do_not_import_old_audit_module_paths(self) -> None:
        roots = [REPO_ROOT / "anyshare_sync_probe", REPO_ROOT / "audit_tools", REPO_ROOT / "tests", REPO_ROOT / "packaging"]
        pattern = re.compile(
            r"anyshare_sync_probe\.(controlled_runner|evidence|pilot_collector|localfs_collector|localfs_evidence_verifier|matrix_packaging)"
        )
        offenders: list[str] = []
        for root in roots:
            for path in root.rglob("*"):
                if not path.is_file() or path.suffix not in {".py", ".md", ".toml", ".spec", ".ps1", ".sh"}:
                    continue
                text = path.read_text(encoding="utf-8", errors="ignore")
                if pattern.search(text):
                    offenders.append(str(path.relative_to(REPO_ROOT)))
        assert offenders == []
