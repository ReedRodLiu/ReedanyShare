#!/usr/bin/env python3
"""Verify that one semantic version is shared by every AnyShare component.

Checked sources (relative to the repository root):
  - core/Cargo.toml                         (anyshare-core package)
  - gui/src-tauri/Cargo.toml                (anyshare-gui package)
  - Cargo.lock                              (anyshare-core / anyshare-gui entries, if present)
  - gui/package.json                        (Tauri frontend package)
  - gui/package-lock.json                   (npm lockfile root entry, if present)
  - gui/src-tauri/tauri.conf.json           (Tauri bundle version)
  - packaging/rust/windows/AppxManifest.xml.template (MSIX 4-part Identity version)
  - packaging/rust/windows/appinstaller.xml.template (AppInstaller + MainBundle 4-part versions)

Stdlib only; usable from the acceptance/tests plane and from packaging scripts.
Exit code 0 when all sources agree (and equal --expected when supplied).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

EXPECTED_DEFAULT = "0.1.0"
SEMVER_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
MSIX_VERSION_RE = re.compile(r'<Identity\b[^>]*\bVersion="([0-9]+)\.([0-9]+)\.([0-9]+)\.([0-9]+)"', re.DOTALL)


class VersionError(ValueError):
    """Raised when a version source is missing or unreadable."""


def parse_semver(version: str) -> tuple[int, int, int]:
    match = SEMVER_RE.match(version.strip())
    if not match:
        raise VersionError(f"not a semantic version: {version!r}")
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def semver_to_msix(version: str) -> str:
    major, minor, patch = parse_semver(version)
    if f"{version.strip()}" != f"{major}.{minor}.{patch}":
        raise VersionError(f"MSIX version requires MAJOR.MINOR.PATCH without pre-release/build metadata: {version!r}")
    return f"{major}.{minor}.{patch}.0"


def msix_to_semver(msix_version: str) -> str:
    match = re.match(r"^([0-9]+)\.([0-9]+)\.([0-9]+)\.([0-9]+)$", msix_version.strip())
    if not match:
        raise VersionError(f"not a 4-part MSIX version: {msix_version!r}")
    parts = [int(group) for group in match.groups()]
    if any(part > 65535 for part in parts):
        raise VersionError(f"MSIX version parts must be <= 65535: {msix_version!r}")
    if parts[3] != 0:
        raise VersionError(
            f"MSIX version {msix_version!r} has a non-zero revision; the shared semantic version maps the 4th part to 0"
        )
    return f"{parts[0]}.{parts[1]}.{parts[2]}"


def _read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except OSError as exc:
        raise VersionError(f"cannot read {path}: {exc}") from exc


def read_toml_package_version(path: Path) -> str:
    """Reads `version = "..."` from the `[package]` table without external deps."""
    text = _read_text(path)
    in_package = False
    for line in text.splitlines():
        stripped = line.split("#", 1)[0].strip()
        if not stripped:
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            in_package = stripped == "[package]"
            continue
        if in_package:
            match = re.match(r'^version\s*=\s*"([^"]+)"\s*$', stripped)
            if match:
                version = match.group(1)
                parse_semver(version)
                return version
    raise VersionError(f"no [package] version found in {path}")


def read_json_version_field(path: Path, key: str = "version") -> str:
    try:
        data = json.loads(_read_text(path))
    except json.JSONDecodeError as exc:
        raise VersionError(f"invalid JSON in {path}: {exc}") from exc
    value = data.get(key) if isinstance(data, dict) else None
    if not isinstance(value, str) or not value:
        raise VersionError(f"missing {key!r} in {path}")
    parse_semver(value)
    return value


def read_npm_lock_version(path: Path) -> str:
    try:
        data = json.loads(_read_text(path))
    except json.JSONDecodeError as exc:
        raise VersionError(f"invalid JSON in {path}: {exc}") from exc
    versions: set[str] = set()
    if isinstance(data, dict):
        root = data.get("version")
        if isinstance(root, str):
            versions.add(root)
        packages = data.get("packages")
        if isinstance(packages, dict):
            root_entry = packages.get("")
            if isinstance(root_entry, dict) and isinstance(root_entry.get("version"), str):
                versions.add(root_entry["version"])
    if not versions:
        raise VersionError(f"no root version in {path}")
    if len(versions) != 1:
        raise VersionError(f"npm lockfile root version drift in {path}: {sorted(versions)}")
    version = versions.pop()
    parse_semver(version)
    return version


def read_cargo_lock_versions(path: Path) -> dict[str, str]:
    """Returns package name -> version for anyshare-core / anyshare-gui in Cargo.lock."""
    text = _read_text(path)
    found: dict[str, str] = {}
    current_name: str | None = None
    current_version: str | None = None
    in_package = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped == "[[package]]":
            if current_name in ("anyshare-core", "anyshare-gui") and current_version:
                found[current_name] = current_version
            in_package = True
            current_name = None
            current_version = None
            continue
        if not in_package:
            continue
        name_match = re.match(r'^name\s*=\s*"([^"]+)"$', stripped)
        if name_match:
            current_name = name_match.group(1)
        version_match = re.match(r'^version\s*=\s*"([^"]+)"$', stripped)
        if version_match:
            current_version = version_match.group(1)
    if current_name in ("anyshare-core", "anyshare-gui") and current_version:
        found[current_name] = current_version
    return found


def read_msix_template_version(path: Path) -> str:
    text = _read_text(path)
    match = MSIX_VERSION_RE.search(text)
    if not match:
        raise VersionError(f"no <Identity Version=\"a.b.c.d\"> found in {path}")
    msix_version = ".".join(match.groups())
    return msix_to_semver(msix_version)


def read_appinstaller_template_versions(path: Path) -> tuple[str, str]:
    """Returns (AppInstaller version, MainBundle version) as semantic versions."""
    text = _read_text(path)
    root_match = re.search(r'<AppInstaller\b[^>]*\bVersion="([^"]+)"', text, re.DOTALL)
    bundle_match = re.search(r'<MainBundle\b[^>]*\bVersion="([^"]+)"', text, re.DOTALL)
    if not root_match or not bundle_match:
        raise VersionError(f"appinstaller template missing AppInstaller/MainBundle Version: {path}")
    appinstaller = msix_to_semver(root_match.group(1))
    bundle = msix_to_semver(bundle_match.group(1))
    if appinstaller != bundle:
        raise VersionError(
            f"appinstaller template version drift in {path}: AppInstaller={appinstaller} MainBundle={bundle}"
        )
    return appinstaller, bundle


def collect_versions(root: Path) -> dict[str, str]:
    """Collects version strings from every component source.

    Returns an ordered mapping label -> version. Raises VersionError on a
    missing or malformed source (required sources only; lockfiles optional).
    """
    sources: list[tuple[str, Path, object]] = [
        ("core/Cargo.toml", root / "core" / "Cargo.toml", read_toml_package_version),
        ("gui/src-tauri/Cargo.toml", root / "gui" / "src-tauri" / "Cargo.toml", read_toml_package_version),
        ("gui/package.json", root / "gui" / "package.json", read_json_version_field),
        ("gui/src-tauri/tauri.conf.json", root / "gui" / "src-tauri" / "tauri.conf.json", read_json_version_field),
        (
            "packaging/rust/windows/AppxManifest.xml.template",
            root / "packaging" / "rust" / "windows" / "AppxManifest.xml.template",
            read_msix_template_version,
        ),
    ]
    versions: dict[str, str] = {}
    for label, path, reader in sources:
        versions[label] = reader(path)  # type: ignore[operator]
    appinstaller_version, main_bundle_version = read_appinstaller_template_versions(
        root / "packaging" / "rust" / "windows" / "appinstaller.xml.template"
    )
    versions["packaging/rust/windows/appinstaller.xml.template:AppInstaller"] = appinstaller_version
    versions["packaging/rust/windows/appinstaller.xml.template:MainBundle"] = main_bundle_version

    npm_lock = root / "gui" / "package-lock.json"
    if npm_lock.exists():
        versions["gui/package-lock.json"] = read_npm_lock_version(npm_lock)

    cargo_lock = root / "Cargo.lock"
    if cargo_lock.exists():
        for name, version in sorted(read_cargo_lock_versions(cargo_lock).items()):
            parse_semver(version)
            versions[f"Cargo.lock:{name}"] = version
    return versions


def verify_versions(root: Path, expected: str | None = None) -> tuple[dict[str, str], list[str]]:
    """Returns (collected versions, errors). Never raises for source drift."""
    errors: list[str] = []
    versions: dict[str, str] = {}
    try:
        versions = collect_versions(root)
    except VersionError as exc:
        errors.append(str(exc))
        return versions, errors

    if expected is not None:
        try:
            parse_semver(expected)
        except VersionError as exc:
            errors.append(f"--expected: {exc}")
            return versions, errors

    distinct = sorted(set(versions.values()))
    if len(distinct) > 1:
        details = ", ".join(f"{label}={version}" for label, version in versions.items())
        errors.append(f"version drift across packaging sources: {details}")
    if expected is not None:
        for label, version in versions.items():
            if version != expected:
                errors.append(f"{label} is {version}, expected {expected}")
    return versions, errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parents[2],
        help="repository root (default: script's repository)",
    )
    parser.add_argument(
        "--expected",
        default=None,
        help=f"also require every source to equal this version (packaging default is {EXPECTED_DEFAULT})",
    )
    parser.add_argument("--json", action="store_true", help="print a JSON report")
    parser.add_argument("--print-version", action="store_true", help="print the agreed version only")
    args = parser.parse_args(argv)

    root = args.root.resolve()
    versions, errors = verify_versions(root, expected=args.expected)
    if args.print_version:
        distinct = sorted(set(versions.values()))
        if errors or len(distinct) != 1:
            for error in errors or ["no version sources found"]:
                print(f"verify_versions: {error}", file=sys.stderr)
            return 1
        print(distinct[0])
        return 0
    if args.json:
        print(json.dumps({"versions": versions, "errors": errors}, indent=2, sort_keys=True))
    else:
        for label, version in versions.items():
            print(f"{label}: {version}")
        if errors:
            for error in errors:
                print(f"ERROR: {error}", file=sys.stderr)
        else:
            print(f"OK: all {len(versions)} version sources agree on {next(iter(versions.values()))}")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
