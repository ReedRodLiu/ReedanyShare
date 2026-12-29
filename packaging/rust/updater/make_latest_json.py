#!/usr/bin/env python3
"""Generate the Tauri updater `latest.json` manifest for macOS artifacts.

The private minisign key never enters this script: it only embeds the public
signatures produced by `npx tauri signer sign <artifact>` (or by `tauri build`
with `createUpdaterArtifacts` enabled) next to each `.app.tar.gz`.

Manifest shape (Tauri v2):
  {
    "version": "0.1.0",
    "notes": "...",
    "pub_date": "2026-12-26T00:00:00Z",
    "platforms": {
      "darwin-aarch64": { "signature": "<.sig file content>", "url": "https://..." },
      "darwin-x86_64":  { "signature": "<.sig file content>", "url": "https://..." }
    }
  }

Stdlib only.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

REQUIRED_PLATFORMS = ("darwin-aarch64", "darwin-x86_64")
SEMVER_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
PUB_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


class ManifestError(ValueError):
    """Raised for invalid inputs or signatures."""


def validate_signature(text: str, target: str) -> str:
    """Validates a Tauri/minisign signature string.

    Tauri's `.sig` files contain base64-encoded minisign signature text; raw
    minisign text is accepted too. In both cases the decoded payload must carry
    the mandatory `untrusted comment:` and `trusted comment:` lines.
    """
    stripped = text.strip()
    if not stripped:
        raise ManifestError(f"{target}: signature file is empty")
    if stripped.startswith("untrusted comment:"):
        decoded = stripped
    else:
        compact = "".join(stripped.split())
        try:
            raw = base64.b64decode(compact, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ManifestError(
                f"{target}: signature is neither minisign text nor valid base64 ({exc})"
            ) from exc
        try:
            decoded = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ManifestError(f"{target}: base64 signature does not decode to UTF-8 text") from exc
        if not decoded.strip().startswith("untrusted comment:"):
            raise ManifestError(
                f"{target}: base64 signature payload is not a minisign signature (missing untrusted comment header)"
            )
    lines = [line for line in decoded.splitlines() if line.strip()]
    if len(lines) < 3 or not lines[0].startswith("untrusted comment:"):
        raise ManifestError(f"{target}: malformed minisign signature (expected untrusted comment, key id/sig, trusted comment)")
    if not any(line.startswith("trusted comment:") for line in lines):
        raise ManifestError(f"{target}: signature is missing the trusted comment line")
    return stripped


def read_signature_file(path: Path, target: str) -> str:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ManifestError(f"{target}: cannot read signature file {path}: {exc}") from exc
    return validate_signature(text, target)


def validate_url(url: str, target: str, allow_http: bool = False) -> str:
    parsed = urlparse(url)
    if allow_http:
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ManifestError(f"{target}: invalid artifact URL {url!r}")
        return url
    if parsed.scheme != "https" or not parsed.netloc:
        raise ManifestError(f"{target}: artifact URL must be https:// (got {url!r})")
    if parsed.hostname and parsed.hostname.endswith(".invalid") and not allow_http:
        raise ManifestError(f"{target}: refusing placeholder .invalid artifact URL {url!r}")
    return url


def resolve_artifact_url(target: str, artifact: str, base_url: str | None, allow_http: bool = False) -> str:
    if artifact.startswith(("http://", "https://")):
        return validate_url(artifact, target, allow_http=allow_http)
    if not base_url:
        raise ManifestError(f"{target}: --base-url is required when the artifact is a local file path")
    return validate_url(f"{base_url.rstrip('/')}/{Path(artifact).name}", target, allow_http=allow_http)


def build_manifest(
    version: str,
    notes: str,
    pub_date: str,
    artifacts: dict[str, dict[str, str]],
    base_url: str | None = None,
    allow_http: bool = False,
) -> dict:
    """Builds and validates a Tauri latest.json document.

    `artifacts` maps platform key -> {"artifact": path or URL, "signature": path}.
    Both darwin-aarch64 and darwin-x86_64 are required.
    """
    if not SEMVER_RE.match(version):
        raise ManifestError(f"invalid semantic version: {version!r}")
    if not PUB_DATE_RE.match(pub_date):
        raise ManifestError(f"pub_date must be UTC RFC3339 seconds (YYYY-MM-DDTHH:MM:SSZ): {pub_date!r}")
    missing = [key for key in REQUIRED_PLATFORMS if key not in artifacts]
    extra = [key for key in artifacts if key not in REQUIRED_PLATFORMS]
    if missing:
        raise ManifestError(f"missing required platforms: {', '.join(missing)}")
    if extra:
        raise ManifestError(f"unexpected platform keys: {', '.join(sorted(extra))}")

    platforms: dict[str, dict[str, str]] = {}
    for key in REQUIRED_PLATFORMS:
        entry = artifacts[key]
        artifact = entry.get("artifact", "")
        signature_path = entry.get("signature", "")
        if not artifact:
            raise ManifestError(f"{key}: artifact path or URL is required")
        if not signature_path:
            raise ManifestError(f"{key}: signature file is required")
        url = resolve_artifact_url(key, artifact, base_url, allow_http=allow_http)
        signature = read_signature_file(Path(signature_path), key)
        platforms[key] = {"signature": signature, "url": url}

    return {
        "version": version,
        "notes": notes,
        "pub_date": pub_date,
        "platforms": platforms,
    }


def parse_platform_arg(raw: str, flag: str) -> tuple[str, str]:
    if "=" not in raw:
        raise ManifestError(f"{flag} expects TARGET=VALUE, got {raw!r}")
    target, value = raw.split("=", 1)
    target = target.strip()
    value = value.strip()
    if target not in REQUIRED_PLATFORMS:
        raise ManifestError(f"{flag} target must be one of {', '.join(REQUIRED_PLATFORMS)}; got {target!r}")
    if not value:
        raise ManifestError(f"{flag} {target}: empty value")
    return target, value


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--version", required=True)
    parser.add_argument("--output", type=Path, required=True, help="path to write latest.json (- for stdout)")
    parser.add_argument("--base-url", default=None, help="HTTPS base URL where signed artifacts are hosted")
    parser.add_argument("--notes", default="", help="release notes string")
    parser.add_argument("--notes-file", type=Path, default=None, help="read release notes from a file")
    parser.add_argument(
        "--pub-date",
        default=None,
        help="UTC RFC3339 timestamp (default: current time). Deterministic releases pass an explicit value.",
    )
    parser.add_argument(
        "--artifact",
        action="append",
        default=[],
        metavar="TARGET=PATH_OR_URL",
        help="artifact path or URL for darwin-aarch64/darwin-x86_64 (repeatable, both required)",
    )
    parser.add_argument(
        "--signature",
        action="append",
        default=[],
        metavar="TARGET=SIG_PATH",
        help="Tauri .sig file path (repeatable; defaults to <artifact>.sig for file artifacts)",
    )
    parser.add_argument(
        "--allow-http",
        action="store_true",
        help="allow http:// artifact URLs (local dry runs and tests only; never for a published feed)",
    )
    parser.add_argument("--dry-run", action="store_true", help="validate and print the manifest without writing")
    args = parser.parse_args(argv)

    try:
        artifacts: dict[str, dict[str, str]] = {}
        for raw in args.artifact:
            target, value = parse_platform_arg(raw, "--artifact")
            artifacts.setdefault(target, {})["artifact"] = value
        signatures: dict[str, str] = {}
        for raw in args.signature:
            target, value = parse_platform_arg(raw, "--signature")
            signatures[target] = value
        for target, entry in artifacts.items():
            if target in signatures:
                entry["signature"] = signatures[target]
            elif not entry["artifact"].startswith(("http://", "https://")):
                entry["signature"] = f"{entry['artifact']}.sig"
        for target in signatures:
            artifacts.setdefault(target, {})["signature"] = signatures[target]

        notes = args.notes
        if args.notes_file is not None:
            notes = args.notes_file.read_text(encoding="utf-8").strip()
        pub_date = args.pub_date or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        manifest = build_manifest(
            version=args.version,
            notes=notes,
            pub_date=pub_date,
            artifacts=artifacts,
            base_url=args.base_url,
            allow_http=args.allow_http,
        )
    except (ManifestError, OSError) as exc:
        print(f"make_latest_json: {exc}", file=sys.stderr)
        return 1

    rendered = json.dumps(manifest, indent=2, sort_keys=False) + "\n"
    if args.dry_run:
        print(rendered, end="")
        return 0
    if str(args.output) == "-":
        sys.stdout.write(rendered)
        return 0
    try:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    except OSError as exc:
        print(f"make_latest_json: cannot write {args.output}: {exc}", file=sys.stderr)
        return 1
    print(f"wrote {args.output} (version {manifest['version']}, platforms {', '.join(manifest['platforms'])})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
