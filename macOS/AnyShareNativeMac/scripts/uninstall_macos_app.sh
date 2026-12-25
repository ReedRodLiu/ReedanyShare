#!/usr/bin/env bash
set -euo pipefail

APP_NAME="AnyShareNativeMacPrototype.app"
TARGET_DIR="${TARGET_DIR:-/Applications}"
TARGET_APP="$TARGET_DIR/$APP_NAME"
APPLY=0
CONFIRM_SAFE=0
DOMAIN_REMOVED=0
PREFLIGHT_URL="${PREFLIGHT_URL:-http://127.0.0.1:18743/diagnostics}"

usage() {
  cat <<EOF
Usage: $0 [--confirm-safe] [--apply] [--domain-removed] [--preflight-url URL] [--target-dir DIR]

By default this is a dry run and only prints planned cleanup.
--confirm-safe must be supplied for removal. Unless --domain-removed is supplied, the script
queries the helper diagnostics endpoint and refuses unless the safe-removal preflight reports:
  - ok: true and no unavailable_reason
  - no pending temporary save files
  - no pending publish intents
  - no unresolved conflicts
  - no local-only modifications
Run the host app's "Remove Versioned Domain (Safe Preflight)" action first, then re-run with
--apply --confirm-safe --domain-removed to remove the app bundle after the domain is gone.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --confirm-safe) CONFIRM_SAFE=1; shift ;;
    --apply) APPLY=1; shift ;;
    --domain-removed) DOMAIN_REMOVED=1; shift ;;
    --preflight-url) PREFLIGHT_URL="$2"; shift 2 ;;
    --target-dir) TARGET_DIR="$2"; TARGET_APP="$TARGET_DIR/$APP_NAME"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage; exit 2 ;;
  esac
done

echo "Planned uninstall:"
echo "  app bundle: $TARGET_APP"
echo "  user data: preserved"
echo "  safe preflight confirmed: $([[ $CONFIRM_SAFE -eq 1 ]] && echo yes || echo no)"
echo "  domain already removed: $([[ $DOMAIN_REMOVED -eq 1 ]] && echo yes || echo no)"
echo "  preflight URL: $PREFLIGHT_URL"

if [[ $CONFIRM_SAFE -ne 1 ]]; then
  echo
  echo "Refusing removal: safe preflight not confirmed."
  echo "Run the app's safe removal flow first, then re-run with --confirm-safe."
  if [[ $APPLY -eq 1 ]]; then
    exit 1
  fi
  exit 0
fi

if [[ $APPLY -eq 1 && $DOMAIN_REMOVED -ne 1 ]]; then
  echo "Checking helper diagnostics preflight before uninstall..."
  if ! /usr/bin/python3 - "$PREFLIGHT_URL" <<'PY'
import json
import sys
import urllib.request

url = sys.argv[1]
try:
    with urllib.request.urlopen(url, timeout=30) as response:
        if response.status != 200:
            raise RuntimeError(f"HTTP {response.status}")
        payload = json.loads(response.read().decode("utf-8"))
except Exception as exc:
    print(f"Refusing removal: safe preflight unavailable: {type(exc).__name__}: {exc}", file=sys.stderr)
    raise SystemExit(1)

problems = []
if payload.get("ok") is not True:
    problems.append("diagnostics ok is not true")
if isinstance(payload.get("unavailable_reason"), str) and payload["unavailable_reason"]:
    problems.append(payload["unavailable_reason"])
local = payload.get("local")
remote = payload.get("remote")
if not isinstance(local, dict) or local.get("available") is not True:
    problems.append("local root diagnostics unavailable")
if not isinstance(remote, dict) or remote.get("available") is not True:
    problems.append("remote catalog diagnostics unavailable")
for key, label in (
    ("pending_temp_files", "pending temporary save files"),
    ("pending_publish_paths", "pending publish intents"),
    ("conflict_paths", "unresolved conflicts"),
    ("local_only_paths", "local-only modifications"),
):
    value = payload.get(key)
    if not isinstance(value, list):
        problems.append(f"missing {key} array")
    elif value:
        problems.append(f"{label}: " + ", ".join(str(item) for item in sorted(value)))
if problems:
    for problem in problems:
        print(f"Refusing removal: {problem}", file=sys.stderr)
    raise SystemExit(1)
print("Safe preflight passed: no pending, conflict, temporary, or local-only files.")
PY
  then
    exit 1
  fi
fi

if [[ ! -d "$TARGET_APP" ]]; then
  echo "App bundle not present: $TARGET_APP"
  exit 0
fi

if [[ $APPLY -ne 1 ]]; then
  echo "Dry run only. Re-run with --confirm-safe --apply (and --domain-removed after host removal) to remove the app bundle."
  exit 0
fi

TEAM_ID="$(codesign -dv --verbose=2 "$TARGET_APP" 2>&1 | awk -F= '/^TeamIdentifier=/{print $2}' || true)"
EXTEX="$TARGET_APP/Contents/PlugIns/AnyShareNativeMacFileProvider.appex"

echo "Stopping running app instances..."
osascript -e 'tell application "AnyShareNativeMacPrototype" to quit' >/dev/null 2>&1 || true
pkill -f "/AnyShareNativeMacPrototype.app/Contents/MacOS/AnyShareNativeMacPrototype" >/dev/null 2>&1 || true
sleep 1

if [[ -d "$EXTEX" ]]; then
  pluginkit -r "$EXTEX" >/dev/null 2>&1 || true
fi
LSREGISTER="/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister"
if [[ -x "$LSREGISTER" ]]; then
  "$LSREGISTER" -u "$TARGET_APP" >/dev/null 2>&1 || true
fi

echo "Removing app bundle..."
rm -rf "$TARGET_APP"
if [[ -e "$TARGET_APP" ]]; then
  echo "Failed to remove $TARGET_APP" >&2
  exit 1
fi
defaults delete com.reedrodliu.anyshare.native-macos >/dev/null 2>&1 || true
echo "Removed $TARGET_APP"

if [[ -n "$TEAM_ID" && "$TEAM_ID" != "not set" ]]; then
  GROUP_CONTAINER="$HOME/Library/Group Containers/${TEAM_ID}.com.reedrodliu.anyshare.native-macos"
else
  GROUP_CONTAINER="$HOME/Library/Group Containers/<TeamIdentifierPrefix>.com.reedrodliu.anyshare.native-macos"
fi
cat <<EOF

Uninstall complete. User files were not deleted. Preserved locations:
  $GROUP_CONTAINER
  ~/Library/Application Support (if app-specific preferences exist)
Backups created by install_macos_app.sh remain next to the removed app unless cleaned manually.
EOF
