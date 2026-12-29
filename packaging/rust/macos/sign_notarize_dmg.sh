#!/usr/bin/env bash
# Developer ID signing, notarization, stapling, and DMG creation for the unified
# macOS ReedAnyshare.app.
#
# Inside-out order:
#   1. embedded File Provider appex (hardened runtime + appex entitlements)
#   2. Contents/MacOS/anyshare-core (hardened runtime)
#   3. Contents/MacOS/anyshare-login-item (hardened runtime)
#   4. ReedAnyshare.app (hardened runtime + app entitlements)
# Then: notarize app zip -> staple app -> build DMG -> sign DMG -> notarize DMG
#       -> staple DMG -> Gatekeeper assessment.
#
# This script NEVER falls back to ad-hoc signing. It refuses to start when the
# Developer ID identity is not in the keychain or when notarization credentials
# are missing.
#
# Required credentials (human-owned; never commit):
#   - Developer ID Application certificate + private key in the login keychain
#   - Either a notarytool keychain profile (NOTARY_KEYCHAIN_PROFILE / --keychain-profile)
#     created with: xcrun notarytool store-credentials <profile> \
#         --apple-id <APPLE_ID> --team-id <TEAM_ID> --password <APP_SPECIFIC_PASSWORD>
#   - Or environment variables APPLE_ID, APPLE_TEAM_ID (= --team-id), APPLE_APP_PASSWORD
#     (app-specific password, NOT the Apple ID password).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PYTHON="${PYTHON:-python3}"

APP=""
VERSION=""
ARCH="arm64"
SIGN_IDENTITY=""
TEAM_ID=""
OUTPUT_DMG=""
BUILD_DIR=""
KEYCHAIN_PROFILE="${NOTARY_KEYCHAIN_PROFILE:-}"
APP_PROVISION=""
APPEX_PROVISION=""

usage() {
  cat <<EOF
Usage: $0 --app PATH/ReedAnyshare.app --version VERSION --sign-identity IDENTITY --team-id TEAMID --output-dmg PATH.dmg [options]

Options:
  --arch arm64|x86_64          Architecture label for artifacts (default: arm64)
  --build-dir PATH             Directory for rendered entitlements, zip, notary JSON logs
                               (default: directory containing the .app)
  --keychain-profile PROFILE   notarytool keychain profile (or env NOTARY_KEYCHAIN_PROFILE)
  --app-provision PATH         Optional provisioning profile for ReedAnyshare.app
  --appex-provision PATH       Optional provisioning profile for the File Provider appex
  -h, --help                   Show this help

Environment credentials when no keychain profile is given:
  APPLE_ID, APPLE_TEAM_ID, APPLE_APP_PASSWORD
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --app) APP="$2"; shift 2 ;;
    --version) VERSION="$2"; shift 2 ;;
    --arch) ARCH="$2"; shift 2 ;;
    --sign-identity) SIGN_IDENTITY="$2"; shift 2 ;;
    --team-id) TEAM_ID="$2"; shift 2 ;;
    --output-dmg) OUTPUT_DMG="$2"; shift 2 ;;
    --build-dir) BUILD_DIR="$2"; shift 2 ;;
    --keychain-profile) KEYCHAIN_PROFILE="$2"; shift 2 ;;
    --app-provision) APP_PROVISION="$2"; shift 2 ;;
    --appex-provision) APPEX_PROVISION="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "sign_notarize_dmg: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ -z "$APP" || -z "$VERSION" || -z "$SIGN_IDENTITY" || -z "$TEAM_ID" || -z "$OUTPUT_DMG" ]]; then
  echo "sign_notarize_dmg: --app, --version, --sign-identity, --team-id and --output-dmg are required" >&2
  usage >&2
  exit 2
fi
if [[ "$ARCH" != "arm64" && "$ARCH" != "x86_64" ]]; then
  echo "sign_notarize_dmg: --arch must be arm64 or x86_64 (got $ARCH)" >&2
  exit 2
fi
if [[ ! "$TEAM_ID" =~ ^[A-Z0-9]{10}$ ]]; then
  echo "sign_notarize_dmg: --team-id must be a 10-character Apple Team ID (got '$TEAM_ID')" >&2
  exit 2
fi
if [[ ! -d "$APP" || ! -f "$APP/Contents/Info.plist" ]]; then
  echo "sign_notarize_dmg: not an app bundle: $APP" >&2
  exit 1
fi
APP="$(cd "$(dirname "$APP")" && pwd)/$(basename "$APP")"
if [[ -z "$BUILD_DIR" ]]; then
  BUILD_DIR="$(dirname "$APP")"
fi

for tool in codesign xcrun ditto spctl hdiutil plutil security; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "sign_notarize_dmg: required tool not found: $tool" >&2
    exit 1
  fi
done

APPEX="$APP/Contents/PlugIns/AnyShareNativeMacFileProvider.appex"
CORE="$APP/Contents/MacOS/anyshare-core"
HELPER="$APP/Contents/MacOS/anyshare-login-item"
for required in "$APPEX/Contents/Info.plist" "$CORE" "$HELPER"; do
  if [[ ! -e "$required" ]]; then
    echo "sign_notarize_dmg: assembled app is missing $required; run build_unified_app.sh first" >&2
    exit 1
  fi
done

APPEX_BUNDLE_ID="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$APPEX/Contents/Info.plist")"
APP_BUNDLE_ID="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$APP/Contents/Info.plist")"
if [[ "$APPEX_BUNDLE_ID" != "com.reedrodliu.anyshare.native-macos.fileprovider" ]]; then
  echo "sign_notarize_dmg: unexpected appex bundle id: $APPEX_BUNDLE_ID" >&2
  exit 1
fi

# --- Preconditions: refuse missing secrets instead of silently signing --------
if [[ "$SIGN_IDENTITY" != "Developer ID Application:"* ]]; then
  echo "sign_notarize_dmg: signing identity must be a Developer ID Application identity: $SIGN_IDENTITY" >&2
  echo "Apple Development and other identities are not accepted for the distribution flow." >&2
  exit 3
fi
if ! security find-identity -v -p codesigning 2>/dev/null | grep -Fq "$SIGN_IDENTITY"; then
  echo "sign_notarize_dmg: Developer ID signing identity not found in keychain: $SIGN_IDENTITY" >&2
  echo "Available code-signing identities:" >&2
  security find-identity -v -p codesigning >&2 || true
  echo "Install a 'Developer ID Application' certificate + private key (Xcode Settings > Accounts," >&2
  echo "or Apple Developer portal) before running the signed packaging flow." >&2
  exit 3
fi

NOTARY_CRED=()
if [[ -n "$KEYCHAIN_PROFILE" ]]; then
  NOTARY_CRED=(--keychain-profile "$KEYCHAIN_PROFILE")
else
  if [[ -z "${APPLE_ID:-}" || -z "${APPLE_TEAM_ID:-}" || -z "${APPLE_APP_PASSWORD:-}" ]]; then
    echo "sign_notarize_dmg: missing notarization credentials." >&2
    echo "Provide a notarytool keychain profile (--keychain-profile / NOTARY_KEYCHAIN_PROFILE) or" >&2
    echo "set APPLE_ID, APPLE_TEAM_ID and APPLE_APP_PASSWORD (app-specific password)." >&2
    exit 4
  fi
  if [[ "${APPLE_TEAM_ID}" != "$TEAM_ID" ]]; then
    echo "sign_notarize_dmg: APPLE_TEAM_ID ($APPLE_TEAM_ID) does not match --team-id ($TEAM_ID)" >&2
    exit 4
  fi
  NOTARY_CRED=(--apple-id "$APPLE_ID" --team-id "$APPLE_TEAM_ID" --password "$APPLE_APP_PASSWORD")
fi

if [[ -n "$APP_PROVISION" && ! -f "$APP_PROVISION" ]]; then
  echo "sign_notarize_dmg: --app-provision file not found: $APP_PROVISION" >&2
  exit 1
fi
if [[ -n "$APPEX_PROVISION" && ! -f "$APPEX_PROVISION" ]]; then
  echo "sign_notarize_dmg: --appex-provision file not found: $APPEX_PROVISION" >&2
  exit 1
fi

mkdir -p "$BUILD_DIR"
BUILD_DIR="$(cd "$BUILD_DIR" && pwd)"
OUTPUT_DMG_DIR="$(dirname "$OUTPUT_DMG")"
mkdir -p "$OUTPUT_DMG_DIR"
OUTPUT_DMG="$(cd "$OUTPUT_DMG_DIR" && pwd)/$(basename "$OUTPUT_DMG")"

APP_GROUP_ID="$TEAM_ID.com.reedrodliu.anyshare.native-macos"

if [[ -n "$APP_PROVISION" ]]; then
  cp "$APP_PROVISION" "$APP/Contents/embedded.provisionprofile"
else
  echo "WARN: no --app-provision profile embedded in ReedAnyshare.app; Developer ID notarization typically needs one" >&2
  echo "      for the app-group entitlement. See packaging/rust/README.md (HITL)." >&2
fi
if [[ -n "$APPEX_PROVISION" ]]; then
  cp "$APPEX_PROVISION" "$APPEX/Contents/embedded.provisionprofile"
else
  echo "WARN: no --appex-provision profile embedded in the File Provider appex; Developer ID" >&2
  echo "      notarization typically needs a profile carrying the app group and File Provider" >&2
  echo "      entitlements. See packaging/rust/README.md (HITL)." >&2
fi

# --- Render entitlements (placeholder expansion; codesign does not expand $(...)) ---
ENT_DIR="$BUILD_DIR/sign-entitlements"
mkdir -p "$ENT_DIR"
render_entitlements() {
  local template="$1" destination="$2"
  "$PYTHON" - "$template" "$destination" "$TEAM_ID" <<'PY'
import sys
from pathlib import Path

template, destination, team_id = sys.argv[1:4]
text = Path(template).read_text(encoding="utf-8")
if "@@" in text.replace("@@TEAM_ID@@", ""):
    raise SystemExit(f"unrendered placeholder in {template}")
Path(destination).write_text(text.replace("@@TEAM_ID@@", team_id), encoding="utf-8")
PY
  plutil -lint "$destination" >/dev/null
}
APP_ENT="$ENT_DIR/AnyShare.entitlements"
APPEX_ENT="$ENT_DIR/AnyShareNativeMacFileProvider.entitlements"
CORE_ENT="$ENT_DIR/core.entitlements"
render_entitlements "$SCRIPT_DIR/entitlements/app.entitlements.in" "$APP_ENT"
render_entitlements "$SCRIPT_DIR/entitlements/appex.entitlements.in" "$APPEX_ENT"
render_entitlements "$SCRIPT_DIR/entitlements/core.entitlements.in" "$CORE_ENT"
"$PYTHON" - "$CORE_ENT" "$APP_GROUP_ID" <<'PY'
import plistlib
import sys
from pathlib import Path

entitlements = plistlib.loads(Path(sys.argv[1]).read_bytes())
expected = sys.argv[2]
keys = set(entitlements)
if keys != {"com.apple.security.application-groups"}:
    raise SystemExit(f"core entitlements must contain only application-groups, got {sorted(keys)}")
if entitlements["com.apple.security.application-groups"] != [expected]:
    raise SystemExit(f"core app group must be [{expected}], got {entitlements['com.apple.security.application-groups']!r}")
PY

# --- Stamp the resolved app group into the bundle metadata ---------------------
/usr/libexec/PlistBuddy -c "Set :NSExtension:NSExtensionFileProviderDocumentGroup $APP_GROUP_ID" "$APPEX/Contents/Info.plist"
/usr/libexec/PlistBuddy -c "Delete :AnyShareAppGroupIdentifier" "$APP/Contents/Info.plist" >/dev/null 2>&1 || true
/usr/libexec/PlistBuddy -c "Add :AnyShareAppGroupIdentifier string $APP_GROUP_ID" "$APP/Contents/Info.plist"
plutil -lint "$APPEX/Contents/Info.plist" "$APP/Contents/Info.plist" >/dev/null
if [[ "$(/usr/libexec/PlistBuddy -c 'Print :NSExtension:NSExtensionFileProviderDocumentGroup' "$APPEX/Contents/Info.plist")" != "$APP_GROUP_ID" ]]; then
  echo "sign_notarize_dmg: failed to stamp NSExtensionFileProviderDocumentGroup" >&2
  exit 1
fi
if [[ "$(/usr/libexec/PlistBuddy -c 'Print :AnyShareAppGroupIdentifier' "$APP/Contents/Info.plist")" != "$APP_GROUP_ID" ]]; then
  echo "sign_notarize_dmg: failed to stamp AnyShareAppGroupIdentifier" >&2
  exit 1
fi

# --- Inside-out signing with hardened runtime ----------------------------------
echo "==> Signing appex: $APPEX_BUNDLE_ID"
codesign --force --timestamp --options runtime --sign "$SIGN_IDENTITY" \
  --identifier "$APPEX_BUNDLE_ID" --entitlements "$APPEX_ENT" "$APPEX"

echo "==> Signing core daemon: anyshare-core"
codesign --force --timestamp --options runtime --sign "$SIGN_IDENTITY" \
  --identifier "com.reedrodliu.anyshare.core" --entitlements "$CORE_ENT" "$CORE"

echo "==> Signing login-item helper: anyshare-login-item"
codesign --force --timestamp --options runtime --sign "$SIGN_IDENTITY" \
  --identifier "com.reedrodliu.anyshare.login-item" "$HELPER"

echo "==> Signing app: $APP_BUNDLE_ID"
codesign --force --timestamp --options runtime --sign "$SIGN_IDENTITY" \
  --identifier "$APP_BUNDLE_ID" --entitlements "$APP_ENT" "$APP"

echo "==> Verifying signatures"
codesign --verify --deep --strict --verbose=2 "$APP"
if ! codesign --display --verbose=4 "$APP" 2>&1 | grep -q "runtime"; then
  echo "sign_notarize_dmg: hardened runtime flag missing on ReedAnyshare.app" >&2
  exit 1
fi
if ! codesign --display --verbose=4 "$CORE" 2>&1 | grep -q "runtime"; then
  echo "sign_notarize_dmg: hardened runtime flag missing on anyshare-core" >&2
  exit 1
fi
codesign --display --entitlements :- "$APP" 2>/dev/null > "$BUILD_DIR/sign-entitlements/app-signature-entitlements.plist"
codesign --display --entitlements :- "$CORE" 2>/dev/null > "$BUILD_DIR/sign-entitlements/core-signature-entitlements.plist"
for signed in "$BUILD_DIR/sign-entitlements/app-signature-entitlements.plist" "$BUILD_DIR/sign-entitlements/core-signature-entitlements.plist"; do
  if ! /usr/libexec/PlistBuddy -c 'Print :com.apple.security.application-groups' "$signed" 2>/dev/null | grep -Fq "$APP_GROUP_ID"; then
    echo "sign_notarize_dmg: signed entitlements missing app group $APP_GROUP_ID: $signed" >&2
    exit 1
  fi
done

# --- Notarize helpers -----------------------------------------------------------
notary_submit() {
  local artifact="$1" label="$2"
  local json="$BUILD_DIR/notary-${label}.json"
  local err="$BUILD_DIR/notary-${label}.stderr.log"
  echo "==> Notarizing $label ($artifact)"
  set +e
  xcrun notarytool submit "$artifact" --wait --output-format json "${NOTARY_CRED[@]}" >"$json" 2>"$err"
  local rc=$?
  set -e
  "$PYTHON" - "$json" "$label" <<'PY'
import json
import sys
from pathlib import Path

path, label = sys.argv[1:3]
try:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
except Exception as exc:  # noqa: BLE001 - report malformed notary output plainly
    print(f"notarytool output for {label} is not valid JSON: {exc}", file=sys.stderr)
    sys.exit(1)
status = data.get("status")
print(f"notarytool {label}: id={data.get('id')} status={status}")
if status != "Accepted":
    print(json.dumps(data, indent=2), file=sys.stderr)
    sys.exit(2)
PY
  local parse_rc=$?
  if [[ $rc -ne 0 || $parse_rc -ne 0 ]]; then
    echo "sign_notarize_dmg: notarization failed for $label (notarytool exit $rc)" >&2
    cat "$json" >&2 || true
    cat "$err" >&2 || true
    local submission_id
    submission_id="$("$PYTHON" - "$json" <<'PY' 2>/dev/null || true
import json, sys
try:
    print(json.load(open(sys.argv[1])).get("id", ""))
except Exception:
    pass
PY
)"
    if [[ -n "$submission_id" ]]; then
      xcrun notarytool log "$submission_id" "${NOTARY_CRED[@]}" >"$BUILD_DIR/notary-${label}-log.json" 2>&1 || true
      echo "See $BUILD_DIR/notary-${label}-log.json for the notary log." >&2
    fi
    exit 5
  fi
}

echo "==> Notarizing ReedAnyshare.app (zipped for submission)"
APP_ZIP="$BUILD_DIR/ReedAnyshare-${VERSION}-${ARCH}.app.zip"
rm -f "$APP_ZIP"
ditto -c -k --keepParent "$APP" "$APP_ZIP"
notary_submit "$APP_ZIP" "app"
echo "==> Stapling ReedAnyshare.app"
xcrun stapler staple "$APP"
xcrun stapler validate "$APP"

echo "==> Building DMG"
"$SCRIPT_DIR/create_dmg.sh" --app "$APP" --output "$OUTPUT_DMG" --version "$VERSION"

echo "==> Signing DMG"
codesign --force --timestamp --sign "$SIGN_IDENTITY" "$OUTPUT_DMG"
codesign --verify --verbose=2 "$OUTPUT_DMG"

echo "==> Notarizing DMG"
notary_submit "$OUTPUT_DMG" "dmg"
echo "==> Stapling DMG"
xcrun stapler staple "$OUTPUT_DMG"
xcrun stapler validate "$OUTPUT_DMG"

echo "==> Gatekeeper assessment"
spctl --assess --type execute --verbose=2 "$APP"
spctl --assess --type open --context context:primary-signature --verbose=2 "$OUTPUT_DMG"

if [[ -n "${TAURI_SIGNING_PRIVATE_KEY:-}" || -n "${TAURI_SIGNING_PRIVATE_KEY_PATH:-}" ]]; then
  # Build the updater archive only after the app is signed, notarized and stapled,
  # so updates deliver the same Developer ID-signed unified bundle as the DMG.
  "$SCRIPT_DIR/create_updater_archive.sh" --app "$APP" --output-dir "$BUILD_DIR/updater" --version "$VERSION" --arch "$ARCH"
fi

MAIN_EXEC="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleExecutable' "$APP/Contents/Info.plist")"

"$PYTHON" - "$BUILD_DIR/build-info.json" "$VERSION" "$ARCH" "$APP" "$OUTPUT_DMG" "$SIGN_IDENTITY" "$TEAM_ID" "$MAIN_EXEC" <<'PY'
import json
import sys
from pathlib import Path

destination, version, arch, app, dmg, identity, team_id, main_exec = sys.argv[1:9]
path = Path(destination)
info = {}
if path.exists():
    try:
        info = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        info = {}
info.update({
    "version": version,
    "arch": arch,
    "signed": True,
    "notarized": True,
    "signing_identity": identity,
    "team_id": team_id,
    "app": app,
    "dmg": dmg,
    "main_executable": main_exec,
    "core_executable": "Contents/MacOS/anyshare-core",
    "appex": "Contents/PlugIns/AnyShareNativeMacFileProvider.appex",
    "launch_agent": "Contents/Library/LaunchAgents/com.reedrodliu.anyshare.core.plist",
    "login_item_helper": "Contents/MacOS/anyshare-login-item",
})
path.write_text(json.dumps(info, indent=2) + "\n", encoding="utf-8")
PY

echo "==> Signed, notarized, and stapled: $OUTPUT_DMG"
