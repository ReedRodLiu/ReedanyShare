#!/usr/bin/env bash
# Builds the unified macOS ReedAnyshare.app:
#   - release anyshare-core binary (Contents/MacOS/anyshare-core sibling to the Tauri GUI executable)
#   - Tauri GUI app (built with `npx tauri build --bundles app`)
#   - embedded File Provider appex from macOS/AnyShareNativeMac (xcodebuild, unsigned)
#   - SMAppService LaunchAgent plist + login-item helper
#   - version-stamped Info.plist
#   - DMG with /Applications symlink via create_dmg.sh
#
# Unsigned (default): produces an ad-hoc/unsigned assembly and DMG for offline verification.
# Signed: pass --sign-identity "Developer ID Application: ... (TEAMID)" --team-id TEAMID;
#         this refuses to run without the identity in the keychain and hands off to
#         sign_notarize_dmg.sh (Developer ID signing, notarization, stapling, DMG).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"

ARCH="$(uname -m)"
case "$ARCH" in
  arm64|aarch64) ARCH="arm64" ;;
  x86_64|amd64) ARCH="x86_64" ;;
  *) echo "build_unified_app: unsupported host arch: $ARCH" >&2; exit 2 ;;
esac
SIGN_IDENTITY=""
TEAM_ID=""
INSTALL_PATH="/Applications/ReedAnyshare.app"
SKIP_NPM_CI=0
DRY_RUN=0
BUILD_ROOT="${ANYSHARE_PACKAGING_BUILD_DIR:-$ROOT/packaging/rust/build/macos}"
PYTHON="${PYTHON:-python3}"
CORE_PROVISION="${ANYSHARE_APP_PROVISION:-}"
APPEX_PROVISION="${ANYSHARE_APPEX_PROVISION:-}"
NOTARY_KEYCHAIN_PROFILE="${NOTARY_KEYCHAIN_PROFILE:-}"

usage() {
  cat <<EOF
Usage: $0 [options]

Options:
  --arch arm64|x86_64          Build architecture (default: host arch: $ARCH)
  --build-dir PATH             Output directory (default: packaging/rust/build/macos)
  --install-path PATH          Bundled app install path recorded in the LaunchAgent plist
                               (default: /Applications/ReedAnyshare.app)
  --skip-npm-ci                Reuse an existing gui/node_modules instead of running npm ci
  --dry-run                    Validate versions and print the build/sign plan without building
  --sign-identity IDENTITY     "Developer ID Application: ... (TEAMID)"; requires --team-id
  --team-id TEAMID             10-character Apple Developer Team ID; requires --sign-identity
  --keychain-profile PROFILE   notarytool keychain profile (alternative to APPLE_ID /
                               APPLE_TEAM_ID / APPLE_APP_PASSWORD env)
  --core-provision PATH        Optional provisioning profile embedded in ReedAnyshare.app
  --appex-provision PATH       Optional provisioning profile embedded in the appex
  -h, --help                   Show this help

Environment:
  TAURI_SIGNING_PRIVATE_KEY / TAURI_SIGNING_PRIVATE_KEY_PATH
  TAURI_SIGNING_PRIVATE_KEY_PASSWORD
      When a key is set, create_updater_archive.sh builds a fresh Tauri updater
      archive from the FINAL unified app (after assembly, and after signing /
      notarization / stapling when that flow runs) and signs it into
      <build-dir>/updater/ for make_latest_json.py. Never commit the key.
  PYTHON                       Python interpreter used by packaging helpers (default: python3).
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --arch) ARCH="$2"; shift 2 ;;
    --build-dir) BUILD_ROOT="$2"; shift 2 ;;
    --install-path) INSTALL_PATH="$2"; shift 2 ;;
    --skip-npm-ci) SKIP_NPM_CI=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    --sign-identity) SIGN_IDENTITY="$2"; shift 2 ;;
    --team-id) TEAM_ID="$2"; shift 2 ;;
    --keychain-profile) NOTARY_KEYCHAIN_PROFILE="$2"; shift 2 ;;
    --core-provision) CORE_PROVISION="$2"; shift 2 ;;
    --appex-provision) APPEX_PROVISION="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "build_unified_app: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ "$ARCH" != "arm64" && "$ARCH" != "x86_64" ]]; then
  echo "build_unified_app: --arch must be arm64 or x86_64 (got $ARCH)" >&2
  exit 2
fi
if [[ -n "$SIGN_IDENTITY" && -z "$TEAM_ID" ]] || [[ -z "$SIGN_IDENTITY" && -n "$TEAM_ID" ]]; then
  echo "build_unified_app: --sign-identity and --team-id must be supplied together" >&2
  exit 2
fi

export PATH="$HOME/.cargo/bin:$PATH"
for tool in cargo rustc npm npx xcodebuild swiftc xcrun hdiutil ditto plutil codesign; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "build_unified_app: required tool not found on PATH: $tool" >&2
    exit 1
  fi
done
if ! command -v "$PYTHON" >/dev/null 2>&1; then
  echo "build_unified_app: PYTHON '$PYTHON' not found" >&2
  exit 1
fi

echo "==> Verifying version consistency"
"$PYTHON" "$ROOT/packaging/rust/verify_versions.py" --root "$ROOT"
VERSION="$("$PYTHON" "$ROOT/packaging/rust/verify_versions.py" --root "$ROOT" --print-version)"
if [[ -z "$VERSION" ]]; then
  echo "build_unified_app: could not resolve package version" >&2
  exit 1
fi
echo "==> ReedAnyshare version $VERSION (arch $ARCH)"

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "[dry-run] plan for ReedAnyshare $VERSION ($ARCH) -> $BUILD_ROOT"
  echo "[dry-run] 1. cargo build --release -p anyshare-core"
  echo "[dry-run] 2. xcodebuild -project macOS/AnyShareNativeMac/AnyShareNativeMacPrototype.xcodeproj -scheme AnyShareNativeMacPrototype -configuration Release -destination 'platform=macOS,arch=$ARCH' CODE_SIGNING_ALLOWED=NO build"
  if [[ "$SKIP_NPM_CI" -eq 0 ]]; then
    echo "[dry-run] 3. (cd gui && npm ci --no-audit --no-fund)"
  fi
  echo "[dry-run] 4. (cd gui && npx --no-install tauri build --bundles app --config <createUpdaterArtifacts=false>)  # updater archive built later from the unified app"
  echo "[dry-run] 5. assemble ReedAnyshare.app: Contents/MacOS/{anyshare-gui,anyshare-core,anyshare-login-item}, Contents/PlugIns/AnyShareNativeMacFileProvider.appex, Contents/Library/LaunchAgents/com.reedrodliu.anyshare.core.plist (program: $INSTALL_PATH/Contents/MacOS/anyshare-core daemon)"
  echo "[dry-run] 6. stamp Info.plist version $VERSION (CFBundleShortVersionString/CFBundleVersion, LSMinimumSystemVersion 13.0) and plutil -lint"
  if [[ -n "$SIGN_IDENTITY" ]]; then
    echo "[dry-run] 7. sign_notarize_dmg.sh --sign-identity '$SIGN_IDENTITY' --team-id $TEAM_ID --app ... --output-dmg $BUILD_ROOT/ReedAnyshare-$VERSION-$ARCH.dmg"
  else
    echo "[dry-run] 7. unsigned: create_dmg.sh --app $BUILD_ROOT/ReedAnyshare.app --output $BUILD_ROOT/ReedAnyshare-$VERSION-$ARCH.dmg --version $VERSION"
  fi
  if [[ -n "${TAURI_SIGNING_PRIVATE_KEY:-}" || -n "${TAURI_SIGNING_PRIVATE_KEY_PATH:-}" ]]; then
    echo "[dry-run] 8. create_updater_archive.sh --app $BUILD_ROOT/ReedAnyshare.app --output-dir $BUILD_ROOT/updater --version $VERSION --arch $ARCH  # after final signing/stapling"
  fi
  exit 0
fi

case "$ARCH" in
  arm64) RUST_TRIPLE="aarch64-apple-darwin" ;;
  x86_64) RUST_TRIPLE="x86_64-apple-darwin" ;;
esac
HOST_TRIPLE="$(rustc -vV | sed -n 's/^host: //p')"
TARGET_ARGS=()
TARGET_DIR="$ROOT/target"
if [[ "$RUST_TRIPLE" != "$HOST_TRIPLE" ]]; then
  if ! rustup target list --installed 2>/dev/null | grep -qx "$RUST_TRIPLE"; then
    echo "build_unified_app: cross-compiling $RUST_TRIPLE requires 'rustup target add $RUST_TRIPLE'" >&2
    exit 1
  fi
  TARGET_ARGS=(--target "$RUST_TRIPLE")
  TARGET_DIR="$ROOT/target/$RUST_TRIPLE"
  echo "==> Cross-compiling for $RUST_TRIPLE (host $HOST_TRIPLE)"
fi

mkdir -p "$BUILD_ROOT"
BUILD_ROOT="$(cd "$BUILD_ROOT" && pwd)"
APPEX_DERIVED="$BUILD_ROOT/appex-derived"
TAURI_CONFIG_OVERRIDE="$BUILD_ROOT/tauri.no-updater-artifacts.config.json"
cat > "$TAURI_CONFIG_OVERRIDE" <<'JSON'
{
  "bundle": {
    "createUpdaterArtifacts": false
  }
}
JSON
echo "==> Disabling Tauri's bundle-time updater artifacts: the unified archive is built and signed after assembly (and after signing/stapling)"

echo "==> Building anyshare-core (release)"
cargo build --manifest-path "$ROOT/Cargo.toml" --release -p anyshare-core ${TARGET_ARGS[@]+"${TARGET_ARGS[@]}"}
CORE_BIN="$TARGET_DIR/release/anyshare-core"
if [[ ! -x "$CORE_BIN" ]]; then
  echo "build_unified_app: core binary missing after build: $CORE_BIN" >&2
  exit 1
fi

echo "==> Building File Provider appex (Xcode, unsigned, $ARCH)"
xcodebuild \
  -project "$ROOT/macOS/AnyShareNativeMac/AnyShareNativeMacPrototype.xcodeproj" \
  -scheme AnyShareNativeMacPrototype \
  -configuration Release \
  -derivedDataPath "$APPEX_DERIVED" \
  -destination "platform=macOS,arch=$ARCH" \
  CODE_SIGNING_ALLOWED=NO \
  build >/dev/null
APPEX="$APPEX_DERIVED/Build/Products/Release/AnyShareNativeMacPrototype.app/Contents/PlugIns/AnyShareNativeMacFileProvider.appex"
if [[ ! -d "$APPEX" || ! -f "$APPEX/Contents/Info.plist" ]]; then
  echo "build_unified_app: File Provider appex missing after xcodebuild: $APPEX" >&2
  exit 1
fi

echo "==> Installing frontend dependencies and building Tauri app (--bundles app)"
(
  cd "$ROOT/gui"
  if [[ "$SKIP_NPM_CI" -eq 0 ]]; then
    npm ci --no-audit --no-fund
  fi
  TAURI_ARGS=(tauri build --bundles app)
  if [[ ${#TARGET_ARGS[@]} -gt 0 ]]; then
    TAURI_ARGS+=(--target "$RUST_TRIPLE")
  fi
  if [[ -n "$TAURI_CONFIG_OVERRIDE" ]]; then
    TAURI_ARGS+=(--config "$TAURI_CONFIG_OVERRIDE")
  fi
  CI=true npx --no-install "${TAURI_ARGS[@]}"
)

TAURI_BUNDLE_DIR="$TARGET_DIR/release/bundle/macos"
if [[ ! -d "$TAURI_BUNDLE_DIR" ]]; then
  echo "build_unified_app: Tauri bundle directory missing: $TAURI_BUNDLE_DIR" >&2
  exit 1
fi
TAURI_APP=""
for candidate in "$TAURI_BUNDLE_DIR"/*.app; do
  if [[ -d "$candidate" ]]; then
    if [[ -n "$TAURI_APP" ]]; then
      echo "build_unified_app: multiple .app bundles in $TAURI_BUNDLE_DIR" >&2
      exit 1
    fi
    TAURI_APP="$candidate"
  fi
done
if [[ -z "$TAURI_APP" ]]; then
  echo "build_unified_app: no Tauri .app produced in $TAURI_BUNDLE_DIR" >&2
  exit 1
fi

echo "==> Assembling unified ReedAnyshare.app from $TAURI_APP"
APP="$BUILD_ROOT/ReedAnyshare.app"
rm -rf "$APP"
ditto "$TAURI_APP" "$APP"

MAIN_EXEC="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleExecutable' "$APP/Contents/Info.plist")"
if [[ ! -x "$APP/Contents/MacOS/$MAIN_EXEC" ]]; then
  echo "build_unified_app: Tauri main executable not found: Contents/MacOS/$MAIN_EXEC" >&2
  exit 1
fi
if [[ "$MAIN_EXEC" == "anyshare-core" ]]; then
  echo "build_unified_app: unexpected main executable name anyshare-core" >&2
  exit 1
fi

# Core daemon is a sibling of the GUI executable so client.rs auto-launch finds it.
install -m 755 "$CORE_BIN" "$APP/Contents/MacOS/anyshare-core"

# Public sign-in keys are assets bundled into the signed app, not secrets.
mkdir -p "$APP/Contents/Resources"
for key in signin-public.pem signin-web-public.pem; do
  if [[ ! -f "$ROOT/anyshare_bidir_sync/assets/$key" ]]; then
    echo "build_unified_app: missing sign-in public key: $ROOT/anyshare_bidir_sync/assets/$key" >&2
    exit 1
  fi
  install -m 644 "$ROOT/anyshare_bidir_sync/assets/$key" "$APP/Contents/Resources/$key"
done

# Embed the File Provider extension.
mkdir -p "$APP/Contents/PlugIns"
rm -rf "$APP/Contents/PlugIns/AnyShareNativeMacFileProvider.appex"
ditto "$APPEX" "$APP/Contents/PlugIns/AnyShareNativeMacFileProvider.appex"
if [[ -n "$APPEX_PROVISION" ]]; then
  cp "$APPEX_PROVISION" "$APP/Contents/PlugIns/AnyShareNativeMacFileProvider.appex/Contents/embedded.provisionprofile"
fi
# Keep the embedded File Provider version aligned with the unified package version.
APPEX_INFO_PLIST="$APP/Contents/PlugIns/AnyShareNativeMacFileProvider.appex/Contents/Info.plist"
/usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString $VERSION" "$APPEX_INFO_PLIST" >/dev/null
/usr/libexec/PlistBuddy -c "Set :CFBundleVersion $VERSION" "$APPEX_INFO_PLIST" >/dev/null
plutil -lint "$APPEX_INFO_PLIST" >/dev/null

# SMAppService login-item helper (compiled with the host Swift toolchain).
echo "==> Compiling login-item helper"
HELPER="$APP/Contents/MacOS/anyshare-login-item"
swiftc -O -target "${ARCH}-apple-macos13.0" -o "$HELPER" "$SCRIPT_DIR/register_login_item.swift" -framework ServiceManagement
chmod 755 "$HELPER"
if [[ -n "$CORE_PROVISION" ]]; then
  cp "$CORE_PROVISION" "$APP/Contents/embedded.provisionprofile"
fi

# LaunchAgent plist for core autostart via SMAppService.agent(plistName:).
echo "==> Rendering LaunchAgent plist"
LAUNCH_AGENTS_DIR="$APP/Contents/Library/LaunchAgents"
mkdir -p "$LAUNCH_AGENTS_DIR"
CORE_EXECUTABLE="${INSTALL_PATH%/}/Contents/MacOS/anyshare-core"
"$PYTHON" - "$SCRIPT_DIR/com.reedrodliu.anyshare.core.plist.template" "$LAUNCH_AGENTS_DIR/com.reedrodliu.anyshare.core.plist" "$CORE_EXECUTABLE" <<'PY'
import sys
from pathlib import Path

template, destination, core_executable = sys.argv[1:4]
text = Path(template).read_text(encoding="utf-8")
if "@@" in text.replace("@@CORE_EXECUTABLE@@", "") or text.count("@@CORE_EXECUTABLE@@") != 1:
    raise SystemExit("LaunchAgent template has unexpected placeholders")
Path(destination).write_text(text.replace("@@CORE_EXECUTABLE@@", core_executable), encoding="utf-8")
PY
plutil -lint "$LAUNCH_AGENTS_DIR/com.reedrodliu.anyshare.core.plist" >/dev/null

# Stamp version + minimum system version. Tauri main executable name is preserved.
echo "==> Stamping Info.plist with version $VERSION"
INFO_PLIST="$APP/Contents/Info.plist"
set_plist() {
  local key="$1" value="$2"
  if /usr/libexec/PlistBuddy -c "Print :$key" "$INFO_PLIST" >/dev/null 2>&1; then
    /usr/libexec/PlistBuddy -c "Set :$key $value" "$INFO_PLIST" >/dev/null
  else
    /usr/libexec/PlistBuddy -c "Add :$key string $value" "$INFO_PLIST" >/dev/null
  fi
}
set_plist CFBundleShortVersionString "$VERSION"
set_plist CFBundleVersion "$VERSION"
set_plist LSMinimumSystemVersion "13.0"
set_plist CFBundleDisplayName "ReedAnyshare"
set_plist NSHumanReadableCopyright "Copyright (c) 2026 ReedRod Lau"
plutil -lint "$INFO_PLIST" >/dev/null

# Updater archives are built from the final unified app, never from Tauri's
# pre-assembly bundle: unsigned builds do it after DMG creation below, signed
# builds do it in sign_notarize_dmg.sh after signing, notarization and stapling.
UPDATER_DIR="$BUILD_ROOT/updater"

ARCHIVE_NAME="ReedAnyshare-${VERSION}-${ARCH}"
if [[ -n "$SIGN_IDENTITY" ]]; then
  echo "==> Handing off to sign_notarize_dmg.sh"
  DMG="$BUILD_ROOT/${ARCHIVE_NAME}.dmg"
  SIGN_ARGS=(
    --app "$APP"
    --version "$VERSION"
    --arch "$ARCH"
    --sign-identity "$SIGN_IDENTITY"
    --team-id "$TEAM_ID"
    --output-dmg "$DMG"
    --build-dir "$BUILD_ROOT"
  )
  if [[ -n "$NOTARY_KEYCHAIN_PROFILE" ]]; then
    SIGN_ARGS+=(--keychain-profile "$NOTARY_KEYCHAIN_PROFILE")
  fi
  if [[ -n "$CORE_PROVISION" ]]; then
    SIGN_ARGS+=(--app-provision "$CORE_PROVISION")
  fi
  if [[ -n "$APPEX_PROVISION" ]]; then
    SIGN_ARGS+=(--appex-provision "$APPEX_PROVISION")
  fi
  exec "$SCRIPT_DIR/sign_notarize_dmg.sh" "${SIGN_ARGS[@]}"
fi

echo "==> Building unsigned DMG"
DMG="$BUILD_ROOT/${ARCHIVE_NAME}.dmg"
"$SCRIPT_DIR/create_dmg.sh" --app "$APP" --output "$DMG" --version "$VERSION"

if [[ -n "${TAURI_SIGNING_PRIVATE_KEY:-}" || -n "${TAURI_SIGNING_PRIVATE_KEY_PATH:-}" ]]; then
  "$SCRIPT_DIR/create_updater_archive.sh" --app "$APP" --output-dir "$UPDATER_DIR" --version "$VERSION" --arch "$ARCH"
fi

"$PYTHON" - "$BUILD_ROOT/build-info.json" "$VERSION" "$ARCH" "$APP" "$DMG" "$MAIN_EXEC" <<'PY'
import json
import sys
from pathlib import Path

destination, version, arch, app, dmg, main_exec = sys.argv[1:7]
info = {
    "version": version,
    "arch": arch,
    "signed": False,
    "notarized": False,
    "app": app,
    "dmg": dmg,
    "main_executable": main_exec,
    "core_executable": "Contents/MacOS/anyshare-core",
    "appex": "Contents/PlugIns/AnyShareNativeMacFileProvider.appex",
    "launch_agent": "Contents/Library/LaunchAgents/com.reedrodliu.anyshare.core.plist",
    "login_item_helper": "Contents/MacOS/anyshare-login-item",
}
Path(destination).write_text(json.dumps(info, indent=2) + "\n", encoding="utf-8")
PY

echo "==> Done (unsigned)"
echo "    app: $APP"
echo "    dmg: $DMG"
echo "    Next (HITL, requires Apple Developer credentials): rebuild with"
echo "      --sign-identity 'Developer ID Application: ... (TEAMID)' --team-id TEAMID"
echo "    or run sign_notarize_dmg.sh on the assembled app."
