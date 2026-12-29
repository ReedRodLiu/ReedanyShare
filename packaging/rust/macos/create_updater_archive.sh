#!/usr/bin/env bash
# Builds the Tauri updater archive from the FINAL unified ReedAnyshare.app.
#
# Tauri's own `createUpdaterArtifacts` runs during `tauri build --bundles app`,
# before packaging/rust/macos/build_unified_app.sh has assembled the sibling
# core, File Provider appex, LaunchAgent plist, login helper, and stamped
# Info.plist. Its archive would therefore replace the unified app with a
# GUI-only bundle on update. This helper is called after assembly (and after
# Developer ID signing/notarization/stapling when that flow is used) so the
# updater ships the exact unified app, then signs it with the Tauri minisign
# key (`npx tauri signer sign --app-version`).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"

APP=""
OUTPUT_DIR=""
VERSION=""
ARCH=""

usage() {
  cat <<EOF
Usage: $0 --app PATH/ReedAnyshare.app --output-dir DIR --version VERSION --arch arm64|x86_64

Environment:
  TAURI_SIGNING_PRIVATE_KEY        Tauri minisign private key content
  TAURI_SIGNING_PRIVATE_KEY_PATH   Path to a Tauri minisign private key file
  TAURI_SIGNING_PRIVATE_KEY_PASSWORD
                                   Password for the private key, when encrypted
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --app) APP="$2"; shift 2 ;;
    --output-dir) OUTPUT_DIR="$2"; shift 2 ;;
    --version) VERSION="$2"; shift 2 ;;
    --arch) ARCH="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "create_updater_archive: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ -z "$APP" || -z "$OUTPUT_DIR" || -z "$VERSION" || -z "$ARCH" ]]; then
  echo "create_updater_archive: --app, --output-dir, --version and --arch are required" >&2
  usage >&2
  exit 2
fi
case "$ARCH" in
  arm64|x86_64) ;;
  *) echo "create_updater_archive: --arch must be arm64 or x86_64 (got '$ARCH')" >&2; exit 2 ;;
esac
if [[ ! -d "$APP" || ! -f "$APP/Contents/Info.plist" ]]; then
  echo "create_updater_archive: not an app bundle: $APP" >&2
  exit 1
fi
for required in "$APP/Contents/MacOS/anyshare-core" \
  "$APP/Contents/PlugIns/AnyShareNativeMacFileProvider.appex/Contents/Info.plist" \
  "$APP/Contents/Library/LaunchAgents/com.reedrodliu.anyshare.core.plist"; do
  if [[ ! -e "$required" ]]; then
    echo "create_updater_archive: unified app is missing $required; run build_unified_app.sh assembly first" >&2
    exit 1
  fi
done
if ! command -v npx >/dev/null 2>&1; then
  echo "create_updater_archive: npx not found on PATH" >&2
  exit 1
fi
if [[ -z "${TAURI_SIGNING_PRIVATE_KEY:-}" && -z "${TAURI_SIGNING_PRIVATE_KEY_PATH:-}" ]]; then
  echo "create_updater_archive: TAURI_SIGNING_PRIVATE_KEY or TAURI_SIGNING_PRIVATE_KEY_PATH is required" >&2
  exit 1
fi
if [[ -n "${TAURI_SIGNING_PRIVATE_KEY_PATH:-}" ]]; then
  if [[ ! -r "$TAURI_SIGNING_PRIVATE_KEY_PATH" ]]; then
    echo "create_updater_archive: cannot read TAURI_SIGNING_PRIVATE_KEY_PATH: $TAURI_SIGNING_PRIVATE_KEY_PATH" >&2
    exit 1
  fi
  KEY_DIR="$(cd "$(dirname "$TAURI_SIGNING_PRIVATE_KEY_PATH")" && pwd)"
  export TAURI_SIGNING_PRIVATE_KEY_PATH="$KEY_DIR/$(basename "$TAURI_SIGNING_PRIVATE_KEY_PATH")"
fi

mkdir -p "$OUTPUT_DIR"
OUTPUT_DIR="$(cd "$OUTPUT_DIR" && pwd)"
ARCHIVE_NAME="ReedAnyshare-${VERSION}-${ARCH}.app.tar.gz"
ARCHIVE="$OUTPUT_DIR/$ARCHIVE_NAME"
SIGNATURE="$ARCHIVE.sig"
rm -f "$ARCHIVE" "$SIGNATURE"

APP_PARENT="$(cd "$(dirname "$APP")" && pwd)"
APP_NAME="$(basename "$APP")"

echo "==> Creating updater archive from unified app: $APP_NAME ($VERSION, $ARCH)"
# COPYFILE_DISABLE avoids AppleDouble ._ entries; Tauri's Rust tar extractor
# expects exactly one top-level directory (ReedAnyshare.app) and strips it.
COPYFILE_DISABLE=1 tar -czf "$ARCHIVE" -C "$APP_PARENT" "$APP_NAME"
if [[ ! -s "$ARCHIVE" ]]; then
  echo "create_updater_archive: archive was not created: $ARCHIVE" >&2
  exit 1
fi
if ! tar -tzf "$ARCHIVE" | grep -q "^${APP_NAME}/Contents/MacOS/anyshare-core$"; then
  echo "create_updater_archive: archive is missing unified core binary" >&2
  rm -f "$ARCHIVE"
  exit 1
fi
if ! tar -tzf "$ARCHIVE" | grep -q "^${APP_NAME}/Contents/PlugIns/AnyShareNativeMacFileProvider.appex/Contents/Info.plist$"; then
  echo "create_updater_archive: archive is missing File Provider appex" >&2
  rm -f "$ARCHIVE"
  exit 1
fi

echo "==> Signing updater archive with Tauri minisign key (--app-version $VERSION)"
(
  cd "$ROOT/gui"
  npx --no-install tauri signer sign --app-version "$VERSION" "$ARCHIVE"
)
if [[ ! -s "$SIGNATURE" ]]; then
  echo "create_updater_archive: signature file missing after signing: $SIGNATURE" >&2
  exit 1
fi

echo "==> Updater archive ready"
echo "    archive:   $ARCHIVE"
echo "    signature: $SIGNATURE"
