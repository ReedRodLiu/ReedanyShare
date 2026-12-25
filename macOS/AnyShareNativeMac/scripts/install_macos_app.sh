#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONFIG="${CONFIGURATION:-Release}"
DERIVED="${DERIVED_DATA_PATH:-$ROOT/DerivedData}"
APP_NAME="AnyShareNativeMacPrototype.app"
SOURCE_APP="$DERIVED/Build/Products/$CONFIG/$APP_NAME"
TARGET_DIR="${TARGET_DIR:-/Applications}"
TARGET_APP="$TARGET_DIR/$APP_NAME"
APPLY=0
DRY_RUN=1
ALLOW_UNSIGNED=0
STOP_RUNNING=1

usage() {
  cat <<EOF
Usage: $0 [--apply] [--allow-unsigned] [--no-stop] [--target-dir DIR] [--derived-data PATH] [--config Release|Debug]

By default this is a dry run and only prints the planned install/upgrade actions.
Use --apply to stop the running app, back up an existing app, install the signed app,
refresh LaunchServices/PlugInKit registration, and verify the installed signature/version.
Signed builds are required unless --allow-unsigned is passed (unsigned builds cannot load
their embedded File Provider extension reliably).
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --apply) APPLY=1; DRY_RUN=0; shift ;;
    --allow-unsigned) ALLOW_UNSIGNED=1; shift ;;
    --no-stop) STOP_RUNNING=0; shift ;;
    --target-dir) TARGET_DIR="$2"; TARGET_APP="$TARGET_DIR/$APP_NAME"; shift 2 ;;
    --derived-data) DERIVED="$2"; SOURCE_APP="$DERIVED/Build/Products/$CONFIG/$APP_NAME"; shift 2 ;;
    --config) CONFIG="$2"; SOURCE_APP="$DERIVED/Build/Products/$CONFIG/$APP_NAME"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage; exit 2 ;;
  esac
done

if [[ ! -d "$SOURCE_APP" ]]; then
  echo "Source app not found: $SOURCE_APP" >&2
  echo "Build first: macOS/AnyShareNativeMac/scripts/build_macos_app.sh --signed --team <TEAM_ID> --derived-data <PATH>" >&2
  exit 1
fi
if [[ ! -d "$SOURCE_APP/Contents/PlugIns/AnyShareNativeMacFileProvider.appex" ]]; then
  echo "Source app is missing its File Provider extension: $SOURCE_APP" >&2
  exit 1
fi

SOURCE_VERSION="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$SOURCE_APP/Contents/Info.plist" 2>/dev/null || echo unknown)"
SOURCE_BUILD="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' "$SOURCE_APP/Contents/Info.plist" 2>/dev/null || echo unknown)"

SIGNATURE_VALID=0
if codesign --verify --deep --strict "$SOURCE_APP" >/dev/null 2>&1; then
  SIGNATURE_VALID=1
fi

echo "Planned install/upgrade:"
echo "  source: $SOURCE_APP"
echo "  target: $TARGET_APP"
echo "  version: $SOURCE_VERSION (build $SOURCE_BUILD)"
if [[ -d "$TARGET_APP" ]]; then
  TARGET_VERSION="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$TARGET_APP/Contents/Info.plist" 2>/dev/null || echo unknown)"
  echo "  existing target version: $TARGET_VERSION"
fi
echo "  signature valid: $([[ $SIGNATURE_VALID -eq 1 ]] && echo yes || echo no)"
echo "  apply: $([[ $APPLY -eq 1 ]] && echo yes || echo no)"

if [[ $SIGNATURE_VALID -ne 1 && $ALLOW_UNSIGNED -ne 1 ]]; then
  echo "Refusing unsigned/invalid app. Build with --signed or pass --allow-unsigned for a dry-run-only fixture." >&2
  exit 1
fi
if [[ $DRY_RUN -eq 1 ]]; then
  echo "Dry run only. Re-run with --apply to install/upgrade."
  exit 0
fi

if [[ $STOP_RUNNING -eq 1 ]]; then
  echo "Stopping running AnyShareNativeMacPrototype app instances..."
  osascript -e 'tell application "AnyShareNativeMacPrototype" to quit' >/dev/null 2>&1 || true
  pkill -f "/AnyShareNativeMacPrototype.app/Contents/MacOS/AnyShareNativeMacPrototype" >/dev/null 2>&1 || true
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    if ! pgrep -f "/AnyShareNativeMacPrototype.app/Contents/MacOS/" >/dev/null 2>&1; then
      break
    fi
    sleep 0.3
  done
fi

mkdir -p "$TARGET_DIR"
BACKUP=""
if [[ -d "$TARGET_APP" ]]; then
  BACKUP="$TARGET_DIR/${APP_NAME}.backup.$(date +%Y%m%d%H%M%S)"
  echo "Backing up existing app to: $BACKUP"
  /usr/bin/ditto "$TARGET_APP" "$BACKUP"
fi

if [[ -f "$TARGET_APP/Contents/PlugIns/AnyShareNativeMacFileProvider.appex/Contents/Info.plist" ]]; then
  pluginkit -r "$TARGET_APP/Contents/PlugIns/AnyShareNativeMacFileProvider.appex" >/dev/null 2>&1 || true
fi

echo "Copying new app..."
rm -rf "$TARGET_APP"
/usr/bin/ditto "$SOURCE_APP" "$TARGET_APP"

INSTALLED_VERSION="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$TARGET_APP/Contents/Info.plist" 2>/dev/null || echo unknown)"
if [[ "$INSTALLED_VERSION" != "$SOURCE_VERSION" ]]; then
  echo "Installed version mismatch: $INSTALLED_VERSION != $SOURCE_VERSION" >&2
  exit 1
fi
if [[ $SIGNATURE_VALID -eq 1 ]]; then
  codesign --verify --deep --strict "$TARGET_APP"
fi

LSREGISTER="/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister"
if [[ -x "$LSREGISTER" ]]; then
  "$LSREGISTER" -f "$TARGET_APP" >/dev/null 2>&1 || true
fi
pluginkit -a "$TARGET_APP/Contents/PlugIns/AnyShareNativeMacFileProvider.appex" >/dev/null 2>&1 || true

echo "Installed $TARGET_APP (version $SOURCE_VERSION, build $SOURCE_BUILD)"
if [[ -n "$BACKUP" ]]; then
  echo "Rollback backup retained at: $BACKUP"
fi
echo "Note: user File Provider domain state and app preferences are not removed by this upgrade."
