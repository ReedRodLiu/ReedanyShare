#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROJECT="$ROOT/AnyShareNativeMacPrototype.xcodeproj"
SCHEME="AnyShareNativeMacPrototype"
CONFIG="${CONFIGURATION:-Release}"
DERIVED="${DERIVED_DATA_PATH:-$ROOT/DerivedData}"
DESTINATION="${DESTINATION:-platform=macOS,arch=arm64}"
SIGNED=0
TEAM="${DEVELOPMENT_TEAM:-}"

usage() {
  cat <<EOF
Usage: $0 [--debug] [--signed] [--team TEAM_ID] [--derived-data PATH]

Builds the macOS host app and embedded File Provider extension using the existing Xcode project.
By default the build is unsigned (CODE_SIGNING_ALLOWED=NO) for offline verification.
Use --signed (and --team or DEVELOPMENT_TEAM) to produce an Apple Development-signed app
suitable for installing and exercising the embedded File Provider extension.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --debug) CONFIG="Debug"; shift ;;
    --signed) SIGNED=1; shift ;;
    --team) TEAM="$2"; shift 2 ;;
    --derived-data) DERIVED="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage; exit 2 ;;
  esac
done

BUILD_ARGS=(
  -project "$PROJECT"
  -scheme "$SCHEME"
  -configuration "$CONFIG"
  -derivedDataPath "$DERIVED"
  -destination "$DESTINATION"
)
if [[ $SIGNED -eq 1 ]]; then
  if [[ -z "$TEAM" ]]; then
    echo "--signed requires --team TEAM_ID or DEVELOPMENT_TEAM" >&2
    exit 2
  fi
  BUILD_ARGS+=(
    CODE_SIGNING_ALLOWED=YES
    CODE_SIGNING_REQUIRED=YES
    CODE_SIGN_STYLE=Automatic
    DEVELOPMENT_TEAM="$TEAM"
    CODE_SIGN_IDENTITY="Apple Development"
    -allowProvisioningUpdates
  )
else
  BUILD_ARGS+=(CODE_SIGNING_ALLOWED=NO)
fi

echo "Building $SCHEME ($CONFIG, signed=$SIGNED)..."
echo "Project: $PROJECT"
echo "DerivedData: $DERIVED"

xcodebuild "${BUILD_ARGS[@]}" build

APP="$DERIVED/Build/Products/$CONFIG/AnyShareNativeMacPrototype.app"
EXTEX="$APP/Contents/PlugIns/AnyShareNativeMacFileProvider.appex"

echo
echo "Verifying build artifacts..."
test -d "$APP" || { echo "Missing app: $APP" >&2; exit 1; }
test -d "$EXTEX" || { echo "Missing extension: $EXTEX" >&2; exit 1; }

APP_VERSION="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$APP/Contents/Info.plist" 2>/dev/null || true)"
APP_BUILD="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' "$APP/Contents/Info.plist" 2>/dev/null || true)"
EXT_VERSION="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$EXTEX/Contents/Info.plist" 2>/dev/null || true)"

echo "App: $APP"
echo "  CFBundleShortVersionString: ${APP_VERSION:-<missing>}"
echo "  CFBundleVersion: ${APP_BUILD:-<missing>}"
echo "Extension: $EXTEX"
echo "  CFBundleShortVersionString: ${EXT_VERSION:-<missing>}"

if command -v codesign >/dev/null 2>&1; then
  if codesign --verify --deep --strict "$APP" >/dev/null 2>&1; then
    echo "Signature: valid"
    codesign -dv "$APP" 2>&1 | sed 's/^/  /' || true
    codesign --verify --strict "$EXTEX"
  else
    if [[ $SIGNED -eq 1 ]]; then
      echo "Signed build failed code signature verification: $APP" >&2
      exit 1
    fi
    echo "Signature: not signed or verification skipped (expected for unsigned verification build)"
  fi
fi

echo "Build verification passed."
