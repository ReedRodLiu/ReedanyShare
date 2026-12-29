#!/usr/bin/env bash
# Creates a compressed DMG containing ReedAnyshare.app and an /Applications symlink.
# Unsigned path: build_unified_app.sh calls this directly.
# Signed path:   sign_notarize_dmg.sh calls this, then signs/notarizes the DMG.
set -euo pipefail

usage() {
  cat <<EOF
Usage: $0 --app PATH/ReedAnyshare.app --output PATH/ReedAnyshare-<version>-<arch>.dmg --version VERSION [--volume-name NAME]

Builds a UDZO DMG from a staging directory that holds a copy of the .app and an
Applications -> /Applications symlink. Existing output is replaced atomically.
EOF
}

APP=""
OUTPUT=""
VERSION=""
VOLUME_NAME=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --app) APP="$2"; shift 2 ;;
    --output) OUTPUT="$2"; shift 2 ;;
    --version) VERSION="$2"; shift 2 ;;
    --volume-name) VOLUME_NAME="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "create_dmg: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ -z "$APP" || -z "$OUTPUT" || -z "$VERSION" ]]; then
  echo "create_dmg: --app, --output and --version are required" >&2
  usage >&2
  exit 2
fi
if [[ ! -d "$APP" || ! -f "$APP/Contents/Info.plist" ]]; then
  echo "create_dmg: not an app bundle: $APP" >&2
  exit 1
fi
if ! command -v hdiutil >/dev/null 2>&1; then
  echo "create_dmg: hdiutil is unavailable (macOS host required)" >&2
  exit 1
fi

APP_NAME="$(basename "$APP")"
VOLUME_NAME="${VOLUME_NAME:-ReedAnyshare $VERSION}"
STAGE="$(mktemp -d "${TMPDIR:-/tmp}/reedanyshare-dmg-stage.XXXXXX")"
cleanup() { rm -rf "$STAGE"; }
trap cleanup EXIT

mkdir -p "$STAGE"
# ditto preserves symlinks, permissions, code signatures, and extended attributes.
ditto "$APP" "$STAGE/$APP_NAME"
ln -s /Applications "$STAGE/Applications"

mkdir -p "$(dirname "$OUTPUT")"
TMP_DMG="${OUTPUT%.dmg}.building.$$.dmg"
rm -f "$TMP_DMG"
hdiutil create \
  -volname "$VOLUME_NAME" \
  -srcfolder "$STAGE" \
  -ov \
  -format UDZO \
  -fs HFS+ \
  "$TMP_DMG" >/dev/null
mv -f "$TMP_DMG" "$OUTPUT"
echo "created DMG: $OUTPUT"
