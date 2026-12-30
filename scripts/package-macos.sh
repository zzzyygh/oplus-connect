#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${OUT_DIR:-${ROOT_DIR}/dist}"
APP_NAME="OPLUS Connect.app"
APP_DIR="${OUT_DIR}/${APP_NAME}"
GUI_MANIFEST="${ROOT_DIR}/oplus-connect-gui/Cargo.toml"
ICON_SRC="${ROOT_DIR}/oplus-connect-gui/assets/app-icon.png"
PLIST_SRC="${ROOT_DIR}/macos/Info.plist"
CODESIGN_IDENTITY="${CODESIGN_IDENTITY:--}"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "error: scripts/package-macos.sh must be run on macOS" >&2
  exit 1
fi

plutil -lint "${PLIST_SRC}"

if [[ "${SKIP_BUILD:-0}" != "1" ]]; then
  echo "Building oplus-connect-gui (release)..."
  cargo build --release --locked --manifest-path "${GUI_MANIFEST}"
fi

BIN_PATH="${BIN_PATH:-${ROOT_DIR}/oplus-connect-gui/target/release/oplus-connect-gui}"
if [[ ! -x "${BIN_PATH}" ]]; then
  echo "error: built binary not found at ${BIN_PATH}" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

ICONSET_DIR="${TMP_DIR}/AppIcon.iconset"
mkdir -p "${ICONSET_DIR}"

generate_icon() {
  local size="$1"
  local name="$2"
  sips -z "${size}" "${size}" "${ICON_SRC}" --out "${ICONSET_DIR}/${name}" >/dev/null
}

generate_icon 16   icon_16x16.png
generate_icon 32   icon_16x16@2x.png
generate_icon 32   icon_32x32.png
generate_icon 64   icon_32x32@2x.png
generate_icon 128  icon_128x128.png
generate_icon 256  icon_128x128@2x.png
generate_icon 256  icon_256x256.png
generate_icon 512  icon_256x256@2x.png
generate_icon 512  icon_512x512.png
generate_icon 1024 icon_512x512@2x.png

ICNS_PATH="${TMP_DIR}/AppIcon.icns"
iconutil -c icns "${ICONSET_DIR}" -o "${ICNS_PATH}"

rm -rf "${APP_DIR}"
mkdir -p "${APP_DIR}/Contents/MacOS" "${APP_DIR}/Contents/Resources"
cp "${PLIST_SRC}" "${APP_DIR}/Contents/Info.plist"

# Optionally preserve the locally configured LSEnvironment (device identity /
# auto-accept) from the installed app. Disabled by default so distribution
# builds never silently carry machine-local overrides.
INSTALLED_PLIST="/Applications/OPLUS Connect.app/Contents/Info.plist"
if [[ "${PRESERVE_INSTALLED_LSENVIRONMENT:-0}" == "1" ]]; then
  if [[ -f "${INSTALLED_PLIST}" ]] && /usr/libexec/PlistBuddy -c "Print :LSEnvironment" "${INSTALLED_PLIST}" >/dev/null 2>&1; then
    /usr/bin/python3 - "${INSTALLED_PLIST}" "${APP_DIR}/Contents/Info.plist" <<'PY'
import plistlib
import sys

source, target = sys.argv[1], sys.argv[2]
with open(source, "rb") as handle:
    env = plistlib.load(handle).get("LSEnvironment")
if not env:
    raise SystemExit("LSEnvironment missing from installed Info.plist")
with open(target, "rb") as handle:
    plist = plistlib.load(handle)
plist["LSEnvironment"] = env
with open(target, "wb") as handle:
    plistlib.dump(plist, handle)
print("Preserved LSEnvironment keys: " + ", ".join(sorted(env)))
PY
    plutil -lint "${APP_DIR}/Contents/Info.plist"
  else
    echo "warning: PRESERVE_INSTALLED_LSENVIRONMENT=1 but no LSEnvironment in ${INSTALLED_PLIST}; nothing injected" >&2
  fi
elif [[ -f "${INSTALLED_PLIST}" ]] && /usr/libexec/PlistBuddy -c "Print :LSEnvironment" "${INSTALLED_PLIST}" >/dev/null 2>&1; then
  echo "note: installed LSEnvironment not injected (set PRESERVE_INSTALLED_LSENVIRONMENT=1 to preserve local identity overrides)"
fi

cp "${BIN_PATH}" "${APP_DIR}/Contents/MacOS/oplus-connect-gui"
cp "${ICNS_PATH}" "${APP_DIR}/Contents/Resources/AppIcon.icns"
chmod +x "${APP_DIR}/Contents/MacOS/oplus-connect-gui"

echo "Signing ${APP_DIR} (identity: ${CODESIGN_IDENTITY})..."
codesign --force --deep --sign "${CODESIGN_IDENTITY}" "${APP_DIR}"
codesign --verify --deep --strict --verbose=2 "${APP_DIR}"

echo "Packaged macOS app bundle at: ${APP_DIR}"
