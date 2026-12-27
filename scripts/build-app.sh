#!/bin/bash
# Builds the v1.0 candidate: a signed, status-bar-only (LSUIElement) app at "dist/candidate/VPN Guardian.app".
# Usage: scripts/build-app.sh [codesign-identity]   (default "-": ad hoc)
# Never touches "dist/VPN Guardian.app" or any running copy: everything is assembled, signed and smoke-tested
# in a temporary directory, and only the previous candidate is replaced, and only when it is not running.
set -euo pipefail
cd "$(dirname "$0")/.."
die() { echo "build-app: $*" >&2; exit 1; }
[[ $(id -u) != 0 ]] || die "run as your user, not root"
[[ $# -le 1 ]] || die "usage: $0 [codesign-identity]"

VERSION="1.0.0"
BUILD="2"
IDENTITY="${1:--}"
OUT="dist/candidate"
APP="$OUT/VPN Guardian.app"
LEGACY="dist/VPN Guardian.app"

[[ $APP != "$LEGACY" ]] || die "refusing to build over the existing app"
for p in dist "$OUT" "$APP"; do [[ ! -L $p ]] || die "$p is a symlink; refusing"; done
if pgrep -f "$PWD/$APP/Contents/MacOS/VPNGuardian" >/dev/null; then
    die "the candidate is running; quit it first (the existing app is never touched)"
fi

swift build -c release --product VPNGuardian
BIN="$(swift build -c release --show-bin-path)/VPNGuardian"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
STAGE="$WORK/VPN Guardian.app"
mkdir -p "$STAGE/Contents/MacOS" "$STAGE/Contents/Resources"
cp "$BIN" "$STAGE/Contents/MacOS/VPNGuardian"

if swift scripts/make-icon.swift "$WORK/AppIcon.iconset" \
    && iconutil -c icns "$WORK/AppIcon.iconset" -o "$STAGE/Contents/Resources/AppIcon.icns"; then
    echo "Icon generated"
else
    echo "warning: icon generation failed; continuing without an icon" >&2
fi

# Same bundle identifier as before, so the private endpoint setting carries over.
cat > "$STAGE/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key><string>en</string>
    <key>CFBundleDisplayName</key><string>VPN Guardian</string>
    <key>CFBundleExecutable</key><string>VPNGuardian</string>
    <key>CFBundleIconFile</key><string>AppIcon</string>
    <key>CFBundleIdentifier</key><string>local.vpnguardian</string>
    <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
    <key>CFBundleName</key><string>VPN Guardian</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>CFBundleShortVersionString</key><string>${VERSION}</string>
    <key>CFBundleVersion</key><string>${BUILD}</string>
    <key>LSApplicationCategoryType</key><string>public.app-category.utilities</string>
    <key>LSMinimumSystemVersion</key><string>13.0</string>
    <key>LSUIElement</key><true/>
    <key>NSHighResolutionCapable</key><true/>
    <key>NSHumanReadableCopyright</key><string>Local build</string>
    <key>NSPrincipalClass</key><string>NSApplication</string>
</dict>
</plist>
PLIST
plutil -lint "$STAGE/Contents/Info.plist"

codesign --force --sign "$IDENTITY" --timestamp=none "$STAGE"
codesign --verify --strict --verbose=1 "$STAGE"
# Builds the menu once from synthetic state and exits: no status item, settings, notifications or commands.
"$STAGE/Contents/MacOS/VPNGuardian" --smoke-test

mkdir -p "$OUT"
rm -rf "$APP"
mv "$STAGE" "$APP"
codesign --verify --strict "$APP"
echo "Built $APP ($VERSION). The existing $LEGACY was not modified."
