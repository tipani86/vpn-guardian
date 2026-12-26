#!/bin/bash
# Builds an ad hoc signed, status-bar-only (LSUIElement) app at "dist/VPN Guardian.app".
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION="0.1.0"
BUILD="1"
APP="dist/VPN Guardian.app"

swift build -c release --product VPNGuardian
BIN="$(swift build -c release --show-bin-path)/VPNGuardian"

rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BIN" "$APP/Contents/MacOS/VPNGuardian"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
if swift scripts/make-icon.swift "$WORK/AppIcon.iconset" \
    && iconutil -c icns "$WORK/AppIcon.iconset" -o "$APP/Contents/Resources/AppIcon.icns"; then
    echo "Icon generated"
else
    echo "warning: icon generation failed; continuing without an icon" >&2
fi

cat > "$APP/Contents/Info.plist" <<PLIST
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
plutil -lint "$APP/Contents/Info.plist"

codesign --force --sign - --timestamp=none "$APP"
codesign --verify --strict --verbose=1 "$APP"
echo "Built $APP"
