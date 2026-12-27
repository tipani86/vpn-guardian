#!/bin/bash
# Builds the v1.0 candidate: a signed, status-bar-only (LSUIElement) app at "dist/candidate/VPN Guardian.app".
# Usage: scripts/build-app.sh [codesign-identity]   (default "-": ad hoc)
# VPNG_APP_OUT=<existing absolute dir> builds there instead (build-package.sh stages privately this way).
# Never touches "dist/VPN Guardian.app" or any running copy: everything is assembled, signed and smoke-tested
# in a temporary directory, and only the previous candidate is replaced, and only when it is not running.
set -euo pipefail
cd "$(dirname "$0")/.."
die() { echo "build-app: $*" >&2; exit 1; }
[[ $(id -u) != 0 ]] || die "run as your user, not root"
[[ $# -le 1 ]] || die "usage: $0 [codesign-identity]"

# VERSION is the single marketing version; CFBundleVersion is derived from it (1.0.0 -> 10000), so it is the
# same for every build of a release and grows with each release (earlier candidates used build 2).
VERSION="$(<VERSION)"
[[ $VERSION =~ ^([0-9]{1,3})\.([0-9]{1,2})\.([0-9]{1,2})$ ]] || die "VERSION must be MAJOR.MINOR.PATCH (minor, patch < 100)"
BUILD=$(( 10#${BASH_REMATCH[1]} * 10000 + 10#${BASH_REMATCH[2]} * 100 + 10#${BASH_REMATCH[3]} ))
IDENTITY="${1:--}"
OUT="${VPNG_APP_OUT:-dist/candidate}"
if [[ -n ${VPNG_APP_OUT:-} ]]; then
    [[ $OUT == /* && -d $OUT && ! -L $OUT ]] || die "VPNG_APP_OUT must be an existing absolute directory"
fi
APP="$OUT/VPN Guardian.app"
if [[ -n ${VPNG_APP_OUT:-} && -e $APP ]]; then die "staging destination must be empty"; fi
LEGACY="dist/VPN Guardian.app"

[[ $APP != "$LEGACY" ]] || die "refusing to build over the existing app"
for p in dist "$OUT" "$APP"; do [[ ! -L $p ]] || die "$p is a symlink; refusing"; done
[[ $APP == /* ]] && ABS="$APP" || ABS="$PWD/$APP"
if pgrep -f "$ABS/Contents/MacOS/VPNGuardian" >/dev/null; then
    die "the candidate is running; quit it first (the existing app is never touched)"
fi

swift build -c release --product VPNGuardian
BIN="$(swift build -c release --show-bin-path)/VPNGuardian"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
STAGE="$WORK/VPN Guardian.app"
mkdir -p "$STAGE/Contents/MacOS" "$STAGE/Contents/Resources"
cp "$BIN" "$STAGE/Contents/MacOS/VPNGuardian"
cp LICENSE "$STAGE/Contents/Resources/LICENSE"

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
    <key>NSHumanReadableCopyright</key><string>Copyright © 2026 Tianyi Pan. MIT License.</string>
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
