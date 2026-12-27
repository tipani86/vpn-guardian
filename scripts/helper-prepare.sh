#!/bin/bash
# Builds and signs the release route-repair helper as the current user and prints its SHA-256.
# Usage: scripts/helper-prepare.sh [codesign-identity]   (default "-": ad hoc, like build-app.sh)
# VPNG_HELPER_OUT=<existing absolute dir> writes there instead of dist/helper (used by build-package.sh).
# Nothing here needs or uses root; the artifact stays a plain user-owned file.
set -euo pipefail
cd "$(dirname "$0")/.."
die() { echo "helper-prepare: $*" >&2; exit 1; }
[[ $(id -u) != 0 ]] || die "run as your user, not root"
[[ $# -le 1 ]] || die "usage: $0 [codesign-identity]"

VERSION="$(<VERSION)" # same derivation as build-app.sh
[[ $VERSION =~ ^([0-9]{1,3})\.([0-9]{1,2})\.([0-9]{1,2})$ ]] || die "VERSION must be MAJOR.MINOR.PATCH (minor, patch < 100)"
BUILD=$(( 10#${BASH_REMATCH[1]} * 10000 + 10#${BASH_REMATCH[2]} * 100 + 10#${BASH_REMATCH[3]} ))
IDENTITY="${1:--}"
LABEL="local.vpnguardian.helper" # = HelperContract.label
DIR="${VPNG_HELPER_OUT:-dist/helper}"
if [[ -n ${VPNG_HELPER_OUT:-} ]]; then
    [[ $DIR == /* && -d $DIR && ! -L $DIR ]] || die "VPNG_HELPER_OUT must be an existing absolute directory"
fi
OUT="$DIR/$LABEL"
if [[ -n ${VPNG_HELPER_OUT:-} && ( -e $OUT || -L $OUT ) ]]; then die "staging destination must be empty"; fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
# The version lives in an Info.plist linked into __TEXT,__info_plist, so it is covered by the signature and
# readable without running the root binary. A fresh path per run also forces SwiftPM to relink.
cat > "$WORK/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleIdentifier</key><string>${LABEL}</string>
    <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
    <key>CFBundleName</key><string>VPN Guardian route helper</string>
    <key>CFBundleShortVersionString</key><string>${VERSION}</string>
    <key>CFBundleVersion</key><string>${BUILD}</string>
</dict>
</plist>
PLIST
plutil -lint -s "$WORK/Info.plist"

swift build -c release --product VPNGuardianHelper \
    -Xlinker -sectcreate -Xlinker __TEXT -Xlinker __info_plist -Xlinker "$WORK/Info.plist"
BIN="$(swift build -c release --show-bin-path)/VPNGuardianHelper"
[[ ! -L $DIR ]] || die "$DIR is a symlink; refusing"
mkdir -p "$DIR"
rm -f "$OUT"
cp "$BIN" "$OUT"
codesign --force --sign "$IDENTITY" --identifier "$LABEL" --options runtime --timestamp=none "$OUT"
codesign --verify --strict --verbose=1 "$OUT"
codesign --display --verbose=4 "$OUT" 2>&1 | grep '^Info.plist entries=' >/dev/null || die "version Info.plist was not embedded"
SHA="$(shasum -a 256 "$OUT" | cut -c1-64)"
echo "Helper:  $OUT ($VERSION, build $BUILD)"
echo "SHA-256: $SHA"
echo "Manual install: bash scripts/helper-install.sh $OUT $SHA"
