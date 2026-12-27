#!/bin/bash
# Builds the release from VERSION into dist/release/:
#   VPN-Guardian-<version>.pkg  installs /Applications/VPN Guardian.app and the on-demand route helper
#   VPN-Guardian-<version>.zip  the same signed app alone (without the helper it runs monitor-only)
# Usage: scripts/build-package.sh [codesign-identity [installer-identity]]
#   codesign-identity   default "-" (ad hoc), passed to build-app.sh and helper-prepare.sh
#   installer-identity  optional "Developer ID Installer: ..." for productsign; without it the .pkg is unsigned
#                       and Gatekeeper treats it as such (nothing here clears quarantine or bypasses Gatekeeper)
# Runs as your user and stages everything in a private temp dir: dist/candidate, dist/helper, installed and
# running copies are never touched, and existing release artifacts are never overwritten. Root code runs only
# later, inside Installer: packaging/scripts/{preinstall,postinstall} with this build's values filled in.
set -euo pipefail
cd "$(dirname "$0")/.."
die() { echo "build-package: $*" >&2; exit 1; }
[[ $(id -u) != 0 ]] || die "run as your user, not root"
[[ $# -le 2 ]] || die "usage: $0 [codesign-identity [installer-identity]]"
IDENTITY="${1:--}"
INSTALLER_ID="${2:-}"

VERSION="$(<VERSION)" # same derivation as build-app.sh
[[ $VERSION =~ ^([0-9]{1,3})\.([0-9]{1,2})\.([0-9]{1,2})$ ]] || die "VERSION must be MAJOR.MINOR.PATCH (minor, patch < 100)"
BUILD=$(( 10#${BASH_REMATCH[1]} * 10000 + 10#${BASH_REMATCH[2]} * 100 + 10#${BASH_REMATCH[3]} ))
ARCH="$(uname -m)" # swift build makes host-only binaries, so the package is limited to this architecture
[[ $ARCH == arm64 || $ARCH == x86_64 ]] || die "unsupported host architecture $ARCH"
LABEL="local.vpnguardian.helper" # = HelperContract.label
PKGID="local.vpnguardian.pkg"     # stable receipt identifier
OUT="dist/release"
PKG="$OUT/VPN-Guardian-$VERSION.pkg"
ZIP="$OUT/VPN-Guardian-$VERSION.zip"
for p in dist "$OUT"; do [[ ! -L $p ]] || die "$p is a symlink; refusing"; done
for p in "$PKG" "$ZIP"; do [[ ! -e $p && ! -L $p ]] || die "$p already exists; move it aside first"; done

# preinstall and postinstall each carry the same checks; refuse to ship them drifted apart.
common() { sed -n '/^# BEGIN COMMON/,/^# END COMMON/p' "packaging/scripts/$1"; }
[[ -n $(common preinstall) && $(common preinstall) == "$(common postinstall)" ]] ||
    die "the COMMON blocks of packaging/scripts/preinstall and postinstall differ"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir "$WORK/app" "$WORK/helper" "$WORK/root" "$WORK/scripts" "$WORK/pkgs" "$WORK/resources"
VPNG_APP_OUT="$WORK/app" bash scripts/build-app.sh "$IDENTITY"
VPNG_HELPER_OUT="$WORK/helper" bash scripts/helper-prepare.sh "$IDENTITY"

# Payload root; directory modes match the system folders so installing never loosens them.
R="$WORK/root"
mkdir -m 775 "$R/Applications"
mkdir -m 755 "$R/Library" "$R/Library/PrivilegedHelperTools"
A="$R/Applications/VPN Guardian.app"
H="$R/Library/PrivilegedHelperTools/$LABEL"
ditto "$WORK/app/VPN Guardian.app" "$A"
cp "$WORK/helper/$LABEL" "$H"
chmod 555 "$H"
codesign --verify --strict "$A"
codesign --verify --strict "$H"
[[ $(plutil -extract CFBundleShortVersionString raw -o - "$A/Contents/Info.plist") == "$VERSION" &&
   $(plutil -extract CFBundleVersion raw -o - "$A/Contents/Info.plist") == "$BUILD" ]] || die "app version is not $VERSION ($BUILD)"
for b in "$A/Contents/MacOS/VPNGuardian" "$H"; do
    [[ $(lipo -archs "$b") == "$ARCH" ]] || die "$b is not $ARCH-only"
done
[[ -z $(find "$A" -type l) ]] || die "the app bundle contains symlinks; postinstall would refuse it"
HELPER_SHA="$(shasum -a 256 "$H" | cut -c1-64)"

for s in preinstall postinstall; do
    sed -e "s/@BUILD@/$BUILD/" -e "s/@HELPER_SHA256@/$HELPER_SHA/" "packaging/scripts/$s" > "$WORK/scripts/$s"
    ! grep -q '@[A-Z0-9_]*@' "$WORK/scripts/$s" || die "unfilled placeholder in $s"
    bash -n "$WORK/scripts/$s"
    chmod 755 "$WORK/scripts/$s"
done

# The app must land exactly at /Applications/VPN Guardian.app: never relocated to another copy with its ID.
pkgbuild --analyze --root "$R" "$WORK/component.plist"
BUNDLE="$(plutil -extract 0.RootRelativeBundlePath raw -o - "$WORK/component.plist")"
[[ ${BUNDLE#./} == "Applications/VPN Guardian.app" ]] || die "unexpected bundle in payload: $BUNDLE"
! plutil -extract 1 xml1 -o - "$WORK/component.plist" >/dev/null 2>&1 || die "payload has more than one bundle"
plutil -replace 0.BundleIsRelocatable -bool NO "$WORK/component.plist"
pkgbuild --root "$R" --component-plist "$WORK/component.plist" --scripts "$WORK/scripts" \
    --identifier "$PKGID" --version "$VERSION" --install-location / --ownership recommended \
    "$WORK/pkgs/VPN-Guardian-component.pkg"

cp packaging/resources/Welcome.txt packaging/resources/Conclusion.txt "$WORK/resources/"
cat > "$WORK/distribution.xml" <<XML
<?xml version="1.0" encoding="utf-8"?>
<installer-gui-script minSpecVersion="2">
    <title>VPN Guardian $VERSION</title>
    <welcome file="Welcome.txt" mime-type="text/plain"/>
    <conclusion file="Conclusion.txt" mime-type="text/plain"/>
    <options customize="never" hostArchitectures="$ARCH"/>
    <domains enable_anywhere="false" enable_currentUserHome="false" enable_localSystem="true"/>
    <volume-check><allowed-os-versions><os-version min="13.0"/></allowed-os-versions></volume-check>
    <choices-outline><line choice="default"><line choice="$PKGID"/></line></choices-outline>
    <choice id="default"/>
    <choice id="$PKGID" visible="false"><pkg-ref id="$PKGID"/></choice>
    <pkg-ref id="$PKGID" version="$VERSION" onConclusion="none">VPN-Guardian-component.pkg</pkg-ref>
</installer-gui-script>
XML
productbuild --distribution "$WORK/distribution.xml" --resources "$WORK/resources" \
    --package-path "$WORK/pkgs" "$WORK/product.pkg"
if [[ -n $INSTALLER_ID ]]; then
    productsign --sign "$INSTALLER_ID" "$WORK/product.pkg" "$WORK/signed.pkg"
    pkgutil --check-signature "$WORK/signed.pkg"
    mv "$WORK/signed.pkg" "$WORK/product.pkg"
fi
MONITOR="$WORK/app/VPN Guardian.app"
plutil -insert GuardianMonitorOnly -bool YES "$MONITOR/Contents/Info.plist"
plutil -replace CFBundleIdentifier -string local.vpnguardian.monitor "$MONITOR/Contents/Info.plist"
codesign --force --sign "$IDENTITY" --timestamp=none "$MONITOR"
codesign --verify --strict "$MONITOR"
ditto -c -k --keepParent "$MONITOR" "$WORK/app.zip"

mkdir -p "$OUT"
mv "$WORK/product.pkg" "$PKG"
mv "$WORK/app.zip" "$ZIP"
shasum -a 256 "$PKG" "$ZIP"
echo "Built $VERSION (build $BUILD, $ARCH); helper SHA-256 $HELPER_SHA."
[[ -n $INSTALLER_ID ]] || echo "Note: $PKG is unsigned; Gatekeeper may block opening it."
