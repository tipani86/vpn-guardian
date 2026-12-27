#!/bin/bash
# Builds and signs the release route-repair helper as the current user and prints its SHA-256.
# Usage: scripts/helper-prepare.sh [codesign-identity]   (default "-": ad hoc, like build-app.sh)
# Nothing here needs or uses root; the artifact stays a plain user-owned file under dist/helper/.
set -euo pipefail
cd "$(dirname "$0")/.."
die() { echo "helper-prepare: $*" >&2; exit 1; }
[[ $(id -u) != 0 ]] || die "run as your user, not root"
[[ $# -le 1 ]] || die "usage: $0 [codesign-identity]"

IDENTITY="${1:--}"
LABEL="local.vpnguardian.helper" # = HelperContract.label
OUT="dist/helper/$LABEL"

swift build -c release --product VPNGuardianHelper
BIN="$(swift build -c release --show-bin-path)/VPNGuardianHelper"
mkdir -p dist/helper
rm -f "$OUT"
cp "$BIN" "$OUT"
codesign --force --sign "$IDENTITY" --identifier "$LABEL" --options runtime --timestamp=none "$OUT"
codesign --verify --strict --verbose=1 "$OUT"
SHA="$(shasum -a 256 "$OUT" | cut -c1-64)"
echo "Helper:  $OUT"
echo "SHA-256: $SHA"
echo "Manual install: bash scripts/helper-install.sh $OUT $SHA"
