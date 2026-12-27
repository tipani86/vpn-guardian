#!/bin/bash
# Manual, user-run install of the on-demand root route-repair helper. Nothing runs this automatically.
# Usage: scripts/helper-install.sh <artifact> <expected-sha256>
#
# One privileged transaction: sudo runs only the fixed script embedded below (never a repo path). Root never
# opens the artifact path: its bytes arrive on stdin, land in a root-only staging dir, and must match the
# expected SHA-256 and a valid signature before anything is placed. Any failure rolls back what was placed.
# The plist pins the invoking user's UID (from sudo's SUDO_UID) as the only accepted XPC peer.
set -euo pipefail
die() { echo "helper-install: $*" >&2; exit 1; }
[[ $(id -u) != 0 ]] || die "run as your user; sudo is invoked once for the privileged step"
[[ $# -eq 2 ]] || die "usage: $0 <artifact> <expected-sha256>"
ARTIFACT="$1" SHA="$2"
[[ $SHA =~ ^[0-9a-f]{64}$ ]] || die "expected SHA-256 must be 64 lowercase hex characters"
[[ -f $ARTIFACT && ! -L $ARTIFACT ]] || die "artifact must be a regular file, not a symlink"
[[ $(shasum -a 256 < "$ARTIFACT" | cut -c1-64) == "$SHA" ]] || die "artifact does not match the expected SHA-256"

IFS= read -r -d '' ROOT_SCRIPT <<'ROOT' || true
set -euo pipefail
umask 077
trap '' INT TERM HUP # bounded steps; failures still roll back via the EXIT trap
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
LABEL=local.vpnguardian.helper
DIR=/Library/PrivilegedHelperTools
BIN=$DIR/$LABEL
PLIST=/Library/LaunchDaemons/$LABEL.plist
MAX=$((64 << 20))
SHA=${1:-}
OWNER=${SUDO_UID:-}
die() { echo "helper-install (root): $*" >&2; exit 1; }
present() { [[ -e $1 || -L $1 ]]; }
protected() { # real directory, root-owned, not group/other writable
    [[ -d $1 && ! -L $1 && $(stat -f %u "$1") == 0 ]] && (( (8#$(stat -f %Lp "$1") & 8#022) == 0 ))
}
digest() { shasum -a 256 "$1" | cut -c1-64; }

[[ $# -eq 1 && $SHA =~ ^[0-9a-f]{64}$ ]] || die "bad arguments"
[[ $OWNER =~ ^[1-9][0-9]{0,9}$ ]] && (( OWNER < 2147483648 )) || die "no nonroot invoking user"
for d in /Library /Library/LaunchDaemons; do protected "$d" || die "$d is not a protected directory"; done
if ! present "$DIR"; then mkdir -m 755 "$DIR"; chown root:wheel "$DIR"; fi # shared standard dir, kept on uninstall
protected "$DIR" || die "$DIR is not a protected directory"
for p in "$BIN" "$PLIST"; do
    if present "$p"; then die "$p already exists; run helper-uninstall.sh or inspect it"; fi
done
if launchctl print "system/$LABEL" >/dev/null 2>&1; then die "system/$LABEL is already loaded"; fi

STAGE="" PLACED_BIN=0 PLACED_PLIST=0 LOADED=0 DONE=0
cleanup() {
    if (( ! DONE )); then
        if (( LOADED )); then launchctl bootout "system/$LABEL" 2>/dev/null || true; fi
        if (( PLACED_PLIST )); then rm -f "$PLIST" || true; fi
        if (( PLACED_BIN )); then rm -f "$BIN" || true; fi
        echo "helper-install (root): attempted rollback; check installation status" >&2
    fi
    if [[ -n $STAGE ]]; then rm -rf "$STAGE" || true; fi
}
trap cleanup EXIT

STAGE=$(mktemp -d "$DIR/.$LABEL.XXXXXX")
head -c "$MAX" > "$STAGE/helper"
SIZE=$(stat -f %z "$STAGE/helper")
(( SIZE > 0 && SIZE < MAX )) || die "artifact is empty or too large"
[[ $(digest "$STAGE/helper") == "$SHA" ]] || die "staged copy does not match the expected SHA-256"
codesign --verify --strict "$STAGE/helper" || die "staged copy has no valid code signature"
codesign --display --verbose=2 "$STAGE/helper" 2>&1 | grep -Fx "Identifier=$LABEL" >/dev/null || die "unexpected helper identifier"
chown root:wheel "$STAGE/helper"
chmod 555 "$STAGE/helper"

# On demand only: no RunAtLoad or KeepAlive, so launchd starts it when the MachService gets a message.
cat > "$STAGE/plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key><string>$LABEL</string>
    <key>ProgramArguments</key>
    <array><string>$BIN</string><string>--owner-uid</string><string>$OWNER</string></array>
    <key>MachServices</key><dict><key>$LABEL</key><true/></dict>
</dict>
</plist>
PLIST
plutil -lint -s "$STAGE/plist"
chown root:wheel "$STAGE/plist"
chmod 644 "$STAGE/plist"

# ln never replaces an existing path, so a collision since the checks above fails instead of clobbering.
ln "$STAGE/helper" "$BIN"; PLACED_BIN=1
rm "$STAGE/helper"
[[ $(digest "$BIN") == "$SHA" ]] || die "installed helper does not match the expected SHA-256"
ln "$STAGE/plist" "$PLIST"; PLACED_PLIST=1
launchctl bootstrap system "$PLIST"
LOADED=1
DONE=1
echo "Installed $LABEL for UID $OWNER. It starts only when VPN Guardian requests a repair."
ROOT

echo "Installing $ARTIFACT (SHA-256 $SHA); sudo will ask for your password."
/usr/bin/sudo /bin/bash -c "$ROOT_SCRIPT" helper-install "$SHA" < "$ARTIFACT"
