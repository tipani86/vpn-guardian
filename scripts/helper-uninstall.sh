#!/bin/bash
# Manual, offline uninstall of the route-repair helper. Removes only the helper's own plist and binary after
# checking they are this helper's; leaves routes, app settings and /Library/PrivilegedHelperTools alone.
# Usage: scripts/helper-uninstall.sh
set -euo pipefail
die() { echo "helper-uninstall: $*" >&2; exit 1; }
[[ $(id -u) != 0 ]] || die "run as your user; sudo is invoked once for the privileged step"
[[ $# -eq 0 ]] || die "usage: $0 (no arguments)"

IFS= read -r -d '' ROOT_SCRIPT <<'ROOT' || true
set -euo pipefail
umask 077
trap '' INT TERM HUP
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
LABEL=local.vpnguardian.helper
BIN=/Library/PrivilegedHelperTools/$LABEL
PLIST=/Library/LaunchDaemons/$LABEL.plist
die() { echo "helper-uninstall (root): $*" >&2; exit 1; }
present() { [[ -e $1 || -L $1 ]]; }
rootfile() { [[ -f $1 && ! -L $1 && $(stat -f %u "$1") == 0 ]]; }
ours_plist() {
    rootfile "$PLIST" && [[ $(plutil -extract Label raw -o - "$PLIST") == "$LABEL" ]] &&
        [[ $(plutil -extract ProgramArguments.0 raw -o - "$PLIST") == "$BIN" ]]
}
ours_bin() { rootfile "$BIN" && codesign --display --verbose=2 "$BIN" 2>&1 | grep -Fx "Identifier=$LABEL" >/dev/null; }

[[ $# -eq 0 ]] || die "bad arguments"
# Check everything before changing anything.
for d in /Library /Library/LaunchDaemons /Library/PrivilegedHelperTools; do
    [[ -d $d && ! -L $d && $(stat -f %u "$d") == 0 ]] &&
        (( (8#$(stat -f %Lp "$d") & 8#022) == 0 )) || die "untrusted directory: $d"
done
if present "$PLIST"; then ours_plist || die "$PLIST is not this helper's; left untouched"; fi
if present "$BIN"; then ours_bin || die "$BIN is not this helper's; left untouched"; fi
if launchctl print "system/$LABEL" >/dev/null 2>&1; then
    present "$PLIST" || die "system/$LABEL is loaded without $PLIST; left untouched"
    launchctl bootout "system/$LABEL"
fi
if present "$PLIST"; then rm "$PLIST"; fi
if present "$BIN"; then rm "$BIN"; fi
echo "Removed $LABEL. Existing routes and app settings were left as they are."
ROOT

echo "Uninstalling local.vpnguardian.helper; sudo will ask for your password."
/usr/bin/sudo /bin/bash -c "$ROOT_SCRIPT" helper-uninstall < /dev/null
