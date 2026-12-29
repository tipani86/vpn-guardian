# VPN Guardian

VPN Guardian is a native AppKit menu bar app for macOS 13 or later. It runs alongside **Astrill StealthVPN** and the **standalone Tailscale** app and watches how they share the IPv4 routing table. It reports what it sees and, only if you turn it on, makes a few narrow, guarded repairs.

It reports routing state. It is not a VPN, a kill switch or leak protection, and it guarantees nothing.

## Download (v1.0.2)

Release page: https://github.com/tipani86/vpn-guardian/releases/tag/v1.0.2

| Asset | What it is |
| --- | --- |
| `VPN-Guardian-1.0.2.pkg` | Installer: the app, the optional route helper and the maintenance utility |
| `VPN-Guardian-1.0.2.zip` | The app alone, as a **monitor-only** edition |
| `SHA256SUMS` | SHA-256 checksums for both files |

**The release files are built for one architecture (the build Mac's), not universal; v1.0.0 was Intel (x86_64) only.** On Apple Silicon, build from source on that Mac (see [Build and test](#build-and-test)). The build script only builds for the Mac it runs on.

Check the downloads before you open them. Run this in the folder that holds the release files:

```sh
shasum -a 256 -c SHA256SUMS
```

### Signing and Gatekeeper

The app and helper have ad hoc signatures, the `.pkg` is unsigned, and Apple has not notarized anything in this release, so macOS may block it. Open an item only if you trust where it came from and its checksum matches. To open a blocked item, use Apple's approval for that one item: try to open it once, then go to **System Settings › Privacy & Security** and choose **Open Anyway** for that item (Apple's guide "Safely open apps on your Mac" explains this). Approve only the file you checked.

## Requirements

- macOS 13 Ventura or later
- Astrill StealthVPN at `/Applications/Astrill.app`
- Tailscale's standalone build at `/Applications/Tailscale.app`. The route binding setting below uses the standalone build's files.

## Install and get started

1. Download the `.pkg` and `SHA256SUMS` from the release page. The checksum command above expects both the `.pkg` and `.zip` to be present.
2. Quit any running VPN Guardian. Open the package while logged in at the Mac's screen, and approve macOS Installer's administrator prompt. This installs the app and registers its helper; it does not turn on automatic repairs.
3. Open **VPN Guardian** from **Applications**. Its icon appears in the menu bar, not the Dock. Review **Welcome & Setup…**, and enable only the optional features you want.
4. With Astrill and Tailscale connected, choose **Check Now**. If the route-binding prerequisite is needed and not already configured, use **Tailscale Route Binding…** and restart Tailscale yourself afterwards. DNS must already work; Guardian does not change it.

For observation without a system helper, unzip the monitor-only edition instead. Keep the two editions in different folders; both bundles are named `VPN Guardian.app`.

## Editions

| | Installer package | Plain ZIP |
| --- | --- | --- |
| Bundle ID | `local.vpnguardian` | `local.vpnguardian.monitor` (its own preferences) |
| Monitoring, notifications, launch at login, private HTTPS check | Yes | Yes |
| Repair Now, Reconnect Tailscale, Automatic Self-Healing | Yes, off until you turn them on | No |
| Tailscale Route Binding, Uninstall menu item | Yes | No |
| Route helper | Installed and used | Never used, even if it is installed on the Mac |

The ZIP edition is always monitor-only. It cannot reach any repair, helper or administrator code path, whatever is saved in its preferences.

## What it checks

All checks are read-only, and they run only while the app is open:

- **Astrill routes:** looks for the split default routes (`0/1` and `128.0/1` through one tunnel interface) and the Astrill gateway host route, using `netstat -rn -f inet`.
- **Public IPv4 through the tunnel:** sends one HTTPS request over IPv4 through the Astrill tunnel to `https://www.apple.com/library/test/success.html`. It reads only the status code and throws away the response body.
- **Tailscale:** runs `tailscale status --json` and checks that `100.64.0.0/10` is routed through the Tailscale interface, not through Astrill or a physical interface.
- **Private HTTPS check (optional):** one URL on your tailnet, in the form `https://<node>.<tailnet>.ts.net/…`. The name must resolve to exactly one Tailscale IPv4 address, and its route must go through the Tailscale interface. VPN Guardian then makes one TLS-checked request through that interface and reads only the status code.
- **DNS:** VPN Guardian only observes DNS and never changes it. The setup window shows one yes/no fact taken from `scutil --dns`: whether any resolver is configured.
- **IPv6:** not monitored. The menu always says so.

For every request, `curl` ignores `~/.curlrc` and proxies, follows no redirects and validates TLS.

## Optional actions (installer package only)

Manual repairs ask for confirmation. Automatic repairs require explicitly enabling self-healing first; they do not prompt for each subsequent repair:

- **Repair Now… / Automatic Self-Healing.** VPN Guardian acts only on stable, corroborated evidence, and cooldowns apply. While routes look unhealthy it checks every 15 seconds. It can do three things:
  - ask the root helper to re-add a missing Astrill gateway host route. The helper adds only that one route.
  - ask the root helper to remove a **stray static `100.64/10` route via your router** (for example a VPN's "bypass local networks" exclusion) that takes Tailscale's whole range onto the physical interface. The helper deletes only that exact row: an unscoped, static `100.64/10` whose gateway and interface are the unique physical default route's, while exactly one tunnel interface (Tailscale's) has a `100.64/10` address and no physical interface does. Anything else, such as a hotspot's on-link `/10`, an ISP carrier-grade NAT address on your LAN, or smaller routes inside the range, is refused. If Tailscale does not put its own route back by itself, VPN Guardian then reconnects Tailscale once.
  - reconnect Tailscale by running `tailscale down` and then `tailscale up`.

  The helper never touches Astrill's or Tailscale's own routes or settings. The result is checked again before it is reported.
- **When Astrill is off** (no split-default routes and no tunnel interface with an IPv4 address outside `100.64/10`), the status reflects Tailscale alone instead of reporting a route problem. A VPN tunnel that is still up without its routes (for example Astrill disconnected but its tunnel still open) stays a route problem in the status.
- **When Astrill routes no traffic** (off, or disconnected with its tunnel still up), self-healing reconnects Tailscale if, over three checks in a row, Tailscale stays offline, keeps health warnings or has no `100.64/10` route, or a physical interface holds the whole `100.64/10`. A Tailscale still bound to the disconnected tunnel typically shows this way, and a reconnect makes it rebind to the physical network. Each episode gets one reconnect per network, until Tailscale has been online without warnings again. It happens only after a public HTTPS check bound to the physical default interface succeeds, so a network outage never triggers it.
- **Reconnect Tailscale…** runs `tailscale down` and then `tailscale up`. It runs only while Astrill looks healthy, or routes no traffic with the internet reachable directly, and at most once every 2 minutes.
- **Tailscale Route Binding…**: see [below](#tailscale-route-binding).

VPN Guardian never controls Astrill. **Open Astrill** only opens the Astrill app.

## First run

After the first check, the bundled app opens **Welcome & Setup**. The window lists:

- whether Astrill and Tailscale are installed
- the gateway route state
- the helper status
- whether DNS resolvers are configured
- that IPv6 is not monitored
- the route binding state

The optional choices are launch at login, notifications on continued failure, automatic self-healing (installer package only) and the private HTTPS check. They all start off. A choice you already turned on shows as checked and locked. Nothing changes until you choose **Apply Selected**, and self-healing still asks you to confirm. Saved choices carry over across upgrades, because the installer never touches preferences. You can open the window again from **Welcome & Setup…**.

## Privacy, permissions and network

- **No telemetry.** The source contains no analytics or crash reporting. The app makes network requests only for the HTTPS checks above (with Astrill off, the public check is bound to the physical interface instead) and for update checks.
- **Update checks.** **Check for Updates…** reads the latest release's tag from `https://api.github.com/repos/tipani86/vpn-guardian/releases/latest`; GitHub sees your IP address. **Check for Updates Automatically** (off by default) does the same at most once a day. If a newer version exists, the menu offers **Open Release Page**. VPN Guardian never downloads or installs anything: check the files against `SHA256SUMS`, quit VPN Guardian, then run the installer yourself.
- **Commands it runs:** read-only `netstat`, `ifconfig`, `ps`, `route -n get`, `dscacheutil`, `scutil --dns`, `curl` and `tailscale status --json`. If you turn on the optional actions, it can also run `tailscale down`/`up` and send route repair requests to the helper, which runs only `route -n add -host …` or `route -n delete -net 100.64.0.0/10 <router>`.
- **Private URL.** URLs that contain a user name, password, query string or fragment are rejected. Don't put credentials or secrets in the URL. The URL is stored in the app's preferences.
- **Diagnostics.** **Copy Diagnostic Summary** leaves out addresses, hostnames, URLs and raw command output. The Recent Activity list is kept in memory only.
- **Permissions:**
  - Notifications are requested only when you turn them on.
  - Launch at login uses `SMAppService`. macOS may ask you to approve it in **System Settings › General › Login Items**.
  - Route Binding and Uninstall each ask for your administrator password.
- **The helper** runs as root. launchd starts it on demand for a repair request; after activation it may stay idle waiting for more requests. It accepts requests only from the one user ID it was installed for, not exclusively from a code-signed app.

## What the installer does

The installer package adds:

- `/Applications/VPN Guardian.app`
- `/Library/PrivilegedHelperTools/local.vpnguardian.helper`, the route helper
- `/Library/LaunchDaemons/local.vpnguardian.helper.plist`, the helper's launchd job. It runs only on demand, with no `RunAtLoad` or `KeepAlive`.
- `/Library/PrivilegedHelperTools/local.vpnguardian.maintenance`, the maintenance utility
- a root-only state folder, `/private/var/db/local.vpnguardian`
- the package receipt `local.vpnguardian.pkg`

The installer:

- authorizes the user who is actually logged in at the Mac's screen. That is not necessarily the account that ran Installer or `sudo`, and installing from the login window is refused.
- keeps the existing authorized user ID when it upgrades a helper. That includes a helper installed with `scripts/helper-install.sh`.
- refuses, before changing anything, if:
  - VPN Guardian is running
  - the package would be a downgrade
  - the target is not the startup disk
  - anything at the install paths is not VPN Guardian's
- checks the hash and signature of what it installed.
- never launches the app or changes DNS, Tailscale, network settings, login items or preferences.

## Tailscale route binding

This optional setting is `TS_BIND_TO_INTERFACE_BY_ROUTE=true`, stored in the standalone Tailscale environment file:

```
/private/var/root/Library/Containers/io.tailscale.ipn.macsys.network-extension/Data/tailscaled-env.txt
```

To use it, choose **Tailscale Route Binding…**, then **Check Status…** or **Enable…**. Each one asks for your administrator password, because the file is root-only. Even the read-only status check needs it.

- **Enable** creates the file only if it does not exist yet. The new file holds just that one line, and VPN Guardian records the file's identity in its state folder.
- If the file already exists, VPN Guardian reports it as `enabled` or `conflict` and never edits or takes ownership of it. That includes a file that already holds exactly this setting.
- A change takes effect only after Tailscale restarts. **Restart Tailscale yourself after any change**, because VPN Guardian never restarts it.

## Uninstall

**From the menu:** choose **Uninstall VPN Guardian…**. It is available in the copy the installer put in `/Applications`.

- You can also choose to clear preferences, and to revert the route binding if VPN Guardian created it.
- macOS asks for an administrator password.
- VPN Guardian unregisters its login item, removes its files and quits.

**Offline, from Terminal:** quit VPN Guardian first, then run one of:

```sh
sudo /Library/PrivilegedHelperTools/local.vpnguardian.maintenance uninstall
sudo /Library/PrivilegedHelperTools/local.vpnguardian.maintenance uninstall-revert
```

- Each item is removed only after the utility checks that it belongs to VPN Guardian. Anything else is left alone.
- **`uninstall`** leaves the route binding file as it is. It also deletes the record that VPN Guardian created that file, so later reverts can't remove it and you need to check it yourself.
- **`uninstall-revert`** also removes the binding file, but only if VPN Guardian created it and it is still the same, unchanged file.
- **Replies:**
  - `removed`: everything was removed.
  - `kept`: everything was removed, but the binding file was left because VPN Guardian didn't create it or it has changed.
  - `partial`: some items were left in place. The utility and state folder stay so you can check them and run the command again.
  - `unavailable`: removal was refused or could not be verified. If a command failed without a reply, check what remains before retrying.
- **Login item and preferences.** Offline uninstall changes neither. Turn off **Launch at Login** before you uninstall, or remove the entry in **System Settings › General › Login Items** afterwards. To remove preferences, run `defaults delete local.vpnguardian`.
- **ZIP edition:** it installs nothing. Quit it, delete the app, and if you like run `defaults delete local.vpnguardian.monitor`.

## Upgrades and recovery

Rollback after a failed upgrade is best effort:

- **Before replacing anything**, the installer saves root-only copies of the installed app, helper, job and utility in `/private/var/db/local.vpnguardian/upgrade`.
- **If the upgrade succeeds**, it deletes those copies.
- **If postinstall fails**, it tries to restore them. If it can't restore everything, the copies stay where they are.
- **If a first install fails**, there is nothing to restore. Remove the leftover files with `sudo /Library/PrivilegedHelperTools/local.vpnguardian.maintenance uninstall`.
- **If the install is cut off** (for example power loss or a forced quit), the backup folder can stay behind. While it exists, the installer refuses to run again and the maintenance utility answers `unavailable` to every command. Recovery is manual:
  1. With administrator rights, compare the saved copies with what is installed.
  2. Restore what you need.
  3. Only then remove the folder.

  **Do not delete the backup folder without checking it first.** It may hold the only copy of your previous version.

## Limitations

- IPv4 only. IPv6 is not monitored.
- It is not a VPN, kill switch, firewall or leak guarantee.
- It works only while the app is open.
- After a network switch you may need to reconnect Astrill yourself.
- Astrill detection is based on observed behavior: a tunnel interface in `198.18.0.0/15` and the app at `/Applications/Astrill.app`. Other Astrill setups may show as "Needs attention" or "Ambiguous".
- The private check only supports HTTPS on `*.ts.net`.

## Build and test

Everything needs only the Xcode Command Line Tools:

```sh
swift build -c release
bash scripts/test-clt.sh            # core tests with the Command Line Tools only (small XCTest shim, no Xcode)
python3 scripts/test-packaging.py   # offline, non-root fixture tests of the maintenance utility
bash scripts/build-package.sh      # ad hoc signatures, unsigned installer
python3 scripts/verify-release.py  # inspect assets without installing or running their payloads
```

`build-package.sh` writes `VPN-Guardian-<version>.pkg`, `VPN-Guardian-<version>.zip` and `SHA256SUMS` to `dist/release/`. If any of them already exists, it stops.

| Argument | Default | Effect |
| --- | --- | --- |
| `codesign-identity` | `-` (ad hoc) | Signs the app and the helper |
| `installer-identity` | none | A "Developer ID Installer" identity; with it, `productsign` signs the `.pkg` |

Neither argument notarizes anything. `scripts/build-app.sh` builds just the app into `dist/candidate/`. `"/Applications/VPN Guardian.app/Contents/MacOS/VPNGuardian" --check` prints the sanitized summary once and exits.

## Testing status

No live installer or uninstaller run was part of the release checks for v1.0.0, v1.0.1 or v1.0.2. The helper's new `100.64/10` removal is covered by fixture tests and a read-only check against one real routing table; the delete itself has not been run on a real system. Neither the package's preinstall and postinstall scripts nor the uninstall commands have been run on a real system.

`scripts/test-packaging.py` runs a modified copy of the maintenance utility as a normal user inside a temporary folder:

- every system path points into that folder.
- `id`, `chown`, `launchctl`, `pkgutil` and `codesign` are fakes.

It is **not** a test of the privileged installer.

## License

VPN Guardian is available under the [MIT License](LICENSE), copyright © 2026 Tianyi Pan. The same license notice is included in the app bundles and installer.
