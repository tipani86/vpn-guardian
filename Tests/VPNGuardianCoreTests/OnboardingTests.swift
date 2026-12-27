#if !CLT_TESTS
import XCTest
@testable import VPNGuardianCore
#else
import Foundation
#endif

// Synthetic inputs only: no prompts, commands, settings or file system access.
private func setupFacts(monitorOnly: Bool = false, maintenance: Bool = true,
                        binding: MaintenanceContract.Reply? = nil) -> SetupFacts {
    let snapshot = Snapshot(date: Date(timeIntervalSince1970: 0), astrill: .healthy(tunnel: "utun4"),
                            tailscale: .running(online: true, healthCount: 0, ipv4: "100.101.102.103"),
                            tailscaleInterface: "utun3", tailscaleRoute: .viaTunnel(interface: "utun3"),
                            probe: .notConfigured, publicIPv4: true)
    return SetupFacts(version: "1.0.0", monitorOnly: monitorOnly, astrillInstalled: true, tailscaleInstalled: false,
                      snapshot: snapshot, helper: .notInstalled, dnsConfigured: true,
                      maintenanceInstalled: maintenance, binding: binding)
}

final class OnboardingTests: XCTestCase {
    func testMonitorOnlyFailsSafeOnEitherMarker() {
        XCTAssertFalse(AppEdition.isMonitorOnly(info: nil, bundleID: nil))
        XCTAssertFalse(AppEdition.isMonitorOnly(info: [AppEdition.monitorOnlyKey: false], bundleID: "local.vpnguardian"))
        XCTAssertTrue(AppEdition.isMonitorOnly(info: [AppEdition.monitorOnlyKey: true], bundleID: "local.vpnguardian"))
        XCTAssertTrue(AppEdition.isMonitorOnly(info: [AppEdition.monitorOnlyKey: NSNumber(value: true)], bundleID: nil))
        XCTAssertTrue(AppEdition.isMonitorOnly(info: [:], bundleID: AppEdition.monitorBundleID))
        XCTAssertEqual(AppEdition.version(info: ["CFBundleShortVersionString": "1.0.0", "CFBundleVersion": "7"]), "1.0.0 (7)")
        XCTAssertEqual(AppEdition.version(info: ["CFBundleShortVersionString": "1.0.0", "CFBundleVersion": "1.0.0"]), "1.0.0")
        XCTAssertTrue(AppEdition.version(info: nil).hasPrefix("unknown"))
    }

    func testDNSIsReducedToABool() {
        let out = Data("resolver #1\n  nameserver[0] : 192.0.2.53\n".utf8)
        XCTAssertEqual(DNSConfiguration.configured(ProcessOutput(status: 0, stdout: out)), true)
        XCTAssertEqual(DNSConfiguration.configured(ProcessOutput(status: 0, stdout: Data("No DNS configuration\n".utf8))), false)
        XCTAssertNil(DNSConfiguration.configured(ProcessOutput(status: 1, stdout: out)))
        XCTAssertNil(DNSConfiguration.configured(ProcessOutput(status: 0, stdout: out, timedOut: true)))
    }

    func testMaintenanceScriptIsFixed() {
        XCTAssertEqual(MaintenanceContract.appleScript(.status),
                       "do shell script \"/Library/PrivilegedHelperTools/local.vpnguardian.maintenance binding-status\" with administrator privileges")
        XCTAssertEqual(MaintenanceContract.appleScript(.enable),
                       "do shell script \"/Library/PrivilegedHelperTools/local.vpnguardian.maintenance binding-enable\" with administrator privileges")
    }

    func testMaintenanceRepliesAreStrictPerCommand() {
        XCTAssertEqual(MaintenanceContract.parse("enabled\n", for: .status), .enabled)
        XCTAssertEqual(MaintenanceContract.parse("absent", for: .status), .absent)
        XCTAssertEqual(MaintenanceContract.parse("conflict", for: .enable), .conflict)
        XCTAssertEqual(MaintenanceContract.parse("changed", for: .enable), .changed)
        XCTAssertEqual(MaintenanceContract.parse("changed", for: .status), .unavailable) // status never changes anything
        XCTAssertEqual(MaintenanceContract.parse("absent", for: .enable), .unavailable)
        for junk in [nil, "", "Enabled", "enabled absent", "enabled\nextra", "error: /etc/x denied"] as [String?] {
            XCTAssertEqual(MaintenanceContract.parse(junk, for: .status), .unavailable, junk ?? "nil")
        }
        for reply in MaintenanceContract.Reply.allCases {
            for command in MaintenanceContract.Command.allCases {
                let text = reply.message(for: command)
                XCTAssertFalse(text.lowercased().contains("protect"), text)
                XCTAssertFalse(text.contains("/"), text) // no paths or raw output
            }
        }
        XCTAssertTrue(MaintenanceContract.Reply.changed.message(for: .enable).contains("never restarts Tailscale"))
    }

    func testRevertAndUninstallRepliesAreStrictPerCommand() {
        XCTAssertEqual(MaintenanceContract.appleScript(.uninstallRevert),
                       "do shell script \"/Library/PrivilegedHelperTools/local.vpnguardian.maintenance uninstall-revert\" with administrator privileges")
        XCTAssertEqual(MaintenanceContract.Command.uninstall.rawValue, "uninstall")
        XCTAssertEqual(MaintenanceContract.Command.revert.rawValue, "binding-revert")
        XCTAssertEqual(MaintenanceContract.offlineUninstall, "sudo /Library/PrivilegedHelperTools/local.vpnguardian.maintenance uninstall")
        XCTAssertEqual(MaintenanceContract.parse("reverted\n", for: .revert), .reverted)
        XCTAssertEqual(MaintenanceContract.parse("kept", for: .revert), .kept)
        XCTAssertEqual(MaintenanceContract.parse("removed", for: .uninstall), .removed)
        XCTAssertEqual(MaintenanceContract.parse("partial", for: .uninstallRevert), .partial)
        XCTAssertEqual(MaintenanceContract.parse("kept", for: .uninstallRevert), .kept)
        XCTAssertEqual(MaintenanceContract.parse("kept", for: .uninstall), .unavailable) // plain uninstall never reverts
        XCTAssertEqual(MaintenanceContract.parse("reverted", for: .status), .unavailable)
        XCTAssertEqual(MaintenanceContract.parse("removed", for: .enable), .unavailable)
        XCTAssertEqual(MaintenanceContract.parse("changed", for: .revert), .unavailable)
        XCTAssertTrue(MaintenanceContract.Command.uninstallRevert.isUninstall)
        XCTAssertFalse(MaintenanceContract.Command.revert.isUninstall)
        XCTAssertTrue(MaintenanceContract.Reply.unavailable.message(for: .uninstall).contains("may not have been removed"))
    }

    func testMaintenanceUtilityMustBeRootOwnedAndNotWritable() {
        func attrs(_ owner: Int, _ mode: Int, _ type: FileAttributeType = .typeRegular) -> [FileAttributeKey: Any] {
            [.type: type, .ownerAccountID: NSNumber(value: owner), .posixPermissions: NSNumber(value: mode)]
        }
        XCTAssertTrue(MaintenanceContract.isTrusted(attrs(0, 0o755)))
        XCTAssertTrue(MaintenanceContract.isTrusted(attrs(0, 0o700)))
        XCTAssertFalse(MaintenanceContract.isTrusted(nil))
        XCTAssertFalse(MaintenanceContract.isTrusted(attrs(501, 0o755)))
        XCTAssertFalse(MaintenanceContract.isTrusted(attrs(0, 0o775)))
        XCTAssertFalse(MaintenanceContract.isTrusted(attrs(0, 0o757)))
        XCTAssertFalse(MaintenanceContract.isTrusted(attrs(0, 0o644)))
        XCTAssertFalse(MaintenanceContract.isTrusted(attrs(0, 0o755, .typeSymbolicLink)))
    }

    func testSetupLinesAreSanitizedAndLabelEachEdition() {
        let full = setupFacts().lines
        XCTAssertTrue(full.contains("Tailscale: not found in /Applications"))
        XCTAssertTrue(full.contains("DNS resolvers: configured"))
        XCTAssertTrue(full.contains("IPv6: not monitored (coverage unverified)"))
        XCTAssertTrue(full.contains("Tailscale route binding: unknown until checked with administrator approval"))
        XCTAssertTrue(full.contains(HelperStatus.notInstalled.summary))
        for line in full { XCTAssertFalse(line.contains("100.101") || line.lowercased().contains("protect"), line) }
        XCTAssertTrue(setupFacts(maintenance: false).lines.contains("Tailscale route binding: unknown (maintenance utility not installed)"))
        XCTAssertTrue(setupFacts(binding: .changed).lines.contains("Tailscale route binding: set just now (restart Tailscale to apply)"))
        let monitor = setupFacts(monitorOnly: true, binding: .enabled).lines
        XCTAssertTrue(monitor.contains(AppEdition.helperNotUsed))
        XCTAssertTrue(monitor.contains("Tailscale route binding: not checked in the monitor-only edition"))
    }
}
