import Foundation

/// Which edition is running. Read-only: nothing here prompts, repairs or changes a setting.
public enum AppEdition {
    public static let monitorOnlyKey = "GuardianMonitorOnly"
    public static let monitorBundleID = "local.vpnguardian.monitor"
    public static let helperNotUsed = "Route helper: not used in the monitor-only edition"

    /// Either marker selects monitor-only, so a half-edited bundle fails safe.
    public static func isMonitorOnly(info: [String: Any]?, bundleID: String?) -> Bool {
        (info?[monitorOnlyKey] as? Bool) == true || bundleID == monitorBundleID
    }

    public static func version(info: [String: Any]?) -> String {
        guard let short = info?["CFBundleShortVersionString"] as? String else { return "unknown (not run from the app bundle)" }
        guard let build = info?["CFBundleVersion"] as? String, build != short else { return short }
        return "\(short) (\(build))"
    }
}

public enum DNSConfiguration {
    public static let scutil = "/usr/sbin/scutil"

    /// Reduces `scutil --dns` to one bool (some resolver lists a nameserver); the output itself is dropped.
    public static func configured(_ output: ProcessOutput) -> Bool? {
        guard output.succeeded else { return nil }
        return String(decoding: output.stdout, as: UTF8.self).contains("nameserver[")
    }

    public static func read(run: CommandRunner = GuardedCommands.system) async -> Bool? {
        configured(await run(scutil, ["--dns"], 5))
    }
}

/// The root-owned maintenance utility the package installs. The full edition runs it only from an explicit menu
/// action, through the macOS administrator prompt, with one fixed argument. It never restarts Tailscale.
public enum MaintenanceContract {
    public static let path = "/Library/PrivilegedHelperTools/local.vpnguardian.maintenance"
    public static let setting = "TS_BIND_TO_INTERFACE_BY_ROUTE"
    /// The only copy the Uninstall menu item acts for: the one the package installed.
    public static let installedApp = "/Applications/VPN Guardian.app"
    /// Shown when an uninstall left items in place; the same fixed command works offline from Terminal.
    public static let offlineUninstall = "sudo \(path) uninstall"

    public enum Command: String, Sendable, CaseIterable {
        case status = "binding-status", enable = "binding-enable", revert = "binding-revert"
        case uninstall, uninstallRevert = "uninstall-revert"

        var replies: Set<Reply> {
            switch self {
            case .status: return [.enabled, .absent, .conflict, .unavailable]
            case .enable: return [.enabled, .changed, .conflict, .unavailable]
            case .revert: return [.reverted, .absent, .kept, .unavailable]
            case .uninstall: return [.removed, .partial, .unavailable]
            case .uninstallRevert: return [.removed, .kept, .partial, .unavailable]
            }
        }

        public var isUninstall: Bool { self == .uninstall || self == .uninstallRevert }
    }

    public enum Reply: String, Sendable, CaseIterable {
        case enabled, absent, conflict, changed, reverted, kept, removed, partial, unavailable
    }

    /// AppleScript source built only from the constants above; no user text is ever interpolated.
    public static func appleScript(_ command: Command) -> String {
        "do shell script \"\(path) \(command.rawValue)\" with administrator privileges"
    }

    /// Exactly one word this command may print (surrounding whitespace allowed); anything else is unavailable.
    /// Pass nil for a failed run (non-zero exit, cancelled prompt); its error is never shown.
    public static func parse(_ output: String?, for command: Command) -> Reply {
        guard let word = output?.trimmingCharacters(in: .whitespacesAndNewlines),
              let reply = Reply(rawValue: word), command.replies.contains(reply) else { return .unavailable }
        return reply
    }

    /// Prompts only for a regular, root-owned, executable file that no one else can write.
    public static func isTrusted(_ attributes: [FileAttributeKey: Any]?) -> Bool {
        guard let a = attributes, (a[.type] as? FileAttributeType) == .typeRegular,
              (a[.ownerAccountID] as? NSNumber)?.intValue == 0,
              let mode = (a[.posixPermissions] as? NSNumber)?.intValue else { return false }
        return mode & 0o022 == 0 && mode & 0o100 != 0
    }

    /// attributesOfItem does not follow symlinks, so a link is rejected as not regular.
    public static var installed: Bool { isTrusted(try? FileManager.default.attributesOfItem(atPath: path)) }
}

extension MaintenanceContract.Reply {
    private static let restart = "It applies only after Tailscale restarts; VPN Guardian never restarts Tailscale."

    private static let keptFile = "Tailscale's environment file was left in place: VPN Guardian did not create it, or it changed since."

    public func message(for command: MaintenanceContract.Command) -> String {
        let key = MaintenanceContract.setting
        switch self {
        case .enabled: return "\(key)=true is already set. \(Self.restart)"
        case .absent:
            return command == .revert ? "VPN Guardian has no \(key) setting to revert. Nothing was changed."
                                      : "\(key) is not set. Choose Enable to set it."
        case .conflict:
            return "Tailscale's environment file has other content or another \(key) value. Nothing was changed; review it yourself."
        case .changed: return "\(key)=true is now set. Restart Tailscale yourself when convenient. \(Self.restart)"
        case .reverted: return "The \(key) setting VPN Guardian created was removed. \(Self.restart)"
        case .kept: return command == .revert ? "\(Self.keptFile) Review it yourself." : "VPN Guardian was removed. \(Self.keptFile)"
        case .removed:
            return command == .uninstallRevert
                ? "VPN Guardian was removed, with any unchanged \(key) setting it created. \(Self.restart)"
                : "VPN Guardian was removed. Any Tailscale route binding was left as it is."
        case .partial:
            return "VPN Guardian was partly removed: items that were not clearly its own, or could not be removed, were left in place. The maintenance utility was kept so you can review them and run its uninstall command again."
        case .unavailable:
            if command.isUninstall { return "No result was reported (cancelled or failed). VPN Guardian may not have been removed." }
            return command == .enable
                ? "No result was reported (cancelled or failed). Check the status to see the current setting."
                : "No result was reported (cancelled or failed). The setting is still unknown."
        }
    }

    var summary: String {
        switch self {
        case .enabled: return "set (applies after a Tailscale restart)"
        case .absent: return "not set"
        case .conflict: return "conflicts with other Tailscale configuration"
        case .changed: return "set just now (restart Tailscale to apply)"
        case .reverted: return "removed just now (restart Tailscale to apply)"
        case .kept: return "left as it is (not created by VPN Guardian)"
        case .removed, .partial, .unavailable: return "unknown (the last check did not complete)"
        }
    }
}

/// First-run prerequisites as sanitized lines: states and interface names only, no addresses or raw output.
public struct SetupFacts: Sendable {
    public var version: String
    public var monitorOnly: Bool
    public var astrillInstalled: Bool
    public var tailscaleInstalled: Bool
    public var snapshot: Snapshot?
    public var helper: HelperStatus?
    public var dnsConfigured: Bool?
    public var maintenanceInstalled: Bool
    public var binding: MaintenanceContract.Reply?

    public init(version: String, monitorOnly: Bool, astrillInstalled: Bool, tailscaleInstalled: Bool, snapshot: Snapshot?,
                helper: HelperStatus?, dnsConfigured: Bool?, maintenanceInstalled: Bool, binding: MaintenanceContract.Reply?) {
        self.version = version
        self.monitorOnly = monitorOnly
        self.astrillInstalled = astrillInstalled
        self.tailscaleInstalled = tailscaleInstalled
        self.snapshot = snapshot
        self.helper = helper
        self.dnsConfigured = dnsConfigured
        self.maintenanceInstalled = maintenanceInstalled
        self.binding = binding
    }

    public var lines: [String] {
        let dns: String
        switch dnsConfigured {
        case true?: dns = "configured"
        case false?: dns = "none configured"
        case nil: dns = "unknown"
        }
        let binding: String
        if monitorOnly {
            binding = "not checked in the monitor-only edition"
        } else if let reply = self.binding {
            binding = reply.summary
        } else {
            binding = maintenanceInstalled ? "unknown until checked with administrator approval"
                                           : "unknown (maintenance utility not installed)"
        }
        return [
            "Astrill: \(astrillInstalled ? "installed" : "not found in /Applications")",
            "Tailscale: \(tailscaleInstalled ? "installed" : "not found in /Applications")",
            "Astrill gateway route: \(snapshot?.astrill.summary ?? "not checked yet")",
            monitorOnly ? AppEdition.helperNotUsed : helper?.summary ?? "Route helper: checking…",
            "DNS resolvers: \(dns)",
            "IPv6: not monitored (coverage unverified)",
            "Tailscale route binding: \(binding)",
        ]
    }
}
