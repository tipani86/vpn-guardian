import Foundation

extension Snapshot {
    /// Routes look healthy (and the private endpoint, if configured, is reachable).
    public var isHealthy: Bool { overall == .verifiedAccess || overall == .routesHealthy }
    /// A route problem or a failed tunnel probe. A deliberately stopped Tailscale is not a failure.
    public var isFailing: Bool {
        if publicIPv4 == false || astrill.isProblem { return true }
        if case .stopped(backend: "Stopped") = tailscale { return false }
        if case .failed = probe { return true }
        if case .running(false, _, _) = tailscale { return true }
        return overall == .problem
    }
}

extension SessionCheckResult {
    /// A repair or reconnect command ran, so the state may have changed and needs verifying.
    public var acted: Bool {
        switch self {
        case .routeRepair, .prefixReclaimed, .reconnected, .reconnectFailed: return true
        default: return false
        }
    }
}

/// Check spacing: fast only while something is failing or a repair is settling, conservative otherwise.
public enum MonitorCadence {
    public static let recovery = 15.0
    public static let healthy = 60.0

    public static func interval(_ snapshot: Snapshot?, recovering: Bool) -> Double {
        guard let snapshot, !snapshot.isFailing, !recovering else { return recovery }
        return healthy
    }
}

/// A pause is stored as its end date, so it survives relaunch; `nil` seconds pauses until resumed.
public enum PauseSchedule {
    public static func until(_ seconds: TimeInterval?, from now: Date) -> Date {
        seconds.map(now.addingTimeInterval) ?? .distantFuture
    }

    public static func isPaused(_ until: Date?, at now: Date) -> Bool { until.map { now < $0 } ?? false }
}

/// Throttles user notifications: one after continued failure, repeated at most every `repeatInterval`,
/// and a recovery notice only after a notified failure is followed by a verified healthy check.
public struct FailureNotice: Sendable {
    public enum Event: Equatable, Sendable { case failure, recovered }

    public static let minimumChecks = 4
    public static let minimumDuration = 120.0
    public static let repeatInterval = 1800.0

    private var failures = 0
    private var failingSince: Double?
    private var lastSent = -Double.infinity
    private var notified = false

    public init() {}

    /// `now` is monotonic seconds.
    public mutating func record(failing: Bool, healthy: Bool, now: Double) -> Event? {
        guard failing else {
            failures = 0
            failingSince = nil
            guard healthy, notified else { return nil }
            notified = false
            return .recovered
        }
        failures += 1
        let since = failingSince ?? now
        failingSince = since
        guard failures >= Self.minimumChecks, now - since >= Self.minimumDuration,
              now - lastSent >= Self.repeatInterval else { return nil }
        lastSent = now
        notified = true
        return .failure
    }
}

public enum RepairReport {
    /// Labels one coordinator result. Success is claimed only when the read-only check made afterwards shows it.
    public static func label(_ result: SessionCheckResult, verified after: Snapshot?) -> String {
        var routeOK = false, tailscaleOK = false
        if case .healthy? = after?.astrill { routeOK = true }
        if case .viaTunnel? = after?.tailscaleRoute, case .running(true, _, _)? = after?.tailscale { tailscaleOK = true }
        switch result {
        case .routeRepair(.repaired):
            return routeOK ? "Gateway route repaired and verified" : "Helper reported a repair, but the route is not verified healthy"
        case .routeRepair(.alreadyHealthy):
            return routeOK ? "Gateway route already healthy" : "Helper added nothing, but the route is not verified healthy"
        case .routeRepair(.refused(let reason)): return "Route repair refused (nothing changed): \(reason)"
        case .routeRepair(.failed(let reason)): return "Route repair not verified: \(reason)"
        case .routeRepair(.unavailable):
            return "Route repair unavailable: the optional privileged helper is not installed or not reachable"
        case .prefixReclaimed(let reconnected):
            let done = "Removed the stray physical 100.64/10 route" + (reconnected ? " and reconnected Tailscale" : "")
            return done + (tailscaleOK ? "; Tailscale route verified" : ", but the Tailscale route is not verified yet")
        case .reconnected:
            return tailscaleOK ? "Tailscale reconnected and its route verified" : "Tailscale reconnect ran, but its route is not verified yet"
        case .reconnectFailed("restore pending"):
            return "Tailscale did not come back up; `up` will be retried on the next checks"
        case .reconnectFailed(let reason): return "Reconnect not confirmed: \(reason)"
        case .reconnectSkipped(let reason): return "Reconnect skipped (nothing changed): \(reason)"
        case .observed: return "No repair made: no stable, corroborated evidence (or a recent repair is cooling down)"
        case .busy: return "Skipped: another check was running"
        case .paused: return "Skipped: monitoring is paused"
        case .cancelled: return "Stopped before completion"
        case .notUserSession: return "Refused: not running in a user session"
        }
    }
}

/// The optional root helper. Installed (files present) and registered (launchd knows the job) are reported
/// separately; neither means running, since launchd starts it only for a repair request.
public enum HelperStatus: Equatable, Sendable {
    case notInstalled
    /// Only one of the binary and the LaunchDaemon plist is present.
    case partial
    /// `registered` is nil when launchd could not be asked.
    case installed(registered: Bool?)

    public static let plistPath = "/Library/LaunchDaemons/\(HelperContract.label).plist"

    /// Read-only: file checks plus `launchctl print`; never bootstraps, starts or messages the helper.
    public static func read(run: CommandRunner = GuardedCommands.system,
                            exists: (String) -> Bool = { FileManager.default.fileExists(atPath: $0) }) async -> HelperStatus {
        switch (exists(HelperContract.installedPath), exists(plistPath)) {
        case (false, false): return .notInstalled
        case (true, true): break
        default: return .partial
        }
        let out = await run("/bin/launchctl", ["print", "system/" + HelperContract.label], 5)
        if out.launchFailed || out.timedOut { return .installed(registered: nil) }
        return .installed(registered: out.succeeded)
    }

    public var summary: String {
        switch self {
        case .notInstalled:
            return "Route helper not installed: gateway route repair unavailable (optional; see scripts/helper-install.sh)"
        case .partial:
            return "Route helper partially installed: run scripts/helper-uninstall.sh, then reinstall"
        case .installed(let registered):
            switch registered {
            case true?: return "Route helper installed and registered (launchd starts it only for a repair)"
            case false?: return "Route helper installed but not registered with launchd: reinstall it"
            case nil: return "Route helper installed; launchd registration unknown"
            }
        }
    }
}
