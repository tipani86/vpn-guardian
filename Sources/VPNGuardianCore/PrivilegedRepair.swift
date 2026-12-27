import Foundation

/// The helper's whole XPC surface: two methods, no arguments, one integer reply each.
@objc public protocol RouteRepairHelperProtocol {
    /// Re-add the missing Astrill gateway host route (`GatewayRouteRepair`).
    func repair(withReply reply: @escaping (Int) -> Void)
    /// Delete the one stray static 100.64/10 row via the physical gateway (`TailscalePrefixRepair`).
    func reclaimTailscalePrefix(withReply reply: @escaping (Int) -> Void)
}

/// Shared by the root helper and the user-side client. The install scripts repeat these literals.
public enum HelperContract {
    public static let label = "local.vpnguardian.helper"
    public static let machServiceName = label
    public static let installedPath = "/Library/PrivilegedHelperTools/" + label
    public static let ownerFlag = "--owner-uid"

    static func interface() -> NSXPCInterface { NSXPCInterface(with: RouteRepairHelperProtocol.self) }

    /// Accepts exactly the launchd ProgramArguments `[installedPath, --owner-uid, <canonical nonroot decimal>]`.
    public static func ownerUID(_ arguments: [String]) -> uid_t? {
        guard arguments.count == 3, arguments[0] == installedPath, arguments[1] == ownerFlag,
              let uid = uid_t(arguments[2]), String(uid) == arguments[2], uid != 0, uid < 0x8000_0000 else { return nil }
        return uid
    }
}

/// The finite wire reply. Reasons stay inside the helper; 0 and unknown values are rejected by the client.
public enum HelperReply: Int, Sendable, CaseIterable {
    case alreadyHealthy = 1, repaired, refused, failed, busy, rateLimited

    init(_ outcome: RouteRepairOutcome) {
        switch outcome {
        case .alreadyHealthy: self = .alreadyHealthy
        case .repaired: self = .repaired
        case .refused: self = .refused
        case .failed, .unavailable: self = .failed
        }
    }

    var outcome: RouteRepairOutcome {
        switch self {
        case .alreadyHealthy: return .alreadyHealthy
        case .repaired: return .repaired
        case .refused: return .refused("helper refused: preconditions not met")
        case .failed: return .failed("helper could not verify the route")
        case .busy: return .refused("helper busy with another repair")
        case .rateLimited: return .refused("helper rate limited")
        }
    }
}

/// Root side: accepts only the install-time owner UID and runs at most one rate-limited repair at a time, of
/// either kind (they share the lock and the rate limit).
/// Accepting a connection does no privileged work.
public final class RouteRepairHelper: NSObject, NSXPCListenerDelegate, RouteRepairHelperProtocol, @unchecked Sendable {
    public static let minimumInterval: TimeInterval = 30

    private let ownerUID: uid_t
    private let work: @Sendable () async -> RouteRepairOutcome
    private let prefixWork: @Sendable () async -> RouteRepairOutcome
    private let clock: @Sendable () -> Double
    private let lock = NSLock()
    private var inFlight = false
    private var lastStart: Double?

    public init(ownerUID: uid_t,
                work: @escaping @Sendable () async -> RouteRepairOutcome = { await GatewayRouteRepair().repair() },
                prefixWork: @escaping @Sendable () async -> RouteRepairOutcome = { await TailscalePrefixRepair().repair() },
                clock: @escaping @Sendable () -> Double = { ProcessInfo.processInfo.systemUptime }) {
        self.ownerUID = ownerUID
        self.work = work
        self.prefixWork = prefixWork
        self.clock = clock
    }

    public func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        // Kernel-supplied effective UID of the peer (from its audit token), never a caller-provided value.
        guard ownerUID != 0, connection.effectiveUserIdentifier == ownerUID else { return false }
        connection.exportedInterface = HelperContract.interface()
        connection.exportedObject = self
        connection.resume()
        return true
    }

    public func repair(withReply reply: @escaping (Int) -> Void) { perform(work, reply) }

    public func reclaimTailscalePrefix(withReply reply: @escaping (Int) -> Void) { perform(prefixWork, reply) }

    private func perform(_ work: @escaping @Sendable () async -> RouteRepairOutcome, _ reply: @escaping (Int) -> Void) {
        if let rejected = admit() { return reply(rejected.rawValue) }
        Task.detached {
            let outcome = await work()
            self.lock.withLock { self.inFlight = false }
            reply(HelperReply(outcome).rawValue)
        }
    }

    private func admit() -> HelperReply? {
        lock.lock(); defer { lock.unlock() }
        if inFlight { return .busy }
        let now = clock()
        if let last = lastStart, now - last < Self.minimumInterval { return .rateLimited }
        inFlight = true
        lastStart = now
        return nil
    }
}

/// User side. Resumes exactly once: reply, error, interruption, invalidation or the hard timeout, whichever is first.
/// Wire it as `SessionRepairCoordinator(requestRouteRepair: { await PrivilegedRepairClient().repair() },
/// requestPrefixRepair: { await PrivilegedRepairClient().reclaimTailscalePrefix() })`.
public struct PrivilegedRepairClient: Sendable {
    /// Above the helper's worst case (four inspections, probe and add, each bounded by Subprocess timeouts).
    public static let defaultTimeout: TimeInterval = 150
    static let unreachable = RouteRepairOutcome.unavailable(
        "privileged helper not reachable; install it with scripts/helper-prepare.sh and scripts/helper-install.sh")

    let timeout: TimeInterval
    let connect: @Sendable () -> NSXPCConnection

    public init(timeout: TimeInterval = Self.defaultTimeout) {
        self.init(timeout: timeout) { NSXPCConnection(machServiceName: HelperContract.machServiceName, options: .privileged) }
    }

    init(timeout: TimeInterval, connect: @escaping @Sendable () -> NSXPCConnection) {
        self.timeout = timeout
        self.connect = connect
    }

    public func repair() async -> RouteRepairOutcome { await call { $0.repair(withReply: $1) } }

    public func reclaimTailscalePrefix() async -> RouteRepairOutcome { await call { $0.reclaimTailscalePrefix(withReply: $1) } }

    private func call(_ send: @escaping (RouteRepairHelperProtocol, @escaping (Int) -> Void) -> Void) async -> RouteRepairOutcome {
        let timeout = self.timeout, connect = self.connect
        return await withCheckedContinuation { continuation in
            let connection = connect(), once = Once()
            let finish: (RouteRepairOutcome) -> Void = { outcome in
                guard once.claim() else { return }
                connection.invalidate() // also releases the handlers below
                continuation.resume(returning: outcome)
            }
            // After the message may have been delivered, the helper could have acted: report unknown, not unavailable.
            let interrupted = RouteRepairOutcome.failed("helper interrupted; outcome unknown")
            connection.remoteObjectInterface = HelperContract.interface()
            connection.interruptionHandler = { finish(interrupted) }
            connection.invalidationHandler = { finish(Self.unreachable) }
            connection.resume()
            let proxy = connection.remoteObjectProxyWithErrorHandler { error in
                finish((error as NSError).code == CocoaError.Code.xpcConnectionInterrupted.rawValue ? interrupted : Self.unreachable)
            } as? RouteRepairHelperProtocol
            DispatchQueue.global().asyncAfter(deadline: .now() + timeout) {
                finish(.failed("helper timed out; outcome unknown"))
            }
            guard let proxy else { return finish(Self.unreachable) }
            send(proxy) { code in finish(HelperReply(rawValue: code)?.outcome ?? .failed("unrecognized helper reply")) }
        }
    }
}
