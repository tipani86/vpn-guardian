import Foundation

public enum SessionCheckResult: Equatable, Sendable {
    /// Another check is still running; nothing was done.
    case busy
    case paused
    case cancelled
    /// Refuses to drive the Tailscale CLI as root.
    case notUserSession
    /// Facts were fed to RecoveryPolicy; no action is due.
    case observed
    case routeRepair(RouteRepairOutcome)
    /// The helper removed a stray physical 100.64/10 row; `reconnected` when Tailscale then needed down/up.
    case prefixReclaimed(reconnected: Bool)
    case reconnected
    case reconnectSkipped(String)
    case reconnectFailed(String)
}

/// User-session loop: gathers fresh SafetyFacts, asks RecoveryPolicy, and acts only after rechecking.
public actor SessionRepairCoordinator {
    public typealias RouteRepairRequest = @Sendable () async -> RouteRepairOutcome

    struct Observation {
        var snapshot: Snapshot
        var facts: SafetyFacts
        /// Astrill gateway + physical defaults; held in memory only, never shown.
        var network: String
        /// Saved WantRunning; nil when unreadable.
        var intent: Bool?
    }

    /// Bounds on re-running `up` after our own confirmed `down` was followed by a failed `up`.
    public static let restoreAttempts = 3
    public static let restoreBackoff = 10.0 // doubles after each failed retry
    public static let restoreWindow = 120.0
    /// Minimum spacing between disconnects, automatic or confirmed manual; checked before a manual one.
    public static let manualReconnectInterval = 120.0
    /// How long a reconnect owed after our own prefix deletion waits for connectivity to return.
    public static let deferredReconnectWindow = 600.0

    private struct PendingRestore {
        let network: String
        let deadline: Double
        var nextAt = 0.0
        var attempts = 0
    }

    private let run: CommandRunner
    private let requestRouteRepair: RouteRepairRequest
    private let requestPrefixRepair: RouteRepairRequest
    private let readInterfaces: @Sendable () -> [String: [String]]
    private let clock: @Sendable () -> Double
    private var policy = RecoveryPolicy()
    private var network: String?
    private var paused = false
    private var checking = false
    private var pending: PendingRestore?
    /// We deleted the stray row but could not yet let Tailscale reinstall its route (no verified connectivity).
    private var deferredReconnect: (network: String, deadline: Double)?
    /// Bumped on every cancellation so an in-flight check cannot re-claim a restore that was dropped.
    private var restoreEpoch = 0
    private var lastDisconnectAt = -Double.infinity
    /// The network on which an unhealthy Tailscale (no Astrill split default) was already reconnected once; cleared
    /// once it is online without health warnings.
    private var directReconnectNetwork: String?
    private let reconnecting = Flag()

    /// True while `tailscale down` or a restoring `up` runs: quitting then could leave Tailscale stopped.
    public nonisolated var isReconnecting: Bool { reconnecting.value }

    /// A failed `up` after our own `down` is still being retried by later checks.
    public var hasPendingRestore: Bool { pending != nil }

    /// `requestRouteRepair` is meant for `PrivilegedRepairClient().repair()`, which reaches the root helper's
    /// no-argument `GatewayRouteRepair.repair()`; `requestPrefixRepair` for `.reclaimTailscalePrefix()`.
    public init(requestRouteRepair: @escaping RouteRepairRequest,
                requestPrefixRepair: @escaping RouteRepairRequest = { .unavailable("not configured") },
                run: @escaping CommandRunner = GuardedCommands.system,
                interfaces: @escaping @Sendable () -> [String: [String]] = { Interfaces.ipv4ByName() },
                clock: @escaping @Sendable () -> Double = { ProcessInfo.processInfo.systemUptime }) {
        self.requestRouteRepair = requestRouteRepair
        self.requestPrefixRepair = requestPrefixRepair
        self.run = run
        self.readInterfaces = interfaces
        self.clock = clock
    }

    public func setPaused(_ value: Bool) {
        paused = value
        if value { policy.resetStability(); cancelPendingRestore() }
    }

    /// Atomic uninstall gate: unlike an explicit user pause, a refused uninstall must never cancel our restore.
    /// No suspension between checking the state and pausing, so no new operation can begin in between.
    public func prepareForUninstall() -> Bool {
        guard !checking, !isReconnecting, pending == nil else { return false }
        setPaused(true)
        return true
    }

    /// Any check that sees Tailscale healthy (online, no warnings, its route on its interface), including the app's
    /// own read-only ones while the coordinator is idle, ends the episode, so a later one may be reconnected again.
    public func noteTailscaleState(_ s: Snapshot) {
        guard case .running(online: true, healthCount: 0, _) = s.tailscale, case .viaTunnel = s.tailscaleRoute else { return }
        directReconnectNetwork = nil
    }

    /// Manual stop: forget any pending restore so no further `up` is attempted.
    public func cancelPendingRestore() {
        pending = nil
        deferredReconnect = nil
        restoreEpoch += 1
    }

    /// With `repairs: false` only a pending restore of our own stop continues; RecoveryPolicy is not consulted.
    public func check(repairs: Bool = true) async -> SessionCheckResult {
        guard geteuid() != 0 else { return .notUserSession }
        guard !checking else { return .busy }
        checking = true
        defer { checking = false }
        let observedAt = clock()
        if let stop = interruption() { policy.resetStability(); cancelPendingRestore(); return stop }
        let observation = await observe()
        if let stop = interruption() { policy.resetStability(); cancelPendingRestore(); return stop }
        if observation.network != network {
            policy.resetStability() // new gateway or physical network: rebuild evidence, keep cooldowns
            network = observation.network
            directReconnectNetwork = nil
        }
        noteTailscaleState(observation.snapshot)
        if let restored = await retryRestore(observation) { return restored }
        if repairs, let finished = await finishDeferredReconnect(observation) { return finished }
        guard repairs else { return .observed }
        switch policy.decide(now: clock(), observedAt: observedAt, snapshot: observation.snapshot, facts: observation.facts) {
        case nil: return .observed
        case .repairGatewayRoute(_)?: return .routeRepair(await requestRouteRepair())
        case .reconnectTailscale?: return await reconnect(after: observation)
        }
    }

    private func interruption() -> SessionCheckResult? {
        if Task.isCancelled { return .cancelled }
        return paused ? .paused : nil
    }

    private func observe() async -> Observation {
        let run = self.run, cli = TailscaleStatusParser.cliPath
        let inspector = AstrillInspector(run: run)
        let a = await inspector.inspect()
        let p = await run(cli, ["debug", "prefs"], 5)
        let s = await run(cli, ["status", "--json"], 5)
        let interfaces = readInterfaces()
        let snapshot = Evaluator.evaluate(netstat: a.netstat, tailscale: TailscaleStatusParser.state(from: s),
                                          interfaces: interfaces)
        let routes = a.netstat.map(NetstatParser.parse) ?? []
        let intent = Self.wantRunning(p)
        var facts = SafetyFacts(tailscaleIntentOn: intent == true, paused: paused)
        if let target = a.check.target {
            facts.astrillIdentityConfirmed = true
            facts.noConflictingGateway = true
            if facts.tailscaleIntentOn { facts.tunnelPublicIPv4ProbeOK = await inspector.publicProbe(target.tunnel) }
        } else if facts.tailscaleIntentOn, snapshot.astrill.noSplitDefault,
                  let physical = Self.physicalDefault(routes) {
            facts.directPublicIPv4ProbeOK = await inspector.directProbe(physical)
        }
        if let ts = snapshot.tailscaleInterface {
            facts.fullPrefixConflict = routes.contains { !$0.isScoped && $0.cidr == .tailscaleCGNAT && $0.netif != ts }
        }
        let physical = routes.filter { !$0.isScoped && $0.destination == "default" }
            .map { "\($0.gateway)@\($0.netif)=\((interfaces[$0.netif] ?? []).sorted())" }.sorted()
        let astrillKey = a.check.target.map { "\($0.gateway)@\($0.tunnel)" } ?? "-"
        return Observation(snapshot: snapshot, facts: facts, network: ([astrillKey] + physical).joined(separator: "|"), intent: intent)
    }

    /// The one unscoped default route's interface, when it is not a tunnel (an exit node, for example, is not physical).
    static func physicalDefault(_ routes: [Route]) -> String? {
        let defaults = routes.filter { !$0.isScoped && $0.destination == "default" }
        guard defaults.count == 1, let iface = defaults.first?.netif, !isTunnel(iface) else { return nil }
        return iface
    }

    private struct Prefs: Decodable {
        let wantRunning: Bool
        enum CodingKeys: String, CodingKey { case wantRunning = "WantRunning" }
    }

    /// Saved intent from `tailscale debug prefs`: only WantRunning is decoded; the raw output is dropped.
    static func wantRunning(_ output: ProcessOutput) -> Bool? {
        guard output.succeeded else { return nil }
        return (try? JSONDecoder().decode(Prefs.self, from: output.stdout))?.wantRunning
    }

    private func reconnect(after decided: Observation) async -> SessionCheckResult {
        let epoch = restoreEpoch
        let fresh = await observe()
        if let stop = interruption() { return stop }
        guard stillSupported(fresh, decided, epoch) else { return .reconnectSkipped("conditions changed before disconnect") }
        // A network that blocks Tailscale (often why Astrill is used) keeps it unhealthy: one try per network, not a loop.
        if RecoveryPolicy.isDirectReconnect(fresh.snapshot, fresh.facts) {
            guard directReconnectNetwork != decided.network else {
                return .reconnectSkipped("Tailscale stayed unhealthy after a reconnect on this network")
            }
            directReconnectNetwork = decided.network
        }
        // A static row via the physical gateway survives down/up, so have the helper remove just that row first.
        // Refused or unavailable falls back to the plain reconnect (e.g. a hotspot's on-link /10).
        if case .physicalConflict = fresh.snapshot.tailscaleRoute, fresh.facts.fullPrefixConflict {
            let outcome = await requestPrefixRepair()
            let after = await observe()
            // The helper request can take minutes: pause, a user stop or a network change since then all win.
            if let stop = interruption() { return outcome == .repaired ? .prefixReclaimed(reconnected: false) : stop }
            // A busy or rate-limited helper says nothing about the row; down/up cannot remove it, so try again later.
            if outcome == HelperReply.busy.outcome || outcome == HelperReply.rateLimited.outcome {
                return .reconnectSkipped("route helper busy; will retry")
            }
            guard outcome == .repaired else {
                guard stillSupported(after, decided, epoch) else { return .reconnectSkipped("conditions changed before disconnect") }
                return await disconnectAndRestore(network: decided.network, epoch: epoch)
            }
            if case .viaTunnel = after.snapshot.tailscaleRoute { return .prefixReclaimed(reconnected: false) }
            // Tailscale re-installs its own route on `up`; only while it is still running with its intent on.
            guard epoch == restoreEpoch, after.network == decided.network,
                  after.snapshot.tailscale.isRunning, after.facts.tailscaleIntentOn else {
                return .prefixReclaimed(reconnected: false)
            }
            // Never stop Tailscale during an outage; later checks finish this once the internet is back.
            guard Self.connectivityVerified(after) else {
                deferredReconnect = (decided.network, clock() + Self.deferredReconnectWindow)
                return .prefixReclaimed(reconnected: false)
            }
            let result = await disconnectAndRestore(network: decided.network, epoch: epoch)
            return result == .reconnected ? .prefixReclaimed(reconnected: true) : result
        }
        return await disconnectAndRestore(network: decided.network, epoch: epoch)
    }

    /// Finishes a reconnect owed after our own deletion: same network, within the window, Tailscale still running with
    /// its intent on and still without any 100.64/10 route, and connectivity verified again. Otherwise waits or drops it.
    private func finishDeferredReconnect(_ o: Observation) async -> SessionCheckResult? {
        guard let owed = deferredReconnect else { return nil }
        guard o.network == owed.network, clock() < owed.deadline, o.snapshot.tailscaleRoute == .missing,
              o.snapshot.tailscale.isRunning, o.facts.tailscaleIntentOn else {
            deferredReconnect = nil
            return nil
        }
        guard Self.connectivityVerified(o) else { return nil }
        deferredReconnect = nil
        policy.noteReconnect(at: clock())
        let result = await disconnectAndRestore(network: owed.network, epoch: restoreEpoch)
        return result == .reconnected ? .prefixReclaimed(reconnected: true) : result
    }

    /// Public IPv4 works the way traffic currently leaves: through a verified healthy Astrill, or directly with it off.
    private static func connectivityVerified(_ o: Observation) -> Bool {
        let f = o.facts
        if case .healthy = o.snapshot.astrill {
            return f.astrillIdentityConfirmed && f.tunnelPublicIPv4ProbeOK && f.noConflictingGateway
        }
        return o.snapshot.astrill.noSplitDefault && f.directPublicIPv4ProbeOK
    }

    /// The same evidence as when the policy decided, on the same network, with no restore dropped in between.
    /// Evidence only accrues while Running with the saved intent on, so this also refuses Stopped or a user stop.
    private func stillSupported(_ o: Observation, _ decided: Observation, _ epoch: Int) -> Bool {
        epoch == restoreEpoch && o.network == decided.network
            && o.snapshot.tailscaleInterface == decided.snapshot.tailscaleInterface
            && o.snapshot.tailscaleRoute == decided.snapshot.tailscaleRoute
            && RecoveryPolicy.supports(.reconnectTailscale, snapshot: o.snapshot, facts: o.facts)
    }

    /// The confirmed manual reconnect: the same guarded down/up, gated on one fresh observation (Tailscale running
    /// with saved intent on, and either Astrill identified, its host route healthy and the tunnel's public probe
    /// passing, or Astrill off and the direct public probe passing) instead of conflict evidence. Shares the rate limit and RecoveryPolicy's cooldown with automatic reconnects.
    public func reconnectNow() async -> SessionCheckResult {
        guard geteuid() != 0 else { return .notUserSession }
        guard !checking else { return .busy }
        checking = true
        defer { checking = false }
        if let stop = interruption() { return stop }
        guard pending == nil else { return .reconnectSkipped("a restore is still pending") }
        guard clock() - lastDisconnectAt >= Self.manualReconnectInterval else {
            return .reconnectSkipped("rate limited: at most one reconnect every 2 minutes")
        }
        let epoch = restoreEpoch
        let o = await observe()
        if let stop = interruption() { return stop }
        let f = o.facts
        guard epoch == restoreEpoch, Self.connectivityVerified(o), o.snapshot.tailscale.isRunning, f.tailscaleIntentOn else {
            return .reconnectSkipped("needs Tailscale running with its saved intent on, and Astrill verified healthy or not routing")
        }
        policy.noteReconnect(at: clock())
        return await disconnectAndRestore(network: o.network, epoch: epoch)
    }

    private func disconnectAndRestore(network: String, epoch: Int) async -> SessionCheckResult {
        lastDisconnectAt = clock()
        reconnecting.value = true
        defer { reconnecting.value = false }
        let run = self.run, cli = TailscaleStatusParser.cliPath
        let down = await run(cli, ["down"], 15)
        if !down.succeeded {
            guard down.timedOut else { return .reconnectFailed("disconnect rejected") }
            let ts = await tailscaleNow()
            guard ts.state == .stopped(backend: "Stopped") || ts.intent == false else {
                return .reconnectFailed("disconnect not confirmed")
            }
        }
        // Deliberately not gated on pause or cancellation: we stopped it, so restore the saved intent.
        if await tailscaleUp() { return .reconnected }
        return await holdRestore(PendingRestore(network: network, deadline: clock() + Self.restoreWindow), epoch: epoch)
    }

    private func tailscaleUp() async -> Bool {
        reconnecting.value = true
        defer { reconnecting.value = false }
        return await run(TailscaleStatusParser.cliPath, ["up"], 20).succeeded
    }

    /// Re-runs only `up`, never `down`, while each check still shows our own stop on the same network.
    private func retryRestore(_ o: Observation) async -> SessionCheckResult? {
        guard var restore = pending else { return nil }
        let now = clock()
        // Right after our `down`, Stopped with WantRunning false is expected; anything else means the owner,
        // the backend or the network moved on (intent seen on, then off again, never resumes retries).
        // shortcut: an owner repeating `tailscale down` while already stopped is indistinguishable from our
        // own stop and is retried within the bounds; upgrade if Tailscale exposes who changed WantRunning.
        guard o.network == restore.network, now < restore.deadline, Self.isOwnStop(o.snapshot.tailscale, o.intent) else {
            pending = nil
            return nil
        }
        guard now >= restore.nextAt else { return nil }
        pending = nil
        restore.attempts += 1
        let epoch = restoreEpoch
        if await tailscaleUp() { return .reconnected }
        return await holdRestore(restore, epoch: epoch)
    }

    /// After a failed `up`, claims a pending restore only once Tailscale is confirmed still in our own stop.
    private func holdRestore(_ restore: PendingRestore, epoch: Int) async -> SessionCheckResult {
        guard restore.attempts < Self.restoreAttempts else { return .reconnectFailed("reconnect not confirmed") }
        let ts = await tailscaleNow()
        guard epoch == restoreEpoch, interruption() == nil, Self.isOwnStop(ts.state, ts.intent) else {
            return .reconnectFailed("reconnect not confirmed")
        }
        var next = restore
        next.nextAt = clock() + Self.restoreBackoff * Double(1 << restore.attempts)
        pending = next
        return .reconnectFailed("restore pending")
    }

    static func isOwnStop(_ state: TailscaleState, _ intent: Bool?) -> Bool {
        state == .stopped(backend: "Stopped") && intent == false
    }

    private func tailscaleNow() async -> (state: TailscaleState, intent: Bool?) {
        let run = self.run, cli = TailscaleStatusParser.cliPath
        let s = await run(cli, ["status", "--json"], 5)
        let p = await run(cli, ["debug", "prefs"], 5)
        return (TailscaleStatusParser.state(from: s), Self.wantRunning(p))
    }
}

/// Readable without awaiting the actor, e.g. from a synchronous quit handler.
final class Flag: @unchecked Sendable {
    private let lock = NSLock()
    private var on = false
    var value: Bool {
        get { lock.withLock { on } }
        set { lock.withLock { on = newValue } }
    }
}
