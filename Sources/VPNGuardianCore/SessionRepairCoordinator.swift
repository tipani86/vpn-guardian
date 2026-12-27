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
    }

    private let run: CommandRunner
    private let requestRouteRepair: RouteRepairRequest
    private let readInterfaces: @Sendable () -> [String: [String]]
    private let clock: @Sendable () -> Double
    private var policy = RecoveryPolicy()
    private var network: String?
    private var paused = false
    private var checking = false

    /// `requestRouteRepair` will be wired to the privileged helper's no-argument `GatewayRouteRepair.repair()`.
    public init(requestRouteRepair: @escaping RouteRepairRequest,
                run: @escaping CommandRunner = GuardedCommands.system,
                interfaces: @escaping @Sendable () -> [String: [String]] = { Interfaces.ipv4ByName() },
                clock: @escaping @Sendable () -> Double = { ProcessInfo.processInfo.systemUptime }) {
        self.requestRouteRepair = requestRouteRepair
        self.run = run
        self.readInterfaces = interfaces
        self.clock = clock
    }

    public func setPaused(_ value: Bool) {
        paused = value
        if value { policy.resetStability() }
    }

    public func check() async -> SessionCheckResult {
        guard geteuid() != 0 else { return .notUserSession }
        guard !checking else { return .busy }
        checking = true
        defer { checking = false }
        let observedAt = clock()
        if let stop = interruption() { policy.resetStability(); return stop }
        let observation = await observe()
        if let stop = interruption() { policy.resetStability(); return stop }
        if observation.network != network {
            policy.resetStability() // new gateway or physical network: rebuild evidence, keep cooldowns
            network = observation.network
        }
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
        async let astrill = inspector.inspect()
        async let status = run(cli, ["status", "--json"], 5)
        async let prefs = run(cli, ["debug", "prefs"], 5)
        let (a, s, p) = await (astrill, status, prefs)
        let interfaces = readInterfaces()
        let snapshot = Evaluator.evaluate(netstat: a.netstat, tailscale: TailscaleStatusParser.state(from: s),
                                          interfaces: interfaces)
        let routes = a.netstat.map(NetstatParser.parse) ?? []
        var facts = SafetyFacts(tailscaleIntentOn: Self.wantRunning(p) == true, paused: paused)
        if let target = a.check.target {
            facts.astrillIdentityConfirmed = true
            facts.noConflictingGateway = true
            if facts.tailscaleIntentOn { facts.tunnelPublicIPv4ProbeOK = await inspector.publicProbe(target.tunnel) }
        }
        if let ts = snapshot.tailscaleInterface {
            facts.fullPrefixConflict = routes.contains { !$0.isScoped && $0.cidr == .tailscaleCGNAT && $0.netif != ts }
        }
        let physical = routes.filter { !$0.isScoped && $0.destination == "default" }
            .map { "\($0.gateway)@\($0.netif)=\((interfaces[$0.netif] ?? []).sorted())" }.sorted()
        let astrillKey = a.check.target.map { "\($0.gateway)@\($0.tunnel)" } ?? "-"
        return Observation(snapshot: snapshot, facts: facts, network: ([astrillKey] + physical).joined(separator: "|"))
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
        let fresh = await observe()
        if let stop = interruption() { return stop }
        // Evidence only accrues while Running, so this also refuses Stopped.
        guard fresh.network == decided.network,
              RecoveryPolicy.supports(.reconnectTailscale, snapshot: fresh.snapshot, facts: fresh.facts) else {
            return .reconnectSkipped("conditions changed before disconnect")
        }
        let run = self.run, cli = TailscaleStatusParser.cliPath
        let down = await run(cli, ["down"], 15)
        if !down.succeeded {
            guard down.timedOut else { return .reconnectFailed("disconnect rejected") }
            async let status = run(cli, ["status", "--json"], 5)
            async let prefs = run(cli, ["debug", "prefs"], 5)
            let (s, p) = await (status, prefs)
            guard TailscaleStatusParser.state(from: s) == .stopped(backend: "Stopped") || Self.wantRunning(p) == false else {
                return .reconnectFailed("disconnect not confirmed")
            }
        }
        // Deliberately not gated on pause or cancellation: we stopped it, so restore the saved intent.
        let up = await run(cli, ["up"], 20)
        return up.succeeded ? .reconnected : .reconnectFailed("reconnect not confirmed")
    }
}
