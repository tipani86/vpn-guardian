import Foundation

public enum Overall: Equatable, Sendable {
    case verifiedAccess, routesHealthy, attention, problem, unavailable

    public var title: String {
        switch self {
        case .verifiedAccess: return "Private access verified"
        case .routesHealthy: return "Routes look healthy"
        case .attention: return "Needs attention"
        case .problem: return "Route problem detected"
        case .unavailable: return "Status unavailable"
        }
    }
}

public struct Snapshot: Equatable, Sendable {
    public var date: Date
    public var astrill: AstrillRoutes
    public var tailscale: TailscaleState
    public var tailscaleInterface: String?
    public var tailscaleRoute: TailscaleRoute
    public var probe: ProbeResult
    /// Public HTTPS over IPv4 bound to the Astrill tunnel; nil when there was no tunnel to probe.
    public var publicIPv4: Bool? = nil

    public var overall: Overall {
        if astrill.isProblem || tailscaleRoute.isProblem { return .problem }
        if astrill == .unavailable { return .unavailable }
        if publicIPv4 == false { return .attention } // routes may look fine while the tunnel carries nothing
        let astrillOK: Bool = { if case .healthy = astrill { return true }; return astrill == .off }()
        guard astrillOK, case .running(true, 0, _) = tailscale, case .viaTunnel = tailscaleRoute else {
            return .attention
        }
        switch probe {
        case .verified: return .verifiedAccess
        case .notConfigured: return .routesHealthy
        default: return .attention
        }
    }

    /// Copyable summary: states and interface names only — no addresses, hostnames, URLs or raw output.
    public func diagnosticSummary(paused: Bool) -> String {
        """
        VPN Guardian diagnostic summary (sanitized: no addresses, hostnames or raw output)
        Checked: \(ISO8601DateFormatter().string(from: date))
        Monitoring: \(paused ? "paused" : "active")
        Overall: \(overall.title)
        Astrill routes: \(astrill.summary)
        Public IPv4 via tunnel: \(publicIPv4Summary)
        IPv6: not monitored (coverage unverified)
        Tailscale: \(tailscale.summary)
        Tailscale interface: \(tailscaleInterface ?? "not identified")
        Tailscale route: \(tailscaleRoute.summary)
        Private endpoint: \(probe.summary)
        """
    }
}

public enum Evaluator {
    public static func evaluate(netstat: String?, tailscale: TailscaleState, interfaces: [String: [String]],
                                probe: ProbeResult = .notConfigured, date: Date = Date()) -> Snapshot {
        var ipv4: String?
        if case .running(_, _, let ip) = tailscale { ipv4 = ip }
        let tsInterface = RouteAnalysis.tailscaleInterface(ipv4: ipv4, interfaces: interfaces)
        guard let netstat else {
            return Snapshot(date: date, astrill: .unavailable, tailscale: tailscale, tailscaleInterface: tsInterface,
                            tailscaleRoute: .unavailable, probe: probe)
        }
        let routes = NetstatParser.parse(netstat)
        var astrill = RouteAnalysis.astrill(routes)
        // Any tunnel IPv4 address outside Tailscale's range (Astrill's, whatever range it uses) means a VPN is still
        // up without its routes: keep that a problem.
        let otherTunnelUp = interfaces.contains { name, addresses in
            isTunnel(name) && addresses.contains { a in
                ipv4Value(a).map { !IPv4CIDR.tailscaleCGNAT.contains(IPv4CIDR(network: $0, prefix: 32)) } ?? false }
        }
        if astrill == .missing, !otherTunnelUp { astrill = .off }
        if let tunnel = astrill.tunnel, tunnel == tsInterface {
            astrill = .ambiguous("split-default routes use the Tailscale interface")
        }
        let tsRoute: TailscaleRoute = tailscale == .missing ? .notApplicable : RouteAnalysis.tailscale(
            routes, tailscaleRunning: tailscale.isRunning, tailscaleInterface: tsInterface, astrillTunnel: astrill.tunnel)
        return Snapshot(date: date, astrill: astrill, tailscale: tailscale, tailscaleInterface: tsInterface,
                        tailscaleRoute: tsRoute, probe: probe)
    }
}

public enum Snapshotter {
    public static let netstatPath = "/usr/sbin/netstat"

    /// Read-only: netstat + Tailscale CLI concurrently, then the optional private probe.
    public static func take(probeURL: String?) async -> Snapshot {
        async let netstatRun = Subprocess.run(netstatPath, ["-rn", "-f", "inet"], timeout: 5)
        async let tailscaleRun = TailscaleStatusParser.current()
        let netOutput = await netstatRun
        let netstat = netOutput.succeeded ? String(decoding: netOutput.stdout, as: UTF8.self) : nil
        var snapshot = Evaluator.evaluate(netstat: netstat, tailscale: await tailscaleRun, interfaces: Interfaces.ipv4ByName())
        if let tunnel = snapshot.astrill.tunnel { snapshot.publicIPv4 = await publicIPv4Probe(tunnel: tunnel) }
        snapshot.probe = await probe(probeURL, snapshot)
        return snapshot
    }

    /// Read-only and independent of repairs: the fixed public HTTPS URL over IPv4, bound to `tunnel`; only the
    /// status code is read. The same probe gates route repair.
    public static func publicIPv4Probe(tunnel: String, run: @escaping CommandRunner = GuardedCommands.system) async -> Bool {
        await AstrillInspector(run: run).publicProbe(tunnel)
    }

    static func probe(_ raw: String?, _ snapshot: Snapshot) async -> ProbeResult {
        guard let raw, !raw.trimmingCharacters(in: .whitespaces).isEmpty else { return .notConfigured }
        guard let url = PrivateEndpoint.validate(raw) else { return .invalidConfig }
        guard case .viaTunnel(let iface) = snapshot.tailscaleRoute, case .running(true, _, _) = snapshot.tailscale else {
            return .skipped("Tailscale route not verified")
        }
        return await PrivateProbe.run(url: url, interfaceName: iface)
    }
}

// MARK: - User-facing text (never claims protection; reports observed state only)

extension Snapshot {
    public var publicIPv4Summary: String {
        switch publicIPv4 {
        case nil: return astrill == .off ? "Not checked (Astrill off)" : "Not checked (no Astrill tunnel)"
        case true?: return "Public HTTPS over IPv4 via \(astrill.tunnel ?? "tunnel") reachable"
        case false?: return "Public HTTPS over IPv4 via \(astrill.tunnel ?? "tunnel") failed"
        }
    }
}

extension AstrillRoutes {
    public var summary: String {
        switch self {
        case .healthy(let t): return "Split default via \(t); gateway host route verified"
        case .missingHostRoute(let t): return "Split default via \(t); gateway host route missing"
        case .mismatchedDefaults: return "0/1 and 128.0/1 routes disagree"
        case .missing: return "No split-default tunnel routes"
        case .off: return "Astrill off: traffic uses the physical network"
        case .ambiguous(let reason): return "Ambiguous: \(reason)"
        case .unavailable: return "Routing table unavailable"
        }
    }
}

extension TailscaleState {
    public var summary: String {
        switch self {
        case .missing: return "Not installed"
        case .unavailable: return "CLI unavailable"
        case .stopped(let backend): return "Not running (\(backend))"
        case .running(let online, let health, _):
            let warnings = health == 0 ? "no health warnings" : "\(health) health warning\(health == 1 ? "" : "s")"
            return "Running · \(online ? "online" : "offline") · \(warnings)"
        }
    }
}

extension TailscaleRoute {
    public var summary: String {
        switch self {
        case .viaTunnel(let i): return "100.64/10 via \(i) (Tailscale interface)"
        case .physicalConflict(let i): return "Conflict: 100.64/10 range routed via physical \(i)"
        case .sharedWithAstrill(let i): return "Conflict: 100.64/10 range (or part) via Astrill tunnel \(i)"
        case .mismatch(let r, let t): return "100.64/10 range (or part) via \(r), but Tailscale address is on \(t)"
        case .missing: return "No 100.64/10 route"
        case .unknownInterface: return "Tailscale interface not identified"
        case .notApplicable: return "Not checked (Tailscale not running)"
        case .unavailable: return "Routing table unavailable"
        }
    }
}

extension ProbeResult {
    public var summary: String {
        switch self {
        case .notConfigured: return "Not configured"
        case .invalidConfig: return "Configured URL rejected (needs https://<node>.<tailnet>.ts.net)"
        case .skipped(let reason): return "Skipped: \(reason)"
        case .verified(let status): return "Reachable over Tailscale (HTTP \(status))"
        case .failed(let reason): return "Failed: \(reason)"
        }
    }
}
