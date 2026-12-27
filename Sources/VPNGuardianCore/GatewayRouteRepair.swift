import Foundation

/// Runs one fixed absolute executable with arguments (never a shell), bounded by `timeout` seconds.
public typealias CommandRunner = @Sendable (_ path: String, _ arguments: [String], _ timeout: TimeInterval) async -> ProcessOutput

public enum GuardedCommands {
    public static let netstat = "/usr/sbin/netstat"
    public static let ifconfig = "/sbin/ifconfig"
    public static let ps = "/bin/ps"
    public static let route = "/sbin/route"
    public static let curl = "/usr/bin/curl"
    public static let astrillPrefix = "/Applications/Astrill.app/Contents/MacOS/"
    /// Fixed public HTTPS control endpoint; only its status code is read.
    public static let publicControlURL = "https://www.apple.com/library/test/success.html"

    /// No inherited variables: no HOME (no rc files), no proxies, fixed PATH and locale.
    static let environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C", "TAILSCALE_BE_CLI": "1"]

    public static let system: CommandRunner = { path, arguments, timeout in
        await Subprocess.run(path, arguments, environment: environment, timeout: timeout, maxBytes: 8 << 20)
    }
}

/// The Astrill tunnel and its gateway peer. The address stays internal and is never shown.
public struct AstrillTarget: Equatable, Sendable {
    public let tunnel: String
    let gateway: String
}

public enum AstrillCheck: Equatable, Sendable {
    case healthy(AstrillTarget)
    case missing(AstrillTarget)
    case refused(String)

    var target: AstrillTarget? {
        switch self {
        case .healthy(let t), .missing(let t): return t
        case .refused: return nil
        }
    }
}

public enum RouteRepairOutcome: Equatable, Sendable {
    case alreadyHealthy
    case repaired
    /// Preconditions unmet or prohibited; nothing was changed.
    case refused(String)
    /// The add was attempted but the healthy route could not be verified afterwards.
    case failed(String)
    /// The privileged helper could not be reached, so nothing was sent and nothing was changed.
    case unavailable(String)
}

enum AstrillInspection {
    /// Where Astrill's tunnel addresses have been observed (198.18.0.0/15).
    static let observedRange = IPv4CIDR(network: 0xC612_0000, prefix: 15)

    /// Pure classification of one netstat/ifconfig/ps reading. Fails closed on anything unexpected.
    static func classify(_ routes: [Route], ifconfig: String, ps: String) -> AstrillCheck {
        let shape = RouteAnalysis.astrill(routes)
        let halves = routes.filter { !$0.isScoped && ($0.cidr == .lowerHalf || $0.cidr == .upperHalf) }
        // shape.tunnel implies exactly one unscoped 0/1 and 128.0/1 sharing one IPv4 gateway on one utun.
        guard let tunnel = shape.tunnel, halves.count == 2, let gateway = canonicalIPv4(halves[0].gateway),
              halves.allSatisfy({ $0.flags.contains("U") && $0.flags.contains("G") }) else {
            return .refused("no unique up split default via a tunnel")
        }
        guard astrillRunning(ps) else { return .refused("Astrill app process not found") }
        guard let ifc = tunnelAddress(ifconfig, tunnel) else { return .refused("tunnel address not verified") }
        let subnet = IPv4CIDR(network: ifc.address, prefix: ifc.netmask.nonzeroBitCount)
        let host = IPv4CIDR(network: gateway, prefix: 32)
        guard gateway != ifc.address, subnet.contains(host), observedRange.contains(subnet),
              !IPv4CIDR.tailscaleCGNAT.contains(host),
              !IPv4CIDR.tailscaleCGNAT.contains(IPv4CIDR(network: ifc.address, prefix: 32)) else {
            return .refused("gateway is not a peer on the Astrill tunnel subnet")
        }
        let target = AstrillTarget(tunnel: tunnel, gateway: halves[0].gateway)
        let hostRows = routes.filter({ $0.cidr == host }).count // scoped rows count as competitors too
        switch (shape, hostRows) {
        case (.healthy, 1): return .healthy(target)
        case (.missingHostRoute, 0): return .missing(target)
        default: return .refused("competing gateway host route")
        }
    }

    static func canonicalIPv4(_ text: String) -> UInt32? {
        guard let v = ipv4Value(text), text == "\(v >> 24).\(v >> 16 & 255).\(v >> 8 & 255).\(v & 255)" else { return nil }
        return v
    }

    /// A process whose executable sits directly in the trusted Astrill bundle directory.
    static func astrillRunning(_ ps: String) -> Bool {
        ps.split(whereSeparator: \.isNewline).contains { line in
            let path = line.trimmingCharacters(in: .whitespaces)
            guard path.hasPrefix(GuardedCommands.astrillPrefix) else { return false }
            let name = path.dropFirst(GuardedCommands.astrillPrefix.count)
            return !name.isEmpty && !name.contains("/")
        }
    }

    /// The single IPv4 address and contiguous netmask of an up, running interface in `ifconfig <name>` output.
    static func tunnelAddress(_ text: String, _ tunnel: String) -> (address: UInt32, netmask: UInt32)? {
        let lines = text.split(whereSeparator: \.isNewline)
        guard let header = lines.first, header.hasPrefix("\(tunnel): flags="),
              lines.dropFirst().allSatisfy({ $0.first == "\t" || $0.first == " " }),
              let open = header.firstIndex(of: "<"), let close = header.firstIndex(of: ">"), open < close else { return nil }
        let flags = header[header.index(after: open)..<close].split(separator: ",")
        let inet = lines.map { $0.split(whereSeparator: \.isWhitespace) }.filter { $0.first == "inet" }
        guard flags.contains("UP"), flags.contains("RUNNING"), inet.count == 1, let fields = inet.first,
              fields.count >= 4, let address = canonicalIPv4(String(fields[1])),
              let m = fields.firstIndex(of: "netmask"), m + 1 < fields.count else { return nil }
        let hex = fields[m + 1]
        guard hex.hasPrefix("0x"), hex.count == 10, let mask = UInt32(hex.dropFirst(2), radix: 16),
              mask != 0, ~mask & (~mask &+ 1) == 0 else { return nil }
        return (address, mask)
    }
}

/// Reads the system through fixed commands only.
struct AstrillInspector: Sendable {
    let run: CommandRunner

    func inspect() async -> (netstat: String?, check: AstrillCheck) {
        let out = await run(GuardedCommands.netstat, ["-rn", "-f", "inet"], 5)
        guard out.succeeded else { return (nil, .refused("routing table unavailable")) }
        let text = String(decoding: out.stdout, as: UTF8.self)
        let routes = NetstatParser.parse(text)
        guard let tunnel = RouteAnalysis.astrill(routes).tunnel else {
            return (text, .refused("no unique up split default via a tunnel"))
        }
        let i = await run(GuardedCommands.ifconfig, [tunnel], 5)
        let p = await run(GuardedCommands.ps, ["-axo", "comm="], 5)
        guard i.succeeded, p.succeeded else { return (text, .refused("interface or process list unavailable")) }
        return (text, AstrillInspection.classify(routes, ifconfig: String(decoding: i.stdout, as: UTF8.self),
                                                 ps: String(decoding: p.stdout, as: UTF8.self)))
    }

    static func probeArguments(_ tunnel: String) -> [String] {
        // -q must come first: ignore curlrc. Body is discarded; only the status code is printed.
        ["-q", "--silent", "--globoff", "--ipv4", "--interface", tunnel, "--noproxy", "*", "--proto", "=https",
         "--max-time", "8", "--output", "/dev/null", "--write-out", "%{http_code}", "--url", GuardedCommands.publicControlURL]
    }

    /// Public IPv4 HTTPS (TLS-validated) bound to the tunnel.
    func publicProbe(_ tunnel: String) async -> Bool {
        guard isTunnel(tunnel) else { return false }
        return await probe(tunnel)
    }

    /// The same probe bound to the physical default interface, for when Astrill is off.
    func directProbe(_ interface: String) async -> Bool {
        guard !isTunnel(interface), interface != "lo0", !interface.isEmpty, interface.allSatisfy(\.isASCII) else { return false }
        return await probe(interface)
    }

    private func probe(_ interface: String) async -> Bool {
        let out = await run(GuardedCommands.curl, Self.probeArguments(interface), 10)
        guard out.succeeded, let code = Int(String(decoding: out.stdout, as: UTF8.self)) else { return false }
        return (200..<300).contains(code)
    }
}

/// The privileged operation: adds only a missing direct gateway host route, never deletes or replaces.
public struct GatewayRouteRepair: Sendable {
    let run: CommandRunner

    public init(run: @escaping CommandRunner = GuardedCommands.system) { self.run = run }

    public func repair() async -> RouteRepairOutcome {
        let inspector = AstrillInspector(run: run)
        let target: AstrillTarget
        switch await inspector.inspect().check {
        case .healthy: return .alreadyHealthy
        case .refused(let reason): return .refused(reason)
        case .missing(let t): target = t
        }
        guard await inspector.publicProbe(target.tunnel) else { return .refused("public IPv4 probe via tunnel failed") }
        // Two back-to-back rediscoveries right before the mutation must show the identical missing route.
        for _ in 0..<2 {
            guard await inspector.inspect().check == .missing(target) else { return .refused("network changed during checks") }
        }
        let add = await run(GuardedCommands.route, ["-n", "add", "-host", target.gateway, "-interface", target.tunnel], 5)
        guard await inspector.inspect().check == .healthy(target) else {
            return .failed(add.succeeded ? "route not verified after add" : "route add failed")
        }
        return .repaired
    }
}
