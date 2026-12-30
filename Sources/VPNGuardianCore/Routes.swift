import Foundation

/// Parses a dotted-quad IPv4 literal (exactly four octets).
public func ipv4Value(_ text: String) -> UInt32? {
    var addr = in_addr()
    return inet_pton(AF_INET, text, &addr) == 1 ? UInt32(bigEndian: addr.s_addr) : nil
}

public struct IPv4CIDR: Hashable, Sendable {
    public let network: UInt32
    public let prefix: Int

    public init(network: UInt32, prefix: Int) {
        self.prefix = prefix
        self.network = prefix == 0 ? 0 : network & (UInt32.max << (32 - prefix))
    }

    /// Parses netstat destinations: "default", "0/1", "128.0/1", "100.64/10",
    /// "192.168.1" (mask implied by octet count) and host rows like "10.8.0.1".
    public init?(netstat text: String) {
        if text == "default" { self.init(network: 0, prefix: 0); return }
        let parts = text.split(separator: "/", omittingEmptySubsequences: false)
        guard (1...2).contains(parts.count) else { return nil }
        let octets = parts[0].split(separator: ".", omittingEmptySubsequences: false)
        guard (1...4).contains(octets.count) else { return nil }
        var value: UInt32 = 0
        for i in 0..<4 {
            var octet: UInt32 = 0
            if i < octets.count {
                guard let v = UInt32(octets[i]), v <= 255 else { return nil }
                octet = v
            }
            value = value << 8 | octet
        }
        var prefix = octets.count * 8
        if parts.count == 2 {
            guard let p = Int(parts[1]), (0...32).contains(p) else { return nil }
            prefix = p
        }
        self.init(network: value, prefix: prefix)
    }

    public func contains(_ other: IPv4CIDR) -> Bool {
        other.prefix >= prefix && IPv4CIDR(network: other.network, prefix: prefix).network == network
    }

    public static let lowerHalf = IPv4CIDR(network: 0, prefix: 1)              // 0/1
    public static let upperHalf = IPv4CIDR(network: 0x8000_0000, prefix: 1)    // 128.0/1
    public static let tailscaleCGNAT = IPv4CIDR(network: 0x6440_0000, prefix: 10) // 100.64/10
}

public struct Route: Equatable, Sendable {
    public let destination: String
    public let gateway: String
    public let flags: String
    public let netif: String

    public var cidr: IPv4CIDR? { IPv4CIDR(netstat: destination) }
    /// Interface-scoped rows (flag I) do not take part in primary route selection.
    public var isScoped: Bool { flags.contains("I") }
}

public func isTunnel(_ interface: String) -> Bool {
    interface.count > 4 && interface.hasPrefix("utun") && interface.dropFirst(4).allSatisfy(\.isNumber)
}

public enum NetstatParser {
    /// Parses `netstat -rn -f inet`: Destination Gateway Flags Netif [Expire].
    public static func parse(_ text: String) -> [Route] {
        text.split(whereSeparator: \.isNewline).compactMap { line in
            let f = line.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
            guard f.count >= 4, f[0] != "Destination", IPv4CIDR(netstat: f[0]) != nil else { return nil }
            return Route(destination: f[0], gateway: f[1], flags: f[2], netif: f[3])
        }
    }
}

public enum AstrillRoutes: Equatable, Sendable {
    case healthy(tunnel: String)
    case missingHostRoute(tunnel: String)
    case mismatchedDefaults
    case missing
    /// No split-default routes and no tunnel IPv4 address outside 100.64/10: Astrill is disconnected or quit.
    case off
    case ambiguous(String)
    case unavailable

    public var tunnel: String? {
        switch self {
        case .healthy(let t), .missingHostRoute(let t): return t
        default: return nil
        }
    }

    /// No split default at all (off, or disconnected with its tunnel still up): traffic leaves directly.
    public var noSplitDefault: Bool { self == .off || self == .missing }

    public var isProblem: Bool {
        switch self {
        case .missingHostRoute, .mismatchedDefaults, .missing: return true
        default: return false
        }
    }
}

public enum TailscaleRoute: Equatable, Sendable {
    case viaTunnel(interface: String)
    case physicalConflict(interface: String)
    case sharedWithAstrill(interface: String)
    case mismatch(route: String, tailscale: String)
    case missing
    case unknownInterface
    case notApplicable
    case unavailable

    public var isProblem: Bool {
        switch self {
        case .physicalConflict, .sharedWithAstrill, .mismatch, .missing: return true
        default: return false
        }
    }
}

public enum RouteAnalysis {
    /// Astrill-style split default: 0/1 and 128.0/1 via one IPv4 gateway on one utunN,
    /// plus a direct host row `gateway utunN UHSr utunN`.
    public static func astrill(_ routes: [Route]) -> AstrillRoutes {
        let active = routes.filter { !$0.isScoped }
        let lower = active.filter { $0.cidr == .lowerHalf }
        let upper = active.filter { $0.cidr == .upperHalf }
        if lower.isEmpty && upper.isEmpty { return .missing }
        if lower.count > 1 || upper.count > 1 { return .ambiguous("multiple split-default routes") }
        guard let l = lower.first, let u = upper.first, l.gateway == u.gateway, l.netif == u.netif else {
            return .mismatchedDefaults
        }
        guard isTunnel(l.netif), let gw = ipv4Value(l.gateway) else {
            return .ambiguous("split-default routes are not via an IPv4 gateway on a utun interface")
        }
        let host = IPv4CIDR(network: gw, prefix: 32)
        let hostRow = active.contains {
            $0.cidr == host && $0.gateway == l.netif && $0.netif == l.netif && "UHSr".allSatisfy($0.flags.contains)
        }
        return hostRow ? .healthy(tunnel: l.netif) : .missingHostRoute(tunnel: l.netif)
    }

    /// Any non-scoped route inside 100.64/10 on a non-tunnel interface (e.g. ISP CGNAT on en0)
    /// conflicts with Tailscale; otherwise 100.64/10 must use the verified Tailscale utun and no
    /// other utun may hold any part of the range.
    public static func tailscale(_ routes: [Route], tailscaleRunning: Bool,
                                 tailscaleInterface: String?, astrillTunnel: String?) -> TailscaleRoute {
        let inRange = routes.filter { r in !r.isScoped && (r.cidr.map(IPv4CIDR.tailscaleCGNAT.contains) ?? false) }
        guard tailscaleRunning else { return .notApplicable }
        if let bad = inRange.first(where: { !isTunnel($0.netif) && $0.netif != "lo0" }) {
            return .physicalConflict(interface: bad.netif)
        }
        guard let ts = tailscaleInterface else { return .unknownInterface }
        let exact = inRange.filter { $0.cidr == .tailscaleCGNAT }
        guard !exact.isEmpty else { return .missing }
        // Exact /10 elsewhere, or a more-specific subrange on a competing utun, steals Tailscale traffic.
        if let other = inRange.first(where: { $0.netif != ts && ($0.cidr == .tailscaleCGNAT || isTunnel($0.netif)) }) {
            return other.netif == astrillTunnel
                ? .sharedWithAstrill(interface: other.netif)
                : .mismatch(route: other.netif, tailscale: ts)
        }
        return .viaTunnel(interface: ts)
    }

    /// The utun holding the Tailscale IPv4 address; nil when absent or ambiguous.
    public static func tailscaleInterface(ipv4: String?, interfaces: [String: [String]]) -> String? {
        guard let ipv4 else { return nil }
        let matches = interfaces.filter { $0.value.contains(ipv4) }.map(\.key)
        guard matches.count == 1, let name = matches.first, isTunnel(name) else { return nil }
        return name
    }
}

public enum Interfaces {
    /// IPv4 addresses per interface via getifaddrs (same data `ifconfig` prints, no subprocess).
    public static func ipv4ByName() -> [String: [String]] {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0, let first = head else { return [:] }
        defer { freeifaddrs(head) }
        var result: [String: [String]] = [:]
        for entry in sequence(first: first, next: { $0.pointee.ifa_next }) {
            guard let sa = entry.pointee.ifa_addr, sa.pointee.sa_family == UInt8(AF_INET) else { continue }
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            if getnameinfo(sa, socklen_t(sa.pointee.sa_len), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 {
                result[String(cString: entry.pointee.ifa_name), default: []].append(String(cString: host))
            }
        }
        return result
    }
}
