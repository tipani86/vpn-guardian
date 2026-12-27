import Foundation

/// A static `100.64/10 via <physical default gateway>` row (e.g. a VPN's "bypass local networks" exclusion) that
/// takes the whole Tailscale range away from the Tailscale interface. Addresses stay internal and are never shown.
public struct StrayPrefix: Equatable, Sendable {
    let gateway: String
    let netif: String
}

public enum PrefixCheck: Equatable, Sendable {
    /// No route inside 100.64/10 on a physical interface.
    case clear
    case stray(StrayPrefix)
    case refused(String)
}

enum PrefixInspection {
    /// Pure classification. Fails closed: only the one exact, static, gateway row via the unique physical default
    /// qualifies, and only while exactly one utun (Tailscale) holds a 100.64/10 address and no physical one does.
    static func classify(_ routes: [Route], interfaces: [String: [String]]) -> PrefixCheck {
        let active = routes.filter { !$0.isScoped }
        let physicalInRange = active.filter { r in
            !isTunnel(r.netif) && (r.cidr.map(IPv4CIDR.tailscaleCGNAT.contains) ?? false)
        }
        guard !physicalInRange.isEmpty else { return .clear }
        let cgnatHolders = interfaces.filter { $0.value.contains { a in
            ipv4Value(a).map { IPv4CIDR.tailscaleCGNAT.contains(IPv4CIDR(network: $0, prefix: 32)) } ?? false } }.map(\.key)
        // A physical CGNAT address (ISP carrier-grade NAT, some hotspots) means the row may be the LAN's own.
        guard cgnatHolders.count == 1, let ts = cgnatHolders.first, isTunnel(ts) else {
            return .refused("Tailscale interface not uniquely identified")
        }
        guard physicalInRange.count == 1, let row = physicalInRange.first, row.cidr == .tailscaleCGNAT else {
            return .refused("routes inside 100.64/10 other than one exact /10")
        }
        let defaults = active.filter { $0.destination == "default" }
        guard defaults.count == 1, let def = defaults.first, def.netif == row.netif, def.gateway == row.gateway,
              let gw = AstrillInspection.canonicalIPv4(row.gateway), !IPv4CIDR.tailscaleCGNAT.contains(IPv4CIDR(network: gw, prefix: 32)),
              "UGS".allSatisfy(row.flags.contains), row.netif != "lo0" else {
            return .refused("100.64/10 row is not a static route via the physical default gateway")
        }
        return .stray(StrayPrefix(gateway: row.gateway, netif: row.netif))
    }
}

/// The privileged operation: deletes only that one stray row, never Tailscale's own route or anything else.
public struct TailscalePrefixRepair: Sendable {
    let run: CommandRunner
    let interfaces: @Sendable () -> [String: [String]]

    public init(run: @escaping CommandRunner = GuardedCommands.system,
                interfaces: @escaping @Sendable () -> [String: [String]] = { Interfaces.ipv4ByName() }) {
        self.run = run
        self.interfaces = interfaces
    }

    func inspect() async -> PrefixCheck {
        let out = await run(GuardedCommands.netstat, ["-rn", "-f", "inet"], 5)
        guard out.succeeded else { return .refused("routing table unavailable") }
        return PrefixInspection.classify(NetstatParser.parse(String(decoding: out.stdout, as: UTF8.self)),
                                         interfaces: interfaces())
    }

    public func repair() async -> RouteRepairOutcome {
        let target: StrayPrefix
        switch await inspect() {
        case .clear: return .alreadyHealthy
        case .refused(let reason): return .refused(reason)
        case .stray(let t): target = t
        }
        // Two back-to-back rediscoveries right before the mutation must show the identical row.
        for _ in 0..<2 {
            guard await inspect() == .stray(target) else { return .refused("network changed during checks") }
        }
        // The kernel matches by destination and mask only, so the gateway is not a filter. Only one unscoped 100.64/10
        // can exist, and the check just above saw ours; if another took its place since, the check below reports it
        // and the coordinator's reconnect makes Tailscale install its own again.
        let delete = await run(GuardedCommands.route, ["-n", "delete", "-net", "100.64.0.0/10", target.gateway], 5)
        guard await inspect() == .clear else {
            return .failed(delete.succeeded ? "route still present after delete" : "route delete failed")
        }
        return .repaired
    }
}
