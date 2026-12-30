import Foundation

/// Facts the caller establishes independently on every check; route shape alone never implies them.
public struct SafetyFacts: Equatable, Sendable {
    /// Positive, independent identification of the Astrill tunnel (not inferred from routes).
    public var astrillIdentityConfirmed: Bool
    /// A public IPv4 probe bound to the Astrill tunnel succeeded.
    public var tunnelPublicIPv4ProbeOK: Bool
    /// No routing entry anywhere conflicts with the Astrill gateway host.
    public var noConflictingGateway: Bool
    /// The exact 100.64/10 itself is held by the wrong interface; a conflicting subrange alone does not count.
    public var fullPrefixConflict: Bool
    /// Saved user intent: Tailscale should be connected.
    public var tailscaleIntentOn: Bool
    /// The user paused monitoring.
    public var paused: Bool
    /// Astrill provides no split default and a public IPv4 probe bound to the physical default interface succeeded.
    public var directPublicIPv4ProbeOK: Bool

    public init(astrillIdentityConfirmed: Bool = false, tunnelPublicIPv4ProbeOK: Bool = false,
                noConflictingGateway: Bool = false, fullPrefixConflict: Bool = false,
                tailscaleIntentOn: Bool = false, paused: Bool = false, directPublicIPv4ProbeOK: Bool = false) {
        self.astrillIdentityConfirmed = astrillIdentityConfirmed
        self.tunnelPublicIPv4ProbeOK = tunnelPublicIPv4ProbeOK
        self.noConflictingGateway = noConflictingGateway
        self.fullPrefixConflict = fullPrefixConflict
        self.tailscaleIntentOn = tailscaleIntentOn
        self.paused = paused
        self.directPublicIPv4ProbeOK = directPublicIPv4ProbeOK
    }
}

/// Suggestions only: the policy performs nothing and never proposes restarting a network extension.
public enum RecoverySuggestion: Equatable, Sendable {
    /// Re-add the missing `gateway utunN UHSr utunN` host route.
    case repairGatewayRoute(tunnel: String)
    /// Controlled Tailscale disconnect/connect.
    case reconnectTailscale
}

/// Pure, deterministic decision engine. Times are caller-supplied monotonic seconds (e.g. system uptime).
public struct RecoveryPolicy: Sendable {
    public static let maxObservationAge = 15.0
    public static let settle = 30.0             // nothing at all for this long after any suggestion
    public static let routeCooldown = 120.0
    public static let reconnectCooldown = 300.0 // survives pause: state is kept, only streaks reset
    public static let routeChecks = 2
    public static let reconnectChecks = 3

    private enum Evidence: Equatable {
        case gatewayMissing(tunnel: String)
        case prefixConflict(holder: String, tailscale: String, astrill: String)
        /// No Astrill split default, the internet reachable directly, yet Tailscale stays offline, keeps health
        /// warnings or has lost its route (e.g. still bound to the disconnected tunnel).
        case tailscaleUnhealthy(tailscale: String)
    }

    private var lastObservedAt = -Double.infinity
    private var evidence: Evidence?
    private var streak = 0
    private var lastSuggestionAt = -Double.infinity
    private var lastRouteAt = -Double.infinity
    private var lastReconnectAt = -Double.infinity

    public init() {}

    /// Feed one check. Stale, repeated or future observations, pause and the settle window all
    /// reset the stability streak, so evidence must re-accumulate from fresh checks afterwards.
    public mutating func decide(now: Double, observedAt: Double, snapshot: Snapshot, facts: SafetyFacts) -> RecoverySuggestion? {
        let fresh = now.isFinite && observedAt.isFinite && observedAt > lastObservedAt &&
            observedAt <= now && now - observedAt <= Self.maxObservationAge
        if observedAt - lastObservedAt > 60 { streak = 0 }
        if fresh { lastObservedAt = observedAt }
        guard fresh, !facts.paused, now - lastSuggestionAt >= Self.settle,
              let current = Self.evidence(snapshot, facts) else {
            streak = 0
            return nil
        }
        // A different tunnel, holder or Tailscale interface (e.g. a network change) restarts the count.
        streak = current == evidence ? streak + 1 : 1
        evidence = current
        switch current {
        case .gatewayMissing(let tunnel):
            guard streak >= Self.routeChecks, now - lastRouteAt >= Self.routeCooldown else { return nil }
            lastRouteAt = now
            return suggest(.repairGatewayRoute(tunnel: tunnel), at: now)
        case .prefixConflict, .tailscaleUnhealthy:
            guard streak >= Self.reconnectChecks, now - lastReconnectAt >= Self.reconnectCooldown else { return nil }
            lastReconnectAt = now
            return suggest(.reconnectTailscale, at: now)
        }
    }

    /// Forget accumulated evidence (e.g. after a gateway or physical network change). Cooldowns are kept.
    public mutating func resetStability() {
        streak = 0
        evidence = nil
    }

    /// A reconnect made outside the policy (the confirmed manual action) still starts the settle window and cooldown.
    public mutating func noteReconnect(at now: Double) {
        lastReconnectAt = now
        _ = suggest(.reconnectTailscale, at: now)
    }

    /// Whether one snapshot alone still shows the evidence behind `suggestion`: the recheck right before acting.
    public static func supports(_ suggestion: RecoverySuggestion, snapshot: Snapshot, facts: SafetyFacts) -> Bool {
        guard !facts.paused else { return false }
        switch (suggestion, evidence(snapshot, facts)) {
        case (.repairGatewayRoute(let wanted), .gatewayMissing(let tunnel)?): return wanted == tunnel
        case (.reconnectTailscale, .prefixConflict?), (.reconnectTailscale, .tailscaleUnhealthy?): return true
        default: return false
        }
    }

    private mutating func suggest(_ suggestion: RecoverySuggestion, at now: Double) -> RecoverySuggestion {
        lastSuggestionAt = now
        streak = 0
        return suggestion
    }

    /// Actionable evidence in one snapshot, or nil. The private HTTPS probe is deliberately ignored.
    private static func evidence(_ s: Snapshot, _ f: SafetyFacts) -> Evidence? {
        guard f.tailscaleIntentOn else { return nil }
        if s.astrill.noSplitDefault { return direct(s, f) }
        guard f.astrillIdentityConfirmed, f.tunnelPublicIPv4ProbeOK, f.noConflictingGateway else { return nil }
        switch (s.astrill, s.tailscale, s.tailscaleRoute) {
        case (_, _, .unknownInterface), (_, _, .unavailable):
            return nil
        case (.missingHostRoute(let tunnel), .running, _), (.missingHostRoute(let tunnel), .stopped(backend: "Starting"), _):
            return .gatewayMissing(tunnel: tunnel)
        // A hotspot can take the entire /10. A smaller LAN overlap alone is not actionable.
        case (.healthy(let tunnel), .running, .sharedWithAstrill(let holder)),
             (.healthy(let tunnel), .running, .physicalConflict(let holder)),
             (.healthy(let tunnel), .running, .mismatch(let holder, _)):
            guard f.fullPrefixConflict, let ts = s.tailscaleInterface, isTunnel(ts),
                  ts != holder, ts != tunnel, holder != "lo0" else { return nil }
            return .prefixConflict(holder: holder, tailscale: ts, astrill: tunnel)
        default:
            return nil
        }
    }

    /// Whether one snapshot calls for the bounded direct-path reconnect (as opposed to a prefix conflict).
    static func isDirectReconnect(_ s: Snapshot, _ f: SafetyFacts) -> Bool {
        if case .tailscaleUnhealthy? = evidence(s, f) { return true }
        return false
    }

    /// Astrill routes nothing: only Tailscale's own state matters, gated on the internet being reachable directly.
    private static func direct(_ s: Snapshot, _ f: SafetyFacts) -> Evidence? {
        guard f.directPublicIPv4ProbeOK, let ts = s.tailscaleInterface, isTunnel(ts) else { return nil }
        switch (s.tailscale, s.tailscaleRoute) {
        case (.running(let online, let health, _), .viaTunnel(let iface)) where iface == ts && (!online || health > 0):
            return .tailscaleUnhealthy(tailscale: ts)
        case (.running, .missing):
            return .tailscaleUnhealthy(tailscale: ts)
        case (.running, .physicalConflict(let holder)), (.running, .mismatch(let holder, _)):
            guard f.fullPrefixConflict, ts != holder, holder != "lo0" else { return nil }
            return .prefixConflict(holder: holder, tailscale: ts, astrill: "off")
        default:
            return nil
        }
    }
}
