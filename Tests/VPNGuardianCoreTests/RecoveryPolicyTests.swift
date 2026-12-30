#if !CLT_TESTS
import XCTest
@testable import VPNGuardianCore
#else
import Foundation
#endif

private func snap(_ astrill: AstrillRoutes = .healthy(tunnel: "utun4"),
                  _ tailscale: TailscaleState = .running(online: true, healthCount: 0, ipv4: "100.101.102.103"),
                  _ route: TailscaleRoute = .viaTunnel(interface: "utun3"), probe: ProbeResult = .notConfigured) -> Snapshot {
    Snapshot(date: Date(timeIntervalSince1970: 0), astrill: astrill, tailscale: tailscale,
             tailscaleInterface: "utun3", tailscaleRoute: route, probe: probe)
}

private let safe = SafetyFacts(astrillIdentityConfirmed: true, tunnelPublicIPv4ProbeOK: true,
                               noConflictingGateway: true, tailscaleIntentOn: true)
private let corroborated: SafetyFacts = { var f = safe; f.fullPrefixConflict = true; return f }()
private let healthySnap = snap()
private let gatewayMissing = snap(.missingHostRoute(tunnel: "utun4"))
private let prefixHeldByAstrill = snap(.healthy(tunnel: "utun4"), .running(online: true, healthCount: 0, ipv4: nil),
                                       .sharedWithAstrill(interface: "utun4"))

/// One fresh check per step; returns what was suggested, keyed by check time.
private func drive(_ policy: inout RecoveryPolicy, _ times: StrideTo<Double>, _ s: Snapshot,
                   _ f: SafetyFacts = safe) -> [Double: RecoverySuggestion] {
    var out: [Double: RecoverySuggestion] = [:]
    for t in times {
        if let suggestion = policy.decide(now: t, observedAt: t, snapshot: s, facts: f) { out[t] = suggestion }
    }
    return out
}

private func every10s(_ from: Double, _ to: Double) -> StrideTo<Double> { stride(from: from, to: to, by: 10) }

final class RecoveryPolicyTests: XCTestCase {
    func testCommonHealthyCasesSuggestNothing() {
        for (s, f) in [(healthySnap, safe), (healthySnap, corroborated),
                       (snap(probe: .failed("timed out")), corroborated),   // failed private HTTPS alone never reconnects
                       (snap(probe: .verified(status: 204)), safe),
                       (snap(.healthy(tunnel: "utun4"), .running(online: false, healthCount: 2, ipv4: nil)), corroborated)] {
            var p = RecoveryPolicy()
            XCTAssertEqual(drive(&p, every10s(0, 900), s, f), [:])
        }
    }

    func testAstrillOffReconnectsAnOfflineTailscaleOnlyWhenTheInternetIsReachable() {
        let offline = snap(.off, .running(online: false, healthCount: 1, ipv4: nil))
        var direct = SafetyFacts(tailscaleIntentOn: true)
        direct.directPublicIPv4ProbeOK = true
        var p = RecoveryPolicy()
        XCTAssertEqual(drive(&p, every10s(0, 30), offline, direct), [20: .reconnectTailscale])
        XCTAssertTrue(RecoveryPolicy.supports(.reconnectTailscale, snapshot: offline, facts: direct))

        var noIntent = direct
        noIntent.tailscaleIntentOn = false
        for (s, f) in [(offline, SafetyFacts(tailscaleIntentOn: true)), // internet not reachable directly
                       (offline, noIntent),
                       (snap(.off), direct),                             // online: nothing to fix
                       (snap(.missing, .running(online: true, healthCount: 0, ipv4: nil)), direct), // disconnected, Tailscale fine
                       (snap(.off, .running(online: true, healthCount: 0, ipv4: nil), .physicalConflict(interface: "en0")), direct)] {
            var q = RecoveryPolicy()
            XCTAssertEqual(drive(&q, every10s(0, 600), s, f), [:])
        }
        // Astrill disconnected with its tunnel still up (`.missing`), or off: health warnings or a lost route also count.
        for s in [snap(.missing, .running(online: false, healthCount: 1, ipv4: nil)),
                  snap(.missing, .running(online: true, healthCount: 2, ipv4: nil)),
                  snap(.off, .running(online: true, healthCount: 1, ipv4: nil)),
                  snap(.missing, .running(online: true, healthCount: 0, ipv4: nil), .missing)] {
            var q = RecoveryPolicy()
            XCTAssertEqual(drive(&q, every10s(0, 30), s, direct), [20: .reconnectTailscale], "\(s.astrill) \(s.tailscale) \(s.tailscaleRoute)")
        }
        // A hotspot holding the whole /10 while Astrill is off.
        var full = direct
        full.fullPrefixConflict = true
        var r = RecoveryPolicy()
        let hotspot = snap(.off, .running(online: true, healthCount: 0, ipv4: nil), .physicalConflict(interface: "en0"))
        XCTAssertEqual(drive(&r, every10s(0, 30), hotspot, full), [20: .reconnectTailscale])
    }

    func testGatewayRepairNeedsStableEvidence() {
        var p = RecoveryPolicy()
        XCTAssertNil(p.decide(now: 0, observedAt: 0, snapshot: gatewayMissing, facts: safe))
        XCTAssertEqual(p.decide(now: 10, observedAt: 10, snapshot: gatewayMissing, facts: safe), .repairGatewayRoute(tunnel: "utun4"))

        // Starting counts only while the saved intent is on.
        let starting = snap(.missingHostRoute(tunnel: "utun4"), .stopped(backend: "Starting"), .notApplicable)
        var q = RecoveryPolicy()
        XCTAssertEqual(drive(&q, every10s(0, 20), starting), [10: .repairGatewayRoute(tunnel: "utun4")])
        var off = safe
        off.tailscaleIntentOn = false
        var r = RecoveryPolicy()
        XCTAssertEqual(drive(&r, every10s(0, 300), starting, off), [:])
        var s = RecoveryPolicy()
        XCTAssertEqual(drive(&s, every10s(0, 300), gatewayMissing, off), [:])
    }

    func testNoIntentsForStoppedMissingAmbiguousUnknownOrPause() {
        let missingGateway = AstrillRoutes.missingHostRoute(tunnel: "utun4")
        let cases: [Snapshot] = [
            snap(missingGateway, .stopped(backend: "Stopped"), .notApplicable),
            snap(missingGateway, .stopped(backend: "NeedsLogin"), .notApplicable),
            snap(missingGateway, .stopped(backend: "Unknown"), .notApplicable),
            snap(missingGateway, .missing, .notApplicable),
            snap(missingGateway, .unavailable, .notApplicable),
            snap(missingGateway, .running(online: true, healthCount: 0, ipv4: nil), .unknownInterface),
            snap(missingGateway, .running(online: true, healthCount: 0, ipv4: nil), .unavailable),
            snap(.missing), snap(.ambiguous("multiple split-default routes")), snap(.unavailable, .running(online: true, healthCount: 0, ipv4: nil), .unavailable),
            snap(.mismatchedDefaults),
            snap(.ambiguous("x"), .running(online: true, healthCount: 0, ipv4: nil), .sharedWithAstrill(interface: "utun4")),
        ]
        for s in cases {
            var p = RecoveryPolicy()
            XCTAssertEqual(drive(&p, every10s(0, 600), s, corroborated), [:], "\(s.astrill) \(s.tailscale) \(s.tailscaleRoute)")
        }
        var paused = corroborated
        paused.paused = true
        for s in [gatewayMissing, prefixHeldByAstrill] {
            var p = RecoveryPolicy()
            XCTAssertEqual(drive(&p, every10s(0, 600), s, paused), [:])
        }
    }

    func testMissingIdentityConflictOrReachabilityBlocksEverything() {
        let facts: [WritableKeyPath<SafetyFacts, Bool>] = [\.astrillIdentityConfirmed, \.tunnelPublicIPv4ProbeOK,
                                                           \.noConflictingGateway, \.tailscaleIntentOn]
        for key in facts {
            var f = corroborated
            f[keyPath: key] = false
            for s in [gatewayMissing, prefixHeldByAstrill] {
                var p = RecoveryPolicy()
                XCTAssertEqual(drive(&p, every10s(0, 600), s, f), [:], "\(key)")
            }
        }
    }

    func testReconnectNeedsRepeatedFullPrefixCorroboration() {
        // Subnet/route shape alone (no full-prefix corroboration) is never enough.
        var p = RecoveryPolicy()
        XCTAssertEqual(drive(&p, every10s(0, 900), prefixHeldByAstrill, safe), [:])

        var q = RecoveryPolicy()
        XCTAssertEqual(drive(&q, every10s(0, 30), prefixHeldByAstrill, corroborated), [20: .reconnectTailscale])
        let mismatch = snap(.healthy(tunnel: "utun4"), .running(online: true, healthCount: 0, ipv4: nil),
                            .mismatch(route: "utun9", tailscale: "utun3"))
        var r = RecoveryPolicy()
        XCTAssertEqual(drive(&r, every10s(0, 30), mismatch, corroborated), [20: .reconnectTailscale])

        // Not while Astrill routes are unhealthy or Tailscale is only starting.
        for s in [snap(.missingHostRoute(tunnel: "utun4"), .stopped(backend: "Starting"), .sharedWithAstrill(interface: "utun4")),
                  snap(.healthy(tunnel: "utun4"), .stopped(backend: "Starting"), .sharedWithAstrill(interface: "utun4")),
                  snap(.healthy(tunnel: "utun4"), .running(online: true, healthCount: 0, ipv4: nil), .missing)] {
            var t = RecoveryPolicy()
            XCTAssertFalse(drive(&t, every10s(0, 600), s, corroborated).values.contains(.reconnectTailscale), "\(s.tailscaleRoute)")
        }
    }

    func testHotspotTakeoverRequiresExactPrefixAndRecentEvidence() {
        var p = RecoveryPolicy()
        var hotspot = healthySnap
        hotspot.tailscaleRoute = .physicalConflict(interface: "en0")
        XCTAssertEqual(drive(&p, every10s(0, 90), hotspot), [:])
        XCTAssertEqual(drive(&p, every10s(90, 110), hotspot, corroborated), [:])
        XCTAssertEqual(drive(&p, every10s(900, 930), hotspot, corroborated), [920: .reconnectTailscale])
        hotspot.tailscaleInterface = nil
        XCTAssertEqual(drive(&p, every10s(930, 1500), hotspot, corroborated), [:])
    }

    func testStaleOrRepeatedObservationsNeverAct() {
        var p = RecoveryPolicy()
        // The same observation fed again and again.
        for now in every10s(0, 100) {
            XCTAssertNil(p.decide(now: now, observedAt: 0, snapshot: gatewayMissing, facts: safe))
        }
        // Too old, then from the future.
        for now in every10s(100, 200) {
            XCTAssertNil(p.decide(now: now, observedAt: now - 20, snapshot: gatewayMissing, facts: safe))
        }
        XCTAssertNil(p.decide(now: 200, observedAt: 205, snapshot: gatewayMissing, facts: safe))
        // Fresh evidence must build a new streak.
        XCTAssertNil(p.decide(now: 210, observedAt: 209, snapshot: gatewayMissing, facts: safe))
        XCTAssertEqual(p.decide(now: 220, observedAt: 219, snapshot: gatewayMissing, facts: safe), .repairGatewayRoute(tunnel: "utun4"))
    }

    func testChangingNetworksResetStability() {
        let renumbered = snap(.missingHostRoute(tunnel: "utun7"))
        var p = RecoveryPolicy()
        for (i, t) in every10s(0, 600).enumerated() {
            let s = [gatewayMissing, renumbered, healthySnap][i % 3]
            XCTAssertNil(p.decide(now: t, observedAt: t, snapshot: s, facts: corroborated), "\(t)")
        }
        let viaUtun9 = snap(.healthy(tunnel: "utun4"), .running(online: true, healthCount: 0, ipv4: nil), .mismatch(route: "utun9", tailscale: "utun3"))
        let viaUtun5 = snap(.healthy(tunnel: "utun4"), .running(online: true, healthCount: 0, ipv4: nil), .mismatch(route: "utun5", tailscale: "utun3"))
        var q = RecoveryPolicy()
        for (i, t) in every10s(0, 600).enumerated() {
            XCTAssertNil(q.decide(now: t, observedAt: t, snapshot: i % 2 == 0 ? viaUtun9 : viaUtun5, facts: corroborated), "\(t)")
        }
    }

    func testCooldownsPreventResponseStorms() {
        // 30 identical checks: settle (30s) plus route cooldown (120s) allow only three suggestions.
        var p = RecoveryPolicy()
        let expected: [Double: RecoverySuggestion] = [10: .repairGatewayRoute(tunnel: "utun4"),
                                                      130: .repairGatewayRoute(tunnel: "utun4"),
                                                      250: .repairGatewayRoute(tunnel: "utun4")]
        XCTAssertEqual(drive(&p, every10s(0, 300), gatewayMissing), expected)

        var q = RecoveryPolicy()
        XCTAssertEqual(drive(&q, every10s(0, 900), prefixHeldByAstrill, corroborated),
                       [20: .reconnectTailscale, 320: .reconnectTailscale, 620: .reconnectTailscale])
    }

    func testReconnectCooldownPersistsAcrossPause() {
        var p = RecoveryPolicy()
        XCTAssertEqual(drive(&p, every10s(0, 30), prefixHeldByAstrill, corroborated), [20: .reconnectTailscale])
        var paused = corroborated
        paused.paused = true
        XCTAssertEqual(drive(&p, every10s(30, 100), prefixHeldByAstrill, paused), [:])
        // Resuming does not clear the five-minute cooldown.
        XCTAssertEqual(drive(&p, every10s(100, 330), prefixHeldByAstrill, corroborated), [320: .reconnectTailscale])
    }

    func testSequentialRepairThenReconnect() {
        var p = RecoveryPolicy()
        XCTAssertEqual(drive(&p, every10s(0, 20), gatewayMissing, corroborated), [10: .repairGatewayRoute(tunnel: "utun4")])
        // Gateway route now healthy but the exact prefix is still wrong: wait out the 30s settle, then three stable checks.
        XCTAssertEqual(drive(&p, every10s(20, 100), prefixHeldByAstrill, corroborated), [60: .reconnectTailscale])
        XCTAssertEqual(drive(&p, every10s(100, 900), healthySnap, corroborated), [:])
    }
}
