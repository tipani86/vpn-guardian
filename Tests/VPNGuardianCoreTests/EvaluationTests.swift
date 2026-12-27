#if !CLT_TESTS
import XCTest
@testable import VPNGuardianCore
#else
import Foundation
#endif

// Fixtures use documentation/private ranges only (RFC 5737, RFC 1918, CGNAT).
private let header = """
Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
"""

private let astrillRows = [
    "0/1                10.8.0.1           UGScg               utun4",
    "default            192.168.1.1        UGScg                 en0",
    "default            link#21            UCSIg               utun4",
    "10.8.0.1           utun4              UHSr                utun4",
    "128.0/1            10.8.0.1           UGSc                utun4",
    "198.51.100.7/32    192.168.1.1        UGSc                  en0",
]
private let baseRows = [
    "127                127.0.0.1          UCS                   lo0",
    "127.0.0.1          127.0.0.1          UH                    lo0",
    "192.168.1          link#6             UCS                   en0      !",
    "192.168.1.1/32     link#6             UCS                   en0      !",
]
private let tailscaleRows = [
    "100.64/10          link#22            UCSg                utun3",
    "100.100.100.100/32 link#22            UCSg                utun3",
]

private func table(_ rows: [String]) -> String { ([header] + rows).joined(separator: "\n") }
private let healthyTable = table(astrillRows + baseRows + tailscaleRows)

private let interfaces = ["en0": ["192.168.1.20"], "utun4": ["10.8.0.2"], "utun3": ["100.101.102.103"], "lo0": ["127.0.0.1"]]
private let runningJSON = #"""
{"Version":"1.0","BackendState":"Running","Self":{"Online":true,"HostName":"redacted","TailscaleIPs":["100.101.102.103","fd7a:115c:a1e0::1"]},"Health":[],"Peer":{}}
"""#
private let running = TailscaleStatusParser.parse(Data(runningJSON.utf8))

final class EvaluationTests: XCTestCase {
    func testHealthy() {
        let s = Evaluator.evaluate(netstat: healthyTable, tailscale: running, interfaces: interfaces)
        XCTAssertEqual(s.astrill, .healthy(tunnel: "utun4"))
        XCTAssertEqual(s.tailscale, .running(online: true, healthCount: 0, ipv4: "100.101.102.103"))
        XCTAssertEqual(s.tailscaleInterface, "utun3")
        XCTAssertEqual(s.tailscaleRoute, .viaTunnel(interface: "utun3"))
        XCTAssertEqual(s.overall, .routesHealthy)
    }

    func testMissingHostRoute() {
        let rows = astrillRows.filter { !$0.contains("UHSr") }
        let s = Evaluator.evaluate(netstat: table(rows + baseRows + tailscaleRows), tailscale: running, interfaces: interfaces)
        XCTAssertEqual(s.astrill, .missingHostRoute(tunnel: "utun4"))
        XCTAssertEqual(s.overall, .problem)

        // A host row with the wrong flags or via the physical gateway does not count.
        for replacement in ["10.8.0.1           utun4              UHS                 utun4",
                            "10.8.0.1           192.168.1.1        UGHS                  en0"] {
            let s = Evaluator.evaluate(netstat: table(rows + [replacement] + baseRows + tailscaleRows), tailscale: running, interfaces: interfaces)
            XCTAssertEqual(s.astrill, .missingHostRoute(tunnel: "utun4"), replacement)
        }
    }

    func testMismatchedDefaults() {
        var rows = astrillRows
        rows[4] = "128.0/1            10.9.0.1           UGSc                utun5"
        let s = Evaluator.evaluate(netstat: table(rows + baseRows + tailscaleRows), tailscale: running, interfaces: interfaces)
        XCTAssertEqual(s.astrill, .mismatchedDefaults)
        XCTAssertEqual(s.overall, .problem)

        let half = Evaluator.evaluate(netstat: table(astrillRows.filter { !$0.hasPrefix("128.0/1") } + tailscaleRows),
                                      tailscale: running, interfaces: interfaces)
        XCTAssertEqual(half.astrill, .mismatchedDefaults)
    }

    func testRenumberedTunnels() {
        let rows = [
            "0/1                10.20.0.1          UGScg               utun7",
            "10.20.0.1          utun7              UHSr                utun7",
            "128.0/1            10.20.0.1          UGSc                utun7",
            "100.64/10          link#30            UCSg                utun2",
        ]
        let ifaces = ["utun7": ["10.20.0.2"], "utun2": ["100.101.102.103"], "utun3": ["198.51.100.1"]]
        let s = Evaluator.evaluate(netstat: table(rows + baseRows), tailscale: running, interfaces: ifaces)
        XCTAssertEqual(s.astrill, .healthy(tunnel: "utun7"))
        XCTAssertEqual(s.tailscaleRoute, .viaTunnel(interface: "utun2"))
        XCTAssertEqual(s.overall, .routesHealthy)

        // Route still on the old number while the Tailscale address moved: not healthy.
        let stale = Evaluator.evaluate(netstat: table(Array(rows.dropLast()) + ["100.64/10 link#22 UCSg utun3"]), tailscale: running, interfaces: ifaces)
        XCTAssertEqual(stale.tailscaleRoute, .mismatch(route: "utun3", tailscale: "utun2"))
        XCTAssertEqual(stale.overall, .problem)
    }

    func testPhysicalPrefixConflict() {
        let viaEn0 = table(astrillRows + baseRows + ["100.64/10          192.168.1.1        UGSc                  en0"])
        let s = Evaluator.evaluate(netstat: viaEn0, tailscale: running, interfaces: interfaces)
        XCTAssertEqual(s.tailscaleRoute, .physicalConflict(interface: "en0"))
        XCTAssertEqual(s.overall, .problem)

        // ISP CGNAT subnet on the LAN conflicts even with the Tailscale route present.
        let cgnatLAN = table(astrillRows + baseRows + tailscaleRows + ["100.72.16/20       link#6             UCS                   en0      !"])
        XCTAssertEqual(Evaluator.evaluate(netstat: cgnatLAN, tailscale: running, interfaces: interfaces).tailscaleRoute,
                       .physicalConflict(interface: "en0"))
    }

    func testSharedWithAstrillAndMissingTailscaleRoute() {
        let shared = table(astrillRows + baseRows + ["100.64/10 10.8.0.1 UGSc utun4"])
        XCTAssertEqual(Evaluator.evaluate(netstat: shared, tailscale: running, interfaces: interfaces).tailscaleRoute,
                       .sharedWithAstrill(interface: "utun4"))
        let none = Evaluator.evaluate(netstat: table(astrillRows + baseRows), tailscale: running, interfaces: interfaces)
        XCTAssertEqual(none.tailscaleRoute, .missing)
        XCTAssertEqual(none.overall, .problem)
    }

    func testCompetingTunnelSubrangeConflict() {
        // Correct exact /10 on utun3, but a more-specific CGNAT subrange on another utun wins by longest match.
        let viaAstrill = table(astrillRows + baseRows + tailscaleRows + ["100.80/12 10.8.0.1 UGSc utun4"])
        XCTAssertEqual(Evaluator.evaluate(netstat: viaAstrill, tailscale: running, interfaces: interfaces).tailscaleRoute,
                       .sharedWithAstrill(interface: "utun4"))
        let viaOther = table(astrillRows + baseRows + tailscaleRows + ["100.101.0/24 link#40 UCS utun9"])
        let s = Evaluator.evaluate(netstat: viaOther, tailscale: running, interfaces: interfaces)
        XCTAssertEqual(s.tailscaleRoute, .mismatch(route: "utun9", tailscale: "utun3"))
        XCTAssertEqual(s.overall, .problem)

        // Scoped rows, lo0 and same-tunnel subranges stay healthy; the exact /10 is still required.
        let ok = table(astrillRows + baseRows + tailscaleRows + ["100.80/12 10.8.0.1 UGScI utun4", "100.64.0.1/32 127.0.0.1 UH lo0"])
        XCTAssertEqual(Evaluator.evaluate(netstat: ok, tailscale: running, interfaces: interfaces).tailscaleRoute,
                       .viaTunnel(interface: "utun3"))
        let noExact = table(astrillRows + baseRows + ["100.100.100.100/32 link#22 UCSg utun3"])
        XCTAssertEqual(Evaluator.evaluate(netstat: noExact, tailscale: running, interfaces: interfaces).tailscaleRoute, .missing)
    }

    func testStopped() {
        let json = #"{"BackendState":"Stopped","Self":{"Online":false,"TailscaleIPs":[]},"Health":["Tailscale is stopped."]}"#
        let stopped = TailscaleStatusParser.parse(Data(json.utf8))
        XCTAssertEqual(stopped, .stopped(backend: "Stopped"))
        let s = Evaluator.evaluate(netstat: table(astrillRows + baseRows), tailscale: stopped, interfaces: interfaces)
        XCTAssertEqual(s.astrill, .healthy(tunnel: "utun4"))
        XCTAssertEqual(s.tailscaleRoute, .notApplicable)
        XCTAssertEqual(s.overall, .attention)
        XCTAssertEqual(TailscaleStatusParser.parse(Data(#"{"BackendState":"SomethingNew"}"#.utf8)), .stopped(backend: "Unknown"))
    }

    func testUnavailable() {
        XCTAssertEqual(TailscaleStatusParser.parse(Data("failed to connect to local Tailscale service".utf8)), .unavailable)
        XCTAssertEqual(TailscaleStatusParser.state(from: ProcessOutput(status: -1, stdout: Data(runningJSON.utf8), timedOut: true)), .unavailable)
        XCTAssertEqual(TailscaleStatusParser.state(from: ProcessOutput(status: -1, stdout: Data(), launchFailed: true)), .unavailable)

        let tsDown = Evaluator.evaluate(netstat: healthyTable, tailscale: .unavailable, interfaces: interfaces)
        XCTAssertEqual(tsDown.overall, .attention)

        let noRoutes = Evaluator.evaluate(netstat: nil, tailscale: running, interfaces: interfaces)
        XCTAssertEqual(noRoutes.astrill, .unavailable)
        XCTAssertEqual(noRoutes.tailscaleRoute, .unavailable)
        XCTAssertEqual(noRoutes.overall, .unavailable)
    }

    func testAstrillOffIsNotAProblemAndTailscaleIsJudgedAlone() {
        let direct = table(baseRows + ["default 192.168.1.1 UGScg en0"] + tailscaleRows)
        let noVPN = interfaces.filter { $0.key != "utun4" }
        let off = Evaluator.evaluate(netstat: direct, tailscale: running, interfaces: noVPN)
        XCTAssertEqual(off.astrill, .off)
        XCTAssertEqual(off.tailscaleRoute, .viaTunnel(interface: "utun3"))
        XCTAssertEqual(off.overall, .routesHealthy)
        XCTAssertFalse(off.isFailing)
        XCTAssertEqual(off.publicIPv4Summary, "Not checked (Astrill off)")

        let offline = Evaluator.evaluate(netstat: direct, tailscale: .running(online: false, healthCount: 0, ipv4: "100.101.102.103"),
                                         interfaces: noVPN)
        XCTAssertEqual(offline.overall, .attention)
        XCTAssertTrue(offline.isFailing)
        // Another VPN's tunnel address (any range outside 100.64/10) without split routes stays a problem.
        XCTAssertEqual(Evaluator.evaluate(netstat: direct, tailscale: running, interfaces: interfaces).astrill, .missing)
    }

    func testMissingAndAmbiguous() {
        // A VPN tunnel address without split defaults: connected but routes lost.
        let missing = Evaluator.evaluate(netstat: table(baseRows), tailscale: .missing, interfaces: interfaces)
        XCTAssertEqual(missing.astrill, .missing)
        XCTAssertEqual(missing.tailscaleRoute, .notApplicable)
        XCTAssertEqual(missing.overall, .problem)

        let duplicate = table(astrillRows + ["0/1 10.9.0.1 UGSc utun5"] + tailscaleRows)
        guard case .ambiguous = Evaluator.evaluate(netstat: duplicate, tailscale: running, interfaces: interfaces).astrill else {
            return XCTFail("duplicate split defaults should be ambiguous")
        }

        // Split defaults into the Tailscale interface (e.g. an exit node) are not Astrill.
        let exitNode = table([
            "0/1 100.100.100.1 UGSc utun3", "100.100.100.1 utun3 UHSr utun3", "128.0/1 100.100.100.1 UGSc utun3",
        ] + tailscaleRows)
        let s = Evaluator.evaluate(netstat: exitNode, tailscale: running, interfaces: interfaces)
        guard case .ambiguous = s.astrill else { return XCTFail("expected ambiguous, got \(s.astrill)") }
        XCTAssertEqual(s.overall, .attention)
    }

    func testTailscaleOfflineOrUnhealthyNeedsAttention() {
        for state in [TailscaleState.running(online: false, healthCount: 0, ipv4: "100.101.102.103"),
                      .running(online: true, healthCount: 2, ipv4: "100.101.102.103")] {
            XCTAssertEqual(Evaluator.evaluate(netstat: healthyTable, tailscale: state, interfaces: interfaces).overall, .attention)
        }
        XCTAssertEqual(TailscaleState.running(online: true, healthCount: 2, ipv4: nil).summary, "Running · online · 2 health warnings")
    }

    func testProbeDistinguishesVerifiedAccess() {
        let verified = Evaluator.evaluate(netstat: healthyTable, tailscale: running, interfaces: interfaces, probe: .verified(status: 204))
        XCTAssertEqual(verified.overall, .verifiedAccess)
        let failed = Evaluator.evaluate(netstat: healthyTable, tailscale: running, interfaces: interfaces, probe: .failed("timed out"))
        XCTAssertEqual(failed.overall, .attention)
    }

    func testProbeIsSkippedUnlessTailscaleRouteVerified() async {
        let url = "https://node.tailnet-0000.ts.net/health"
        let conflicted = Evaluator.evaluate(netstat: table(astrillRows + ["100.64/10 192.168.1.1 UGSc en0"]), tailscale: running, interfaces: interfaces)
        let result = await Snapshotter.probe(url, conflicted)
        XCTAssertEqual(result, .skipped("Tailscale route not verified"))
        let healthy = Evaluator.evaluate(netstat: healthyTable, tailscale: running, interfaces: interfaces)
        let invalid = await Snapshotter.probe("http://node.tailnet-0000.ts.net/", healthy)
        XCTAssertEqual(invalid, .invalidConfig)
        let none = await Snapshotter.probe(nil, healthy)
        XCTAssertEqual(none, .notConfigured)
    }

    func testDiagnosticSummaryIsSanitized() {
        let s = Evaluator.evaluate(netstat: healthyTable, tailscale: running, interfaces: interfaces)
        let text = s.diagnosticSummary(paused: false)
        for secret in ["10.8.0.1", "100.101", "192.168", "198.51.100", "fd7a", "redacted"] {
            XCTAssertFalse(text.contains(secret), secret)
        }
        XCTAssertTrue(text.contains("utun4") && text.contains("utun3"))
    }

    func testNeverClaimsProtection() {
        let texts: [String] = [Overall.verifiedAccess, .routesHealthy, .attention, .problem, .unavailable].map(\.title)
            + [AstrillRoutes.healthy(tunnel: "utun1"), .missingHostRoute(tunnel: "utun1"), .mismatchedDefaults, .missing, .ambiguous("x"), .unavailable].map(\.summary)
            + [TailscaleState.missing, .unavailable, .stopped(backend: "Stopped"), .running(online: true, healthCount: 1, ipv4: nil)].map(\.summary)
            + [TailscaleRoute.viaTunnel(interface: "utun2"), .physicalConflict(interface: "en0"), .sharedWithAstrill(interface: "utun1"),
               .mismatch(route: "utun1", tailscale: "utun2"), .missing, .unknownInterface, .notApplicable, .unavailable].map(\.summary)
            + [ProbeResult.notConfigured, .invalidConfig, .skipped("x"), .verified(status: 200), .failed("x")].map(\.summary)
        for text in texts { XCTAssertFalse(text.lowercased().contains("protect"), text) }
    }
}

final class ParsingTests: XCTestCase {
    func testNetstatDestinations() {
        XCTAssertEqual(IPv4CIDR(netstat: "default"), IPv4CIDR(network: 0, prefix: 0))
        XCTAssertEqual(IPv4CIDR(netstat: "0/1"), .lowerHalf)
        XCTAssertEqual(IPv4CIDR(netstat: "128.0/1"), .upperHalf)
        XCTAssertEqual(IPv4CIDR(netstat: "128/1"), .upperHalf)
        XCTAssertEqual(IPv4CIDR(netstat: "100.64/10"), .tailscaleCGNAT)
        XCTAssertEqual(IPv4CIDR(netstat: "192.168.1")?.prefix, 24)
        XCTAssertEqual(IPv4CIDR(netstat: "10.8.0.1")?.prefix, 32)
        XCTAssertNil(IPv4CIDR(netstat: "link#6"))
        XCTAssertNil(IPv4CIDR(netstat: "300.1/8"))
        XCTAssertNil(IPv4CIDR(netstat: "fe80::%utun0/64"))
        XCTAssertTrue(IPv4CIDR.tailscaleCGNAT.contains(IPv4CIDR(netstat: "100.100.100.100/32")!))
        XCTAssertFalse(IPv4CIDR.tailscaleCGNAT.contains(IPv4CIDR(netstat: "100.128/16")!))
        XCTAssertFalse(IPv4CIDR.tailscaleCGNAT.contains(.lowerHalf))
    }

    func testNetstatRowsAndFlags() {
        let routes = NetstatParser.parse(healthyTable)
        XCTAssertEqual(routes.count, astrillRows.count + baseRows.count + tailscaleRows.count)
        XCTAssertTrue(routes.contains { $0.destination == "default" && $0.isScoped })
        XCTAssertTrue(isTunnel("utun12"))
        XCTAssertFalse(isTunnel("utun"))
        XCTAssertFalse(isTunnel("en0"))
    }

    func testPrivateEndpointValidation() {
        XCTAssertNotNil(PrivateEndpoint.validate("https://node.tailnet-0000.ts.net/health"))
        XCTAssertNotNil(PrivateEndpoint.validate(" https://node.tailnet-0000.ts.net:8443/ "))
        for bad in ["http://node.tailnet-0000.ts.net/", "https://user:pw@node.tailnet-0000.ts.net/",
                    "https://tailnet.ts.net/", "https://node.tailnet-0000.ts.net.example/", "https://node..ts.net/",
                    "https://node.tailnet-0000.ts.net:99999/", "https://node.tailnet-0000.ts.net/?secret=x",
                    "https://node.tailnet-0000.ts.net/#x", "", nil] {
            XCTAssertNil(PrivateEndpoint.validate(bad), bad ?? "nil")
        }
    }

    func testPrivateAddressSelection() {
        XCTAssertEqual(PrivateEndpoint.privateAddress("name: test\nip_address: 100.64.0.1"), "100.64.0.1")
        XCTAssertNil(PrivateEndpoint.privateAddress("ip_address: 100.128.0.1"))
        XCTAssertNil(PrivateEndpoint.privateAddress("ip_address: 192.168.1.1"))
        XCTAssertNil(PrivateEndpoint.privateAddress("ip_address: 100.64.0.1\nip_address: 100.64.0.2"))
    }
}

final class SubprocessTests: XCTestCase {
    func testCapturesOutput() async {
        let out = await Subprocess.run("/bin/echo", ["hello"])
        XCTAssertTrue(out.succeeded)
        XCTAssertEqual(String(decoding: out.stdout, as: UTF8.self), "hello\n")
    }

    func testLargeOutputDoesNotDeadlock() async {
        let out = await Subprocess.run("/usr/bin/head", ["-c", "300000", "/dev/zero"], timeout: 5)
        XCTAssertTrue(out.succeeded)
        XCTAssertEqual(out.stdout.count, 300_000)
    }

    func testOutputCapTruncates() async {
        let out = await Subprocess.run("/usr/bin/head", ["-c", "300000", "/dev/zero"], timeout: 5, maxBytes: 1000)
        XCTAssertTrue(out.truncated)
        XCTAssertFalse(out.succeeded)
    }

    func testTimeoutTerminates() async {
        let start = Date()
        let out = await Subprocess.run("/bin/sleep", ["10"], timeout: 0.3)
        XCTAssertTrue(out.timedOut)
        XCTAssertLessThan(Date().timeIntervalSince(start), 3)
    }

    func testLaunchFailure() async {
        let out = await Subprocess.run("/nonexistent/tool", [])
        XCTAssertTrue(out.launchFailed)
    }
}
