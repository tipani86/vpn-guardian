#if !CLT_TESTS
import XCTest
@testable import VPNGuardianCore
#else
import Foundation
#endif

// Fixtures use benchmarking (198.18/15), private and CGNAT ranges only. No live commands run.
private let header = "Destination        Gateway            Flags        Netif Expire"
private let common = [
    "0/1                198.18.64.1        UGScg        utun3",
    "128.0/1            198.18.64.1        UGSc         utun3",
    "198.18.64.1        utun3              UHSr         utun3",
    "default            192.168.3.1        UGScg        en0",
    "default            link#31            UCSIg        utun10",
    "100.72.146.31      100.72.146.31      UH           utun10",
    "100.100.100.100/32 link#31            UCS          utun10",
    "192.168.3          link#6             UCS          en0",
]
private let stray = "100.64/10          192.168.3.1        UGSc         en0"
private func table(_ extra: [String]) -> String { ([header] + common + extra).joined(separator: "\n") }
private let ifaces = ["utun10": ["100.72.146.31"], "utun3": ["198.18.64.2"], "en0": ["192.168.3.20"], "lo0": ["127.0.0.1"]]
private func classify(_ extra: [String], _ i: [String: [String]] = ifaces) -> PrefixCheck {
    PrefixInspection.classify(NetstatParser.parse(table(extra)), interfaces: i)
}

private final class Calls: @unchecked Sendable {
    private let lock = NSLock()
    private var netstats: [String]
    private var calls: [String] = []
    var log: [String] { lock.withLock { calls } }
    init(_ netstats: [String]) { self.netstats = netstats }
    var run: CommandRunner {
        { path, args, _ in
            self.lock.withLock {
                let key = ([path] + args).joined(separator: " ")
                self.calls.append(key)
                guard key == "/usr/sbin/netstat -rn -f inet" else { return ProcessOutput(status: 0, stdout: Data()) }
                let out = self.netstats.count > 1 ? self.netstats.removeFirst() : self.netstats[0]
                return ProcessOutput(status: 0, stdout: Data(out.utf8))
            }
        }
    }
}
private let deleteKey = "/sbin/route -n delete -net 100.64.0.0/10 192.168.3.1"

final class PrefixRepairTests: XCTestCase {
    func testOnlyTheExactStaticRowViaThePhysicalDefaultQualifies() {
        XCTAssertEqual(classify([stray]), .stray(StrayPrefix(gateway: "192.168.3.1", netif: "en0")))
        XCTAssertEqual(classify([stray, "100.64/10 link#31 UCSg utun10"]), .stray(StrayPrefix(gateway: "192.168.3.1", netif: "en0")))
        XCTAssertEqual(classify([]), .clear)
        XCTAssertEqual(classify(["100.64/10 link#31 UCSg utun10"]), .clear)
        XCTAssertEqual(classify(["100.64/10 192.168.3.1 UGScI en0"]), .clear) // scoped rows do not steal the range
        let refused: [(String, [String], [String: [String]])] = [
            ("physical CGNAT address", [stray], ifaces.merging(["en0": ["100.70.0.5"]]) { $1 }),
            ("no Tailscale address", [stray], ["en0": ["192.168.3.20"]]),
            ("two Tailscale-range utuns", [stray], ifaces.merging(["utun11": ["100.80.0.1"]]) { $1 }),
            ("on-link hotspot /10", ["100.64/10 link#6 UCS en0"], ifaces),
            ("other gateway", ["100.64/10 192.168.3.9 UGSc en0"], ifaces),
            ("subrange on physical", [stray, "100.70/16 192.168.3.1 UGSc en0"], ifaces),
            ("subrange only", ["100.70/16 192.168.3.1 UGSc en0"], ifaces),
            ("dynamic, not static", ["100.64/10 192.168.3.1 UGc en0"], ifaces),
            ("other physical interface", ["100.64/10 192.168.3.1 UGSc en1"], ifaces),
        ]
        for (name, extra, i) in refused {
            guard case .refused = classify(extra, i) else { return XCTFail(name) }
        }
        // Two unscoped defaults: the physical gateway is not unique.
        guard case .refused = classify([stray, "default 192.168.4.1 UGSc en1"]) else { return XCTFail("two defaults") }
    }

    func testRepairDeletesOnlyThatRowAfterTwoRediscoveriesAndVerifies() async {
        let ok = Calls([table([stray]), table([stray]), table([stray]), table([])])
        let fixed = await TailscalePrefixRepair(run: ok.run, interfaces: { ifaces }).repair()
        XCTAssertEqual(fixed, .repaired)
        XCTAssertEqual(ok.log.filter { $0.hasPrefix("/sbin/route") }, [deleteKey])

        let clear = Calls([table([])])
        let already = await TailscalePrefixRepair(run: clear.run, interfaces: { ifaces }).repair()
        XCTAssertEqual(already, .alreadyHealthy)

        let moved = Calls([table([stray]), table([stray]), table(["100.64/10 192.168.3.9 UGSc en0"])])
        let changed = await TailscalePrefixRepair(run: moved.run, interfaces: { ifaces }).repair()
        XCTAssertEqual(changed, .refused("network changed during checks"))

        let sticky = Calls([table([stray])])
        let stuck = await TailscalePrefixRepair(run: sticky.run, interfaces: { ifaces }).repair()
        XCTAssertEqual(stuck, .failed("route still present after delete"))

        for calls in [clear, moved] { XCTAssertFalse(calls.log.contains { $0.hasPrefix("/sbin/route") }) }
        let cgnat = Calls([table([stray])])
        let refused = await TailscalePrefixRepair(run: cgnat.run, interfaces: { ["en0": ["100.70.0.5"], "utun10": ["100.72.146.31"]] }).repair()
        guard case .refused = refused else { return XCTFail("physical CGNAT must refuse") }
        XCTAssertFalse(cgnat.log.contains { $0.hasPrefix("/sbin/route") })
    }
}
