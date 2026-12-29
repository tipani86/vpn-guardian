#if !CLT_TESTS
import XCTest
@testable import VPNGuardianCore
#else
import Foundation
#endif

// Fixtures use benchmarking (198.18/15), private and CGNAT ranges only. No live commands run.
private let netstatKey = "/usr/sbin/netstat -rn -f inet"
private let ifconfigKey = "/sbin/ifconfig utun4"
private let psKey = "/bin/ps -axo comm="
private let curlKey = ([GuardedCommands.curl] + AstrillInspector.probeArguments("utun4")).joined(separator: " ")
private let addKey = "/sbin/route -n add -host 198.18.0.1 -interface utun4"
private let cli = TailscaleStatusParser.cliPath
private let statusKey = cli + " status --json", prefsKey = cli + " debug prefs", downKey = cli + " down", upKey = cli + " up"

private let runningJSON = #"{"BackendState":"Running","Self":{"Online":true,"TailscaleIPs":["100.101.102.103"]},"Health":[]}"#
private let stoppedJSON = #"{"BackendState":"Stopped"}"#
private let intentOn = #"{"WantRunning":true,"LoggedOut":false}"#
private let intentOff = #"{"WantRunning":false}"#
private let astrillPS = "/sbin/launchd\n/Applications/Astrill.app/Contents/MacOS/Astrill\n"
private let timedOut = ProcessOutput(status: -1, stdout: Data(), timedOut: true)

private func ok(_ text: String) -> ProcessOutput { ProcessOutput(status: 0, stdout: Data(text.utf8)) }

private func routes(gateway: String = "198.18.0.1", halfFlags: String = "UGSc", extra: [String] = []) -> String {
    (["Destination        Gateway            Flags        Netif Expire",
      "0/1                \(gateway)         \(halfFlags)         utun4",
      "default            192.168.1.1        UGScg        en0",
      "100.64/10          utun3              USc          utun3",
      "128.0/1            \(gateway)         \(halfFlags)         utun4",
      "192.168.1          link#6             UCS          en0"] + extra).joined(separator: "\n")
}
private let healthyHost = "198.18.0.1         utun4              UHSr         utun4"
private let missingRoutes = routes()
private let healthyRoutes = routes(extra: [healthyHost])
private let conflictRoutes = routes(extra: [healthyHost, "100.64/10 utun4 USc utun4"]) // exact /10 taken by Astrill

private func ifconfigText(_ inet: String = "inet 198.18.0.2 --> 198.18.0.2 netmask 0xfffe0000",
                          flags: String = "8051<UP,POINTOPOINT,RUNNING,MULTICAST>") -> String {
    "utun4: flags=\(flags) mtu 1500\n\t\(inet)\n"
}

private final class Locked<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var stored: T
    init(_ value: T) { stored = value }
    var value: T {
        get { lock.lock(); defer { lock.unlock() }; return stored }
        set { lock.lock(); stored = newValue; lock.unlock() }
    }
}

/// Canned outputs per exact command line; the last output of each queue repeats. Unknown commands fail to launch.
private final class FakeSystem: @unchecked Sendable {
    private let lock = NSLock()
    private var queues: [String: [ProcessOutput]]
    private var log: [String] = []
    private let delay: UInt64

    init(netstat: [String] = [missingRoutes], ifconfig: String = ifconfigText(), ps: String = astrillPS,
         curl: ProcessOutput = ok("200"), status: [String] = [runningJSON], prefs: [String] = [intentOn], delay: UInt64 = 0) {
        queues = [netstatKey: netstat.map(ok), ifconfigKey: [ok(ifconfig)], psKey: [ok(ps)], curlKey: [curl],
                  addKey: [ok("")], statusKey: status.map(ok), prefsKey: prefs.map(ok), downKey: [ok("")], upKey: [ok("")]]
        self.delay = delay
    }

    func set(_ key: String, _ outputs: [ProcessOutput]) { lock.lock(); queues[key] = outputs; lock.unlock() }
    var calls: [String] { lock.lock(); defer { lock.unlock() }; return log }
    func count(_ key: String) -> Int { calls.filter { $0 == key }.count }

    var run: CommandRunner {
        { path, arguments, _ in
            if self.delay > 0 { try? await Task.sleep(nanoseconds: self.delay) }
            return self.respond(([path] + arguments).joined(separator: " "))
        }
    }

    private func respond(_ key: String) -> ProcessOutput {
        lock.lock(); defer { lock.unlock() }
        log.append(key)
        guard var queue = queues[key], !queue.isEmpty else { return ProcessOutput(status: -1, stdout: Data(), launchFailed: true) }
        let out = queue.count > 1 ? queue.removeFirst() : queue[0]
        queues[key] = queue
        return out
    }
}

private let baseInterfaces = ["utun3": ["100.101.102.103"], "utun4": ["198.18.0.2"], "en0": ["192.168.1.20"]]

private func coordinator(_ system: FakeSystem, clock: Locked<Double>,
                         interfaces: Locked<[String: [String]]> = Locked(baseInterfaces),
                         repairs: Locked<Int> = Locked(0)) -> SessionRepairCoordinator {
    SessionRepairCoordinator(requestRouteRepair: { repairs.value += 1; return .repaired },
                             run: system.run, interfaces: { interfaces.value }, clock: { clock.value })
}

private func checks(_ c: SessionRepairCoordinator, _ clock: Locked<Double>, at times: [Double]) async -> [SessionCheckResult] {
    var out: [SessionCheckResult] = []
    for t in times {
        clock.value = t
        out.append(await c.check())
    }
    return out
}

private func runningThenStopped(_ running: Int) -> [String] { Array(repeating: runningJSON, count: running) + [stoppedJSON] }
private let tenMinutes = Array(stride(from: 0.0, to: 600, by: 10))
private let failed = ProcessOutput(status: 1, stdout: Data())

/// Conflict until our reconnect at t=20, whose first `up` fails; then Tailscale reports `status`/`prefs` (last repeats).
private func failedRestore(status: [String] = [stoppedJSON], prefs: [String] = [intentOff],
                           ups: [ProcessOutput] = [failed]) -> FakeSystem {
    let s = FakeSystem(netstat: [conflictRoutes], status: Array(repeating: runningJSON, count: 4) + status,
                       prefs: Array(repeating: intentOn, count: 4) + prefs)
    s.set(upKey, ups)
    return s
}
private let pendingThenIdle: [SessionCheckResult] = [.observed, .observed, .reconnectFailed("restore pending"),
                                                     .observed, .observed, .observed]

final class GuardedRepairTests: XCTestCase {
    func testRouteRepairAddsOnlyTheMissingHostRouteAndVerifies() async {
        let s = FakeSystem(netstat: [missingRoutes, missingRoutes, missingRoutes, healthyRoutes])
        let outcome = await GatewayRouteRepair(run: s.run).repair()
        XCTAssertEqual(outcome, .repaired)
        XCTAssertEqual(s.count(addKey), 1)
        XCTAssertEqual(s.count(netstatKey), 4) // discover, two rechecks, verify
        let calls = s.calls
        XCTAssertLessThan(calls.firstIndex(of: curlKey) ?? .max, calls.firstIndex(of: addKey) ?? -1)
        XCTAssertLessThan(calls.firstIndex(of: addKey) ?? .max, calls.lastIndex(of: netstatKey) ?? -1)
        XCTAssertFalse(calls.contains { $0.contains(" delete") || $0.contains(" change") || $0.hasPrefix(cli) })
    }

    func testRouteRepairReportsAlreadyHealthyWithoutMutating() async {
        let s = FakeSystem(netstat: [healthyRoutes])
        let outcome = await GatewayRouteRepair(run: s.run).repair()
        XCTAssertEqual(outcome, .alreadyHealthy)
        XCTAssertEqual(s.count(addKey) + s.count(curlKey), 0)
    }

    func testRouteRepairRefusesUnsafeOrUnprovenState() async {
        let scopedHost = "198.18.0.1         link#22            UHSI         utun4"
        let cases: [(String, FakeSystem)] = [
            ("scoped competing host", FakeSystem(netstat: [routes(extra: [scopedHost])])),
            ("healthy row plus competitor", FakeSystem(netstat: [routes(extra: [healthyHost, scopedHost])])),
            ("CGNAT gateway", FakeSystem(netstat: [routes(gateway: "100.64.0.1")],
                                         ifconfig: ifconfigText("inet 100.64.0.2 --> 100.64.0.2 netmask 0xffc00000"))),
            ("gateway is own address", FakeSystem(ifconfig: ifconfigText("inet 198.18.0.1 --> 198.18.0.1 netmask 0xfffe0000"))),
            ("off-link gateway", FakeSystem(ifconfig: ifconfigText("inet 198.18.1.2 --> 198.18.1.2 netmask 0xffffff00"))),
            ("non-contiguous netmask", FakeSystem(ifconfig: ifconfigText("inet 198.18.0.2 --> 198.18.0.2 netmask 0xff00ff00"))),
            ("decimal netmask", FakeSystem(ifconfig: ifconfigText("inet 198.18.0.2 --> 198.18.0.2 netmask 255.254.0.0"))),
            ("outside observed range", FakeSystem(netstat: [routes(gateway: "10.8.0.1")],
                                                  ifconfig: ifconfigText("inet 10.8.0.2 --> 10.8.0.2 netmask 0xffffff00"))),
            ("non-canonical gateway", FakeSystem(netstat: [routes(gateway: "198.18.0.01")])),
            ("split defaults not up", FakeSystem(netstat: [routes(halfFlags: "GSc")])),
            ("interface down", FakeSystem(ifconfig: ifconfigText(flags: "8050<POINTOPOINT,MULTICAST>"))),
            ("two addresses", FakeSystem(ifconfig: ifconfigText() + "\tinet 198.18.0.3 --> 198.18.0.3 netmask 0xfffe0000\n")),
            ("no Astrill process", FakeSystem(ps: "/sbin/launchd\n")),
            ("Astrill lookalike paths", FakeSystem(ps: "/Users/a/Applications/Astrill.app/Contents/MacOS/Astrill\n" +
                                                   "/Applications/Astrill.app/Contents/MacOS/../../../../tmp/x\n")),
            ("public probe failed", FakeSystem(curl: ProcessOutput(status: 28, stdout: Data()))),
            ("public probe HTTP error", FakeSystem(curl: ok("503"))),
            ("routing table unavailable", FakeSystem(netstat: [])),
        ]
        for (name, s) in cases {
            let outcome = await GatewayRouteRepair(run: s.run).repair()
            if case .refused = outcome {} else { XCTFail("\(name): \(outcome)") }
            XCTAssertEqual(s.count(addKey), 0, name)
        }
    }

    func testRouteRepairRefusesWhenTheNetworkChangesBeforeMutation() async {
        let moved = routes(gateway: "198.18.0.3")
        for netstat in [[missingRoutes, missingRoutes, moved], [missingRoutes, moved], [missingRoutes, missingRoutes, healthyRoutes]] {
            let s = FakeSystem(netstat: netstat)
            let outcome = await GatewayRouteRepair(run: s.run).repair()
            XCTAssertEqual(outcome, .refused("network changed during checks"))
            XCTAssertEqual(s.count(addKey), 0)
        }
    }

    func testRouteRepairReportsFailureWhenTheRouteDoesNotAppear() async {
        let s = FakeSystem()
        s.set(addKey, [ProcessOutput(status: 1, stdout: Data())])
        let outcome = await GatewayRouteRepair(run: s.run).repair()
        XCTAssertEqual(outcome, .failed("route add failed"))
        XCTAssertEqual(s.count(addKey), 1)
    }

    func testSessionReconnectsOnlyAfterStableCorroboratedConflict() async {
        let s = FakeSystem(netstat: [conflictRoutes], status: runningThenStopped(4))
        let clock = Locked(0.0)
        let results = await checks(coordinator(s, clock: clock), clock, at: [0, 10, 20])
        XCTAssertEqual(results, [.observed, .observed, .reconnected])
        let calls = s.calls
        XCTAssertEqual(s.count(downKey), 1)
        XCTAssertEqual(s.count(upKey), 1)
        XCTAssertLessThan(calls.firstIndex(of: downKey) ?? .max, calls.firstIndex(of: upKey) ?? -1)
        XCTAssertEqual(s.count(addKey), 0)
    }

    func testSessionRemovesAStrayPhysicalPrefixBeforeReconnecting() async {
        let strayRow = "100.64/10          192.168.1.1        UGSc         en0"
        let withStray = routes(extra: [healthyHost, strayRow])
        let noTailscaleRoute = routes(extra: [healthyHost]).replacingOccurrences(of: "100.64/10          utun3              USc          utun3\n", with: "")
        for (after, expected, downs) in [(healthyRoutes, SessionCheckResult.prefixReclaimed(reconnected: false), 0),
                                         (noTailscaleRoute, .prefixReclaimed(reconnected: true), 1)] {
            let s = FakeSystem(netstat: [withStray])
            let clock = Locked(0.0)
            let helperCalls = Locked(0)
            let c = SessionRepairCoordinator(requestRouteRepair: { .repaired }, requestPrefixRepair: {
                helperCalls.value += 1
                s.set(netstatKey, [ok(after)])
                return .repaired
            }, run: s.run, interfaces: { baseInterfaces }, clock: { clock.value })
            let results = await checks(c, clock, at: [0, 10, 20])
            XCTAssertEqual(results, [.observed, .observed, expected])
            XCTAssertEqual(helperCalls.value, 1)
            XCTAssertEqual(s.count(downKey), downs)
            XCTAssertEqual(s.count(upKey), downs)
        }
        // A refused helper (e.g. not a static row via the router) falls back to the plain reconnect.
        let s = FakeSystem(netstat: [withStray])
        let clock = Locked(0.0)
        let c = SessionRepairCoordinator(requestRouteRepair: { .repaired }, requestPrefixRepair: { .refused("x") },
                                         run: s.run, interfaces: { baseInterfaces }, clock: { clock.value })
        let results = await checks(c, clock, at: [0, 10, 20])
        XCTAssertEqual(results, [.observed, .observed, .reconnected])
        XCTAssertEqual(s.count(downKey), 1)

        // The row is gone but the internet went down meanwhile: Tailscale is not stopped during the outage.
        let outage = FakeSystem(netstat: [withStray])
        let clock3 = Locked(0.0)
        let c3 = SessionRepairCoordinator(requestRouteRepair: { .repaired }, requestPrefixRepair: {
            outage.set(netstatKey, [ok(noTailscaleRoute)])
            outage.set(curlKey, [ProcessOutput(status: 7, stdout: Data())])
            return .repaired
        }, run: outage.run, interfaces: { baseInterfaces }, clock: { clock3.value })
        let offline = await checks(c3, clock3, at: [0, 10, 20])
        XCTAssertEqual(offline, [.observed, .observed, .prefixReclaimed(reconnected: false)])
        XCTAssertEqual(outage.count(downKey) + outage.count(upKey), 0)
        // Still down: keep waiting. Back up on the same network: the owed reconnect finishes the repair.
        let waiting = await checks(c3, clock3, at: [30, 40])
        XCTAssertEqual(waiting, [.observed, .observed])
        XCTAssertEqual(outage.count(downKey), 0)
        outage.set(curlKey, [ok("200")])
        let finished = await checks(c3, clock3, at: [50])
        XCTAssertEqual(finished, [.prefixReclaimed(reconnected: true)])
        XCTAssertEqual(outage.count(downKey), 1)
        XCTAssertEqual(outage.count(upKey), 1)

        // A pause drops what is owed: no reconnect once connectivity returns.
        let paused = FakeSystem(netstat: [withStray])
        let clock4 = Locked(0.0)
        let c4 = SessionRepairCoordinator(requestRouteRepair: { .repaired }, requestPrefixRepair: {
            paused.set(netstatKey, [ok(noTailscaleRoute)])
            paused.set(curlKey, [ProcessOutput(status: 7, stdout: Data())])
            return .repaired
        }, run: paused.run, interfaces: { baseInterfaces }, clock: { clock4.value })
        _ = await checks(c4, clock4, at: [0, 10, 20])
        await c4.setPaused(true)
        await c4.setPaused(false)
        paused.set(curlKey, [ok("200")])
        let afterPause = await checks(c4, clock4, at: [30, 40])
        XCTAssertEqual(afterPause, [.observed, .observed])
        XCTAssertEqual(paused.count(downKey), 0)

        // A busy or rate-limited helper does not lead to a down/up that cannot remove the row.
        for reply in [HelperReply.busy, .rateLimited] {
            let s = FakeSystem(netstat: [withStray])
            let clock = Locked(0.0)
            let c = SessionRepairCoordinator(requestRouteRepair: { .repaired }, requestPrefixRepair: { reply.outcome },
                                             run: s.run, interfaces: { baseInterfaces }, clock: { clock.value })
            let results = await checks(c, clock, at: [0, 10, 20])
            XCTAssertEqual(results, [.observed, .observed, .reconnectSkipped("route helper busy; will retry")])
            XCTAssertEqual(s.count(downKey), 0)
        }

        // While a refused helper request is outstanding: a pause, or the user stopping Tailscale, blocks the fallback.
        for change in ["pause", "stop"] {
            let s = FakeSystem(netstat: [withStray])
            let clock = Locked(0.0)
            let box = Locked<SessionRepairCoordinator?>(nil)
            let c = SessionRepairCoordinator(requestRouteRepair: { .repaired }, requestPrefixRepair: {
                if change == "pause" { await box.value?.setPaused(true) } else {
                    s.set(statusKey, [ok(stoppedJSON)])
                    s.set(prefsKey, [ok(intentOff)])
                }
                return .refused("x")
            }, run: s.run, interfaces: { baseInterfaces }, clock: { clock.value })
            box.value = c
            let results = await checks(c, clock, at: [0, 10, 20])
            XCTAssertEqual(results, [.observed, .observed,
                                     change == "pause" ? .paused : .reconnectSkipped("conditions changed before disconnect")], change)
            XCTAssertEqual(s.count(downKey) + s.count(upKey), 0, change)
        }
    }

    func testSessionReconnectsOfflineTailscaleWhileAstrillIsOff() async {
        let direct = """
            Destination        Gateway            Flags        Netif Expire
            default            192.168.1.1        UGScg        en0
            100.64/10          utun3              USc          utun3
            192.168.1          link#6             UCS          en0
            """
        let offline = #"{"BackendState":"Running","Self":{"Online":false,"TailscaleIPs":["100.101.102.103"]},"Health":["x"]}"#
        let directCurl = ([GuardedCommands.curl] + AstrillInspector.probeArguments("en0")).joined(separator: " ")
        let noAstrill = Locked(["utun3": ["100.101.102.103"], "en0": ["192.168.1.20"]])

        let s = FakeSystem(netstat: [direct], ps: "/sbin/launchd\n", status: Array(repeating: offline, count: 4) + [stoppedJSON])
        s.set(directCurl, [ok("200")])
        let clock = Locked(0.0)
        let c = coordinator(s, clock: clock, interfaces: noAstrill)
        let results = await checks(c, clock, at: [0, 10, 20])
        XCTAssertEqual(results, [.observed, .observed, .reconnected])
        XCTAssertEqual(s.count(downKey), 1)
        XCTAssertEqual(s.count(upKey), 1)
        XCTAssertEqual(s.count(addKey), 0)

        // Still offline on the same network after the cooldown: no second reconnect, no loop.
        s.set(statusKey, [ok(offline)])
        let later = await checks(c, clock, at: Array(stride(from: 400.0, to: 1600, by: 10)))
        XCTAssertFalse(later.contains(.reconnected))
        XCTAssertTrue(later.contains(.reconnectSkipped("Tailscale stayed unhealthy after a reconnect on this network")))
        // Online but still warning, or without its route, is not recovery: the guard holds.
        func seen(_ health: Int, _ route: TailscaleRoute) -> Snapshot {
            Snapshot(date: Date(), astrill: .off, tailscale: .running(online: true, healthCount: health, ipv4: "100.101.102.103"),
                     tailscaleInterface: "utun3", tailscaleRoute: route, probe: .notConfigured)
        }
        await c.noteTailscaleState(seen(1, .viaTunnel(interface: "utun3")))
        await c.noteTailscaleState(seen(0, .missing))
        let warned = await checks(c, clock, at: Array(stride(from: 1600.0, to: 2000, by: 10)))
        XCTAssertFalse(warned.contains(.reconnected))
        XCTAssertEqual(s.count(downKey), 1)

        // Online again, seen only by the app's own read-only check (the coordinator is idle while healthy), then a
        // new offline episode on the same network: it is reconnected again.
        await c.noteTailscaleState(seen(0, .viaTunnel(interface: "utun3")))
        s.set(statusKey, Array(repeating: ok(offline), count: 4) + [ok(stoppedJSON)])
        let again = await checks(c, clock, at: [3000, 3010, 3020]) // past the cooldown the skips restarted
        XCTAssertEqual(again, [.observed, .observed, .reconnected])
        XCTAssertEqual(s.count(downKey), 2)

        // Astrill disconnected but its tunnel still up (an address in 198.18/15, no split routes): the reported case.
        // Tailscale online with health warnings is reconnected once.
        let warning = #"{"BackendState":"Running","Self":{"Online":true,"TailscaleIPs":["100.101.102.103"]},"Health":["x"]}"#
        let lingering = FakeSystem(netstat: [direct], status: Array(repeating: warning, count: 4) + [stoppedJSON])
        lingering.set(directCurl, [ok("200")])
        let clock5 = Locked(0.0)
        let c5 = coordinator(lingering, clock: clock5, interfaces: Locked(baseInterfaces))
        let healed = await checks(c5, clock5, at: [0, 10, 20])
        XCTAssertEqual(healed, [.observed, .observed, .reconnected])
        XCTAssertEqual(lingering.count(downKey), 1)

        // Online without warnings but the route never came back: one reconnect per episode, not one per cooldown.
        let routeless = """
            Destination        Gateway            Flags        Netif Expire
            default            192.168.1.1        UGScg        en0
            192.168.1          link#6             UCS          en0
            """
        let lost = FakeSystem(netstat: [routeless], status: Array(repeating: runningJSON, count: 4) + [stoppedJSON])
        lost.set(directCurl, [ok("200")])
        lost.set(statusKey, Array(repeating: ok(runningJSON), count: 4) + [ok(runningJSON)])
        let clock6 = Locked(0.0)
        let c6 = coordinator(lost, clock: clock6, interfaces: noAstrill)
        let lostResults = await checks(c6, clock6, at: Array(stride(from: 0.0, to: 1500, by: 10)))
        XCTAssertEqual(lostResults.filter { $0 == .reconnected }.count, 1)
        XCTAssertEqual(lost.count(downKey), 1)

        // Without the internet reachable directly, Tailscale is left alone.
        let unreachable = FakeSystem(netstat: [direct], status: [offline])
        unreachable.set(directCurl, [ProcessOutput(status: 7, stdout: Data())])
        let clock2 = Locked(0.0)
        let idle = await checks(coordinator(unreachable, clock: clock2, interfaces: noAstrill), clock2, at: tenMinutes)
        XCTAssertTrue(idle.allSatisfy { $0 == .observed })
        XCTAssertEqual(unreachable.count(downKey) + unreachable.count(upKey), 0)
    }

    func testSessionPauseAndCancellationBlockMutationAndRestartEvidence() async {
        let s = FakeSystem(netstat: [conflictRoutes], status: runningThenStopped(6))
        let clock = Locked(0.0)
        let c = coordinator(s, clock: clock)
        var results = await checks(c, clock, at: [0, 10])
        await c.setPaused(true)
        let before = s.calls.count
        results += await checks(c, clock, at: [20])
        XCTAssertEqual(s.calls.count, before) // paused: not even observed
        await c.setPaused(false)
        results += await checks(c, clock, at: [30, 40, 50])
        // Without the reset, the streak from 0 and 10 would have reconnected at 30.
        XCTAssertEqual(results, [.observed, .observed, .paused, .observed, .observed, .reconnected])

        let idle = FakeSystem(netstat: [conflictRoutes])
        let fresh = coordinator(idle, clock: clock)
        let cancelled = await Task { () -> SessionCheckResult in
            withUnsafeCurrentTask { $0?.cancel() }
            return await fresh.check()
        }.value
        XCTAssertEqual(cancelled, .cancelled)
        XCTAssertEqual(idle.calls, [])
    }

    func testSessionNeverReconnectsWhenStoppedOrWithoutSavedIntent() async {
        for s in [FakeSystem(netstat: [conflictRoutes], status: [stoppedJSON]),
                  FakeSystem(netstat: [conflictRoutes], prefs: [intentOff]),
                  FakeSystem(netstat: [conflictRoutes], prefs: ["not json"])] {
            let clock = Locked(0.0)
            let results = await checks(coordinator(s, clock: clock), clock, at: tenMinutes)
            XCTAssertTrue(results.allSatisfy { $0 == .observed })
            XCTAssertEqual(s.count(downKey) + s.count(upKey), 0)
        }
        // Stopped by the final recheck: skip without touching the CLI.
        let s = FakeSystem(netstat: [conflictRoutes], status: runningThenStopped(3))
        let clock = Locked(0.0)
        let results = await checks(coordinator(s, clock: clock), clock, at: [0, 10, 20])
        XCTAssertEqual(results, [.observed, .observed, .reconnectSkipped("conditions changed before disconnect")])
        XCTAssertEqual(s.count(downKey) + s.count(upKey), 0)
    }

    func testSessionNetworkChangesRestartEvidenceButKeepCooldown() async {
        let s = FakeSystem(netstat: [missingRoutes])
        let clock = Locked(0.0), interfaces = Locked(baseInterfaces), repairs = Locked(0)
        let c = coordinator(s, clock: clock, interfaces: interfaces, repairs: repairs)
        var results = await checks(c, clock, at: [0])
        interfaces.value["en0"] = ["10.0.0.20"] // a different Wi-Fi behind the same router address
        results += await checks(c, clock, at: [10, 20])
        interfaces.value["en0"] = ["172.16.0.20"]
        results += await checks(c, clock, at: [60, 70, 130, 140])
        // Stable again at 70, but the 120s route cooldown from 20 still holds until 140.
        XCTAssertEqual(results, [.observed, .observed, .routeRepair(.repaired), .observed, .observed, .observed, .routeRepair(.repaired)])
        XCTAssertEqual(repairs.value, 2)
        XCTAssertEqual(s.count(addKey), 0) // the session never runs route itself

        let moved = FakeSystem(netstat: [missingRoutes, routes(gateway: "198.18.0.3")])
        let clock2 = Locked(0.0)
        let gatewayChanged = await checks(coordinator(moved, clock: clock2), clock2, at: [0, 10, 20])
        XCTAssertEqual(gatewayChanged, [.observed, .observed, .routeRepair(.repaired)])
    }

    func testSessionBlocksOnCGNATOwnershipOrPublicProbeFailure() async {
        for s in [FakeSystem(netstat: [routes(gateway: "100.64.0.1")],
                             ifconfig: ifconfigText("inet 100.64.0.2 --> 100.64.0.2 netmask 0xffc00000")),
                  FakeSystem(ps: "/sbin/launchd\n"),
                  FakeSystem(netstat: [conflictRoutes], ps: "/tmp/Applications/Astrill.app/Contents/MacOS/Astrill\n"),
                  FakeSystem(curl: ProcessOutput(status: 7, stdout: Data())),
                  FakeSystem(netstat: [conflictRoutes], curl: timedOut)] {
            let clock = Locked(0.0), repairs = Locked(0)
            let results = await checks(coordinator(s, clock: clock, repairs: repairs), clock, at: tenMinutes)
            XCTAssertTrue(results.allSatisfy { $0 == .observed })
            XCTAssertEqual(repairs.value, 0)
            XCTAssertEqual(s.count(downKey), 0)
        }
    }

    func testSessionRestoresAfterDownTimeoutOnlyWhenOurTransitionIsConfirmed() async {
        let stoppedAfter = FakeSystem(netstat: [conflictRoutes], status: runningThenStopped(4))
        stoppedAfter.set(downKey, [timedOut])
        let intentFlipped = FakeSystem(netstat: [conflictRoutes], status: Array(repeating: runningJSON, count: 4) + ["garbage"],
                                       prefs: Array(repeating: intentOn, count: 4) + [intentOff])
        intentFlipped.set(downKey, [timedOut])
        let stillRunning = FakeSystem(netstat: [conflictRoutes])
        stillRunning.set(downKey, [timedOut])
        let upFails = FakeSystem(netstat: [conflictRoutes], status: runningThenStopped(4))
        upFails.set(upKey, [ProcessOutput(status: 1, stdout: Data())])

        let expected: [(FakeSystem, SessionCheckResult, Int)] = [
            (FakeSystem(netstat: [conflictRoutes]), .reconnected, 1),
            (stoppedAfter, .reconnected, 1), (intentFlipped, .reconnected, 1),
            (stillRunning, .reconnectFailed("disconnect not confirmed"), 0),
            (upFails, .reconnectFailed("reconnect not confirmed"), 1),
        ]
        for (s, result, ups) in expected {
            let clock = Locked(0.0)
            let results = await checks(coordinator(s, clock: clock), clock, at: [0, 10, 20])
            XCTAssertEqual(results, [.observed, .observed, result])
            XCTAssertEqual(s.count(downKey), 1)
            XCTAssertEqual(s.count(upKey), ups)
        }
    }

    func testFailedRestoreRetriesOnlyUpWithBackoffUntilItSucceeds() async {
        let s = failedRestore(ups: [failed, failed, ok("")])
        let clock = Locked(0.0)
        let results = await checks(coordinator(s, clock: clock), clock, at: [0, 10, 20, 25, 30, 40, 50, 60])
        // Claimed at 20; retries due at 30 (+10s) and 50 (+20s).
        XCTAssertEqual(results, [.observed, .observed, .reconnectFailed("restore pending"), .observed,
                                 .reconnectFailed("restore pending"), .observed, .reconnected, .observed])
        XCTAssertEqual(s.count(downKey), 1)
        XCTAssertEqual(s.count(upKey), 3)
    }

    func testUninstallRefusalPreservesPendingRestoreAndAllowsItsRetry() async {
        let s = failedRestore(ups: [failed, ok("")])
        let clock = Locked(0.0)
        let c = coordinator(s, clock: clock)
        let initial = await checks(c, clock, at: [0, 10, 20])
        XCTAssertEqual(initial, [.observed, .observed, .reconnectFailed("restore pending")])
        let before = s.calls
        let allowed = await c.prepareForUninstall()
        let pending = await c.hasPendingRestore
        XCTAssertFalse(allowed)
        XCTAssertTrue(pending)
        XCTAssertEqual(s.calls, before)
        clock.value = 30
        let retry = await c.check(repairs: false)
        XCTAssertEqual(retry, .reconnected) // refusal did not pause or cancel the retry
        XCTAssertEqual(s.count(downKey), 1)
        XCTAssertEqual(s.count(upKey), 2)
    }

    func testUninstallPreparationPausesOnlyAnIdleCoordinator() async {
        let s = FakeSystem(netstat: [healthyRoutes])
        let c = coordinator(s, clock: Locked(0.0))
        let allowed = await c.prepareForUninstall()
        let paused = await c.check()
        XCTAssertTrue(allowed)
        XCTAssertEqual(paused, .paused)
        XCTAssertEqual(s.calls, [])
        await c.setPaused(false) // cancelling the administrator prompt allows monitoring to resume
        let resumed = await c.check()
        XCTAssertEqual(resumed, .observed)
    }

    func testFailedRestoreIsBoundedByAttemptsExpiryAndConfirmation() async {
        let s = failedRestore()
        let clock = Locked(0.0)
        let results = await checks(coordinator(s, clock: clock), clock, at: [0, 10, 20, 30, 50, 90, 130, 170])
        XCTAssertEqual(results, [.observed, .observed, .reconnectFailed("restore pending"), .reconnectFailed("restore pending"),
                                 .reconnectFailed("restore pending"), .reconnectFailed("reconnect not confirmed"), .observed, .observed])
        XCTAssertEqual(s.count(upKey), 4) // the first up plus three retries
        XCTAssertEqual(s.count(downKey), 1)

        let late = failedRestore()
        let clock2 = Locked(0.0)
        let expired = await checks(coordinator(late, clock: clock2), clock2, at: [0, 10, 20, 140, 200])
        XCTAssertEqual(expired, [.observed, .observed, .reconnectFailed("restore pending"), .observed, .observed])
        XCTAssertEqual(late.count(upKey), 1)

        // Running right after the failed up: not our stop, so nothing is claimed.
        let raced = failedRestore(status: [runningJSON, stoppedJSON])
        let clock3 = Locked(0.0)
        let unclaimed = await checks(coordinator(raced, clock: clock3), clock3, at: [0, 10, 20, 30, 50])
        XCTAssertEqual(unclaimed, [.observed, .observed, .reconnectFailed("reconnect not confirmed"), .observed, .observed])
        XCTAssertEqual(raced.count(upKey), 1)
    }

    func testPauseManualStopCancellationAndOwnerChangesDropPendingRestore() async {
        let starting = #"{"BackendState":"Starting"}"#
        let owner: [(String, [String], [String])] = [
            ("intent on then off", [stoppedJSON], [intentOff, intentOn, intentOff]),
            ("owner reached running", [stoppedJSON, runningJSON, stoppedJSON], [intentOff]),
            ("backend left Stopped", [stoppedJSON, starting, stoppedJSON], [intentOff]),
        ]
        for (name, status, prefs) in owner {
            let s = failedRestore(status: status, prefs: prefs)
            let clock = Locked(0.0)
            let results = await checks(coordinator(s, clock: clock), clock, at: [0, 10, 20, 30, 50, 90])
            XCTAssertEqual(results, pendingThenIdle, name)
            XCTAssertEqual(s.count(upKey), 1, name)
        }

        let interrupts: [(String, (SessionRepairCoordinator) async -> Void)] = [
            ("pause", { await $0.setPaused(true); await $0.setPaused(false) }),
            ("manual stop", { await $0.cancelPendingRestore() }),
            ("cancellation", { c in
                _ = await Task { () -> SessionCheckResult in
                    withUnsafeCurrentTask { $0?.cancel() }
                    return await c.check()
                }.value
            }),
        ]
        for (name, interrupt) in interrupts {
            let s = failedRestore()
            let clock = Locked(0.0)
            let c = coordinator(s, clock: clock)
            var results = await checks(c, clock, at: [0, 10, 20])
            await interrupt(c)
            results += await checks(c, clock, at: [30, 50, 90])
            XCTAssertEqual(results, pendingThenIdle, name)
            XCTAssertEqual(s.count(upKey), 1, name)
        }
    }

    func testNetworkChangeDropsPendingRestore() async {
        let s = failedRestore()
        let clock = Locked(0.0), interfaces = Locked(baseInterfaces)
        let c = coordinator(s, clock: clock, interfaces: interfaces)
        var results = await checks(c, clock, at: [0, 10, 20])
        interfaces.value["en0"] = ["10.0.0.20"]
        results += await checks(c, clock, at: [30, 50, 90])
        XCTAssertEqual(results, pendingThenIdle)
        XCTAssertEqual(s.count(upKey), 1)
        XCTAssertEqual(s.count(downKey), 1)
    }

    func testOverlappingChecksAreRejected() async {
        let s = FakeSystem(netstat: [healthyRoutes], delay: 20_000_000)
        let c = coordinator(s, clock: Locked(0.0))
        async let first = c.check()
        async let second = c.check()
        let results = await [first, second]
        XCTAssertTrue(results.contains(.busy))
        XCTAssertTrue(results.contains(.observed))
    }

    func testManualReconnectRunsGuardedDownUpAndIsRateLimited() async {
        let s = FakeSystem(netstat: [healthyRoutes])
        let clock = Locked(0.0)
        let c = coordinator(s, clock: clock)
        let first = await c.reconnectNow()
        XCTAssertEqual(first, .reconnected)
        XCTAssertEqual(s.count(downKey), 1)
        XCTAssertEqual(s.count(upKey), 1)
        XCTAssertLessThan(s.calls.firstIndex(of: curlKey) ?? .max, s.calls.firstIndex(of: downKey) ?? -1)
        clock.value = SessionRepairCoordinator.manualReconnectInterval - 1
        let early = await c.reconnectNow()
        if case .reconnectSkipped = early {} else { XCTFail("not rate limited: \(early)") }
        XCTAssertEqual(s.count(downKey), 1)
        clock.value = SessionRepairCoordinator.manualReconnectInterval
        let later = await c.reconnectNow()
        XCTAssertEqual(later, .reconnected)
        XCTAssertEqual(s.count(downKey), 2)
        XCTAssertEqual(s.count(addKey), 0)
    }

    func testManualReconnectRefusesUnsafeStateWithoutTouchingTheCLI() async {
        let cases: [(String, FakeSystem)] = [
            ("stopped", FakeSystem(netstat: [healthyRoutes], status: [stoppedJSON])),
            ("intent off", FakeSystem(netstat: [healthyRoutes], prefs: [intentOff])),
            ("public probe failed", FakeSystem(netstat: [healthyRoutes], curl: timedOut)),
            ("gateway route missing", FakeSystem(netstat: [missingRoutes])),
            ("no Astrill process", FakeSystem(netstat: [healthyRoutes], ps: "/sbin/launchd\n")),
        ]
        for (name, s) in cases {
            let result = await coordinator(s, clock: Locked(0.0)).reconnectNow()
            if case .reconnectSkipped = result {} else { XCTFail("\(name): \(result)") }
            XCTAssertEqual(s.count(downKey) + s.count(upKey), 0, name)
        }
        let idle = FakeSystem(netstat: [healthyRoutes])
        let paused = coordinator(idle, clock: Locked(0.0))
        await paused.setPaused(true)
        let result = await paused.reconnectNow()
        XCTAssertEqual(result, .paused)
        XCTAssertEqual(idle.calls, [])
    }

    func testQuitGuardCoversOnlyTheDownUpWindow() async {
        let s = FakeSystem(netstat: [healthyRoutes])
        let box = Locked<SessionRepairCoordinator?>(nil), seen = Locked<[Bool]>([])
        let system = s.run
        let run: CommandRunner = { path, arguments, timeout in
            let key = ([path] + arguments).joined(separator: " ")
            if [statusKey, downKey, upKey].contains(key) { seen.value.append(box.value?.isReconnecting ?? false) }
            return await system(path, arguments, timeout)
        }
        let c = SessionRepairCoordinator(requestRouteRepair: { .repaired }, run: run, interfaces: { baseInterfaces }, clock: { 0 })
        box.value = c
        let result = await c.reconnectNow()
        XCTAssertEqual(result, .reconnected)
        XCTAssertEqual(seen.value, [false, true, true]) // status while observing, then down and up
        XCTAssertFalse(c.isReconnecting)
    }

    func testRestoreOnlyChecksRetryOurOwnStopButNeverRepair() async {
        // A manual reconnect whose first `up` fails leaves Tailscale in our own stop.
        let s = FakeSystem(netstat: [healthyRoutes], status: [runningJSON, stoppedJSON], prefs: [intentOn, intentOff])
        s.set(upKey, [failed, ok("")])
        let clock = Locked(0.0)
        let c = coordinator(s, clock: clock)
        let manual = await c.reconnectNow()
        XCTAssertEqual(manual, .reconnectFailed("restore pending"))
        let pending = await c.hasPendingRestore
        XCTAssertTrue(pending)
        var results: [SessionCheckResult] = []
        for t in [5.0, 10] {
            clock.value = t
            results.append(await c.check(repairs: false))
        }
        XCTAssertEqual(results, [.observed, .reconnected]) // retry due 10s after the failed up
        XCTAssertEqual(s.count(upKey), 2)
        XCTAssertEqual(s.count(downKey), 1)

        let conflict = FakeSystem(netstat: [conflictRoutes]), repairs = Locked(0), clock2 = Locked(0.0)
        let idle = coordinator(conflict, clock: clock2, repairs: repairs)
        for t in tenMinutes {
            clock2.value = t
            let result = await idle.check(repairs: false)
            XCTAssertEqual(result, .observed)
        }
        XCTAssertEqual(conflict.count(downKey) + repairs.value, 0)
    }
}
