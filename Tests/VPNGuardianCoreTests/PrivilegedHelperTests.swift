#if !CLT_TESTS
import XCTest
@testable import VPNGuardianCore
#else
import Foundation
#endif

// Nonprivileged: an in-process anonymous XPC listener stands in for the launchd MachService; no route is touched.
private final class Counter: @unchecked Sendable {
    private let lock = NSLock()
    private var n = 0
    var value: Int { lock.lock(); defer { lock.unlock() }; return n }
    func bump() { lock.lock(); n += 1; lock.unlock() }
}

private final class Clock: @unchecked Sendable {
    private let lock = NSLock()
    private var t = 0.0
    var now: Double {
        get { lock.lock(); defer { lock.unlock() }; return t }
        set { lock.lock(); t = newValue; lock.unlock() }
    }
}

private func helper(owner: uid_t, runs: Counter, delay: UInt64 = 0, clock: Clock = Clock(),
                    outcome: RouteRepairOutcome = .repaired) -> RouteRepairHelper {
    RouteRepairHelper(ownerUID: owner, work: {
        runs.bump()
        if delay > 0 { try? await Task.sleep(nanoseconds: delay) }
        return outcome
    }, clock: { clock.now })
}

private func client(_ listener: NSXPCListener, timeout: TimeInterval = 5) -> PrivilegedRepairClient {
    let endpoint = listener.endpoint
    return PrivilegedRepairClient(timeout: timeout) { NSXPCConnection(listenerEndpoint: endpoint) }
}

private func serve(_ h: RouteRepairHelper) -> NSXPCListener {
    let listener = NSXPCListener.anonymous()
    listener.delegate = h
    listener.resume()
    return listener
}

private func call(_ h: RouteRepairHelper) async -> HelperReply? {
    await withCheckedContinuation { c in h.repair { c.resume(returning: HelperReply(rawValue: $0)) } }
}

final class PrivilegedHelperTests: XCTestCase {
    func testOwnerArgumentsAcceptOnlyOneCanonicalNonrootUID() async {
        let path = HelperContract.installedPath, flag = HelperContract.ownerFlag
        XCTAssertEqual(HelperContract.ownerUID([path, flag, "501"]), 501)
        let bad: [[String]] = [
            [path, flag, "0"], [path, flag, "-1"], [path, flag, "0501"], [path, flag, "+501"], [path, flag, "501 "],
            [path, flag, "4294967294"], [path, flag, "abc"], [path, flag, ""], [path, flag], [path, flag, "501", "x"],
            ["/tmp/helper", flag, "501"], [path, "--uid", "501"], [path, "501", flag],
        ]
        for args in bad { XCTAssertNil(HelperContract.ownerUID(args), args.joined(separator: " ")) }
    }

    func testRepliesAreAFiniteSanitizedSet() async {
        XCTAssertNil(HelperReply(rawValue: 0))
        XCTAssertNil(HelperReply(rawValue: HelperReply.allCases.count + 1))
        XCTAssertEqual(HelperReply(.alreadyHealthy).outcome, .alreadyHealthy)
        XCTAssertEqual(HelperReply(.repaired).outcome, .repaired)
        // Internal reasons, which could name an address, never cross the wire.
        XCTAssertEqual(HelperReply(.refused("198.18.0.1 secret")).outcome, .refused("helper refused: preconditions not met"))
        XCTAssertEqual(HelperReply(.failed("198.18.0.1 secret")).outcome, .failed("helper could not verify the route"))
        for reply in HelperReply.allCases { XCTAssertEqual(HelperReply(rawValue: reply.rawValue), reply) }
    }

    func testHelperAcceptsOnlyTheOwnerUID() async {
        let runs = Counter()
        let owner = helper(owner: geteuid(), runs: runs)
        let ownerListener = serve(owner)
        let accepted = await client(ownerListener).repair()
        XCTAssertEqual(accepted, .repaired)
        XCTAssertEqual(runs.value, 1)

        for uid in [geteuid() &+ 1, 0] {
            let other = helper(owner: uid, runs: runs)
            let listener = serve(other)
            let rejected = await client(listener).repair()
            // Darwin may interrupt instead of invalidating when the listener declines a peer.
            XCTAssertTrue(rejected == PrivilegedRepairClient.unreachable ||
                          rejected == .failed("helper interrupted; outcome unknown"))
            listener.invalidate()
            withExtendedLifetime(other) {}
        }
        XCTAssertEqual(runs.value, 1) // rejected peers never reach the repair
        ownerListener.invalidate()
        withExtendedLifetime(owner) {}
    }

    func testHelperIsSingleFlightAndRateLimited() async {
        let runs = Counter(), clock = Clock()
        let h = helper(owner: geteuid(), runs: runs, delay: 100_000_000, clock: clock)
        async let first = call(h)
        async let second = call(h)
        let overlapping = await [first, second]
        XCTAssertTrue(overlapping.contains(.repaired))
        XCTAssertTrue(overlapping.contains(.busy))
        clock.now = RouteRepairHelper.minimumInterval - 1
        let early = await call(h)
        clock.now = RouteRepairHelper.minimumInterval
        let later = await call(h)
        XCTAssertEqual(early, .rateLimited)
        XCTAssertEqual(later, .repaired)
        XCTAssertEqual(runs.value, 2)
    }

    func testPrefixReclaimUsesItsOwnWorkAndSharesTheRateLimit() async {
        let gateway = Counter(), prefix = Counter(), clock = Clock()
        let h = RouteRepairHelper(ownerUID: geteuid(), work: { gateway.bump(); return .repaired },
                                  prefixWork: { prefix.bump(); return .alreadyHealthy }, clock: { clock.now })
        let listener = serve(h)
        let reclaimed = await client(listener).reclaimTailscalePrefix()
        XCTAssertEqual(reclaimed, .alreadyHealthy)
        let limited = await client(listener).repair()
        XCTAssertEqual(limited, .refused("helper rate limited"))
        XCTAssertEqual(prefix.value, 1)
        XCTAssertEqual(gateway.value, 0)
        listener.invalidate()
        withExtendedLifetime(h) {}
    }

    func testClientTimesOutAndResumesExactlyOnce() async {
        let runs = Counter()
        let h = helper(owner: geteuid(), runs: runs, delay: 500_000_000)
        let listener = serve(h)
        let outcome = await client(listener, timeout: 0.1).repair()
        XCTAssertEqual(outcome, .failed("helper timed out; outcome unknown"))
        // The late reply and the invalidation handler both fire after this; a second resume would trap.
        try? await Task.sleep(nanoseconds: 700_000_000)
        XCTAssertEqual(runs.value, 1)
        listener.invalidate()
        withExtendedLifetime(h) {}
    }

    func testDisconnectedClientIsActionablyUnavailable() async {
        let missing = PrivilegedRepairClient(timeout: 10) {
            NSXPCConnection(machServiceName: HelperContract.label + ".missing-test", options: .privileged)
        }
        let outcome = await missing.repair()
        XCTAssertEqual(outcome, PrivilegedRepairClient.unreachable)
    }
}
