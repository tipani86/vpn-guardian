#if !CLT_TESTS
import XCTest
@testable import VPNGuardianCore
#else
import Foundation
#endif

// Synthetic state only: no live commands, settings, notifications or helper contact.
private func controlSnap(_ astrill: AstrillRoutes = .healthy(tunnel: "utun4"),
                         route: TailscaleRoute = .viaTunnel(interface: "utun3"),
                         tailscale: TailscaleState = .running(online: true, healthCount: 0, ipv4: nil),
                         publicIPv4: Bool? = true) -> Snapshot {
    Snapshot(date: Date(timeIntervalSince1970: 0), astrill: astrill, tailscale: tailscale, tailscaleInterface: "utun3",
             tailscaleRoute: route, probe: .notConfigured, publicIPv4: publicIPv4)
}

private final class CallLog: @unchecked Sendable {
    private let lock = NSLock()
    private var log: [String] = []
    var calls: [String] { lock.lock(); defer { lock.unlock() }; return log }
    func add(_ call: String) { lock.lock(); log.append(call); lock.unlock() }
}

private func cannedRunner(_ output: ProcessOutput, _ log: CallLog) -> CommandRunner {
    { path, arguments, _ in
        log.add(([path] + arguments).joined(separator: " "))
        return output
    }
}

final class GuardianControlsTests: XCTestCase {
    func testPublicProbeFailureIsAPartialFailure() {
        XCTAssertEqual(controlSnap().overall, .routesHealthy)
        XCTAssertTrue(controlSnap().isHealthy)
        let failed = controlSnap(publicIPv4: false)
        XCTAssertEqual(failed.overall, .attention)
        XCTAssertTrue(failed.isFailing)
        XCTAssertFalse(failed.isHealthy)
        XCTAssertTrue(controlSnap(.missingHostRoute(tunnel: "utun4")).isFailing)
        XCTAssertFalse(controlSnap(route: .notApplicable, tailscale: .stopped(backend: "Stopped")).isFailing)
        let text = failed.diagnosticSummary(paused: false)
        XCTAssertTrue(text.contains("Public IPv4 via tunnel: Public HTTPS over IPv4 via utun4 failed"))
        XCTAssertTrue(text.contains("IPv6: not monitored (coverage unverified)"))
    }

    func testCadenceIsFastOnlyWhileFailingOrRecovering() {
        var privateFailure = controlSnap()
        privateFailure.probe = .failed("Timed out")
        XCTAssertTrue(privateFailure.isFailing)
        let offline = controlSnap(tailscale: .running(online: false, healthCount: 0, ipv4: nil))
        XCTAssertTrue(RepairReport.label(.reconnected, verified: offline).contains("not verified"))
        XCTAssertEqual(MonitorCadence.interval(nil, recovering: false), MonitorCadence.recovery)
        XCTAssertEqual(MonitorCadence.interval(controlSnap(), recovering: false), MonitorCadence.healthy)
        XCTAssertEqual(MonitorCadence.interval(controlSnap(), recovering: true), MonitorCadence.recovery)
        XCTAssertEqual(MonitorCadence.interval(controlSnap(publicIPv4: false), recovering: false), MonitorCadence.recovery)
        let stopped = controlSnap(route: .notApplicable, tailscale: .stopped(backend: "Stopped"))
        XCTAssertEqual(MonitorCadence.interval(stopped, recovering: false), MonitorCadence.healthy)
    }

    func testStoppedTailscaleDoesNotMaskAstrillOutage() {
        let outage = controlSnap(.missing, route: .notApplicable,
                                 tailscale: .stopped(backend: "Stopped"), publicIPv4: nil)
        XCTAssertTrue(outage.isFailing)
        XCTAssertEqual(MonitorCadence.interval(outage, recovering: false), MonitorCadence.recovery)
        var notices = FailureNotice()
        for t in [0.0, 30.0, 60.0] {
            XCTAssertNil(notices.record(failing: outage.isFailing, healthy: outage.isHealthy, now: t))
        }
        XCTAssertEqual(notices.record(failing: outage.isFailing, healthy: outage.isHealthy, now: 120), .failure)
    }

    func testPauseResumesAtItsPersistedEnd() {
        let t0 = Date(timeIntervalSince1970: 1_000)
        let until = PauseSchedule.until(300, from: t0)
        XCTAssertTrue(PauseSchedule.isPaused(until, at: t0.addingTimeInterval(299)))
        XCTAssertFalse(PauseSchedule.isPaused(until, at: t0.addingTimeInterval(300)))
        XCTAssertTrue(PauseSchedule.isPaused(PauseSchedule.until(nil, from: t0), at: t0.addingTimeInterval(1e9)))
        XCTAssertFalse(PauseSchedule.isPaused(nil, at: t0))
    }

    func testFailureNoticesNeedContinuedFailureAndAreThrottled() {
        var notice = FailureNotice()
        var events: [Double: FailureNotice.Event] = [:]
        for t in stride(from: 0.0, to: 4000, by: 15) {
            if let event = notice.record(failing: true, healthy: false, now: t) { events[t] = event }
        }
        XCTAssertEqual(events, [120: .failure, 1920: .failure, 3720: .failure])
        XCTAssertNil(notice.record(failing: false, healthy: false, now: 4000)) // better, but not verified healthy
        XCTAssertEqual(notice.record(failing: false, healthy: true, now: 4015), .recovered)
        XCTAssertNil(notice.record(failing: false, healthy: true, now: 4030))

        var quiet = FailureNotice()
        for t in stride(from: 0.0, to: 100, by: 15) { XCTAssertNil(quiet.record(failing: true, healthy: false, now: t)) }
        XCTAssertNil(quiet.record(failing: false, healthy: true, now: 105)) // nothing was notified, so no recovery notice
    }

    func testRepairLabelsNeverClaimUnverifiedSuccess() {
        let healthy = controlSnap(), broken = controlSnap(.missingHostRoute(tunnel: "utun4"))
        let stopped = controlSnap(route: .notApplicable, tailscale: .stopped(backend: "Stopped"))
        XCTAssertEqual(RepairReport.label(.routeRepair(.repaired), verified: healthy), "Gateway route repaired and verified")
        XCTAssertEqual(RepairReport.label(.reconnected, verified: healthy), "Tailscale reconnected and its route verified")
        for after in [broken, nil] as [Snapshot?] {
            XCTAssertTrue(RepairReport.label(.routeRepair(.repaired), verified: after).contains("not verified"))
            XCTAssertTrue(RepairReport.label(.routeRepair(.alreadyHealthy), verified: after).contains("not verified"))
        }
        for after in [stopped, nil] as [Snapshot?] {
            XCTAssertTrue(RepairReport.label(.reconnected, verified: after).contains("not verified"))
        }
        let others: [SessionCheckResult] = [
            .busy, .paused, .cancelled, .notUserSession, .observed, .routeRepair(.refused("x")), .routeRepair(.failed("x")),
            .routeRepair(.unavailable("x")), .reconnectSkipped("x"), .reconnectFailed("x"), .reconnectFailed("restore pending"),
        ]
        for result in others {
            let text = RepairReport.label(result, verified: healthy)
            XCTAssertFalse(text.contains("verified") && !text.contains("not verified"), text)
            XCTAssertFalse(text.lowercased().contains("protect"), text)
        }
    }

    func testHelperStatusKeepsInstalledAndRegisteredApart() async {
        let files: Set = [HelperContract.installedPath, HelperStatus.plistPath]
        let log = CallLog(), okOut = ProcessOutput(status: 0, stdout: Data())
        let none = await HelperStatus.read(run: cannedRunner(okOut, log), exists: { _ in false })
        XCTAssertEqual(none, .notInstalled)
        let partial = await HelperStatus.read(run: cannedRunner(okOut, log), exists: { $0 == HelperContract.installedPath })
        XCTAssertEqual(partial, .partial)
        XCTAssertEqual(log.calls, []) // launchd is asked only when both files exist
        let registered = await HelperStatus.read(run: cannedRunner(okOut, log), exists: { files.contains($0) })
        XCTAssertEqual(registered, .installed(registered: true))
        XCTAssertEqual(log.calls, ["/bin/launchctl print system/" + HelperContract.label])
        let unregistered = await HelperStatus.read(run: cannedRunner(ProcessOutput(status: 113, stdout: Data()), log),
                                                   exists: { files.contains($0) })
        XCTAssertEqual(unregistered, .installed(registered: false))
        let unknown = await HelperStatus.read(run: cannedRunner(ProcessOutput(status: -1, stdout: Data(), launchFailed: true), log),
                                              exists: { files.contains($0) })
        XCTAssertEqual(unknown, .installed(registered: nil))
        XCTAssertTrue(HelperStatus.installed(registered: true).summary.contains("only for a repair"))
    }
}
