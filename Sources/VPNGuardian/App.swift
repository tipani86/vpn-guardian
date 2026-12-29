import AppKit
import ServiceManagement
import UserNotifications
import VPNGuardianCore

@main
enum VPNGuardianApp {
    @MainActor static func main() async {
        if CommandLine.arguments.contains("--check") { // read-only; never repairs
            let url = UserDefaults.standard.string(forKey: PrivateEndpoint.defaultsKey)
            let result = await Snapshotter.take(probeURL: url)
            print(result.diagnosticSummary(paused: false))
            return
        }
        if CommandLine.arguments.contains("--smoke-test") {
            let passed = StatusController.smokeTest()
            print(passed ? "Smoke test passed" : "Smoke test FAILED")
            exit(passed ? 0 : 1)
        }
        // One monitor, and so one repair coordinator, per user even if the binary is started twice.
        let lock = open(NSTemporaryDirectory() + "local.vpnguardian.lock", O_CREAT | O_RDWR, 0o600)
        guard lock >= 0, flock(lock, LOCK_EX | LOCK_NB) == 0 else {
            print("VPN Guardian is already running")
            return
        }
        let app = NSApplication.shared
        app.setActivationPolicy(.accessory) // status-bar only, also when run outside the .app bundle
        let monitorOnly = AppEdition.isMonitorOnly(info: Bundle.main.infoDictionary, bundleID: Bundle.main.bundleIdentifier)
        let controller = StatusController(live: true, monitorOnly: monitorOnly)
        app.delegate = controller
        controller.start()
        withExtendedLifetime(controller) { app.run() }
    }
}

@MainActor
final class StatusController: NSObject, NSMenuDelegate, NSApplicationDelegate {
    private enum Key {
        static let autoHeal = "AutomaticSelfHealing"
        static let notifications = "FailureNotifications"
        static let pausedUntil = "PausedUntil"
        static let onboarded = "OnboardingShown"
    }
    static let monitorLabel = "Monitor-only edition: repairs and administrator actions are off"
    private static let repairChecks = 5
    private static let settle: UInt64 = 10_000_000_000
    private static let activityLimit = 12

    /// false: in-memory smoke test with no status item, settings, notifications or commands.
    private let live: Bool
    /// The standalone ZIP build: no repair, restore, helper or administrator path is reachable, whatever is saved.
    private let monitorOnly: Bool
    private let defaults: UserDefaults?
    /// The only coordinator in the process; every repair path goes through it.
    private let coordinator: SessionRepairCoordinator
    private var statusItem: NSStatusItem?
    private let menu = NSMenu()
    private var snapshot: Snapshot?
    private var helperStatus: HelperStatus?
    private var lastRepair: (date: Date, text: String)?
    /// Fixed labels and sanitized reasons only (no addresses or raw output); memory only.
    private var activityLog: [(date: Date, text: String)] = []
    private var activity: String?
    private var current: Task<Void, Never>?
    private var loop: Task<Void, Never>?
    private var recovering = false
    private var notice = FailureNotice()
    private var onboardingDue = false
    private var onboardingOpen = false
    /// Last maintenance utility reply this session; memory only.
    private var binding: MaintenanceContract.Reply?
    /// A newer release found this session; memory only.
    private var available: (version: String, page: URL)?
    private var checkingUpdates = false
    private let timeFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateStyle = .none
        f.timeStyle = .medium
        return f
    }()

    init(live: Bool, monitorOnly: Bool) {
        self.live = live
        self.monitorOnly = monitorOnly
        defaults = live ? .standard : nil
        // Monitor-only never calls the coordinator; it also gets the inert one, so nothing could reach a command.
        coordinator = live && !monitorOnly
            ? SessionRepairCoordinator(requestRouteRepair: { await PrivilegedRepairClient().repair() },
                                       requestPrefixRepair: { await PrivilegedRepairClient().reclaimTailscalePrefix() })
            : SessionRepairCoordinator(requestRouteRepair: { .unavailable("smoke test") },
                                       run: { _, _, _ in ProcessOutput(status: -1, stdout: Data(), launchFailed: true) },
                                       interfaces: { [:] })
        super.init()
        menu.delegate = self
        menu.autoenablesItems = false
    }

    // MARK: Settings (persisted only when live)

    private var autoHeal: Bool {
        get { !monitorOnly && (defaults?.bool(forKey: Key.autoHeal) ?? false) }
        set { if !monitorOnly { defaults?.set(newValue, forKey: Key.autoHeal) } }
    }
    private var notificationsOn: Bool {
        get { defaults?.bool(forKey: Key.notifications) ?? false }
        set { defaults?.set(newValue, forKey: Key.notifications) }
    }
    private var pausedUntil: Date? {
        get { defaults?.object(forKey: Key.pausedUntil) as? Date }
        set { defaults?.set(newValue, forKey: Key.pausedUntil) }
    }
    private var isPaused: Bool { PauseSchedule.isPaused(pausedUntil, at: Date()) }
    private var endpoint: String? { defaults?.string(forKey: PrivateEndpoint.defaultsKey) }
    private var autoUpdateChecks: Bool {
        get { defaults?.bool(forKey: UpdateCheck.defaultsKey) ?? false }
        set { defaults?.set(newValue, forKey: UpdateCheck.defaultsKey) }
    }
    private var installedVersion: String? { bundled ? Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String : nil }
    private var bundled: Bool { live && Bundle.main.bundleIdentifier != nil }
    private var loginStatus: SMAppService.Status { bundled ? SMAppService.mainApp.status : .notFound }

    // MARK: Loop

    func start() {
        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        item.menu = menu
        statusItem = item
        if !isPaused { pausedUntil = nil } // drop an expired pause from a previous run
        onboardingDue = bundled && defaults?.bool(forKey: Key.onboarded) != true
        updateButton()
        if !monitorOnly { Task { helperStatus = await HelperStatus.read() } }
        startLoop()
    }

    private func startLoop() {
        loop = Task { [weak self] in
            while !Task.isCancelled {
                guard let self else { return }
                let delay = await self.tick()
                try? await Task.sleep(nanoseconds: UInt64(delay * 1_000_000_000))
            }
        }
    }

    /// Non-overlapping: waits for whatever operation is in flight instead of starting another.
    private func tick() async -> Double {
        if pausedUntil != nil, !isPaused { resume("Pause ended; monitoring resumed") }
        let lastUpdateCheck = defaults?.object(forKey: UpdateCheck.lastCheckKey) as? Date ?? .distantPast
        if autoUpdateChecks, Date().timeIntervalSince(lastUpdateCheck) >= UpdateCheck.interval {
            Task { await checkForUpdates(manual: false) }
        }
        if !isPaused { beginOperation("Checking…") { await self.refresh(heal: true) } }
        await current?.value
        if onboardingDue { // after the first check, so it shows observed state; its own task keeps the loop running
            onboardingDue = false
            Task { await self.showOnboarding() }
        }
        return isPaused ? MonitorCadence.recovery : MonitorCadence.interval(snapshot, recovering: recovering)
    }

    private func beginOperation(_ label: String, _ work: @escaping @MainActor () async -> Void) {
        guard activity == nil else { return }
        activity = label
        updateButton()
        current = Task {
            await coordinator.setPaused(isPaused)
            await work()
            activity = nil
            current = nil
            updateButton()
        }
    }

    /// Read-only snapshot; with `heal`, the coordinator runs only if self-healing is on and something is unhealthy,
    /// or to finish restoring a Tailscale stop it caused (never a new repair when self-healing is off).
    private func refresh(heal: Bool) async {
        let s = await Snapshotter.take(probeURL: endpoint)
        guard !Task.isCancelled else { return }
        if snapshot?.overall != s.overall { log(s.overall.title) }
        snapshot = s
        await coordinator.noteTailscaleState(s.tailscale)
        if heal, !monitorOnly {
            let auto = autoHeal
            var due = auto && !s.isHealthy
            if !due { due = await coordinator.hasPendingRestore }
            recovering = false
            if due {
                let result = await coordinator.check(repairs: auto)
                switch result {
                case .observed, .busy, .paused, .cancelled, .notUserSession:
                    recovering = await coordinator.hasPendingRestore
                default:
                    await finishRepair(result, "Automatic")
                }
            }
        }
        if let snapshot { notify(snapshot) }
        updateButton()
    }

    /// Settles, re-checks read-only and labels the result; success is reported only when that check confirms it.
    private func finishRepair(_ result: SessionCheckResult, _ source: String) async {
        var verified: Snapshot?
        if result.acted, (try? await Task.sleep(nanoseconds: Self.settle)) != nil {
            let after = await Snapshotter.take(probeURL: endpoint)
            snapshot = after
            verified = after
            await coordinator.noteTailscaleState(after.tailscale)
        }
        if case .routeRepair(.unavailable) = result { helperStatus = await HelperStatus.read() }
        let text = "\(source): \(RepairReport.label(result, verified: verified))"
        lastRepair = (Date(), text)
        log(text)
        recovering = result.acted
        if !recovering { recovering = await coordinator.hasPendingRestore }
    }

    private func log(_ text: String) {
        activityLog.append((Date(), text))
        if activityLog.count > Self.activityLimit { activityLog.removeFirst() }
    }

    private func notify(_ s: Snapshot) {
        guard bundled, notificationsOn, !isPaused else { return }
        switch notice.record(failing: s.isFailing, healthy: s.isHealthy, now: ProcessInfo.processInfo.systemUptime) {
        case .failure?:
            let guidance: String
            if s.astrill == .off {
                guidance = "Astrill is off and Tailscale is not verified healthy. Check Tailscale, or reconnect it."
            } else if s.publicIPv4 == false || s.astrill.tunnel == nil {
                guidance = "Public tunnel unavailable. If Astrill is stuck, reconnect it and choose Check Now."
            } else if s.astrill.isProblem {
                guidance = monitorOnly ? "The gateway route is missing. This monitor-only edition does not repair it."
                                       : "The gateway route is missing. Check the route helper and choose Repair Now."
            } else {
                guidance = "Check Tailscale and the private endpoint. Public and private access are checked separately."
            }
            post("VPN Guardian needs attention", guidance + (autoHeal || monitorOnly ? "" : " Automatic self-healing is off."))
        case .recovered?:
            post("VPN routes verified healthy again", s.overall.title)
        case nil:
            break
        }
    }

    private func post(_ title: String, _ body: String) {
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = body
        UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil))
    }

    // MARK: Status item

    private var stateTitle: String {
        if isPaused {
            guard let until = pausedUntil, until != .distantFuture else { return "Monitoring paused" }
            return "Monitoring paused until \(time(until))"
        }
        return snapshot?.overall.title ?? "Checking…"
    }

    private var stateSymbol: String {
        if isPaused { return "pause.circle" }
        switch snapshot?.overall {
        case nil: return "ellipsis.circle"
        case .verifiedAccess: return "checkmark.seal"
        case .routesHealthy: return "checkmark.circle"
        case .attention: return "exclamationmark.triangle"
        case .problem: return "xmark.octagon"
        case .unavailable: return "questionmark.circle"
        }
    }

    private func updateButton() {
        guard let button = statusItem?.button else { return }
        let image = NSImage(systemSymbolName: stateSymbol, accessibilityDescription: "VPN Guardian: \(stateTitle)")
        image?.isTemplate = true
        button.image = image
        button.toolTip = "VPN Guardian\(monitorOnly ? " (monitor-only)" : "") — \(stateTitle)\(activity.map { " (\($0.lowercased()))" } ?? "")"
    }

    private func time(_ date: Date) -> String { timeFormatter.string(from: date) }

    // MARK: Menu

    func menuNeedsUpdate(_ menu: NSMenu) {
        menu.removeAllItems()
        menu.addItem(info(stateTitle, font: .boldSystemFont(ofSize: NSFont.systemFontSize)))
        if let update = available {
            menu.addItem(action("VPN Guardian \(update.version) is available: Open Release Page…", #selector(openReleasePage)))
        }
        if monitorOnly { menu.addItem(info(Self.monitorLabel, color: .secondaryLabelColor)) }
        let last = snapshot.map { "Last check: \(time($0.date))" } ?? "Last check: not yet"
        menu.addItem(info(last + (activity.map { " · \($0.lowercased())" } ?? ""), color: .secondaryLabelColor))
        if let r = lastRepair { menu.addItem(info("Last repair: \(time(r.date)) · \(r.text)", color: .secondaryLabelColor)) }

        if let s = snapshot {
            section("Astrill-style IPv4 routes", [s.astrill.summary, s.publicIPv4Summary])
            section("Tailscale", [s.tailscale.summary, s.tailscaleRoute.summary])
            section("Private endpoint", [s.probe.summary])
        }
        let helperLine = monitorOnly ? AppEdition.helperNotUsed : helperStatus?.summary ?? "Route helper: checking…"
        section("Coverage", ["IPv6: not monitored (coverage unverified)", helperLine])

        let idle = activity == nil, active = idle && !isPaused
        menu.addItem(.separator())
        menu.addItem(action(activity ?? "Check Now", #selector(checkNow), key: "r", enabled: idle))
        if !monitorOnly {
            menu.addItem(action("Repair Now…", #selector(repairNow), enabled: active))
            menu.addItem(action("Reconnect Tailscale…", #selector(reconnectTailscale), enabled: active && canReconnect))
        }

        menu.addItem(.separator())
        if !monitorOnly {
            let heal = action("Automatic Self-Healing", #selector(toggleAutoHeal))
            heal.state = autoHeal ? .on : .off
            menu.addItem(heal)
        }
        if isPaused {
            menu.addItem(action("Resume Monitoring", #selector(resumeNow), key: "p"))
        } else {
            let pause = NSMenuItem(title: "Pause Monitoring", action: nil, keyEquivalent: "")
            pause.submenu = NSMenu()
            for (title, seconds) in [("For 5 Minutes", 300), ("For 30 Minutes", 1800), ("For 60 Minutes", 3600), ("Until Resumed", 0)] {
                let item = action(title, #selector(pause(_:)))
                item.tag = seconds
                pause.submenu?.addItem(item)
            }
            menu.addItem(pause)
        }

        menu.addItem(.separator())
        let recent = NSMenuItem(title: "Recent Activity", action: nil, keyEquivalent: "")
        recent.submenu = NSMenu()
        if activityLog.isEmpty { recent.submenu?.addItem(info("No activity yet")) }
        activityLog.reversed().forEach { recent.submenu?.addItem(info("\(time($0.date))  \($0.text)")) }
        menu.addItem(recent)
        menu.addItem(action("Private HTTPS Check…", #selector(configureEndpoint), enabled: idle))
        menu.addItem(action("Copy Diagnostic Summary", #selector(copySummary), key: "c", enabled: snapshot != nil))

        menu.addItem(.separator())
        let notifications = action("Notify on Continued Failure", #selector(toggleNotifications), enabled: bundled)
        notifications.state = notificationsOn ? .on : .off
        menu.addItem(notifications)
        let status = loginStatus
        let login = action(status == .requiresApproval ? "Launch at Login (approve in System Settings…)" : "Launch at Login",
                           #selector(toggleLogin), enabled: bundled)
        login.state = status == .enabled ? .on : .off
        menu.addItem(login)
        menu.addItem(action("Open Astrill", #selector(openAstrill), enabled: astrillURL != nil))
        menu.addItem(action("Open Tailscale", #selector(openTailscale), enabled: tailscaleURL != nil))
        if !monitorOnly {
            menu.addItem(action("Tailscale Route Binding…", #selector(routeBinding), enabled: live && MaintenanceContract.installed))
        }
        menu.addItem(action("Check for Updates…", #selector(checkUpdatesNow), enabled: installedVersion != nil && !checkingUpdates))
        let autoUpdates = action("Check for Updates Automatically", #selector(toggleAutoUpdateChecks), enabled: installedVersion != nil)
        autoUpdates.state = autoUpdateChecks ? .on : .off
        menu.addItem(autoUpdates)
        menu.addItem(action("Welcome & Setup…", #selector(openOnboarding), enabled: !onboardingOpen))
        if !monitorOnly { menu.addItem(action("Uninstall VPN Guardian…", #selector(uninstall), enabled: idle && canUninstall)) }

        menu.addItem(.separator())
        menu.addItem(info("Monitors only while open; quitting stops checks and repairs", color: .secondaryLabelColor))
        let reconnecting = coordinator.isReconnecting
        menu.addItem(action(reconnecting ? "Quit (waiting for Tailscale reconnect…)" : "Quit VPN Guardian",
                            #selector(quit), key: "q", enabled: !reconnecting))
    }

    private func section(_ title: String, _ lines: [String]) {
        menu.addItem(.separator())
        menu.addItem(info(title.uppercased(), font: .systemFont(ofSize: NSFont.smallSystemFontSize, weight: .semibold),
                          color: .secondaryLabelColor))
        lines.forEach { menu.addItem(info($0, indent: 1)) }
    }

    private func info(_ text: String, font: NSFont = .menuFont(ofSize: 0), color: NSColor = .labelColor,
                      indent: Int = 0) -> NSMenuItem {
        let item = NSMenuItem(title: text, action: nil, keyEquivalent: "")
        item.attributedTitle = NSAttributedString(string: text, attributes: [.font: font, .foregroundColor: color])
        item.isEnabled = false
        item.indentationLevel = indent
        return item
    }

    private func action(_ title: String, _ selector: Selector, key: String = "", enabled: Bool = true) -> NSMenuItem {
        let item = NSMenuItem(title: title, action: selector, keyEquivalent: key)
        item.target = self
        item.isEnabled = enabled
        return item
    }

    private var canReconnect: Bool {
        guard let s = snapshot else { return false }
        if case .healthy = s.astrill { return s.tailscale.isRunning }
        return s.astrill.noSplitDefault && s.tailscale.isRunning
    }

    // MARK: Actions

    @objc private func checkNow() { // read-only: never calls the coordinator
        beginOperation("Checking…") {
            await self.refresh(heal: false)
            if !self.monitorOnly { self.helperStatus = await HelperStatus.read() }
        }
    }

    @objc private func repairNow() {
        guard !monitorOnly, confirm("Repair now?", """
            VPN Guardian takes up to \(Self.repairChecks) guarded checks about 15 seconds apart. It acts only on stable, \
            corroborated evidence: it asks the installed helper to re-add a missing Astrill gateway host route or to \
            remove a stray static 100.64/10 route via your router, or reconnects Tailscale. Cooldowns still apply, and \
            the result is verified before it is reported.
            """, "Repair") else { return }
        beginOperation("Repairing…") {
            self.log("Repair Now started")
            var result = SessionCheckResult.observed
            for attempt in 0..<Self.repairChecks {
                if attempt > 0, (try? await Task.sleep(nanoseconds: UInt64(MonitorCadence.recovery * 1e9))) == nil {
                    result = .cancelled
                    break
                }
                result = await self.coordinator.check()
                if result != .observed { break }
            }
            await self.finishRepair(result, "Repair Now")
        }
    }

    @objc private func reconnectTailscale() {
        guard !monitorOnly, confirm("Reconnect Tailscale?", """
            VPN Guardian runs “tailscale down”, then “tailscale up”; tailnet connections drop for a few seconds. \
            It proceeds only if Tailscale is running with its saved intent on and Astrill is either verified healthy or \
            not routing traffic (off or disconnected) with the internet reachable directly, and at most once every 2 \
            minutes.
            """, "Reconnect") else { return }
        beginOperation("Reconnecting Tailscale…") {
            self.log("Reconnect Tailscale requested")
            let result = await self.coordinator.reconnectNow()
            await self.finishRepair(result, "Reconnect")
        }
    }

    @objc private func toggleAutoHeal() {
        guard !monitorOnly else { return }
        if autoHeal {
            autoHeal = false
            current?.cancel()
            Task { await coordinator.cancelPendingRestore() }
            log("Automatic self-healing turned off")
            return
        }
        guard confirm("Turn on automatic self-healing?", """
            While routes look unhealthy, VPN Guardian checks every 15 seconds and, only on stable, corroborated \
            evidence, asks the optional helper to re-add a missing Astrill gateway host route or to remove a stray \
            static 100.64/10 route via your router that takes Tailscale's range, or reconnects Tailscale (down, then \
            up). While Astrill is off or disconnected, it also reconnects Tailscale once per network if Tailscale stays \
            offline, keeps health warnings or loses its route while the internet is reachable directly. Cooldowns and rate limits apply. It works only while this app is open; pausing or \
            turning this off stops it.
            """, "Turn On") else { return }
        autoHeal = true
        log("Automatic self-healing turned on")
        if !isPaused { beginOperation("Checking…") { await self.refresh(heal: true) } }
    }

    @objc private func pause(_ sender: NSMenuItem) {
        let seconds: TimeInterval? = sender.tag > 0 ? TimeInterval(sender.tag) : nil
        pausedUntil = PauseSchedule.until(seconds, from: Date())
        current?.cancel() // a reconnect already past `down` still runs its `up`
        Task { await coordinator.setPaused(true) }
        log(seconds.map { "Monitoring paused for \(Int($0) / 60) minutes" } ?? "Monitoring paused until resumed")
        updateButton()
    }

    @objc private func resumeNow() { resume("Monitoring resumed") }

    private func resume(_ message: String) {
        pausedUntil = nil
        log(message)
        updateButton()
        beginOperation("Checking…") { await self.refresh(heal: true) }
    }

    @objc private func toggleNotifications() {
        if notificationsOn {
            notificationsOn = false
            log("Failure notifications turned off")
            return
        }
        Task {
            let granted = (try? await UNUserNotificationCenter.current().requestAuthorization(options: [.alert])) ?? false
            guard granted else {
                return tell("Notifications are not allowed",
                            "Allow VPN Guardian in System Settings › Notifications, then turn this on again.")
            }
            notice = FailureNotice()
            notificationsOn = true
            log("Failure notifications turned on")
        }
    }

    @objc private func toggleLogin() {
        let service = SMAppService.mainApp
        do {
            switch service.status {
            case .enabled:
                try service.unregister()
                log("Launch at login turned off")
            case .requiresApproval:
                SMAppService.openSystemSettingsLoginItems()
            default:
                try service.register()
                if service.status == .requiresApproval {
                    tell("Approve VPN Guardian", "Turn it on in System Settings › General › Login Items.")
                    SMAppService.openSystemSettingsLoginItems()
                } else {
                    log("Launch at login turned on")
                }
            }
        } catch {
            tell("Launch at login unchanged", error.localizedDescription)
        }
    }

    @objc private func configureEndpoint() {
        NSApp.activate(ignoringOtherApps: true)
        let panel = NSAlert()
        panel.messageText = "Private HTTPS check"
        panel.informativeText = "Enter a read-only HTTPS endpoint on your tailnet. No credentials or query strings. Leave blank to disable."
        let field = NSTextField(frame: NSRect(x: 0, y: 0, width: 340, height: 24))
        field.placeholderString = "https://node.tailnet.ts.net/"
        field.stringValue = endpoint ?? ""
        panel.accessoryView = field
        panel.window.initialFirstResponder = field
        panel.addButton(withTitle: "Save")
        panel.addButton(withTitle: "Cancel")
        while panel.runModal() == .alertFirstButtonReturn {
            guard saveEndpoint(field.stringValue) else {
                panel.informativeText = Self.endpointHint
                continue
            }
            return
        }
    }

    private static let endpointHint = "Use https://node.tailnet.ts.net/ with no credentials, query or fragment."

    /// Blank clears the check; anything else must validate. Returns false and saves nothing when invalid.
    private func saveEndpoint(_ input: String) -> Bool {
        let raw = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard raw.isEmpty || PrivateEndpoint.validate(raw) != nil else { return false }
        defaults?.set(raw.isEmpty ? nil : raw, forKey: PrivateEndpoint.defaultsKey)
        if !isPaused { checkNow() }
        return true
    }

    @objc private func copySummary() {
        guard let s = snapshot else { return }
        var text = s.diagnosticSummary(paused: isPaused)
        text += monitorOnly ? "\nEdition: monitor-only (repairs off)" : "\nAutomatic self-healing: \(autoHeal ? "on" : "off")"
        if let h = helperStatus { text += "\nRoute helper: \(h.summary)" }
        if let r = lastRepair { text += "\nLast repair: \(ISO8601DateFormatter().string(from: r.date)) \(r.text)" }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }

    private var astrillURL: URL? { installedApp(["Astrill", "AstrillVPN"]) }
    private var tailscaleURL: URL? { installedApp(["Tailscale"]) }

    private func installedApp(_ names: [String]) -> URL? {
        names.lazy.map { URL(fileURLWithPath: "/Applications/\($0).app") }
            .first { FileManager.default.fileExists(atPath: $0.path) }
    }

    @objc private func openAstrill() { open(astrillURL) }
    @objc private func openTailscale() { open(tailscaleURL) }

    private func open(_ url: URL?) {
        guard let url else { return }
        NSWorkspace.shared.openApplication(at: url, configuration: NSWorkspace.OpenConfiguration())
    }

    /// Full edition only, on explicit choice: one fixed command through the macOS administrator prompt. Shows a fixed
    /// message for the reply, never the raw output or error, and never restarts Tailscale or touches routes.
    @objc private func routeBinding() {
        guard live, !monitorOnly, MaintenanceContract.installed else { return }
        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.messageText = "Tailscale route binding"
        alert.informativeText = """
            Checks or sets \(MaintenanceContract.setting)=true using the installed maintenance utility. macOS asks for \
            an administrator password each time. A change applies only after Tailscale restarts; VPN Guardian never \
            restarts Tailscale and changes no routes.
            """
        alert.addButton(withTitle: "Check Status…")
        alert.addButton(withTitle: "Enable…")
        alert.addButton(withTitle: "Cancel")
        let command: MaintenanceContract.Command
        switch alert.runModal() {
        case .alertFirstButtonReturn: command = .status
        case .alertSecondButtonReturn: command = .enable
        default: return
        }
        guard MaintenanceContract.installed else { // re-checked right before prompting
            return tell("Maintenance utility unavailable", "It is no longer installed as a root-owned file. Nothing was run.")
        }
        var error: NSDictionary?
        let output = NSAppleScript(source: MaintenanceContract.appleScript(command))?.executeAndReturnError(&error).stringValue
        let reply = MaintenanceContract.parse(error == nil ? output : nil, for: command)
        binding = reply
        log("Route binding \(command == .status ? "check" : "enable"): \(reply.rawValue)")
        tell("Tailscale route binding", reply.message(for: command))
    }

    // MARK: Uninstall

    /// Only the package-installed copy of the full edition, with the root-owned utility present.
    private var canUninstall: Bool {
        live && !monitorOnly && Bundle.main.bundlePath == MaintenanceContract.installedApp
            && Bundle.main.bundleIdentifier == "local.vpnguardian" && MaintenanceContract.installed
    }

    /// One fixed command through the administrator prompt. Monitoring stops first and every action stays blocked until
    /// it returns; preferences are kept unless the user opts to clear them. Raw output is never shown or logged.
    @objc private func uninstall() {
        guard canUninstall, activity == nil else { return }
        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.messageText = "Uninstall VPN Guardian?"
        alert.informativeText = """
            Removes this app, the route helper and its launchd job, the maintenance utility and the package receipt, each \
            only after checking it is VPN Guardian's; anything else is left alone. macOS asks for an administrator \
            password. Routes, DNS and Tailscale are not touched, and Tailscale is not restarted.
            """
        let prefs = NSButton(checkboxWithTitle: "Also clear VPN Guardian's preferences", target: nil, action: nil)
        let revert = NSButton(checkboxWithTitle: "Also revert the Tailscale route binding, if VPN Guardian created it",
                              target: nil, action: nil)
        let stack = NSStackView(views: [prefs, revert])
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.setFrameSize(stack.fittingSize)
        alert.accessoryView = stack
        alert.addButton(withTitle: "Uninstall…")
        alert.addButton(withTitle: "Cancel")
        guard alert.runModal() == .alertFirstButtonReturn else { return }
        let command: MaintenanceContract.Command = revert.state == .on ? .uninstallRevert : .uninstall
        let clearPrefs = prefs.state == .on

        activity = "Uninstalling…" // beginOperation and every idle-gated menu item now refuse
        updateButton()
        loop?.cancel()
        Task {
            guard await coordinator.prepareForUninstall() else {
                return abortUninstall("Tailscale is being restored",
                                      "Wait until VPN Guardian has finished restoring Tailscale, then try again. Nothing was removed.")
            }
            guard MaintenanceContract.installed else {
                return abortUninstall("Maintenance utility unavailable", "It is no longer installed as a root-owned file. Nothing was run.")
            }
            // The login item is VPN Guardian's own; it is unregistered while the bundle still exists, and restored if
            // nothing was removed.
            let login = loginStatus
            if login == .enabled || login == .requiresApproval { try? await SMAppService.mainApp.unregister() }
            var error: NSDictionary?
            let output = NSAppleScript(source: MaintenanceContract.appleScript(command))?.executeAndReturnError(&error).stringValue
            let reply = MaintenanceContract.parse(error == nil ? output : nil, for: command)
            log("Uninstall: \(reply.rawValue)")
            guard reply != .unavailable else {
                if login == .enabled || login == .requiresApproval { try? SMAppService.mainApp.register() }
                return abortUninstall("VPN Guardian was not uninstalled", reply.message(for: command))
            }
            if clearPrefs, let id = Bundle.main.bundleIdentifier { defaults?.removePersistentDomain(forName: id) }
            var text = reply.message(for: command) + (clearPrefs ? " Its preferences were cleared." : " Its preferences were kept.")
            if reply == .partial { text += " To retry: \(MaintenanceContract.offlineUninstall)" }
            tell(reply == .partial ? "VPN Guardian partly uninstalled" : "VPN Guardian uninstalled", text + " It will now quit.")
            NSApp.terminate(nil)
        }
    }

    private func abortUninstall(_ title: String, _ text: String) {
        activity = nil
        updateButton()
        startLoop() // each operation sets the coordinator's pause state again
        tell(title, text)
    }

    // MARK: Onboarding

    // MARK: Updates (read-only: one request to GitHub's API; nothing is downloaded or installed)

    @objc private func checkUpdatesNow() { Task { await checkForUpdates(manual: true) } }

    @objc private func toggleAutoUpdateChecks() {
        autoUpdateChecks.toggle()
        log("Automatic update checks turned \(autoUpdateChecks ? "on" : "off")")
        if autoUpdateChecks { Task { await checkForUpdates(manual: false) } }
    }

    @objc private func openReleasePage() {
        if let page = available?.page { NSWorkspace.shared.open(page) }
    }

    private func checkForUpdates(manual: Bool) async {
        guard let current = installedVersion, !checkingUpdates else { return }
        checkingUpdates = true
        defer { checkingUpdates = false }
        defaults?.set(Date(), forKey: UpdateCheck.lastCheckKey)
        switch await UpdateCheck.check(current: current) {
        case .available(let version, let page):
            let isNew = available?.version != version
            available = (version, page)
            if isNew { log("Update available: \(version)") }
            if manual, confirm("VPN Guardian \(version) is available", """
                You have \(current). The release page lists what changed and the files to download. Check them \
                against SHA256SUMS before you open them, and quit VPN Guardian before you run the installer.
                """, "Open Release Page") {
                NSWorkspace.shared.open(page)
            } else if !manual, isNew, bundled, notificationsOn {
                post("VPN Guardian \(version) is available", "Choose Open Release Page in the VPN Guardian menu.")
            }
        case .upToDate:
            available = nil
            if manual { tell("VPN Guardian is up to date", "\(current) is the latest release.") }
        case .failed(let reason):
            log("Update check failed: \(reason)")
            if manual { tell("Could not check for updates", "The check failed: \(reason).") }
        }
    }

    @objc private func openOnboarding() { Task { await showOnboarding() } }

    private static let setupWidth: CGFloat = 420

    /// Observed prerequisites plus opt-ins that start off. Nothing changes unless the user selects an option and
    /// chooses Apply; each then goes through its usual consent path. Already-on settings are shown and left alone.
    private func showOnboarding() async {
        guard !onboardingOpen else { return }
        onboardingOpen = true
        defer { onboardingOpen = false }
        defaults?.set(true, forKey: Key.onboarded)
        let dns = await DNSConfiguration.read()
        if !monitorOnly, helperStatus == nil { helperStatus = await HelperStatus.read() }
        let facts = SetupFacts(version: AppEdition.version(info: Bundle.main.infoDictionary), monitorOnly: monitorOnly,
                               astrillInstalled: astrillURL != nil, tailscaleInstalled: tailscaleURL != nil,
                               snapshot: snapshot, helper: helperStatus, dnsConfigured: dns,
                               maintenanceInstalled: MaintenanceContract.installed, binding: binding)

        var rows: [NSView] = [heading("Prerequisites")]
        for line in facts.lines { rows.append(wrapping(line)) }
        rows.append(heading("Optional: off unless you select it"))
        let login = optIn("Launch at login", alreadyOn: loginStatus == .enabled, available: bundled)
        let notes = optIn("Notify on continued failure", alreadyOn: notificationsOn, available: bundled)
        let heal = monitorOnly ? nil : optIn("Automatic self-healing (asks you to confirm)", alreadyOn: autoHeal, available: true)
        rows.append(login)
        rows.append(notes)
        if let heal { rows.append(heal) }
        var field: NSTextField?
        if endpoint == nil {
            let f = NSTextField(string: "")
            f.placeholderString = "Private HTTPS check (optional): https://node.tailnet.ts.net/"
            f.setAccessibilityLabel("Private HTTPS endpoint, optional")
            f.widthAnchor.constraint(equalToConstant: Self.setupWidth).isActive = true
            rows.append(f)
            field = f
        } else {
            rows.append(wrapping("Private HTTPS check: already configured (change it from the menu)"))
        }
        let stack = NSStackView(views: rows)
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 6
        stack.setFrameSize(stack.fittingSize)

        let alert = NSAlert()
        alert.messageText = "Welcome to VPN Guardian"
        alert.informativeText = "Version \(facts.version)." + (monitorOnly ? " \(Self.monitorLabel)." : "")
            + " VPN Guardian reports the routing state it observes; it does not guarantee protection."
            + " Nothing changes until you select an option and choose Apply."
        alert.accessoryView = stack
        alert.addButton(withTitle: "Apply Selected")
        alert.addButton(withTitle: "Not Now")
        NSApp.activate(ignoringOtherApps: true)
        guard alert.runModal() == .alertFirstButtonReturn else { return }

        // Each setting is re-read here, so one turned on meanwhile (menu, loop) is not toggled again.
        if isSelected(login), loginStatus != .enabled { toggleLogin() }
        if isSelected(notes), !notificationsOn { toggleNotifications() }
        if let heal, isSelected(heal), !autoHeal { toggleAutoHeal() }
        if let field, endpoint == nil, !field.stringValue.trimmingCharacters(in: .whitespaces).isEmpty,
           !saveEndpoint(field.stringValue) {
            tell("Private HTTPS check not saved", Self.endpointHint)
        }
    }

    private func heading(_ text: String) -> NSTextField {
        let label = NSTextField(labelWithString: text)
        label.font = .boldSystemFont(ofSize: NSFont.systemFontSize)
        return label
    }

    private func wrapping(_ text: String) -> NSTextField {
        let label = NSTextField(wrappingLabelWithString: text)
        label.preferredMaxLayoutWidth = Self.setupWidth
        label.isSelectable = false
        return label
    }

    private func isSelected(_ box: NSButton) -> Bool { box.isEnabled && box.state == .on }

    /// Unchecked unless already on; an already-on setting is shown checked and locked, so Apply cannot turn it off.
    private func optIn(_ title: String, alreadyOn: Bool, available: Bool) -> NSButton {
        let box = NSButton(checkboxWithTitle: alreadyOn ? "\(title) (already on)" : title, target: nil, action: nil)
        box.state = alreadyOn ? .on : .off
        box.isEnabled = available && !alreadyOn
        return box
    }

    @objc private func quit() { NSApp.terminate(nil) }

    /// Never quits between `tailscale down` and `up` (e.g. on logout): waits for the bounded reconnect to finish.
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard coordinator.isReconnecting else { return .terminateNow }
        Task {
            for _ in 0..<120 where coordinator.isReconnecting { try? await Task.sleep(nanoseconds: 500_000_000) }
            NSApp.reply(toApplicationShouldTerminate: true)
        }
        return .terminateLater
    }

    private func confirm(_ title: String, _ text: String, _ button: String) -> Bool {
        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = text
        alert.addButton(withTitle: button)
        alert.addButton(withTitle: "Cancel")
        return alert.runModal() == .alertFirstButtonReturn
    }

    private func tell(_ title: String, _ text: String) {
        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = text
        alert.runModal()
    }

    // MARK: Smoke test

    /// Builds the menu once per edition from synthetic state (documentation-range addresses) and checks its key items.
    static func smokeTest() -> Bool {
        _ = NSApplication.shared
        return smokeTest(monitorOnly: false) && smokeTest(monitorOnly: true)
    }

    private static func smokeTest(monitorOnly: Bool) -> Bool {
        let c = StatusController(live: false, monitorOnly: monitorOnly)
        let table = """
            Destination        Gateway            Flags        Netif Expire
            0/1                198.18.0.1         UGSc         utun4
            128.0/1            198.18.0.1         UGSc         utun4
            198.18.0.1         utun4              UHSr         utun4
            100.64/10          utun3              USc          utun3
            default            192.0.2.1          UGScg        en0
            """
        var s = Evaluator.evaluate(netstat: table, tailscale: .running(online: true, healthCount: 0, ipv4: "100.101.102.103"),
                                   interfaces: ["utun3": ["100.101.102.103"], "utun4": ["198.18.0.2"]])
        s.publicIPv4 = true
        c.snapshot = s
        c.helperStatus = .notInstalled
        c.log("Synthetic activity")
        c.menuNeedsUpdate(c.menu)
        let titles = Set(c.menu.items.map(\.title))
        let shared = ["Routes look healthy", "Check Now", "Pause Monitoring", "Recent Activity", "Welcome & Setup…",
                      "Check for Updates…", "Check for Updates Automatically",
                      "IPv6: not monitored (coverage unverified)", "Quit VPN Guardian"]
        let repairs = ["Repair Now…", "Reconnect Tailscale…", "Automatic Self-Healing", "Tailscale Route Binding…",
                       "Uninstall VPN Guardian…"]
        let monitor = [monitorLabel, AppEdition.helperNotUsed]
        let present = shared + (monitorOnly ? monitor : repairs), absent = monitorOnly ? repairs : monitor
        return present.allSatisfy(titles.contains) && !absent.contains(where: titles.contains)
            && c.statusItem == nil && !c.autoHeal && !c.onboardingDue
    }
}
