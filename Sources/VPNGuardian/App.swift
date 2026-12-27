import AppKit
import VPNGuardianCore

@main
enum VPNGuardianApp {
    @MainActor static func main() async {
        if CommandLine.arguments.contains("--check") {
            let url = UserDefaults.standard.string(forKey: PrivateEndpoint.defaultsKey)
            let result = await Snapshotter.take(probeURL: url)
            print(result.diagnosticSummary(paused: false))
            return
        }
        let app = NSApplication.shared
        app.setActivationPolicy(.accessory) // status-bar only, also when run outside the .app bundle
        let controller = StatusController()
        controller.start()
        withExtendedLifetime(controller) { app.run() }
    }
}

@MainActor
final class StatusController: NSObject, NSMenuDelegate {
    private let statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
    private let menu = NSMenu()
    private var snapshot: Snapshot?
    private var paused = false
    private var checking = false
    private var loop: Task<Void, Never>?
    private static let interval: UInt64 = 30 * 1_000_000_000
    private let timeFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateStyle = .none
        f.timeStyle = .medium
        return f
    }()

    func start() {
        menu.delegate = self
        menu.autoenablesItems = false
        statusItem.menu = menu
        updateButton()
        loop = Task { [weak self] in
            while !Task.isCancelled {
                if let self, !self.paused { await self.check() }
                try? await Task.sleep(nanoseconds: StatusController.interval)
            }
        }
    }

    /// Non-overlapping: a check requested while one is in flight is dropped.
    private func check() async {
        guard !checking else { return }
        checking = true
        updateButton()
        let url = UserDefaults.standard.string(forKey: PrivateEndpoint.defaultsKey)
        snapshot = await Snapshotter.take(probeURL: url) // runs off the main actor
        checking = false
        updateButton()
    }

    // MARK: Status item

    private var stateTitle: String {
        if paused { return "Monitoring paused" }
        return snapshot?.overall.title ?? "Checking…"
    }

    private var stateSymbol: String {
        if paused { return "pause.circle" }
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
        guard let button = statusItem.button else { return }
        let image = NSImage(systemSymbolName: stateSymbol, accessibilityDescription: "VPN Guardian: \(stateTitle)")
        image?.isTemplate = true
        button.image = image
        button.toolTip = "VPN Guardian — \(stateTitle)\(checking ? " (checking…)" : "")"
    }

    // MARK: Menu

    func menuNeedsUpdate(_ menu: NSMenu) {
        menu.removeAllItems()
        menu.addItem(info(stateTitle, font: .boldSystemFont(ofSize: NSFont.systemFontSize)))
        let last = snapshot.map { "Last check: \(timeFormatter.string(from: $0.date))" } ?? "Last check: not yet"
        menu.addItem(info(last + (checking ? " · checking…" : ""), color: .secondaryLabelColor))

        if let s = snapshot {
            section("Astrill-style IPv4 routes", [s.astrill.summary])
            section("Tailscale", [s.tailscale.summary, s.tailscaleRoute.summary])
            section("Private endpoint", [s.probe.summary])
        }

        menu.addItem(.separator())
        menu.addItem(action(checking ? "Checking…" : "Check Now", #selector(checkNow), key: "r", enabled: !checking))
        menu.addItem(action(paused ? "Resume Monitoring" : "Pause Monitoring", #selector(togglePause), key: "p"))
        menu.addItem(action("Private HTTPS Check…", #selector(configureEndpoint), enabled: !checking))
        menu.addItem(action("Copy Diagnostic Summary", #selector(copySummary), key: "c", enabled: snapshot != nil))
        menu.addItem(.separator())
        menu.addItem(action("Open Astrill", #selector(openAstrill), enabled: astrillURL != nil))
        menu.addItem(action("Open Tailscale", #selector(openTailscale), enabled: tailscaleURL != nil))
        menu.addItem(.separator())
        menu.addItem(action("Quit VPN Guardian", #selector(quit), key: "q"))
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

    // MARK: Actions

    @objc private func checkNow() { Task { await check() } }

    @objc private func configureEndpoint() {
        NSApp.activate(ignoringOtherApps: true)
        let panel = NSAlert()
        panel.messageText = "Private HTTPS check"
        panel.informativeText = "Enter a read-only HTTPS endpoint on your tailnet. No credentials or query strings. Leave blank to disable."
        let field = NSTextField(frame: NSRect(x: 0, y: 0, width: 340, height: 24))
        field.placeholderString = "https://node.tailnet.ts.net/"
        field.stringValue = UserDefaults.standard.string(forKey: PrivateEndpoint.defaultsKey) ?? ""
        panel.accessoryView = field
        panel.window.initialFirstResponder = field
        panel.addButton(withTitle: "Save")
        panel.addButton(withTitle: "Cancel")
        while panel.runModal() == .alertFirstButtonReturn {
            let raw = field.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
            guard raw.isEmpty || PrivateEndpoint.validate(raw) != nil else {
                panel.informativeText = "Use https://node.tailnet.ts.net/ with no credentials, query or fragment."
                continue
            }
            UserDefaults.standard.set(raw.isEmpty ? nil : raw, forKey: PrivateEndpoint.defaultsKey)
            if !paused { checkNow() }
            return
        }
    }

    @objc private func togglePause() {
        paused.toggle()
        updateButton()
        if !paused { Task { await check() } }
    }

    @objc private func copySummary() {
        guard let s = snapshot else { return }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(s.diagnosticSummary(paused: paused), forType: .string)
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

    @objc private func quit() { NSApp.terminate(nil) }
}
