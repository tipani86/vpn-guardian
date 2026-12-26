import Foundation

public enum TailscaleState: Equatable, Sendable {
    case missing
    case unavailable
    case stopped(backend: String)
    /// `ipv4` is used only to find the interface; it is never shown or copied.
    case running(online: Bool, healthCount: Int, ipv4: String?)

    public var isRunning: Bool {
        if case .running = self { return true }
        return false
    }
}

public enum TailscaleStatusParser {
    public static let cliPath = "/Applications/Tailscale.app/Contents/MacOS/Tailscale"

    private struct Status: Decodable {
        struct Peer: Decodable {
            let online: Bool?
            let tailscaleIPs: [String]?
            enum CodingKeys: String, CodingKey { case online = "Online", tailscaleIPs = "TailscaleIPs" }
        }
        let backendState: String?
        let selfPeer: Peer?
        let health: [String]?
        enum CodingKeys: String, CodingKey { case backendState = "BackendState", selfPeer = "Self", health = "Health" }
    }

    private static let knownStates: Set = ["NoState", "NeedsLogin", "NeedsMachineAuth", "Stopped", "Starting", "Running", "InUseOtherUser"]

    public static func parse(_ data: Data) -> TailscaleState {
        guard let status = try? JSONDecoder().decode(Status.self, from: data), let backend = status.backendState else {
            return .unavailable
        }
        guard backend == "Running" else { return .stopped(backend: knownStates.contains(backend) ? backend : "Unknown") }
        let ipv4 = status.selfPeer?.tailscaleIPs?.first { ipv4Value($0) != nil }
        return .running(online: status.selfPeer?.online ?? false, healthCount: status.health?.count ?? 0, ipv4: ipv4)
    }

    public static func state(from output: ProcessOutput) -> TailscaleState {
        if output.launchFailed || output.timedOut || output.truncated { return .unavailable }
        return parse(output.stdout) // stopped backends may still print JSON with a non-zero exit
    }

    public static func current() async -> TailscaleState {
        guard FileManager.default.isExecutableFile(atPath: cliPath) else { return .missing }
        var env = ProcessInfo.processInfo.environment
        env["TAILSCALE_BE_CLI"] = "1"
        let output = await Subprocess.run(cliPath, ["status", "--json"], environment: env, timeout: 5, maxBytes: 8 << 20)
        return state(from: output)
    }
}
