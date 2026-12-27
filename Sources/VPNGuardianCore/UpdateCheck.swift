import Foundation

/// Reads the latest GitHub release's tag only. Nothing is downloaded or installed: the release page is opened for the
/// user, who checks SHA256SUMS as for any release (the package is unsigned, so there is nothing to verify it against).
public enum UpdateCheck {
    public static let repository = "tipani86/vpn-guardian"
    public static let apiURL = "https://api.github.com/repos/\(repository)/releases/latest"
    /// Automatic checks run at most this often.
    public static let interval = 86_400.0
    public static let defaultsKey = "AutomaticUpdateChecks"
    public static let lastCheckKey = "LastUpdateCheck"

    public enum Result: Equatable, Sendable {
        case upToDate
        /// `page` is rebuilt from the validated tag, never taken from the response.
        case available(version: String, page: URL)
        case failed(String)
    }

    static var arguments: [String] {
        ["-q", "--silent", "--fail", "--globoff", "--proto", "=https", "--max-time", "15", "--max-filesize", "1000000",
         "--header", "Accept: application/vnd.github+json", "--url", apiURL]
    }

    public static func check(current: String, run: @escaping CommandRunner = GuardedCommands.system) async -> Result {
        let out = await run(GuardedCommands.curl, arguments, 20)
        guard out.succeeded else { return .failed("GitHub could not be reached") }
        return parse(out.stdout, current: current)
    }

    private struct Release: Decodable {
        let tagName: String
        enum CodingKeys: String, CodingKey { case tagName = "tag_name" }
    }

    static func parse(_ data: Data, current: String) -> Result {
        guard let tag = (try? JSONDecoder().decode(Release.self, from: data))?.tagName, let latest = numbers(tag),
              let installed = numbers(current) else { return .failed("unexpected release data") }
        guard installed.lexicographicallyPrecedes(latest) else { return .upToDate }
        let version = latest.map(String.init).joined(separator: ".")
        guard let page = URL(string: "https://github.com/\(repository)/releases/tag/v\(version)") else {
            return .failed("unexpected release data")
        }
        return .available(version: version, page: page)
    }

    /// "v1.2.3" or "1.2.3" to [1, 2, 3]; anything else is rejected.
    static func numbers(_ text: String) -> [Int]? {
        let parts = (text.hasPrefix("v") ? String(text.dropFirst()) : text).split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3 else { return nil }
        let values = parts.compactMap { (1...6).contains($0.count) && $0.allSatisfy({ ("0"..."9").contains($0) }) ? Int($0) : nil }
        return values.count == 3 ? values : nil
    }
}
