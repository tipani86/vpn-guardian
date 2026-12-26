import Foundation

public enum ProbeResult: Equatable, Sendable {
    case notConfigured, invalidConfig
    case skipped(String)
    case verified(status: Int)
    case failed(String)
}

public enum PrivateEndpoint {
    public static let defaultsKey = "PrivateEndpointURL"

    public static func validate(_ raw: String?) -> URL? {
        guard let raw = raw?.trimmingCharacters(in: .whitespacesAndNewlines),
              let c = URLComponents(string: raw), c.scheme?.lowercased() == "https",
              c.user == nil, c.password == nil, c.fragment == nil, c.query == nil,
              (1...65535).contains(c.port ?? 443),
              let host = c.host?.lowercased(), host.hasSuffix(".ts.net") else { return nil }
        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count >= 4, labels.allSatisfy({ label in
            (1...63).contains(label.count) && label.first != "-" && label.last != "-" &&
            label.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-") }
        }) else { return nil }
        return c.url
    }

    static func privateAddress(_ lookup: String) -> String? {
        let addresses = lookup.split(whereSeparator: \.isNewline).compactMap { line -> String? in
            let fields = line.split(whereSeparator: \.isWhitespace)
            guard fields.count == 2, fields[0] == "ip_address:" else { return nil }
            return String(fields[1])
        }
        guard addresses.count == 1, let ip = addresses.first, let value = ipv4Value(ip),
              IPv4CIDR(network: value, prefix: 10) == .tailscaleCGNAT else { return nil }
        return ip
    }
}

enum PrivateProbe {
    static func run(url: URL, interfaceName: String) async -> ProbeResult {
        guard let host = url.host, isTunnel(interfaceName) else { return .invalidConfig }
        let dns = await Subprocess.run("/usr/bin/dscacheutil", ["-q", "host", "-a", "name", host])
        guard dns.succeeded, let ip = PrivateEndpoint.privateAddress(String(decoding: dns.stdout, as: UTF8.self))
        else { return .skipped("No unique private IPv4 address") }
        let route = await Subprocess.run("/sbin/route", ["-n", "get", ip])
        guard route.succeeded, String(decoding: route.stdout, as: UTF8.self)
            .split(whereSeparator: \.isNewline).contains(where: {
                $0.split(whereSeparator: \.isWhitespace).map(String.init) == ["interface:", interfaceName]
            }) else { return .skipped("Private destination route not verified") }
        // Ignore curlrc, proxies, URL globbing and redirects. Keep TLS hostname validation.
        let output = await Subprocess.run("/usr/bin/curl", [
            "-q", "--silent", "--globoff", "--noproxy", "*", "--proto", "=https",
            "--interface", interfaceName, "--resolve", "\(host):\(url.port ?? 443):\(ip)",
            "--max-time", "18", "--output", "/dev/null", "--write-out", "%{http_code}",
            "--url", url.absoluteString
        ], environment: ["PATH": "/usr/bin:/bin"], timeout: 20)
        guard output.succeeded, let status = Int(String(decoding: output.stdout, as: UTF8.self))
        else { return .failed(output.timedOut || output.status == 28 ? "Timed out" : "HTTPS unavailable") }
        return (200..<300).contains(status) ? .verified(status: status) : .failed("HTTP \(status)")
    }
}
