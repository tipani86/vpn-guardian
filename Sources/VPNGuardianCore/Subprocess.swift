import Foundation

public struct ProcessOutput: Equatable, Sendable {
    public var status: Int32
    public var stdout: Data
    public var timedOut = false
    public var truncated = false
    public var launchFailed = false

    public init(status: Int32, stdout: Data, timedOut: Bool = false, truncated: Bool = false, launchFailed: Bool = false) {
        self.status = status
        self.stdout = stdout
        self.timedOut = timedOut
        self.truncated = truncated
        self.launchFailed = launchFailed
    }

    public var succeeded: Bool { status == 0 && !timedOut && !truncated && !launchFailed }
}

final class Once: @unchecked Sendable {
    private let lock = NSLock()
    private var done = false
    func claim() -> Bool {
        lock.lock(); defer { lock.unlock() }
        if done { return false }
        done = true
        return true
    }
}

private final class OutputBuffer: @unchecked Sendable {
    private let lock = NSLock()
    private var data = Data()
    private var truncated = false
    private var timedOut = false

    func append(_ chunk: Data, limit: Int) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard data.count + chunk.count <= limit else { truncated = true; return false }
        data.append(chunk)
        return true
    }
    func markTimedOut() { lock.lock(); timedOut = true; lock.unlock() }
    func read() -> (Data, truncated: Bool, timedOut: Bool) {
        lock.lock(); defer { lock.unlock() }
        return (data, truncated, timedOut)
    }
}

public enum Subprocess {
    /// Runs a fixed executable without a shell. stdout is drained concurrently (no pipe deadlock),
    /// capped at `maxBytes`; stderr is discarded; the child is terminated, then killed, on timeout.
    public static func run(_ path: String, _ arguments: [String], environment: [String: String]? = nil,
                           timeout: TimeInterval = 5, maxBytes: Int = 1 << 20) async -> ProcessOutput {
        await withCheckedContinuation { continuation in
            let process = Process()
            process.executableURL = URL(fileURLWithPath: path)
            process.arguments = arguments
            if let environment { process.environment = environment }
            let pipe = Pipe()
            process.standardOutput = pipe
            process.standardError = FileHandle.nullDevice
            process.standardInput = FileHandle.nullDevice

            let buffer = OutputBuffer(), once = Once(), group = DispatchGroup()
            let queue = DispatchQueue.global(qos: .utility)
            let finish: (ProcessOutput) -> Void = { if once.claim() { continuation.resume(returning: $0) } }

            group.enter()
            process.terminationHandler = { _ in group.leave() }
            do {
                try process.run()
            } catch {
                finish(ProcessOutput(status: -1, stdout: Data(), launchFailed: true))
                return
            }

            group.enter()
            queue.async {
                let handle = pipe.fileHandleForReading
                while case let chunk = handle.availableData, !chunk.isEmpty {
                    // Keep draining after the cap so the child never blocks on a full pipe.
                    if !buffer.append(chunk, limit: maxBytes), process.isRunning { process.terminate() }
                }
                group.leave()
            }

            queue.asyncAfter(deadline: .now() + timeout) {
                guard process.isRunning else { return }
                buffer.markTimedOut()
                process.terminate()
                queue.asyncAfter(deadline: .now() + 1) {
                    if process.isRunning { kill(process.processIdentifier, SIGKILL) }
                }
            }
            // Hard bound even if a grandchild keeps the pipe open.
            queue.asyncAfter(deadline: .now() + timeout + 2) {
                let r = buffer.read()
                finish(ProcessOutput(status: -1, stdout: r.0, timedOut: true, truncated: r.truncated))
            }
            group.notify(queue: queue) {
                let r = buffer.read()
                finish(ProcessOutput(status: process.terminationStatus, stdout: r.0, timedOut: r.timedOut, truncated: r.truncated))
            }
        }
    }
}
