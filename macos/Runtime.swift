import Foundation
import CryptoKit
import Darwin
import Network

enum NavaError: LocalizedError {
    case message(String)
    var errorDescription: String? { if case .message(let text) = self { return text }; return nil }
}

final class LogSanitizer {
    private let secrets: [String]
    private static let patterns = [
        (#"\x1B\[[0-?]*[ -/]*[@-~]"#, ""),
        (#"(?i)(?:vless|vmess|trojan|ss|ssr|socks5?|https?|hysteria2?|hy2|tuic|anytls)://[^\s/@]+:[^\s/@]+@\S+"#, "[private link]"),
        (#"(?i)(?:vless|vmess|trojan|ss|ssr|hysteria2?|hy2|tuic|anytls)://\S+"#, "[private link]"),
        (#"(?i)\b[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\b"#, "[user id]")
    ].map { (try! NSRegularExpression(pattern: $0.0), $0.1) }

    init(outbound: String = "") {
        var values: [String] = []
        func collect(_ object: Any) {
            if let dictionary = object as? [String: Any] {
                for (key, value) in dictionary {
                    if ["id", "uuid", "password", "auth_str", "private_key", "privateKey"].contains(key), let text = value as? String, text.count > 2 { values.append(text) }
                    else { collect(value) }
                }
            } else if let array = object as? [Any] { array.forEach(collect) }
        }
        if let object = try? JSONSerialization.jsonObject(with: Data(outbound.utf8)) { collect(object) }
        secrets = Array(Set(values)).sorted { $0.count > $1.count }
    }
    func clean(_ raw: String) -> String {
        var text = raw
        for secret in secrets { text = text.replacingOccurrences(of: secret, with: "[redacted]") }
        for (expression, replacement) in Self.patterns {
            text = expression.stringByReplacingMatches(in: text, range: NSRange(text.startIndex..., in: text), withTemplate: replacement)
        }
        return text.count > 1600 ? String(text.prefix(1600)) + "…" : text
    }
}

final class BoundedLogBuffer {
    private let lock = NSLock()
    private let capacity: Int
    private let notify: () -> Void
    private var pending: [String] = []
    private var dropped = 0
    init(capacity: Int = 400, notify: @escaping () -> Void = {}) {
        precondition(capacity > 0); self.capacity = capacity; self.notify = notify
        pending.reserveCapacity(capacity)
    }
    func write(_ line: String) {
        lock.lock()
        let wasEmpty = pending.isEmpty
        if pending.count == capacity { pending.removeFirst(); dropped += 1 }
        pending.append(line.count > 1600 ? String(line.prefix(1600)) + "…" : line)
        lock.unlock()
        if wasEmpty { notify() }
    }
    func drain() -> [String] {
        lock.lock(); defer { lock.unlock() }
        guard !pending.isEmpty else { return [] }
        if dropped > 0 { pending[0] = "Log burst: \(dropped + 1) earlier messages omitted." }
        let result = pending; pending.removeAll(keepingCapacity: true); dropped = 0
        return result
    }
    func clear() { lock.lock(); pending.removeAll(keepingCapacity: true); dropped = 0; lock.unlock() }
}

// Keep partial UTF-8 lines off the main actor. A long or fragmented core message
// cannot grow memory, publish individual chunks, or expose a split credential.
final class CoreLogReader {
    private let lock = NSLock()
    private var pending = Data()
    private var truncated = false
    private let sanitizer: LogSanitizer
    private let buffer: BoundedLogBuffer
    init(sanitizer: LogSanitizer, buffer: BoundedLogBuffer) { self.sanitizer = sanitizer; self.buffer = buffer }
    func receive(_ data: Data) {
        lock.lock(); defer { lock.unlock() }
        for byte in data {
            if byte == 10 { emit() }
            else if pending.count < 8192 { pending.append(byte) }
            else { truncated = true }
        }
    }
    func finish() { lock.lock(); defer { lock.unlock() }; emit() }
    private func emit() {
        let text = String(decoding: pending, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        if !text.isEmpty { buffer.write(sanitizer.clean(text + (truncated ? "…" : ""))) }
        pending.removeAll(keepingCapacity: true); truncated = false
    }
}

private final class PipeDrain {
    let pipe = Pipe()
    private let finished = DispatchGroup()
    private let lock = NSLock()
    private var ended = false
    private let onEnd: () -> Void
    init(receive: @escaping (Data) -> Void, onEnd: @escaping () -> Void = {}) {
        self.onEnd = onEnd
        finished.enter()
        pipe.fileHandleForReading.readabilityHandler = { [weak self] handle in
            guard let self else { return }
            let data = handle.availableData
            if data.isEmpty { self.finish() } else { receive(data) }
        }
    }
    private func finish() {
        lock.lock(); defer { lock.unlock() }
        if ended { return }; ended = true
        pipe.fileHandleForReading.readabilityHandler = nil; onEnd(); finished.leave()
    }
    func close() {
        _ = finished.wait(timeout: .now() + 1)
        finish(); try? pipe.fileHandleForReading.close(); try? pipe.fileHandleForWriting.close()
    }
}

final class CoreChild {
    private let lock = NSLock()
    private let process = Process()
    private let output: PipeDrain
    private let error: PipeDrain
    private let input = Pipe()
    private var cancelled = false
    private var started = false
    var isRunning: Bool { process.isRunning }
    var identifier: pid_t { process.processIdentifier }
    var exitCode: Int32 { process.terminationStatus }
    var wasCancelled: Bool { lock.lock(); defer { lock.unlock() }; return cancelled }

    init(executable: URL, arguments: [String], stdout: @escaping (Data) -> Void, stderr: @escaping (Data) -> Void, stdoutFinished: @escaping () -> Void = {}, stderrFinished: @escaping () -> Void = {}, exited: @escaping () -> Void = {}) {
        output = PipeDrain(receive: stdout, onEnd: stdoutFinished); error = PipeDrain(receive: stderr, onEnd: stderrFinished)
        process.executableURL = executable; process.arguments = arguments
        process.environment = ProcessInfo.processInfo.environment.merging(["NO_COLOR": "1"]) { _, value in value }
        process.standardInput = input; process.standardOutput = output.pipe; process.standardError = error.pipe
        process.terminationHandler = { _ in exited() }
    }
    func start() throws {
        lock.lock(); defer { lock.unlock() }
        if cancelled { throw CancellationError() }
        try process.run(); started = true
        try? output.pipe.fileHandleForWriting.close(); try? error.pipe.fileHandleForWriting.close()
        try? input.fileHandleForReading.close()
    }
    func writeInput(_ data: Data?) throws {
        if let data { try input.fileHandleForWriting.write(contentsOf: data) }
        try input.fileHandleForWriting.close()
    }
    func stop() {
        lock.lock(); cancelled = true
        let running = started && process.isRunning
        if running { process.terminate() }
        lock.unlock()
        if running {
            DispatchQueue.global().asyncAfter(deadline: .now() + 2) { [weak self] in
                guard let self, self.process.isRunning else { return }
                kill(self.process.processIdentifier, SIGKILL)
            }
        }
    }
    func waitAndClose() {
        lock.lock(); let didStart = started; lock.unlock()
        if didStart { process.waitUntilExit() }
        output.close(); error.close(); try? input.fileHandleForWriting.close()
    }
    static func stopAll(_ children: [CoreChild], directory: URL?) async {
        await Task.detached {
            children.reversed().forEach { $0.stop() }
            children.forEach { $0.waitAndClose() }
            if let directory { try? FileManager.default.removeItem(at: directory) }
        }.value
    }
}

private final class CapturedBytes {
    private let lock = NSLock()
    private let limit: Int
    private var bytes = Data()
    private var overflow = false
    init(limit: Int) { self.limit = limit }
    func append(_ data: Data) {
        lock.lock(); defer { lock.unlock() }
        if bytes.count + data.count > limit { overflow = true }
        bytes.append(data.prefix(max(0, limit - bytes.count)))
    }
    func value() throws -> Data {
        lock.lock(); defer { lock.unlock() }
        if overflow { throw NavaError.message("The helper's response exceeded its size limit.") }
        return bytes
    }
}

enum CommandRunner {
    struct Result { let code: Int32; let output: Data; let error: Data }
    static func run(_ executable: URL, arguments: [String] = [], input: Data? = nil, timeout: TimeInterval = 30) async throws -> Result {
        let output = CapturedBytes(limit: 16 * 1024 * 1024), error = CapturedBytes(limit: 64 * 1024)
        let child = CoreChild(executable: executable, arguments: arguments, stdout: output.append, stderr: error.append)
        return try await withTaskCancellationHandler {
            let result = try await Task.detached {
                let deadline = DispatchWorkItem { child.stop() }
                defer { deadline.cancel(); child.waitAndClose() }
                try child.start()
                DispatchQueue.global().asyncAfter(deadline: .now() + timeout, execute: deadline)
                try child.writeInput(input)
                child.waitAndClose()
                if child.wasCancelled { throw NavaError.message("The helper timed out or was cancelled.") }
                return Result(code: child.exitCode, output: try output.value(), error: try error.value())
            }.value
            try Task.checkCancellation()
            return result
        } onCancel: { child.stop() }
    }
}

enum CoreIntegrity {
    static func verify(_ directory: URL) throws {
        struct Entry: Decodable { let file: String; let sha256: String }
        let entries = try JSONDecoder().decode([Entry].self, from: Data(contentsOf: directory.appendingPathComponent("manifest.json")))
        for name in ["sing-box", "xray"] {
            guard let entry = entries.first(where: { $0.file == name }) else { throw NavaError.message("Core manifest is incomplete.") }
            let file = try FileHandle(forReadingFrom: directory.appendingPathComponent(name)); defer { try? file.close() }
            var hash = SHA256()
            while let chunk = try file.read(upToCount: 1024 * 1024), !chunk.isEmpty { hash.update(data: chunk) }
            let digest = hash.finalize().map { String(format: "%02x", $0) }.joined()
            guard digest == entry.sha256.lowercased() else { throw NavaError.message("Integrity check failed for \(name). Reinstall Nava.") }
        }
    }
}

enum NetworkPort {
    static func free(excluding: Set<Int> = []) throws -> Int {
        for _ in 0..<20 {
            let fd = socket(AF_INET, SOCK_STREAM, 0)
            guard fd >= 0 else { throw NavaError.message("Could not allocate a local port.") }
            defer { Darwin.close(fd) }
            var address = sockaddr_in(); address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size); address.sin_family = sa_family_t(AF_INET)
            address.sin_addr.s_addr = inet_addr("127.0.0.1")
            let bound = withUnsafePointer(to: &address) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
            if bound != 0 { continue }
            var length = socklen_t(MemoryLayout<sockaddr_in>.size)
            let result = withUnsafeMutablePointer(to: &address) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &length) } }
            let port = Int(UInt16(bigEndian: address.sin_port))
            if result == 0 && port >= 1024 && !excluding.contains(port) { return port }
        }
        throw NavaError.message("No local port is available.")
    }
}

final class PortProbe: @unchecked Sendable {
    private let lock = NSLock()
    private let connection: NWConnection
    private let continuation: CheckedContinuation<Bool, Never>
    private var finished = false
    init(port: Int, continuation: CheckedContinuation<Bool, Never>) {
        connection = NWConnection(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: UInt16(port))!, using: .tcp)
        self.continuation = continuation
    }
    func start() {
        let queue = DispatchQueue(label: "nava.port")
        connection.stateUpdateHandler = { [self] state in
            switch state { case .ready: finish(true); case .failed, .cancelled: finish(false); default: break }
        }
        connection.start(queue: queue)
        queue.asyncAfter(deadline: .now() + 0.2) { [self] in finish(false) }
    }
    private func finish(_ ready: Bool) {
        lock.lock()
        guard !finished else { lock.unlock(); return }
        finished = true; lock.unlock()
        connection.stateUpdateHandler = nil; connection.cancel(); continuation.resume(returning: ready)
    }
}
