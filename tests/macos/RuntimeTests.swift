import Foundation
import SwiftUI
import Network
import CryptoKit
import Combine

private final class EchoFixture {
    let listener: NWListener
    private let queue = DispatchQueue(label: "nava.tests.echo")
    var port: Int { Int(listener.port!.rawValue) }
    init(udp: Bool) throws {
        let parameters = udp ? NWParameters.udp : NWParameters.tcp
        parameters.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
        listener = try NWListener(using: parameters)
        listener.newConnectionHandler = { [queue] connection in
            connection.start(queue: queue)
            if udp {
                connection.receiveMessage { data, _, _, _ in
                    if let data { connection.send(content: data, completion: .contentProcessed { _ in connection.cancel() }) }
                    else { connection.cancel() }
                }
            } else {
                func receive(_ previous: Data) {
                    connection.receive(minimumIncompleteLength: 1, maximumLength: 8192) { data, _, complete, error in
                        let bytes = previous + (data ?? Data())
                        if String(decoding: bytes, as: UTF8.self).contains("\r\n\r\n") {
                            let body = "NAVA-MAC-PASS"
                            connection.send(content: Data("HTTP/1.1 200 OK\r\nContent-Length: \(body.utf8.count)\r\nConnection: close\r\n\r\n\(body)".utf8), completion: .contentProcessed { _ in connection.cancel() })
                        } else if complete || error != nil || bytes.count > 8192 { connection.cancel() }
                        else { receive(bytes) }
                    }
                }
                receive(Data())
            }
        }
    }
    func start() async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            var finished = false
            listener.stateUpdateHandler = { state in
                guard !finished else { return }
                switch state {
                case .ready: finished = true; continuation.resume()
                case .failed(let error): finished = true; continuation.resume(throwing: error)
                default: break
                }
            }
            listener.start(queue: queue)
        }
    }
    deinit { listener.cancel() }
}

@main struct RuntimeTests {
    @MainActor static func main() async {
        let resources = URL(fileURLWithPath: CommandLine.arguments[1])
        let temporary = FileManager.default.temporaryDirectory.appendingPathComponent("Nava-Mac-Tests-" + UUID().uuidString)
        try! FileManager.default.createDirectory(at: temporary, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: temporary) }
        var passed = 0, failed = 0
        func expect(_ value: Bool, _ message: String) throws { if !value { throw NavaError.message(message) } }
        @MainActor func test(_ name: String, _ body: @MainActor () async throws -> Void) async {
            do { try await body(); passed += 1; print("PASS " + name) }
            catch { failed += 1; print("FAIL \(name): \(error)") }
        }
        @MainActor func waitFor(_ predicate: @MainActor () -> Bool) async throws {
            for _ in 0..<100 { if predicate() { return }; try await Task.sleep(nanoseconds: 100_000_000) }
            throw NavaError.message("Condition did not settle before its deadline.")
        }
        func server(_ outbound: String = #"{"type":"direct"}"#) -> Server {
            Server(id: UUID().uuidString, name: "Local test", protocol: "direct", host: "127.0.0.1", port: 1080, transport: "tcp", security: "none", engine: 1, outbound: outbound)
        }
        @MainActor func configure(_ model: NavaModel, _ outbound: String = #"{"type":"direct"}"#) throws {
            let profile = server(outbound); model.servers = [profile]; model.selection = profile.id
            model.port = String(try NetworkPort.free())
        }
        func fixtureResources(_ behavior: String) throws -> URL {
            let root = temporary.appendingPathComponent(behavior), cores = root.appendingPathComponent("cores")
            try FileManager.default.createDirectory(at: cores, withIntermediateDirectories: true)
            try FileManager.default.createSymbolicLink(at: root.appendingPathComponent("bridge"), withDestinationURL: resources.appendingPathComponent("bridge"))
            let script = """
            #!/usr/bin/env python3
            import json, signal, socket, sys, time
            if sys.argv[1] == 'check': sys.exit(0)
            config = json.load(open(sys.argv[-1]))
            sock = socket.socket(); sock.bind(('127.0.0.1', config['inbounds'][0]['listen_port'])); sock.listen()
            print('Listening before full service startup', flush=True)
            if '\(behavior)' == 'hang':
                signal.signal(signal.SIGTERM, signal.SIG_IGN)
                time.sleep(30)
            else:
                time.sleep(0.3)
                print('FATAL example-private-password', flush=True)
            """
            let executable = cores.appendingPathComponent("sing-box")
            try script.write(to: executable, atomically: true, encoding: .utf8)
            try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: executable.path)
            try FileManager.default.createSymbolicLink(at: cores.appendingPathComponent("xray"), withDestinationURL: resources.appendingPathComponent("cores/xray"))
            let entries = try ["sing-box", "xray"].map { name -> [String: String] in
                let digest = SHA256.hash(data: try Data(contentsOf: cores.appendingPathComponent(name))).map { String(format: "%02x", $0) }.joined()
                return ["file": name, "sha256": digest]
            }
            try JSONSerialization.data(withJSONObject: entries).write(to: cores.appendingPathComponent("manifest.json"))
            return root
        }

        await test("Concurrent 32,000-message log burst is bounded and batched") {
            let model = NavaModel(persistent: false, resources: resources)
            var batches = 0
            let subscription = model.$logs.dropFirst().sink { _ in batches += 1 }
            let buffer = model.logBuffer
            await Task.detached {
                DispatchQueue.concurrentPerform(iterations: 8) { worker in
                    for line in 0..<4000 { buffer.write("\(worker):\(line) " + String(repeating: "x", count: 1800)) }
                }
            }.value
            buffer.write("LAST-MESSAGE")
            try await Task.sleep(nanoseconds: 400_000_000); model.flushLogs()
            try expect(model.logs.count == 400 && model.logs.last?.text == "LAST-MESSAGE", "Log bound or newest message was lost.")
            try expect(batches < 20 && model.logs.allSatisfy { $0.text.count <= 1601 }, "Logs still publish per message or have unbounded lines.")
            model.clearLogs(); buffer.write("Pending export")
            try expect(model.diagnosticsText().contains("Pending export"), "Export lost pending messages.")
            model.clearLogs(); try expect(model.logs.isEmpty && buffer.drain().isEmpty, "Clear retained messages.")
            _ = subscription; await model.shutdown()
        }
        await test("Fragmented UTF-8 and credentials are sanitized before display") {
            let buffer = BoundedLogBuffer()
            let reader = CoreLogReader(sanitizer: LogSanitizer(outbound: #"{"password":"example-private-password"}"#), buffer: buffer)
            let bytes = Data("سلام example-private-password\n\u{1B}[31mwarning\u{1B}[0m\n".utf8)
            bytes.forEach { reader.receive(Data([$0])) }; reader.finish()
            let text = buffer.drain().joined(separator: "\n")
            try expect(text.contains("سلام") && text.contains("[redacted]") && !text.contains("example-private-password") && !text.contains("\u{1B}"), "Fragment handling or redaction failed.")
        }
        await test("Helper drains stdout and stderr concurrently") {
            let result = try await CommandRunner.run(URL(fileURLWithPath: "/usr/bin/env"), arguments: ["python3", "-c", "import os; os.write(2,b'e'*32000); os.write(1,b'o'*1000000)"])
            try expect(result.code == 0 && result.output.count == 1_000_000 && result.error.count == 32_000, "Helper pipe output was lost.")
        }
        await test("Helper timeout and cancellation reap the child") {
            let command = URL(fileURLWithPath: "/usr/bin/env"), arguments = ["python3", "-c", "import time; time.sleep(30)"]
            let started = Date()
            var timedOut = false
            do { _ = try await CommandRunner.run(command, arguments: arguments, timeout: 0.2) } catch { timedOut = true }
            try expect(timedOut && Date().timeIntervalSince(started) < 5, "Helper timeout was not bounded.")
            let task = Task { try await CommandRunner.run(command, arguments: arguments) }
            try await Task.sleep(nanoseconds: 100_000_000); task.cancel()
            var cancelled = false
            do { _ = try await task.value } catch { cancelled = true }
            try expect(cancelled && Date().timeIntervalSince(started) < 5, "Helper cancellation was not bounded.")
        }
        await test("Bridge preserves encrypted DNS default and explicit opt-out") {
            let profile = try JSONSerialization.jsonObject(with: JSONEncoder().encode(server()))
            for enabled in [true, false] {
                let result = try await Bridge.request(["action": "build", "server": profile, "proxyPort": 20808, "bridgePort": 20809, "apiPort": 20810, "proxyDns": enabled], resources: resources, as: BuildResponse.self)
                let config = try JSONSerialization.jsonObject(with: Data(result.singBox.utf8)) as! [String: Any]
                let dns = config["dns"] as! [String: Any]
                try expect(dns["final"] as? String == (enabled ? "dns-proxy" : "dns-direct"), "DNS preference was ignored.")
            }
        }
        await test("Real local proxy, authenticated readiness, UDP and three reconnects") {
            let http = try EchoFixture(udp: false), udp = try EchoFixture(udp: true)
            try await http.start(); try await udp.start()
            let model = NavaModel(persistent: false, resources: resources); try configure(model)
            for _ in 0..<3 {
                await model.connect()
                try expect(model.connected && !model.busy && model.activeCoreCount == 1, model.message + "\n" + model.diagnosticsText())
                try expect(!model.isPolling, "An invisible Overview polls traffic.")
                model.setMonitoring(true); try expect(model.isPolling, "Visible Overview did not start monitoring.")
                model.setMonitoring(false); try expect(!model.isPolling, "Hidden Overview still polls traffic.")
                let configuration = URLSessionConfiguration.ephemeral
                configuration.connectionProxyDictionary = ["HTTPEnable": 1, "HTTPProxy": "127.0.0.1", "HTTPPort": Int(model.port)!]
                let session = URLSession(configuration: configuration)
                let (data, _) = try await session.data(from: URL(string: "http://127.0.0.1:\(http.port)/")!)
                session.invalidateAndCancel()
                try expect(String(decoding: data, as: UTF8.self) == "NAVA-MAC-PASS", "HTTP did not traverse the real local proxy.")
                let script = """
                import socket, struct, sys
                tcp=socket.create_connection(('127.0.0.1',int(sys.argv[1])),3); tcp.settimeout(3)
                tcp.sendall(bytes([5,1,0])); assert tcp.recv(2)==bytes([5,0])
                tcp.sendall(bytes([5,3,0,1,0,0,0,0,0,0])); reply=tcp.recv(10); assert reply[1]==0 and reply[3]==1
                udp=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); udp.settimeout(3)
                udp.sendto(bytes([0,0,0,1,127,0,0,1])+struct.pack('!H',int(sys.argv[2]))+b'NAVA-UDP',('127.0.0.1',int.from_bytes(reply[8:10],'big')))
                assert udp.recv(4096).endswith(b'NAVA-UDP'); print('NAVA-UDP')
                """
                let reply = try await CommandRunner.run(URL(fileURLWithPath: "/usr/bin/env"), arguments: ["python3", "-c", script, model.port, String(udp.port)])
                try expect(reply.code == 0 && String(decoding: reply.output, as: UTF8.self).contains("NAVA-UDP"), String(decoding: reply.error, as: UTF8.self))
                let directory = model.runtimeDirectory!
                await model.disconnect()
                try expect(!model.connected && model.activeCoreCount == 0 && !FileManager.default.fileExists(atPath: directory.path), "Disconnect left a core or runtime files.")
            }
            await model.shutdown()
        }
        await test("Partial startup never reports connected and cleanup removes credentials") {
            let model = NavaModel(persistent: false, resources: try fixtureResources("fail"))
            try configure(model, #"{"type":"direct","password":"example-private-password"}"#)
            await model.connect()
            try expect(!model.connected && !model.busy && model.activeCoreCount == 0 && model.runtimeDirectory == nil, "Partial startup was reported ready.")
            let text = model.diagnosticsText()
            try expect(!text.contains("example-private-password"), "Core error exposed a credential.")
            await model.shutdown()
        }
        await test("Cancellation during partial startup awaits forced child cleanup") {
            let model = NavaModel(persistent: false, resources: try fixtureResources("hang")); try configure(model)
            let task = Task { await model.connect() }
            try await waitFor { model.activeCoreCount > 0 }
            try await Task.sleep(nanoseconds: 150_000_000)
            let directory = model.runtimeDirectory!, started = Date()
            await model.disconnect(); await task.value
            try expect(!model.connected && !model.busy && model.activeCoreCount == 0 && !FileManager.default.fileExists(atPath: directory.path), "Cancellation left active state or files.")
            try expect(Date().timeIntervalSince(started) < 5, "Forced cleanup blocked too long.")
            await model.shutdown()
        }
        await test("Unexpected core exit releases state and allows reconnect") {
            let model = NavaModel(persistent: false, resources: resources); try configure(model); await model.connect()
            try expect(model.connected, model.message)
            let directory = model.runtimeDirectory!
            kill(model.coreIdentifiers[0], SIGKILL)
            try await waitFor { !model.connected && !model.busy && model.activeCoreCount == 0 }
            try expect(!FileManager.default.fileExists(atPath: directory.path), "Core failure retained runtime credentials.")
            await model.connect(); try expect(model.connected, "Reconnect after core failure failed: " + model.message)
            await model.shutdown()
        }
        print("\n\(passed) macOS runtime checks passed, \(failed) failed.")
        exit(failed == 0 ? 0 : 1)
    }
}
