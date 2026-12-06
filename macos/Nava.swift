import SwiftUI
import AppKit
import Security
import CryptoKit
import Network

struct Server: Codable, Identifiable, Hashable {
    var id: String
    var name: String
    var `protocol`: String
    var host: String
    var port: Int
    var transport: String
    var security: String
    var engine: Int
    var outbound: String
}
struct ImportResponse: Decodable { let profiles: [Server]; let issues: [String] }
struct BuildResponse: Decodable { let singBox: String; let xray: String?; let apiSecret: String }
enum NavaError: LocalizedError {
    case message(String)
    var errorDescription: String? { if case .message(let text) = self { return text }; return nil }
}

enum Vault {
    static let key: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: "app.nava.desktop", kSecAttrAccount as String: "servers"]
    static func load() throws -> [Server] {
        var query = key; query[kSecReturnData as String] = true; query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return [] }
        guard status == errSecSuccess, let data = result as? Data else { throw NavaError.message("Keychain could not read saved servers (\(status)).") }
        return try JSONDecoder().decode([Server].self, from: data)
    }
    static func save(_ servers: [Server]) throws {
        let data = try JSONEncoder().encode(servers)
        let status = SecItemUpdate(key as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if status == errSecItemNotFound {
            var item = key; item[kSecValueData as String] = data; item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            let added = SecItemAdd(item as CFDictionary, nil)
            guard added == errSecSuccess else { throw NavaError.message("Keychain could not save servers (\(added)).") }
        } else if status != errSecSuccess { throw NavaError.message("Keychain could not update servers (\(status)).") }
    }
}

enum Bridge {
    static var resources: URL { Bundle.main.resourceURL! }
    static func request<T: Decodable>(_ object: [String: Any], as type: T.Type) async throws -> T {
        let data = try JSONSerialization.data(withJSONObject: object)
        return try await Task.detached {
            let process = Process(); process.executableURL = resources.appendingPathComponent("bridge/NavaBridge")
            let input = Pipe(), output = Pipe(), error = Pipe()
            process.standardInput = input; process.standardOutput = output; process.standardError = error
            try process.run()
            input.fileHandleForWriting.write(data); try input.fileHandleForWriting.close()
            // Drain stdout while the helper runs so large imports cannot fill the pipe.
            let bytes = output.fileHandleForReading.readDataToEndOfFile()
            let errors = error.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            guard process.terminationStatus == 0 else { throw NavaError.message(String(data: errors, encoding: .utf8) ?? "Configuration could not be read.") }
            return try JSONDecoder().decode(type, from: bytes)
        }.value
    }
}

@MainActor final class NavaModel: ObservableObject {
    @Published var servers: [Server] = []
    @Published var selection: String?
    @Published var connected = false
    @Published var busy = false
    @Published var message = "Import a server link to get started."
    @Published var downloaded = "0 B"
    @Published var uploaded = "0 B"
    @Published var logs: [String] = []
    @Published var showImport = false
    @Published var importText = ""
    @Published var port = "20808"
    @Published var checkResult = "Not checked"
    private var processes: [Process] = []
    private var runDirectory: URL?
    private var apiPort = 0
    private var apiSecret = ""
    private var stopping = false
    private var timer: Timer?
    private var privateValues: [String] = []
    var selected: Server? { servers.first { $0.id == selection } }
    init() {
        do { servers = try Vault.load(); selection = servers.first?.id }
        catch { message = error.localizedDescription }
        timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in Task { @MainActor in await self?.updateStats() } }
    }
    func save() { do { try Vault.save(servers) } catch { message = error.localizedDescription } }
    func importServers() async {
        busy = true; defer { busy = false }
        do {
            let result = try await Bridge.request(["action": "import", "text": importText], as: ImportResponse.self)
            var count = 0
            for server in result.profiles where !servers.contains(where: { $0.outbound == server.outbound }) { servers.append(server); count += 1 }
            selection = selection ?? servers.first?.id; save(); showImport = false; importText = ""
            message = "Imported \(count) server(s)." + (result.issues.first.map { " \($0)" } ?? "")
        } catch { message = error.localizedDescription }
    }
    func importFile() {
        let panel = NSOpenPanel(); panel.allowsMultipleSelection = false; panel.canChooseDirectories = false
        if panel.runModal() == .OK, let url = panel.url {
            do {
                let values = try url.resourceValues(forKeys: [.fileSizeKey])
                guard (values.fileSize ?? 0) <= 4 * 1024 * 1024 else { throw NavaError.message("Configuration file exceeds 4 MB.") }
                importText = try String(contentsOf: url, encoding: .utf8); showImport = true
            } catch { message = error.localizedDescription }
        }
    }
    func removeSelected() { guard !connected && !busy else { return }; servers.removeAll { $0.id == selection }; selection = servers.first?.id; save() }
    private func verifyCores() throws {
        struct Entry: Decodable { let file: String; let sha256: String }
        let directory = Bridge.resources.appendingPathComponent("cores")
        let entries = try JSONDecoder().decode([Entry].self, from: Data(contentsOf: directory.appendingPathComponent("manifest.json")))
        for file in ["sing-box", "xray"] {
            guard let entry = entries.first(where: { $0.file == file }) else { throw NavaError.message("Core manifest is incomplete.") }
            let digest = SHA256.hash(data: try Data(contentsOf: directory.appendingPathComponent(file))).map { String(format: "%02x", $0) }.joined()
            guard digest == entry.sha256.lowercased() else { throw NavaError.message("Integrity check failed for \(file). Reinstall Nava.") }
        }
    }
    private func freePort(excluding: Set<Int>) throws -> Int {
        for _ in 0..<20 {
            let fd = socket(AF_INET, SOCK_STREAM, 0)
            guard fd >= 0 else { throw NavaError.message("Could not allocate a local port.") }
            defer { Darwin.close(fd) }
            var address = sockaddr_in(); address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size); address.sin_family = sa_family_t(AF_INET)
            address.sin_addr.s_addr = inet_addr("127.0.0.1")
            let result = withUnsafePointer(to: &address) { pointer in pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
            guard result == 0 else { continue }
            var length = socklen_t(MemoryLayout<sockaddr_in>.size)
            _ = withUnsafeMutablePointer(to: &address) { pointer in pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &length) } }
            let candidate = Int(UInt16(bigEndian: address.sin_port))
            if !excluding.contains(candidate) { return candidate }
        }
        throw NavaError.message("No local port is available.")
    }
    private func validate(_ name: String, _ arguments: [String]) async throws {
        let executable = Bridge.resources.appendingPathComponent("cores/" + name)
        try await Task.detached {
            let process = Process(); process.executableURL = executable; process.arguments = arguments
            process.standardOutput = FileHandle.nullDevice; process.standardError = FileHandle.nullDevice
            try process.run(); process.waitUntilExit()
            guard process.terminationStatus == 0 else { throw NavaError.message("\(name) rejected this server configuration.") }
        }.value
    }
    private func startCore(_ name: String, _ arguments: [String]) throws {
        let process = Process(); process.executableURL = Bridge.resources.appendingPathComponent("cores/" + name); process.arguments = arguments
        let pipe = Pipe(); process.standardOutput = pipe; process.standardError = pipe
        pipe.fileHandleForReading.readabilityHandler = { [weak self] handle in
            let data = handle.availableData
            if data.isEmpty { handle.readabilityHandler = nil; return }
            guard let text = String(data: data, encoding: .utf8) else { return }
            Task { @MainActor in self?.appendLog(text) }
        }
        process.terminationHandler = { [weak self] _ in Task { @MainActor in
            guard let self, !self.stopping else { return }
            self.message = "A network engine stopped. Check the server and Diagnostics."; self.disconnect()
        } }
        try process.run(); processes.append(process)
    }
    private func waitForPort(_ value: Int) async throws {
        for _ in 0..<80 {
            if processes.contains(where: { !$0.isRunning }) { throw NavaError.message("A network engine failed to start.") }
            let ready = await withCheckedContinuation { (continuation: CheckedContinuation<Bool, Never>) in
                let connection = NWConnection(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: UInt16(value))!, using: .tcp)
                let queue = DispatchQueue(label: "nava.port")
                var finished = false
                func finish(_ ready: Bool) { if finished { return }; finished = true; connection.cancel(); continuation.resume(returning: ready) }
                connection.stateUpdateHandler = { state in switch state { case .ready: finish(true); case .failed: finish(false); default: break } }
                connection.start(queue: queue); queue.asyncAfter(deadline: .now() + 0.2) { finish(false) }
            }
            if ready { return }
            try await Task.sleep(nanoseconds: 100_000_000)
        }
        throw NavaError.message("The local proxy did not become ready.")
    }
    func connect() async {
        if connected { disconnect(); return }
        guard let server = selected, let proxyPort = Int(port), (1024...65535).contains(proxyPort) else { message = "Select a server and a proxy port between 1024 and 65535."; return }
        busy = true; stopping = false; defer { busy = false }
        do {
            try verifyCores()
            privateValues = []
            if let object = try? JSONSerialization.jsonObject(with: Data(server.outbound.utf8)) { collectSecrets(object) }
            let bridgePort = try freePort(excluding: [proxyPort]); apiPort = try freePort(excluding: [proxyPort, bridgePort])
            let serverObject = try JSONSerialization.jsonObject(with: JSONEncoder().encode(server))
            let config = try await Bridge.request(["action": "build", "server": serverObject, "proxyPort": proxyPort, "bridgePort": bridgePort, "apiPort": apiPort], as: BuildResponse.self)
            let root = FileManager.default.temporaryDirectory.appendingPathComponent("Nava-" + UUID().uuidString)
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700]); runDirectory = root
            let sing = root.appendingPathComponent("sing-box.json"), xray = root.appendingPathComponent("xray.json")
            try config.singBox.write(to: sing, atomically: true, encoding: .utf8); try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: sing.path)
            try await validate("sing-box", ["check", "-c", sing.path])
            if let text = config.xray {
                try text.write(to: xray, atomically: true, encoding: .utf8); try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: xray.path)
                try await validate("xray", ["run", "-test", "-c", xray.path]); try startCore("xray", ["run", "-c", xray.path]); try await waitForPort(bridgePort)
            }
            try startCore("sing-box", ["run", "-c", sing.path]); try await waitForPort(proxyPort)
            apiSecret = config.apiSecret; connected = true; checkResult = "Not checked"
            message = "Connected. Configure your app to use HTTP or SOCKS5 at 127.0.0.1:\(proxyPort)."
        } catch { disconnect(); message = error.localizedDescription }
    }
    func disconnect() {
        stopping = true; connected = false
        for process in processes.reversed() where process.isRunning { process.terminate() }
        // Reap terminated children off the UI thread; SIGKILL bounds shutdown if a core ignores SIGTERM.
        let children = processes; let directory = runDirectory
        processes = []; runDirectory = nil; apiSecret = ""
        DispatchQueue.global().async {
            for process in children {
                for _ in 0..<40 { if !process.isRunning { break }; Thread.sleep(forTimeInterval: 0.05) }
                if process.isRunning { kill(process.processIdentifier, SIGKILL) }
                process.waitUntilExit()
            }
            if let directory { try? FileManager.default.removeItem(at: directory) }
        }
        message = "Disconnected."
    }
    private func collectSecrets(_ object: Any) {
        if let values = object as? [String: Any] {
            for (key, value) in values { if ["id", "uuid", "password", "auth_str", "private_key", "privateKey"].contains(key), let text = value as? String, text.count > 2 { privateValues.append(text) } else { collectSecrets(value) } }
        } else if let array = object as? [Any] { array.forEach(collectSecrets) }
    }
    private func appendLog(_ raw: String) {
        var text = raw
        for secret in privateValues { text = text.replacingOccurrences(of: secret, with: "[redacted]") }
        text = text.replacingOccurrences(of: #"(?i)(?:vless|vmess|trojan|ss|hysteria2?|hy2|tuic|anytls)://\S+"#, with: "[private link]", options: .regularExpression)
        logs.append(String(text.prefix(2000))); if logs.count > 300 { logs.removeFirst(logs.count - 300) }
    }
    private func updateStats() async {
        guard connected, !apiSecret.isEmpty else { return }
        var request = URLRequest(url: URL(string: "http://127.0.0.1:\(apiPort)/connections")!); request.setValue("Bearer " + apiSecret, forHTTPHeaderField: "Authorization"); request.timeoutInterval = 2
        do {
            let configuration = URLSessionConfiguration.ephemeral; configuration.connectionProxyDictionary = [:]
            let session = URLSession(configuration: configuration); defer { session.invalidateAndCancel() }
            let (data, _) = try await session.data(for: request)
            if let value = try JSONSerialization.jsonObject(with: data) as? [String: Any] {
                downloaded = ByteCountFormatter.string(fromByteCount: (value["downloadTotal"] as? NSNumber)?.int64Value ?? 0, countStyle: .file)
                uploaded = ByteCountFormatter.string(fromByteCount: (value["uploadTotal"] as? NSNumber)?.int64Value ?? 0, countStyle: .file)
            }
        } catch { /* A missed sample does not imply a broken proxy. */ }
    }
    func checkConnection() async {
        guard connected, let proxyPort = Int(port) else { return }; checkResult = "Checking…"
        let configuration = URLSessionConfiguration.ephemeral
        configuration.connectionProxyDictionary = ["HTTPEnable": 1, "HTTPProxy": "127.0.0.1", "HTTPPort": proxyPort, "HTTPSEnable": 1, "HTTPSProxy": "127.0.0.1", "HTTPSPort": proxyPort]
        configuration.timeoutIntervalForRequest = 12
        let session = URLSession(configuration: configuration); defer { session.invalidateAndCancel() }
        do {
            let (_, response) = try await session.data(from: URL(string: "https://www.gstatic.com/generate_204")!)
            guard (response as? HTTPURLResponse)?.statusCode == 204 else { throw NavaError.message("Unexpected connectivity response.") }
            checkResult = "Verified"; message = "HTTPS connectivity through the local proxy is verified."
        } catch { checkResult = "Check failed"; message = error.localizedDescription }
    }
}

struct NavaView: View {
    @EnvironmentObject var model: NavaModel
    @State private var page = 0
    private let mint = Color(red: 0.65, green: 0.95, blue: 0.80)
    var body: some View {
        HStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 10) {
                HStack { Image(nsImage: NSApp.applicationIconImage).resizable().frame(width: 46, height: 46); Text("Nava").font(.system(size: 29, weight: .semibold)) }.padding(.bottom, 12)
                Text("YOUR TRAFFIC. YOUR RULES.").font(.system(size: 9)).foregroundStyle(.secondary).padding(.bottom, 30)
                nav("Overview", "house", 0); nav("Servers", "server.rack", 1); nav("Diagnostics", "waveform.path.ecg", 2); nav("Settings", "gearshape", 3)
                Spacer()
                Label(model.connected ? "Connected" : "Disconnected", systemImage: "circle.fill").font(.caption).foregroundStyle(model.connected ? mint : .secondary)
                Text("Nava for macOS · Preview").font(.caption2).foregroundStyle(.secondary)
            }.padding(24).frame(width: 208).background(Color(red: 0.065, green: 0.083, blue: 0.118))
            VStack(alignment: .leading, spacing: 22) {
                HStack { Text(["Connection overview", "Your servers", "Diagnostics", "Settings"][page]).font(.system(size: 28, weight: .semibold)); Spacer(); Text("LOCAL PROXY").font(.caption2.bold()).foregroundStyle(mint).padding(9).background(mint.opacity(0.1), in: Capsule()) }
                Group {
                    switch page { case 1: servers; case 2: diagnostics; case 3: settings; default: overview }
                }.frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
                HStack(alignment: .top) { Image(systemName: "info.circle").foregroundStyle(mint); Text(model.message).font(.caption).textSelection(.enabled); Spacer(minLength: 0) }.padding(14).background(.white.opacity(0.04), in: RoundedRectangle(cornerRadius: 12))
            }.padding(30)
        }.frame(minWidth: 920, minHeight: 640).background(Color(red: 0.051, green: 0.063, blue: 0.09)).preferredColorScheme(.dark)
        .sheet(isPresented: $model.showImport) {
            VStack(alignment: .leading, spacing: 16) {
                Text("Import a connection").font(.title2.bold())
                Text("Paste share links, a Base64 subscription, or a JSON configuration.").foregroundStyle(.secondary)
                TextEditor(text: $model.importText).font(.system(.body, design: .monospaced)).frame(minHeight: 180).border(.white.opacity(0.15)).disabled(model.busy)
                HStack { Spacer(); Button("Cancel") { model.showImport = false }.keyboardShortcut(.cancelAction).disabled(model.busy); Button("Import") { Task { await model.importServers() } }.buttonStyle(.borderedProminent).tint(mint).disabled(model.importText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || model.busy) }
            }.padding(28).frame(width: 580).interactiveDismissDisabled(model.busy)
        }
    }
    private func nav(_ title: String, _ symbol: String, _ index: Int) -> some View {
        Button { page = index } label: { Label(title, systemImage: symbol).frame(maxWidth: .infinity, alignment: .leading).padding(13).background(page == index ? mint.opacity(0.12) : .clear, in: RoundedRectangle(cornerRadius: 10)).foregroundStyle(page == index ? mint : .secondary) }.buttonStyle(.plain)
    }
    private var overview: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                HStack(spacing: 28) {
                    VStack(alignment: .leading, spacing: 16) {
                        Label(model.busy ? "Please wait…" : model.connected ? "Connected" : "Disconnected", systemImage: "circle.fill").font(.caption).foregroundStyle(mint)
                        Text(model.connected ? "Your route is active." : "A world of possibilities.\nYour own connection.").font(.system(size: 30, weight: .semibold))
                        Text("A private local proxy for the apps you choose to configure.").foregroundStyle(.secondary)
                    }; Spacer()
                    VStack { Button { Task { await model.connect() } } label: { Image(systemName: "power").font(.system(size: 36)).foregroundStyle(Color(red: 0.08, green: 0.2, blue: 0.15)).frame(width: 112, height: 112).background(model.connected ? Color.pink : mint, in: Circle()) }.buttonStyle(.plain).disabled(model.busy || model.selected == nil); Text(model.connected ? "Disconnect" : "Connect").font(.headline) }
                }.padding(28).frame(maxWidth: .infinity).background(LinearGradient(colors: [mint.opacity(0.14), Color.purple.opacity(0.09)], startPoint: .topLeading, endPoint: .bottomTrailing), in: RoundedRectangle(cornerRadius: 20))
                HStack { Image(systemName: "server.rack").foregroundStyle(mint); VStack(alignment: .leading) { Text(model.selected?.name ?? "No server selected").font(.headline); Text(model.selected.map { "\($0.protocol.uppercased()) · \($0.host):\($0.port)" } ?? "Add a server to begin.").foregroundStyle(.secondary).font(.caption) }; Spacer(); Button("Change server ↗") { page = 1 } }.padding(22).background(.white.opacity(0.04), in: RoundedRectangle(cornerRadius: 16))
                HStack { metric("DOWNLOAD", model.downloaded); Spacer(); metric("UPLOAD", model.uploaded); Spacer(); VStack(alignment: .leading, spacing: 8) { Text("CONNECTIVITY").font(.caption2).foregroundStyle(.secondary); Text(model.checkResult); Button("Check connection") { Task { await model.checkConnection() } }.disabled(!model.connected || model.checkResult == "Checking…") } }.padding(24).background(.white.opacity(0.04), in: RoundedRectangle(cornerRadius: 16))
                Text("Local proxy address: 127.0.0.1:\(model.port). Configure HTTP or SOCKS5 in your app's network settings. Your Mac's network settings are unchanged.").foregroundStyle(.secondary).font(.callout).padding(4)
            }
        }
    }
    private func metric(_ title: String, _ value: String) -> some View { VStack(alignment: .leading, spacing: 10) { Text(title).font(.caption2).foregroundStyle(.secondary); Text(value).font(.title2.monospacedDigit()) } }
    private var servers: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack { Button("+ Import link") { model.showImport = true }.buttonStyle(.borderedProminent).tint(mint); Button("Import file") { model.importFile() }; Spacer(); Button("Remove", role: .destructive) { model.removeSelected() }.disabled(model.selected == nil) }.disabled(model.connected || model.busy)
            if model.servers.isEmpty { VStack(spacing: 18) { Image(systemName: "server.rack").font(.system(size: 42)).foregroundStyle(mint); Text("Your next route starts here.").font(.title2); Text("Import a share link or configuration file above.").foregroundStyle(.secondary) }.frame(maxWidth: .infinity, maxHeight: .infinity) }
            else { List(selection: $model.selection) { ForEach(model.servers) { server in VStack(alignment: .leading, spacing: 7) { Text(server.name).font(.headline); Text("\(server.protocol.uppercased()) · \(server.host):\(server.port)").foregroundStyle(.secondary).font(.caption) }.padding(8).tag(server.id) } }.scrollContentBackground(.hidden).disabled(model.connected || model.busy) }
        }
    }
    private var diagnostics: some View {
        VStack(alignment: .leading, spacing: 16) { HStack { Text("Engine events").font(.headline); Spacer(); Button("Clear") { model.logs = [] } }; Text("Credentials are redacted; server addresses may appear.").font(.caption).foregroundStyle(.secondary); ScrollView { Text(model.logs.isEmpty ? "No events yet. Connect to see engine activity." : model.logs.joined(separator: "\n")).font(.system(size: 11, design: .monospaced)).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading) }.padding(18).background(.black.opacity(0.2), in: RoundedRectangle(cornerRadius: 12)) }
    }
    private var settings: some View {
        VStack(alignment: .leading, spacing: 24) {
            GroupBox("Connection") { VStack(alignment: .leading, spacing: 12) { HStack { Text("Local HTTP / SOCKS5 port"); Spacer(); TextField("20808", text: $model.port).frame(width: 100).disabled(model.connected || model.busy) }; Text("Listens on loopback only. No system-wide proxy or TUN configuration is applied.").font(.caption).foregroundStyle(.secondary) }.padding(12) }
            GroupBox("Privacy") { Text("Server credentials are stored in your macOS Keychain. No analytics, accounts, or automatic updates. No connection starts automatically.").frame(maxWidth: .infinity, alignment: .leading).padding(12) }
            GroupBox("About Nava") { VStack(alignment: .leading, spacing: 12) { Text("Nava 1.0.0 · macOS preview").font(.headline); Text("The macOS preview supports local proxy mode. Windows per-app TUN routing is not available on macOS yet.").foregroundStyle(.secondary); Text("GPL-3.0-or-later · No warranty.").font(.caption); Button("Open licenses and source") { NSWorkspace.shared.open(Bridge.resources.appendingPathComponent("THIRD-PARTY-NOTICES.md")) } }.frame(maxWidth: .infinity, alignment: .leading).padding(12) }
        }
    }
}

final class NavaDelegate: NSObject, NSApplicationDelegate {
    var model: NavaModel?
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        MainActor.assumeIsolated { model?.disconnect() }; return .terminateNow
    }
}
@main struct NavaApplication: App {
    @NSApplicationDelegateAdaptor(NavaDelegate.self) var delegate
    @StateObject private var model = NavaModel()
    var body: some Scene {
        WindowGroup { NavaView().environmentObject(model).onAppear { delegate.model = model } }.defaultSize(width: 1100, height: 760)
        MenuBarExtra("Nava", systemImage: "point.3.connected.trianglepath.dotted") {
            Text(model.connected ? "Connected" : "Disconnected")
            Button("Open Nava") { NSApp.activate(ignoringOtherApps: true); NSApp.windows.first(where: { $0.canBecomeMain })?.makeKeyAndOrderFront(nil) }
            Button("Disconnect") { model.disconnect() }.disabled(!model.connected)
            Divider(); Button("Quit Nava") { model.disconnect(); NSApp.terminate(nil) }
        }
    }
}
