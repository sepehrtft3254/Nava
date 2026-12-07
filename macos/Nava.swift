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
    static func request<T: Decodable>(_ object: [String: Any], resources: URL = Bridge.resources, as type: T.Type) async throws -> T {
        let data = try JSONSerialization.data(withJSONObject: object)
        let result = try await CommandRunner.run(resources.appendingPathComponent("bridge/NavaBridge"), input: data)
        guard result.code == 0 else { throw NavaError.message(LogSanitizer().clean(String(decoding: result.error, as: UTF8.self))) }
        return try JSONDecoder().decode(type, from: result.output)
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
    struct LogLine: Identifiable { let id = UUID(); let text: String }
    @Published private(set) var logs: [LogLine] = []
    @Published var showImport = false
    @Published var importText = ""
    @Published var port = "20808" { didSet { if persistent { UserDefaults.standard.set(port, forKey: "proxyPort") } } }
    @Published var proxyDNS = true { didSet { if persistent { UserDefaults.standard.set(proxyDNS, forKey: "proxyDNS") } } }
    @Published var checkResult = "Not checked"
    private var processes: [CoreChild] = []
    private var runDirectory: URL?
    private var apiPort = 0
    private var apiSecret = ""
    private var stopping = false
    private var timer: Timer?
    private var statsTask: Task<Void, Never>?
    private var logFlushTask: Task<Void, Never>?
    private var connectionTask: Task<Void, Never>?
    private var cleanupTask: Task<Void, Never>?
    private var generation = 0
    private var monitoring = false
    private var shuttingDown = false
    private let persistent: Bool
    private let resources: URL
    private let apiSession: URLSession
    private var sanitizer = LogSanitizer()
    lazy var logBuffer = BoundedLogBuffer { [weak self] in Task { @MainActor in self?.scheduleLogFlush() } }
    var version: String { Bundle.main.object(forInfoDictionaryKey: "NavaVersion") as? String ?? "1.0.0-preview.4" }
    var isPolling: Bool { timer != nil }
    var activeCoreCount: Int { processes.filter { $0.isRunning }.count }
    var coreIdentifiers: [pid_t] { processes.map(\.identifier) }
    var runtimeDirectory: URL? { runDirectory }
    var selected: Server? { servers.first { $0.id == selection } }
    init(persistent: Bool = true, resources: URL = Bridge.resources) {
        self.persistent = persistent; self.resources = resources
        let configuration = URLSessionConfiguration.ephemeral
        configuration.connectionProxyDictionary = [:]; configuration.urlCache = nil; configuration.httpCookieStorage = nil
        configuration.timeoutIntervalForRequest = 2
        apiSession = URLSession(configuration: configuration)
        if persistent {
            do { servers = try Vault.load(); selection = servers.first?.id }
            catch { message = error.localizedDescription }
            port = UserDefaults.standard.string(forKey: "proxyPort") ?? "20808"
            proxyDNS = UserDefaults.standard.object(forKey: "proxyDNS") as? Bool ?? true
        }
    }
    func save() { guard persistent else { return }; do { try Vault.save(servers) } catch { message = error.localizedDescription } }
    func importServers() async {
        guard !busy && !connected && !shuttingDown else { return }
        generation += 1; let attempt = generation; busy = true
        let task = Task {
            do {
                let result = try await Bridge.request(["action": "import", "text": importText], resources: resources, as: ImportResponse.self)
                try ensureAttempt(attempt)
                var count = 0
                for server in result.profiles where !servers.contains(where: { $0.outbound == server.outbound }) { servers.append(server); count += 1 }
                selection = selection ?? servers.first?.id; save(); showImport = false; importText = ""
                message = "Imported \(count) server(s)." + (result.issues.first.map { " \($0)" } ?? "")
            } catch { if generation == attempt { message = LogSanitizer().clean(error.localizedDescription) } }
        }
        connectionTask = task; await task.value
        if generation == attempt { connectionTask = nil; busy = false }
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
    private func validate(_ name: String, _ arguments: [String]) async throws {
        let result = try await CommandRunner.run(resources.appendingPathComponent("cores/" + name), arguments: arguments, timeout: 15)
        guard result.code == 0 else { throw NavaError.message("\(name) rejected this server configuration. " + sanitizer.clean(String(decoding: result.error, as: UTF8.self))) }
    }
    private func startCore(_ name: String, _ arguments: [String]) throws {
        let attempt = generation
        let output = CoreLogReader(sanitizer: sanitizer, buffer: logBuffer)
        let error = CoreLogReader(sanitizer: sanitizer, buffer: logBuffer)
        let child = CoreChild(executable: resources.appendingPathComponent("cores/" + name), arguments: arguments, stdout: output.receive, stderr: error.receive, stdoutFinished: output.finish, stderrFinished: error.finish) { [weak self] in
            Task { @MainActor in
                guard let self, self.generation == attempt, !self.stopping, self.connected else { return }
                await self.disconnect()
                self.message = "\(name) stopped unexpectedly. The local proxy has been released; check Diagnostics."
            }
        }
        try child.start(); try child.writeInput(nil); processes.append(child)
    }
    private func waitForPort(_ value: Int) async throws {
        for _ in 0..<80 {
            try Task.checkCancellation()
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
        guard !busy && !shuttingDown else { return }
        if connected { await disconnect(); return }
        guard let server = selected, let proxyPort = Int(port), (1024...65535).contains(proxyPort) else { message = "Select a server and a proxy port between 1024 and 65535."; return }
        generation += 1; let attempt = generation
        busy = true; stopping = false
        let task = Task { await start(server, port: proxyPort, attempt: attempt) }
        connectionTask = task
        await task.value
        if generation == attempt { connectionTask = nil; busy = false }
    }
    private func ensureAttempt(_ attempt: Int) throws {
        try Task.checkCancellation()
        if generation != attempt || shuttingDown { throw CancellationError() }
    }
    private func start(_ server: Server, port proxyPort: Int, attempt: Int) async {
        do {
            let cores = resources.appendingPathComponent("cores")
            try await Task.detached { try CoreIntegrity.verify(cores) }.value
            try ensureAttempt(attempt)
            sanitizer = LogSanitizer(outbound: server.outbound)
            let bridgePort = try NetworkPort.free(excluding: [proxyPort]); apiPort = try NetworkPort.free(excluding: [proxyPort, bridgePort])
            let serverObject = try JSONSerialization.jsonObject(with: JSONEncoder().encode(server))
            let config = try await Bridge.request(["action": "build", "server": serverObject, "proxyPort": proxyPort, "bridgePort": bridgePort, "apiPort": apiPort, "proxyDns": proxyDNS], resources: resources, as: BuildResponse.self)
            try ensureAttempt(attempt)
            let root = FileManager.default.temporaryDirectory.appendingPathComponent("Nava-" + UUID().uuidString)
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700]); runDirectory = root
            let sing = root.appendingPathComponent("sing-box.json"), xray = root.appendingPathComponent("xray.json")
            try config.singBox.write(to: sing, atomically: true, encoding: .utf8); try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: sing.path)
            try await validate("sing-box", ["check", "-c", sing.path])
            try ensureAttempt(attempt)
            if let text = config.xray {
                try text.write(to: xray, atomically: true, encoding: .utf8); try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: xray.path)
                try await validate("xray", ["run", "-test", "-c", xray.path]); try ensureAttempt(attempt)
                try startCore("xray", ["run", "-c", xray.path]); try await waitForPort(bridgePort)
            }
            try ensureAttempt(attempt)
            apiSecret = config.apiSecret
            try startCore("sing-box", ["run", "-c", sing.path])
            try await waitForCoreStarted(); try await waitForPort(proxyPort); try ensureAttempt(attempt)
            guard processes.allSatisfy({ $0.isRunning }) else { throw NavaError.message("A network engine stopped during startup.") }
            connected = true; checkResult = "Not checked"; downloaded = "0 B"; uploaded = "0 B"
            updateMonitoring()
            message = "Connected. Configure your app to use HTTP or SOCKS5 at 127.0.0.1:\(proxyPort)."
        } catch {
            guard generation == attempt else { return }
            await releaseChildren()
            message = sanitizer.clean(error.localizedDescription)
        }
    }
    func disconnect() async {
        if let cleanupTask { await cleanupTask.value; return }
        generation += 1; busy = true; stopping = true; connected = false
        let operation = connectionTask; connectionTask = nil; operation?.cancel()
        updateMonitoring()
        let children = processes, directory = runDirectory
        processes = []; runDirectory = nil; apiSecret = ""
        let cleanup = Task {
            await operation?.value
            await CoreChild.stopAll(children, directory: directory)
        }
        cleanupTask = cleanup; await cleanup.value; cleanupTask = nil
        flushLogs(); busy = false; message = "Disconnected."
    }
    private func releaseChildren() async {
        stopping = true; connected = false; updateMonitoring()
        let children = processes, directory = runDirectory
        processes = []; runDirectory = nil; apiSecret = ""
        await CoreChild.stopAll(children, directory: directory); flushLogs()
    }
    private func waitForCoreStarted() async throws {
        let started = Date()
        while Date().timeIntervalSince(started) < 20 {
            try Task.checkCancellation()
            if processes.contains(where: { !$0.isRunning }) { throw NavaError.message("A network engine failed to start. Check Diagnostics.") }
            var request = apiRequest("version"); request.timeoutInterval = 0.5
            do {
                let (data, response) = try await apiSession.data(for: request)
                if (response as? HTTPURLResponse)?.statusCode == 200,
                   let result = try JSONSerialization.jsonObject(with: data) as? [String: Any], result["version"] is String { return }
            } catch { if Task.isCancelled { throw CancellationError() } }
            try await Task.sleep(nanoseconds: 100_000_000)
        }
        throw NavaError.message("The network engine did not confirm startup. Check Diagnostics.")
    }
    private func apiRequest(_ path: String) -> URLRequest {
        var request = URLRequest(url: URL(string: "http://127.0.0.1:\(apiPort)/\(path)")!)
        request.setValue("Bearer " + apiSecret, forHTTPHeaderField: "Authorization"); return request
    }
    private func scheduleLogFlush() {
        guard logFlushTask == nil else { return }
        logFlushTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: 250_000_000)
            guard let self, !Task.isCancelled else { return }
            self.flushLogs(); self.logFlushTask = nil
        }
    }
    func flushLogs() {
        let batch = logBuffer.drain()
        if !batch.isEmpty { logs = Array((logs + batch.map { LogLine(text: $0) }).suffix(400)) }
    }
    func clearLogs() { logBuffer.clear(); logs = [] }
    func diagnosticsText() -> String {
        flushLogs()
        return "Nava \(version) | \(ProcessInfo.processInfo.operatingSystemVersionString)\nMode: Local HTTP / SOCKS5 proxy\nStatus: \(connected ? "Connected" : "Disconnected")\nProxy DNS default: \(proxyDNS)\n\n" + logs.map(\.text).joined(separator: "\n")
    }
    func exportLogs() {
        let panel = NSSavePanel(); panel.nameFieldStringValue = "Nava-diagnostics.txt"
        if panel.runModal() == .OK, let url = panel.url {
            do { try diagnosticsText().write(to: url, atomically: true, encoding: .utf8); message = "Diagnostics exported. Review server addresses before sharing." }
            catch { message = error.localizedDescription }
        }
    }
    func setMonitoring(_ enabled: Bool) { monitoring = enabled; updateMonitoring() }
    private func updateMonitoring() {
        timer?.invalidate(); timer = nil
        guard monitoring && connected && !stopping && !shuttingDown else { statsTask?.cancel(); return }
        timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in
            Task { @MainActor in
                guard let self, self.statsTask == nil else { return }
                self.statsTask = Task { await self.updateStats(); self.statsTask = nil }
            }
        }
    }
    private func updateStats() async {
        guard monitoring && connected && !apiSecret.isEmpty else { return }
        let attempt = generation
        do {
            struct Counters: Decodable { let downloadTotal: Int64; let uploadTotal: Int64 }
            let (data, response) = try await apiSession.data(for: apiRequest("connections"))
            guard (response as? HTTPURLResponse)?.statusCode == 200, attempt == generation, connected && monitoring && !Task.isCancelled else { return }
            let value = try JSONDecoder().decode(Counters.self, from: data)
            downloaded = ByteCountFormatter.string(fromByteCount: value.downloadTotal, countStyle: .file)
            uploaded = ByteCountFormatter.string(fromByteCount: value.uploadTotal, countStyle: .file)
        } catch { /* A missed sample does not imply a broken proxy. */ }
    }
    func checkConnection() async {
        guard connected, !busy, checkResult != "Checking…", let proxyPort = Int(port) else { return }; checkResult = "Checking…"
        let attempt = generation
        let configuration = URLSessionConfiguration.ephemeral
        configuration.connectionProxyDictionary = ["HTTPEnable": 1, "HTTPProxy": "127.0.0.1", "HTTPPort": proxyPort, "HTTPSEnable": 1, "HTTPSProxy": "127.0.0.1", "HTTPSPort": proxyPort]
        configuration.timeoutIntervalForRequest = 12
        let session = URLSession(configuration: configuration); defer { session.invalidateAndCancel() }
        do {
            let (_, response) = try await session.data(from: URL(string: "https://www.gstatic.com/generate_204")!)
            guard attempt == generation && connected else { return }
            guard (response as? HTTPURLResponse)?.statusCode == 204 else { throw NavaError.message("Unexpected connectivity response.") }
            checkResult = "Verified"; message = "HTTPS connectivity through the local proxy is verified."
        } catch { if attempt == generation && connected { checkResult = "Check failed"; message = sanitizer.clean(error.localizedDescription) } }
    }
    func shutdown() async {
        shuttingDown = true; await disconnect()
        logFlushTask?.cancel(); logFlushTask = nil; apiSession.invalidateAndCancel()
    }
}

struct NavaView: View {
    @EnvironmentObject var model: NavaModel
    @Environment(\.scenePhase) private var scenePhase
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
        .onAppear { model.setMonitoring(page == 0 && scenePhase == .active) }
        .onDisappear { model.setMonitoring(false) }
        .onChange(of: page) { _, value in model.setMonitoring(value == 0 && scenePhase == .active) }
        .onChange(of: scenePhase) { _, value in model.setMonitoring(page == 0 && value == .active) }
        .onReceive(NotificationCenter.default.publisher(for: NSWindow.didMiniaturizeNotification)) { _ in model.setMonitoring(false) }
        .onReceive(NotificationCenter.default.publisher(for: NSWindow.didDeminiaturizeNotification)) { _ in model.setMonitoring(page == 0 && scenePhase == .active) }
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
        VStack(alignment: .leading, spacing: 16) {
            HStack { Text("Engine events").font(.headline); Spacer(); Button("Export log") { model.exportLogs() }; Button("Clear") { model.clearLogs() } }
            Text("Credentials are redacted; server addresses may appear. The newest 400 messages are retained.").font(.caption).foregroundStyle(.secondary)
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 6) {
                    if model.logs.isEmpty { Text("No events yet. Connect to see engine activity.") }
                    ForEach(model.logs) { line in Text(line.text).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading) }
                }.font(.system(size: 11, design: .monospaced)).frame(maxWidth: .infinity, alignment: .leading)
            }.padding(18).background(.black.opacity(0.2), in: RoundedRectangle(cornerRadius: 12))
        }
    }
    private var settings: some View {
        VStack(alignment: .leading, spacing: 24) {
            GroupBox("Connection") { VStack(alignment: .leading, spacing: 12) { HStack { Text("Local HTTP / SOCKS5 port"); Spacer(); TextField("20808", text: $model.port).frame(width: 100).disabled(model.connected || model.busy) }; Text("Listens on loopback only. No system-wide proxy or TUN configuration is applied.").font(.caption).foregroundStyle(.secondary) }.padding(12) }
            GroupBox("DNS") { VStack(alignment: .leading, spacing: 12) { Toggle("Use encrypted proxy DNS by default", isOn: $model.proxyDNS).disabled(model.connected || model.busy); Text("DNS sent to the engine follows this setting. Configure HTTP proxy or SOCKS5 with remote DNS in your app to avoid filtered local DNS answers.").font(.caption).foregroundStyle(.secondary) }.padding(12) }
            GroupBox("Privacy") { Text("Server credentials are stored in your macOS Keychain. No analytics, accounts, or automatic updates. No connection starts automatically.").frame(maxWidth: .infinity, alignment: .leading).padding(12) }
            GroupBox("About Nava") { VStack(alignment: .leading, spacing: 12) { Text("Nava \(model.version) · macOS").font(.headline); Text("The macOS preview supports local proxy mode. Windows per-app TUN routing is not available on macOS yet.").foregroundStyle(.secondary); Text("GPL-3.0-or-later · No warranty.").font(.caption); Button("Open licenses and source") { NSWorkspace.shared.open(Bridge.resources.appendingPathComponent("THIRD-PARTY-NOTICES.md")) } }.frame(maxWidth: .infinity, alignment: .leading).padding(12) }
        }
    }
}

final class NavaDelegate: NSObject, NSApplicationDelegate {
    var model: NavaModel?
    private var terminating = false
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        if terminating { return .terminateLater }; terminating = true
        Task { @MainActor in await model?.shutdown(); sender.reply(toApplicationShouldTerminate: true) }
        return .terminateLater
    }
}
#if !NAVA_TESTS
@main struct NavaApplication: App {
    @NSApplicationDelegateAdaptor(NavaDelegate.self) var delegate
    @StateObject private var model = NavaModel()
    var body: some Scene {
        WindowGroup { NavaView().environmentObject(model).onAppear { delegate.model = model } }.defaultSize(width: 1100, height: 760)
        MenuBarExtra("Nava", systemImage: "point.3.connected.trianglepath.dotted") {
            Text(model.connected ? "Connected" : "Disconnected")
            Button("Open Nava") { NSApp.activate(ignoringOtherApps: true); NSApp.windows.first(where: { $0.canBecomeMain })?.makeKeyAndOrderFront(nil) }
            Button("Disconnect") { Task { await model.disconnect() } }.disabled(!model.connected || model.busy)
            Divider(); Button("Quit Nava") { NSApp.terminate(nil) }
        }
    }
}
#endif
