using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Nava.Core;

var projectRoot = args.Length > 0 ? Path.GetFullPath(args[0]) : Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "../../../../../"));
var testRoot = Path.Combine(Path.GetTempPath(), "Nava-Tests-" + Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(testRoot);
var bundle = CoreRuntime.LocateBundle(projectRoot);
var passed = 0;
var failed = 0;
const string UserId = "80a63472-4e74-401d-91ea-7b623f322e48";
var publicKey = Convert.ToBase64String(Enumerable.Range(1, 32).Select(x => (byte)x).ToArray()).TrimEnd('=').Replace('+', '-').Replace('/', '_');

async Task Test(string name, Func<Task> run)
{
    try { await run(); passed++; Console.WriteLine("PASS " + name); }
    catch (Exception ex) { failed++; Console.WriteLine("FAIL " + name + ": " + ex.Message); }
}
void Check(bool condition, string message) { if (!condition) throw new Exception(message); }
Task Sync(Action action) { action(); return Task.CompletedTask; }
JsonObject Outbound(ProxyProfile profile) => JsonNode.Parse(profile.OutboundJson)!.AsObject();
JsonObject Build(ProxyProfile profile, RoutingMode route = RoutingMode.OnlySelected, IEnumerable<AppRule>? apps = null, IEnumerable<DestinationRule>? rules = null)
    => JsonNode.Parse(ConfigurationBuilder.Build(profile, new() { RoutingMode = route }, apps ?? AppState.DefaultApps(), rules ?? [], new(20808, 20809, 20810)).SingBox)!.AsObject();
ProxyProfile Vless(string query = "security=none&type=tcp") => ShareLinkParser.ParseLink($"vless://{UserId}@proxy.example.com:443?{query}#Test");

await Test("VLESS Reality, Vision, IPv6 and URL decoding", () => Sync(() =>
{
    var profile = ShareLinkParser.ParseLink($"vless://{UserId}@[2001:db8::1]:8443?security=reality&pbk={publicKey}&sid=0123456789abcdef&sni=www.microsoft.com&flow=xtls-rprx-vision&fp=chrome#My%20server");
    Check(profile.Name == "My server" && profile.Port == 8443 && profile.Host == "2001:db8::1", "IPv6/fragment parsing failed.");
    Check(Outbound(profile)["streamSettings"]!["realitySettings"]!["shortId"]!.ToString() == "0123456789abcdef", "Reality options lost.");
}));
await Test("VLESS XHTTP extra JSON is preserved", () => Sync(() =>
{
    var profile = Vless("type=xhttp&security=tls&path=%2Fx&host=cdn.example.com&mode=packet-up&extra=" + Uri.EscapeDataString("{\"noSSEHeader\":true}"));
    Check(Outbound(profile)["streamSettings"]!["xhttpSettings"]!["extra"]!["noSSEHeader"]!.GetValue<bool>(), "XHTTP extra lost.");
}));
await Test("VMess JSON Base64 and legacy alterId rejection", () => Sync(() =>
{
    var json = JsonSerializer.Serialize(new { v = "2", ps = "VMess WS", add = "proxy.example.com", port = "443", id = UserId, aid = "0", net = "ws", tls = "tls", path = "/v2", host = "cdn.example.com", sni = "sni.example.com" });
    var profile = ShareLinkParser.ParseLink("vmess://" + Convert.ToBase64String(Encoding.UTF8.GetBytes(json)));
    Check(profile.Protocol == "vmess" && profile.Name == "VMess WS", "VMess metadata lost.");
    var invalid = json.Replace("\"aid\":\"0\"", "\"aid\":\"64\"");
    Check(ShareLinkParser.Parse("vmess://" + Convert.ToBase64String(Encoding.UTF8.GetBytes(invalid))).Issues.Count == 1, "Legacy alterId silently accepted.");
}));
await Test("Shadowsocks SIP002 and legacy whole-link Base64", () => Sync(() =>
{
    var auth = Convert.ToBase64String(Encoding.UTF8.GetBytes("aes-128-gcm:p@ss:word")).TrimEnd('=');
    var profile = ShareLinkParser.ParseLink($"ss://{auth}@127.0.0.1:8388#SIP002");
    Check(Outbound(profile)["password"]!.ToString() == "p@ss:word", "Password not preserved.");
    var legacy = Convert.ToBase64String(Encoding.UTF8.GetBytes("chacha20-ietf-poly1305:secret@127.0.0.1:8388"));
    Check(ShareLinkParser.ParseLink("ss://" + legacy).Port == 8388, "Legacy Shadowsocks failed.");
}));
await Test("Trojan and SOCKS percent-encoded credentials", () => Sync(() =>
{
    var trojan = ShareLinkParser.ParseLink("trojan://p%40ss%3Aword@127.0.0.1:443?security=tls&sni=proxy.example.com#Trojan");
    Check(Outbound(trojan)["settings"]!["servers"]![0]!["password"]!.ToString() == "p@ss:word", "Trojan credential not decoded.");
    var socks = ShareLinkParser.ParseLink("socks5://alice:p%40ss@127.0.0.1:1080#SOCKS");
    Check(Outbound(socks)["password"]!.ToString() == "p@ss", "SOCKS password not decoded.");
}));
await Test("Base64 subscriptions retain good lines and report bad ones", () => Sync(() =>
{
    var content = $"vless://{UserId}@127.0.0.1:443?security=none\nssr://not-supported\ntrojan://secret@127.0.0.1:443#Trojan";
    var result = ShareLinkParser.Parse(Convert.ToBase64String(Encoding.UTF8.GetBytes(content)));
    Check(result.Profiles.Count == 2 && result.Issues.Count == 1, "Partial import behavior incorrect.");
    Check(!result.Issues[0].Message.Contains("secret"), "Credential leaked in import issue.");
}));
await Test("JSON configs import outbounds and ignore foreign inbounds", () => Sync(() =>
{
    var json = new JsonObject { ["inbounds"] = new JsonArray(new JsonObject { ["listen"] = "0.0.0.0", ["port"] = 9999 }), ["outbounds"] = new JsonArray(Outbound(Vless()), new JsonObject { ["protocol"] = "freedom", ["tag"] = "direct" }) };
    var result = ShareLinkParser.Parse(json.ToJsonString());
    Check(result.Profiles.Count == 1 && !result.Profiles[0].OutboundJson.Contains("9999"), "Imported foreign inbounds.");
}));
await Test("Oversized and malformed input rejected", () => Sync(() =>
{
    Check(ShareLinkParser.Parse("{bad JSON").Profiles.Count == 0, "Malformed JSON accepted.");
    Check(ShareLinkParser.Parse("vless://bad-user@host:443").Profiles.Count == 0, "Invalid UUID accepted.");
    var rejected = false; try { ShareLinkParser.Parse(new string('a', ShareLinkParser.MaxImportBytes + 1)); } catch (FormatException) { rejected = true; }
    Check(rejected, "Oversized input accepted.");
}));
await Test("Only-selected defaults DIRECT and routes Discord to proxy", () => Sync(() =>
{
    var config = Build(Vless());
    Check(config["route"]!["final"]!.ToString() == "direct", "Unselected traffic would be proxied.");
    var appRule = config["route"]!["rules"]!.AsArray().First(x => x?["process_name"]?.ToJsonString().Contains("Discord.exe") == true);
    Check(appRule!["outbound"]!.ToString() == "proxy", "Discord is not proxied.");
    Check(config["inbounds"]!.AsArray().Any(x => x?["type"]?.ToString() == "tun"), "Missing real TUN inbound.");
}));
await Test("Exclude-selected and global modes route correctly", () => Sync(() =>
{
    var config = Build(Vless(), RoutingMode.ExceptSelected);
    var appRule = config["route"]!["rules"]!.AsArray().First(x => x?["process_name"]?.ToJsonString().Contains("Discord.exe") == true);
    Check(config["route"]!["final"]!.ToString() == "proxy" && appRule!["outbound"]!.ToString() == "direct", "Exclusion policy reversed.");
    Check(Build(Vless(), RoutingMode.All)["route"]!["final"]!.ToString() == "proxy", "Global final is incorrect.");
}));
await Test("Name and path app matchers are separate OR rules", () => Sync(() =>
{
    var config = Build(Vless(), apps: [new() { Name = "Discord", Match = "Discord.exe", Enabled = true }, new() { Name = "App", Match = @"C:\Apps\App.exe", IsPath = true, Enabled = true }]);
    var rules = config["route"]!["rules"]!.AsArray();
    Check(rules.Any(x => x?["process_path"] is not null), "Path rule missing.");
    Check(!rules.Any(x => x?["process_name"] is not null && x?["process_path"] is not null), "Name/path accidentally use AND semantics.");
}));
await Test("Destination rules precede app rules and Block rejects", () => Sync(() =>
{
    var config = Build(Vless(), rules: [new() { Kind = RuleKind.DomainSuffix, Value = "ads.example.com", Action = RuleAction.Block }]);
    var rules = config["route"]!["rules"]!.AsArray().ToList();
    var blockIndex = rules.FindIndex(x => x?["domain_suffix"] is not null);
    var appIndex = rules.FindIndex(x => x?["process_name"]?.ToJsonString().Contains("Discord.exe") == true);
    Check(blockIndex >= 0 && blockIndex < appIndex && rules[blockIndex]!["action"]!.ToString() == "reject", "Destination precedence incorrect.");
}));
await Test("Local proxy rejects misleading per-app mode", () => Sync(() =>
{
    var rejected = false;
    try { ConfigurationBuilder.Build(Vless(), new() { TunnelMode = TunnelMode.LocalProxy }, AppState.DefaultApps(), [], new(20808, 20809, 20810)); }
    catch (InvalidOperationException) { rejected = true; }
    Check(rejected, "Per-app routing accepted without TUN.");
}));
await Test("Empty allow list cannot accidentally become a global tunnel", () => Sync(() =>
{
    var rejected = false; try { Build(Vless(), apps: []); } catch (InvalidOperationException) { rejected = true; }
    Check(rejected, "Empty allow list was silently accepted.");
}));
await Test("Split DNS keeps other apps direct and bootstrap avoids loops", () => Sync(() =>
{
    var config = Build(Vless());
    Check(config["dns"]!["final"]!.ToString() == "dns-direct", "App-only DNS would be globally tunneled.");
    Check(config["dns"]!["rules"]!.AsArray().Any(x => x?["domain"]?.ToJsonString().Contains("proxy.example.com") == true && x?["server"]?.ToString() == "dns-direct"), "Bootstrap rule missing.");
    Check(config["dns"]!["rules"]!.AsArray().Any(x => x?["domain_suffix"]?.ToJsonString().Contains("discord.media") == true && x?["server"]?.ToString() == "dns-proxy"), "Discord DNS missing.");
}));
await Test("Xray endpoint pin preserves TLS SNI", () => Sync(() =>
{
    var result = ConfigurationBuilder.Build(Vless("security=tls&type=ws&sni=sni.example.com"), new(), AppState.DefaultApps(), [], new(20808, 20809, 20810), "203.0.113.1");
    var outbound = JsonNode.Parse(result.Xray!)!["outbounds"]![0]!;
    Check(outbound["settings"]!["vnext"]![0]!["address"]!.ToString() == "203.0.113.1", "Endpoint not pinned.");
    Check(outbound["streamSettings"]!["tlsSettings"]!["serverName"]!.ToString() == "sni.example.com", "SNI lost.");
}));
await Test("Proxy listener and control API bind loopback only", () => Sync(() =>
{
    var config = Build(Vless());
    Check(config["inbounds"]![0]!["listen"]!.ToString() == "127.0.0.1", "Proxy exposed on LAN.");
    Check(config["experimental"]!["clash_api"]!["external_controller"]!.ToString().StartsWith("127.0.0.1:"), "Control API exposed.");
    Check(config["experimental"]!["clash_api"]!["secret"]!.ToString().Length >= 32, "Control API has no strong secret.");
}));
await Test("Destination domain and CIDR validation", () => Sync(() =>
{
    ConfigurationBuilder.ValidateDestination(new() { Kind = RuleKind.IpCidr, Value = "2001:db8::/32" });
    foreach (var value in new[] { "https://example.com/x", "*.example.com", "" })
    { var rejected = false; try { ConfigurationBuilder.ValidateDestination(new() { Value = value }); } catch (FormatException) { rejected = true; } Check(rejected, "Invalid domain accepted."); }
}));
await Test("Windows DPAPI encrypted persistence round trip", () => Sync(() =>
{
    var store = new SecureStore(Path.Combine(testRoot, "storage"));
    var profile = ShareLinkParser.ParseLink("trojan://unique-test-password@127.0.0.1:443#Private");
    var state = new AppState { Profiles = [profile], Subscriptions = [new() { Url = "https://example.com/sub?token=private-sub-token" }] };
    store.Save(state);
    var disk = File.ReadAllText(store.FilePath);
    Check(!disk.Contains("unique-test-password") && !disk.Contains("private-sub-token") && !disk.Contains(UserId), "Credentials persisted in clear text.");
    var loaded = store.Load();
    Check(loaded.Profiles[0].Source == profile.Source && loaded.Subscriptions[0].Url == state.Subscriptions[0].Url, "DPAPI round trip failed.");
    store.Save(state); Check(File.Exists(store.FilePath + ".bak"), "Backup missing.");
}));
await Test("Log sanitizer strips credentials, UUIDs and private links", () => Sync(() =>
{
    var profile = ShareLinkParser.ParseLink("trojan://unique-secret@127.0.0.1:443");
    var sanitizer = new LogSanitizer(); sanitizer.SetProfile(profile);
    var clean = sanitizer.Clean($"credential unique-secret id {UserId} link vless://secret@host:443 test");
    Check(!clean.Contains("unique-secret") && !clean.Contains(UserId) && !clean.Contains("secret@host"), "Secret leaked.");
}));
await Test("Subscription rejects HTTP and URL userinfo without network access", async () =>
{
    using var client = new SubscriptionClient();
    foreach (var url in new[] { "http://example.com/sub", "https://alice:secret@example.com/sub" })
    { var rejected = false; try { await client.FetchAsync(url); } catch (FormatException) { rejected = true; } Check(rejected, "Insecure URL accepted."); }
});
await Test("Bundled executable hashes match manifest", async () =>
{
    using var runtime = new CoreRuntime(bundle, Path.Combine(testRoot, "runtime-integrity"));
    await runtime.VerifyBundleAsync();
});

var fixtureLinks = new List<string>
{
    $"vless://{UserId}@203.0.113.1:443?security=reality&pbk={publicKey}&sid=0123456789abcdef&sni=www.microsoft.com&fp=chrome&flow=xtls-rprx-vision#Reality",
    $"vless://{UserId}@203.0.113.1:443?type=ws&security=tls&path=%2Fws&host=proxy.example.com#WS",
    $"vless://{UserId}@203.0.113.1:443?type=grpc&security=tls&serviceName=grpc#GRPC",
    $"vless://{UserId}@203.0.113.1:443?type=xhttp&security=tls&mode=auto&path=%2Fx#XHTTP",
    $"vless://{UserId}@203.0.113.1:443?type=httpupgrade&security=tls&path=%2Fu#Upgrade",
    $"vless://{UserId}@127.0.0.1:443?type=kcp&security=none&seed=nava#KCP",
    $"vless://{UserId}@203.0.113.1:443?type=h2&security=tls&path=%2Fh2#H2",
    "trojan://test-password@203.0.113.1:443?security=tls&sni=proxy.example.com#Trojan",
    "ss://" + Convert.ToBase64String(Encoding.UTF8.GetBytes("aes-128-gcm:test-password")) + "@203.0.113.1:8388#SS",
    "hysteria2://test-password@203.0.113.1:443?sni=proxy.example.com&obfs=salamander&obfs-password=obfs-secret#HY2",
    $"tuic://{UserId}:test-password@203.0.113.1:443?sni=proxy.example.com&congestion_control=bbr#TUIC",
    "anytls://test-password@203.0.113.1:443?sni=proxy.example.com#AnyTLS",
    "hysteria://203.0.113.1:443?auth=test-password&upmbps=20&downmbps=100&peer=proxy.example.com#HY1",
    "socks5://alice:test-password@203.0.113.1:1080#Socks",
    "https://alice:test-password@203.0.113.1:443?sni=proxy.example.com#HTTP"
};
fixtureLinks.Add("vmess://" + Convert.ToBase64String(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new { v = "2", ps = "VMess", add = "203.0.113.1", port = 443, id = UserId, aid = 0, net = "ws", tls = "tls", path = "/v2", host = "proxy.example.com" }))));
foreach (var fixture in fixtureLinks)
{
    var profile = ShareLinkParser.ParseLink(fixture);
    await Test($"Official core validation: {profile.Name} ({profile.Protocol}/{profile.Transport})", async () =>
    {
        var settings = new AppSettings();
        var config = ConfigurationBuilder.Build(profile, settings, AppState.DefaultApps(), [], new(20808, 20809, 20810));
        var singPath = Path.Combine(testRoot, "validate-sing.json");
        await File.WriteAllTextAsync(singPath, config.SingBox);
        await Validate(bundle.SingBox, ["check", "-c", singPath]);
        if (config.Xray is not null)
        {
            var xrayPath = Path.Combine(testRoot, "validate-xray.json");
            await File.WriteAllTextAsync(xrayPath, config.Xray);
            await Validate(bundle.Xray, ["run", "-test", "-c", xrayPath]);
        }
    });
}

async Task Validate(string exe, string[] parameters)
{
    using var process = new Process { StartInfo = new(exe) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = Path.GetDirectoryName(exe)! } };
    foreach (var parameter in parameters) process.StartInfo.ArgumentList.Add(parameter);
    process.Start();
    var stdout = process.StandardOutput.ReadToEndAsync(); var stderr = process.StandardError.ReadToEndAsync();
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(12));
    try { await process.WaitForExitAsync(timeout.Token); }
    catch { process.Kill(true); throw; }
    var result = await stdout + await stderr;
    Check(process.ExitCode == 0, new LogSanitizer().Clean(result));
}

await Test("End-to-end local proxy reaches HTTP target and cleans up", async () =>
{
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(25));
    using var target = new TcpListener(IPAddress.Loopback, 0);
    target.Start(); var targetPort = ((IPEndPoint)target.LocalEndpoint).Port;
    var targetTask = Task.Run(async () =>
    {
        using var peer = await target.AcceptTcpClientAsync(timeout.Token);
        await using var stream = peer.GetStream();
        await ReadHeaders(stream, timeout.Token);
        await stream.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNAVA-PASS"), timeout.Token);
    }, timeout.Token);
    var profile = new ProxyProfile { Name = "Local test", Host = "127.0.0.1", Port = targetPort, Protocol = "direct", Engine = ProxyEngine.SingBox, OutboundJson = "{\"type\":\"direct\",\"tag\":\"proxy\"}", Source = "test-only" };
    var proxyPort = CoreRuntime.FreePort(targetPort);
    using var runtime = new CoreRuntime(bundle, Path.Combine(testRoot, "e2e-direct"));
    await runtime.StartAsync(profile, new() { TunnelMode = TunnelMode.LocalProxy, RoutingMode = RoutingMode.All, ProxyPort = proxyPort }, [], [], timeout.Token);
    using var handler = new HttpClientHandler { Proxy = new WebProxy($"http://127.0.0.1:{proxyPort}"), UseProxy = true };
    using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(5) };
    var body = await http.GetStringAsync($"http://127.0.0.1:{targetPort}/", timeout.Token);
    Check(body == "NAVA-PASS", "HTTP target was not reached through the core.");
    await targetTask;
    await runtime.StopAsync();
    Check(CoreRuntime.IsPortAvailable(proxyPort), "Proxy port was not released.");
    Check(!Directory.Exists(Path.Combine(testRoot, "e2e-direct", "runtime")) || Directory.GetDirectories(Path.Combine(testRoot, "e2e-direct", "runtime")).Length == 0, "Runtime credentials were not deleted.");
});

await Test("Xray VMess -> sing-box bridge -> HTTP target", async () =>
{
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
    using var target = new TcpListener(IPAddress.Loopback, 0); target.Start();
    var targetPort = ((IPEndPoint)target.LocalEndpoint).Port;
    using var udpTarget = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
    var udpTargetPort = ((IPEndPoint)udpTarget.Client.LocalEndPoint!).Port;
    var vmessPort = CoreRuntime.FreePort(targetPort, udpTargetPort);
    var serverConfig = new JsonObject
    {
        ["log"] = new JsonObject { ["loglevel"] = "debug" },
        ["inbounds"] = new JsonArray(new JsonObject { ["listen"] = "127.0.0.1", ["port"] = vmessPort, ["protocol"] = "vmess", ["settings"] = new JsonObject { ["clients"] = new JsonArray(new JsonObject { ["id"] = UserId, ["alterId"] = 0 }) } }),
        ["outbounds"] = new JsonArray(new JsonObject { ["protocol"] = "freedom", ["tag"] = "direct", ["settings"] = new JsonObject { ["finalRules"] = new JsonArray(new JsonObject { ["action"] = "allow", ["ip"] = new JsonArray("127.0.0.1/32"), ["port"] = $"{targetPort},{udpTargetPort}" }) } })
    };
    var serverConfigPath = Path.Combine(testRoot, "vmess-server.json"); await File.WriteAllTextAsync(serverConfigPath, serverConfig.ToJsonString());
    using var server = new Process { StartInfo = new(bundle.Xray) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true, ArgumentList = { "run", "-c", serverConfigPath } } };
    var debugLines = new System.Collections.Concurrent.ConcurrentQueue<string>();
    server.OutputDataReceived += (_, e) => { if (e.Data is not null) debugLines.Enqueue("SERVER " + e.Data); };
    server.ErrorDataReceived += (_, e) => { if (e.Data is not null) debugLines.Enqueue("SERVER " + e.Data); };
    server.Start(); server.BeginOutputReadLine(); server.BeginErrorReadLine();
    try
    {
        for (var i = 0; i < 60 && CoreRuntime.IsPortAvailable(vmessPort); i++) await Task.Delay(100, timeout.Token);
        Check(!server.HasExited, "Mock VMess server stopped.");
        var targetTask = Task.Run(async () =>
        {
            using var peer = await target.AcceptTcpClientAsync(timeout.Token);
            await using var stream = peer.GetStream();
            await ReadHeaders(stream, timeout.Token);
            await stream.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nVMESS-OK"), timeout.Token);
        }, timeout.Token);
        var link = "vmess://" + Convert.ToBase64String(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new { v = "2", ps = "Local VMess", add = "127.0.0.1", port = vmessPort, id = UserId, aid = 0, net = "tcp", tls = "" })));
        var profile = ShareLinkParser.ParseLink(link);
        var proxyPort = CoreRuntime.FreePort(vmessPort, targetPort);
        using var runtime = new CoreRuntime(bundle, Path.Combine(testRoot, "e2e-vmess"));
        runtime.Log += message => debugLines.Enqueue("CLIENT " + message);
        await runtime.StartAsync(profile, new() { TunnelMode = TunnelMode.LocalProxy, RoutingMode = RoutingMode.All, ProxyPort = proxyPort }, [], [], timeout.Token);
        using var handler = new HttpClientHandler { Proxy = new WebProxy($"http://127.0.0.1:{proxyPort}"), UseProxy = true };
        using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(8) };
        var result = await http.GetStringAsync($"http://127.0.0.1:{targetPort}/", timeout.Token);
        Check(result == "VMESS-OK", "Real VMess bridge did not relay the HTTP request.");
        await targetTask;
        // Exercise the actual SOCKS5 UDP association through both cores, not just TCP.
        var echoTask = Task.Run(async () => { var packet = await udpTarget.ReceiveAsync(timeout.Token); await udpTarget.SendAsync(packet.Buffer, packet.RemoteEndPoint, timeout.Token); }, timeout.Token);
        using var association = new TcpClient(); await association.ConnectAsync(IPAddress.Loopback, proxyPort, timeout.Token);
        await using var control = association.GetStream();
        await control.WriteAsync(new byte[] { 5, 1, 0 }, timeout.Token);
        var greeting = new byte[2]; await control.ReadExactlyAsync(greeting, timeout.Token); Check(greeting[1] == 0, "SOCKS auth negotiation failed.");
        await control.WriteAsync(new byte[] { 5, 3, 0, 1, 0, 0, 0, 0, 0, 0 }, timeout.Token);
        var associationReply = new byte[10]; await control.ReadExactlyAsync(associationReply, timeout.Token);
        Check(associationReply[1] == 0 && associationReply[3] == 1, "SOCKS UDP association failed.");
        var relayPort = (associationReply[8] << 8) | associationReply[9];
        using var udpClient = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var datagram = new byte[] { 0, 0, 0, 1, 127, 0, 0, 1, (byte)(udpTargetPort >> 8), (byte)udpTargetPort }.Concat(Encoding.ASCII.GetBytes("NAVA-UDP")).ToArray();
        await udpClient.SendAsync(datagram, new IPEndPoint(IPAddress.Loopback, relayPort), timeout.Token);
        var echo = await udpClient.ReceiveAsync(timeout.Token);
        Check(Encoding.ASCII.GetString(echo.Buffer).EndsWith("NAVA-UDP"), "UDP packet did not survive the VMess bridge.");
        await echoTask;
        await runtime.StopAsync(); Check(CoreRuntime.IsPortAvailable(proxyPort), "Port leaked after disconnect.");
    }
    catch { foreach (var line in debugLines) Console.WriteLine(new LogSanitizer().Clean(line)); throw; }
    finally { if (!server.HasExited) server.Kill(true); await server.WaitForExitAsync(); }
});

async Task ReadHeaders(NetworkStream stream, CancellationToken cancellationToken)
{
    using var reader = new StreamReader(stream, Encoding.ASCII, false, 1024, leaveOpen: true);
    var length = 0;
    while (await reader.ReadLineAsync(cancellationToken) is { } line)
    {
        length += line.Length;
        if (length > 8192) throw new IOException("Request headers exceed test limit.");
        if (line.Length == 0) return;
    }
    throw new IOException("HTTP peer closed before sending headers.");
}

Console.WriteLine($"\n{passed} passed, {failed} failed.");
try { Directory.Delete(testRoot, true); } catch (IOException) { }
Environment.ExitCode = failed == 0 ? 0 : 1;
