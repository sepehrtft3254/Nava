using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Nava.Core;

if (args is ["--tun-tests", var tunProjectRoot, var tunReport])
{
    Environment.ExitCode = await TunIntegrationTests.RunAsync(tunProjectRoot, tunReport);
    return;
}
if (args is ["--dns-worker", var dnsWorkerHost])
{
    try
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(4));
        var query = new List<byte> { 0x42, 0x42, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0 };
        foreach (var label in dnsWorkerHost.Split('.')) { query.Add((byte)label.Length); query.AddRange(Encoding.ASCII.GetBytes(label)); }
        query.AddRange(new byte[] { 0, 0, 1, 0, 1 });
        using var client = new UdpClient();
        await client.SendAsync(query.ToArray(), new IPEndPoint(IPAddress.Parse("172.29.192.2"), 53), timeout.Token);
        var reply = (await client.ReceiveAsync(timeout.Token)).Buffer;
        if (reply.Length < 12 || reply[0] != 0x42 || reply[1] != 0x42 || (reply[3] & 15) != 0 || reply[6] + reply[7] == 0) throw new IOException("DNS did not return an answer.");
        Console.WriteLine("NAVA-DNS-PASS");
    }
    catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException) { Console.WriteLine("DNS-FAILED"); Environment.ExitCode = 17; }
    return;
}
if (args is ["--udp-worker", var udpWorkerHost, var udpWorkerPort])
{
    try
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        using var client = new UdpClient();
        await client.SendAsync(Encoding.ASCII.GetBytes("NAVA-TUN-UDP"), new IPEndPoint(IPAddress.Parse(udpWorkerHost), int.Parse(udpWorkerPort)), timeout.Token);
        var packet = await client.ReceiveAsync(timeout.Token);
        Console.WriteLine(Encoding.ASCII.GetString(packet.Buffer));
    }
    catch (Exception ex) when (ex is SocketException or OperationCanceledException) { Console.WriteLine("CONNECTION-REJECTED"); Environment.ExitCode = 17; }
    return;
}
if (args is ["--http-worker", var workerUrl])
{
    try
    {
        using var client = new HttpClient(new SocketsHttpHandler { UseProxy = false }) { Timeout = TimeSpan.FromSeconds(8) };
        client.DefaultRequestHeaders.UserAgent.ParseAdd("Nava-Diagnostics/1.0");
        Console.WriteLine(await client.GetStringAsync(workerUrl));
    }
    catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException) { Console.WriteLine("CONNECTION-REJECTED: " + ex.Message + " " + ex.InnerException?.Message); Environment.ExitCode = 17; }
    return;
}

// Child-process fixture: opens the proxy port, then fails before full service startup.
if (args.Length == 3 && args[1] == "-c" && args[0] is "check" or "run")
{
    if (args[0] == "check") return;
    var fixture = JsonNode.Parse(await File.ReadAllTextAsync(args[2]))!;
    var port = fixture["inbounds"]![0]!["listen_port"]!.GetValue<int>();
    using var listener = new TcpListener(IPAddress.Loopback, port);
    listener.Start();
    Console.WriteLine("INFO inbound/mixed[mixed-in]: tcp server started");
    if (fixture["outbounds"]![0]?["test_fixture"]?.ToString() == "hang") { await Task.Delay(TimeSpan.FromMinutes(1)); return; }
    await Task.Delay(300);
    Console.WriteLine("FATAL start service: start inbound/tun[tun-in]: configure tun interface: set ipv6 address: Element not found.");
    return;
}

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
await Test("IPv4-only TUN fallback preserves app routing and DNS policy", async () =>
{
    var result = ConfigurationBuilder.Build(Vless(), new(), AppState.DefaultApps(), [], new(20808, 20809, 20810), enableTunIpv6: false);
    var config = JsonNode.Parse(result.SingBox)!;
    var tun = config["inbounds"]!.AsArray().Single(x => x?["type"]?.ToString() == "tun")!;
    Check(tun["address"]!.AsArray().Count == 1 && tun["address"]![0]!.ToString() == "172.29.192.1/30", "Fallback still configures an IPv6 address.");
    Check(tun["route_address"]!.AsArray().Count == 4 && tun["route_address"]!.AsArray().All(x => !x!.ToString().Contains(':')), "IPv4 fallback still installs IPv6 routes.");
    Check(config["route"]!["final"]!.ToString() == "direct", "Fallback changes unselected traffic routing.");
    Check(config["route"]!["rules"]!.AsArray().Any(x => x?["process_name"]?.ToJsonString().Contains("Discord.exe") == true && x?["outbound"]?.ToString() == "proxy"), "Fallback loses selected apps.");
    Check(config["dns"]!["final"]!.ToString() == "dns-direct", "Fallback changes split DNS.");
    var path = Path.Combine(testRoot, "ipv4-tun.json");
    await File.WriteAllTextAsync(path, result.SingBox);
    using var process = Process.Start(new ProcessStartInfo(bundle.SingBox) { ArgumentList = { "check", "-c", path }, UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true })!;
    var output = process.StandardOutput.ReadToEndAsync();
    var error = process.StandardError.ReadToEndAsync();
    await process.WaitForExitAsync();
    Check(process.ExitCode == 0, "Core rejected IPv4-only TUN: " + await output + await error);
});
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
await Test("Split modes preserve system DNS even with a saved global DNS setting", async () =>
{
    foreach (var route in new[] { RoutingMode.OnlySelected, RoutingMode.ExceptSelected })
    {
        var config = JsonNode.Parse(ConfigurationBuilder.Build(Vless(), new() { RoutingMode = route, ProxyDns = true }, AppState.DefaultApps(), [], new(20808, 20809, 20810)).SingBox)!;
        Check(config["dns"]!["final"]!.ToString() == "dns-direct", "Shared DNS depends on proxy health.");
        Check(config["dns"]!["servers"]!.AsArray().Single(x => x?["tag"]?.ToString() == "dns-direct")!["type"]!.ToString() == "local", "Direct DNS ignores the existing Windows network.");
        Check(!config["inbounds"]!.AsArray().Single(x => x?["type"]?.ToString() == "tun")!["strict_route"]!.GetValue<bool>(), "Split mode installs global strict routing restrictions.");
        Check(!config["route"]!["rules"]!.AsArray().Any(x => x?["action"]?.ToString() == "sniff"), "App-only traffic still pays a payload-sniff cost.");
        var file = Path.Combine(testRoot, "split-dns-" + route + ".json");
        await File.WriteAllTextAsync(file, config.ToJsonString());
        await Validate(bundle.SingBox, ["check", "-c", file]);
    }
});
await Test("Empty process names and invalid routing settings cannot create an accidental global tunnel", () => Sync(() =>
{
    foreach (var settings in new[] { new AppSettings(), new AppSettings { RoutingMode = (RoutingMode)99 }, new AppSettings { TunnelMode = (TunnelMode)99 } })
    {
        var rejected = false;
        try { ConfigurationBuilder.Build(Vless(), settings, [new() { Enabled = true, Match = "   " }], [], new(20808, 20809, 20810)); }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException) { rejected = true; }
        Check(rejected, "Invalid routing was accepted.");
    }
}));
await Test("TUN direct traffic retains the existing Windows egress without rebinding the proxy", async () =>
{
    var profile = ShareLinkParser.ParseLink("socks5://127.0.0.1:1080");
    var config = JsonNode.Parse(ConfigurationBuilder.Build(profile, new(), AppState.DefaultApps(), [], new(20808, 20809, 20810), directInterface: "Existing VPN").SingBox)!;
    var outbounds = config["outbounds"]!.AsArray();
    Check(outbounds.Single(x => x?["tag"]?.ToString() == "direct")!["bind_interface"]!.ToString() == "Existing VPN", "Direct traffic ignores the previous internet interface.");
    Check(outbounds.Single(x => x?["tag"]?.ToString() == "proxy")!["bind_interface"] is null, "Proxy transport was rebound to the direct application's interface.");
    var file = Path.Combine(testRoot, "existing-egress.json");
    await File.WriteAllTextAsync(file, config.ToJsonString());
    await Validate(bundle.SingBox, ["check", "-c", file]);
    var local = JsonNode.Parse(ConfigurationBuilder.Build(profile, new() { TunnelMode = TunnelMode.LocalProxy, RoutingMode = RoutingMode.All }, [], [], new(20808, 20809, 20810), directInterface: "Existing VPN").SingBox)!;
    Check(local["outbounds"]!.AsArray().All(x => x?["bind_interface"] is null), "Local proxy should retain normal interface detection.");
});
await Test("Log burst buffer bounds memory with concurrent producers and preserves its newest messages", async () =>
{
    var buffer = new BoundedLogBuffer(40);
    await Task.WhenAll(Enumerable.Range(0, 8).Select(index => Task.Run(() => { for (var line = 0; line < 2000; line++) buffer.Write($"{index}:{line}"); })));
    buffer.Write("LAST-MESSAGE");
    var batch = buffer.Drain();
    Check(batch.Length == 40 && batch[^1] == "LAST-MESSAGE", "Log burst exceeded capacity or lost the newest message.");
    Check(batch[0].Contains("omitted") && !buffer.HasPending && buffer.Drain().Length == 0, "Omission report or drain state is incorrect.");
    buffer.Write(new string('x', 100000));
    Check(buffer.Drain().Single().Length <= 1601, "A single log message can grow without limit.");
    buffer.Write("clear me"); buffer.Clear(); Check(!buffer.HasPending, "Clear leaves queued logs.");
});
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
await Test("Settings migration retains global proxy DNS and explicit new DNS preferences", () => Sync(() =>
{
    var store = new SecureStore(Path.Combine(testRoot, "settings-migration"));
    Directory.CreateDirectory(store.DirectoryPath);
    File.WriteAllText(store.FilePath, "{\"version\":1,\"settings\":{\"RoutingMode\":2,\"ProxyDns\":false}}");
    var migrated = store.Load();
    Check(migrated.Settings.ProxyDns, "Old All traffic mode lost its proxy DNS policy.");
    migrated.Settings.ProxyDns = false; store.Save(migrated);
    Check(!store.Load().Settings.ProxyDns, "An explicit new DNS preference was overwritten by migration.");
    File.WriteAllText(store.FilePath, "{\"version\":2,\"settings\":{\"RoutingMode\":99}}");
    var rejected = false; try { store.Load(); } catch (FormatException) { rejected = true; }
    Check(rejected && File.ReadAllText(store.FilePath).Contains("99"), "Invalid routing settings were overwritten or accepted.");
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

await Test("Opening a proxy port before fatal startup never reports connected", async () =>
{
    var executable = Path.Combine(AppContext.BaseDirectory, "Nava.Tests.exe");
    var fixtureManifest = Path.Combine(AppContext.BaseDirectory, "manifest.json");
    var fixtureHash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(await File.ReadAllBytesAsync(executable)));
    await File.WriteAllTextAsync(fixtureManifest, JsonSerializer.Serialize(new[] { new { file = "Nava.Tests.exe", sha256 = fixtureHash } }));
    var dataRoot = Path.Combine(testRoot, "failed-startup");
    using var runtime = new CoreRuntime(new(executable, executable, executable), dataRoot);
    var logs = new List<string>();
    runtime.Log += message => { lock (logs) logs.Add(message); };
    var unexpected = false;
    runtime.UnexpectedExit += _ => unexpected = true;
    var rejected = false;
    var port = CoreRuntime.FreePort();
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
    try
    {
        await runtime.StartAsync(ShareLinkParser.ParseLink("socks5://127.0.0.1:1080"), new() { TunnelMode = TunnelMode.LocalProxy, RoutingMode = RoutingMode.All, ProxyPort = port }, [], [], timeout.Token);
    }
    catch (InvalidOperationException ex) { rejected = ex.Message.Contains("set ipv6 address:"); }
    Check(rejected && !runtime.IsRunning && runtime.ConnectedAt is null, "Failed startup was reported as connected.");
    Check(!unexpected, "Startup failure was incorrectly reported as a disconnect after connecting.");
    lock (logs) Check(!logs.Any(x => x.StartsWith("Local HTTP / SOCKS5 proxy listening")), "Success message appeared before service startup.");
    Check(CoreRuntime.IsPortAvailable(port), "Failed startup leaked the proxy port.");
    Check(Directory.GetDirectories(Path.Combine(dataRoot, "runtime")).Length == 0, "Failed startup left runtime credentials.");
});
await Test("Cancelling partial core startup releases processes, ports and runtime files", async () =>
{
    var executable = Path.Combine(AppContext.BaseDirectory, "Nava.Tests.exe");
    var dataRoot = Path.Combine(testRoot, "cancelled-startup");
    using var runtime = new CoreRuntime(new(executable, executable, executable), dataRoot);
    var partialStartup = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
    runtime.Log += line => { if (line.Contains("tcp server started")) partialStartup.TrySetResult(); };
    using var cancellation = new CancellationTokenSource(TimeSpan.FromSeconds(10));
    var port = CoreRuntime.FreePort();
    var profile = new ProxyProfile { Host = "127.0.0.1", Port = 1080, Engine = ProxyEngine.SingBox, OutboundJson = "{\"type\":\"direct\",\"test_fixture\":\"hang\"}" };
    var start = runtime.StartAsync(profile, new() { TunnelMode = TunnelMode.LocalProxy, RoutingMode = RoutingMode.All, ProxyPort = port }, [], [], cancellation.Token);
    await partialStartup.Task.WaitAsync(cancellation.Token);
    cancellation.Cancel();
    var cancelled = false;
    try { await start; } catch (OperationCanceledException) { cancelled = true; }
    Check(cancelled && !runtime.IsRunning && CoreRuntime.IsPortAvailable(port), "Cancelled startup retained a core or listener.");
    Check(Directory.GetDirectories(Path.Combine(dataRoot, "runtime")).Length == 0, "Cancelled startup retained runtime files.");
});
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
    Check(await runtime.GetStatsAsync(timeout.Token) is not null, "Lightweight statistics parsing failed.");
    var duplicateRejected = false;
    try { await runtime.StartAsync(profile, new() { TunnelMode = TunnelMode.LocalProxy, RoutingMode = RoutingMode.All, ProxyPort = proxyPort }, [], [], timeout.Token); }
    catch (InvalidOperationException) { duplicateRejected = true; }
    Check(duplicateRejected && runtime.IsRunning, "A duplicate Connect stopped the existing connection.");
    await runtime.StopAsync();
    Check(CoreRuntime.IsPortAvailable(proxyPort), "Proxy port was not released.");
    Check(!Directory.Exists(Path.Combine(testRoot, "e2e-direct", "runtime")) || Directory.GetDirectories(Path.Combine(testRoot, "e2e-direct", "runtime")).Length == 0, "Runtime credentials were not deleted.");
});

foreach (var routingMode in new[] { RoutingMode.OnlySelected, RoutingMode.ExceptSelected })
foreach (var matchPath in new[] { false, true })
await Test($"Real process routing: {routingMode}, {(matchPath ? "executable path" : "process name")}, dead proxy leaves direct app online", async () =>
{
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
    using var target = new TcpListener(IPAddress.Loopback, 0); target.Start();
    var targetPort = ((IPEndPoint)target.LocalEndpoint).Port;
    var inboundPort = CoreRuntime.FreePort(targetPort);
    var deadProxyPort = CoreRuntime.FreePort(targetPort, inboundPort);
    var proxyPort = CoreRuntime.FreePort(targetPort, inboundPort, deadProxyPort);
    var bridgePort = CoreRuntime.FreePort(targetPort, inboundPort, deadProxyPort, proxyPort);
    var ports = new RuntimePorts(proxyPort, bridgePort, CoreRuntime.FreePort(targetPort, inboundPort, deadProxyPort, proxyPort, bridgePort));
    var executable = Path.Combine(AppContext.BaseDirectory, "Nava.Tests.exe");
    var unselectedExecutable = Path.Combine(AppContext.BaseDirectory, "Nava.Unselected.exe");
    File.Copy(executable, unselectedExecutable, true);
    var profile = ShareLinkParser.ParseLink($"socks5://127.0.0.1:{deadProxyPort}");
    var config = JsonNode.Parse(ConfigurationBuilder.Build(profile, new() { RoutingMode = routingMode, BypassLan = false },
        [new() { Name = "Selected test process", Match = matchPath ? executable.ToUpperInvariant() : "NAVA.TESTS.EXE", IsPath = matchPath, Enabled = true }], [], ports).SingBox)!;
    // Use a loopback direct listener with the TUN tag to exercise the exact route
    // rules and Windows process lookup without altering the host's route table.
    config["inbounds"] = new JsonArray(new JsonObject { ["type"] = "direct", ["tag"] = "tun-in", ["listen"] = "127.0.0.1", ["listen_port"] = inboundPort, ["override_address"] = "127.0.0.1", ["override_port"] = targetPort });
    var configPath = Path.Combine(testRoot, $"process-{routingMode}-{matchPath}.json");
    await File.WriteAllTextAsync(configPath, config.ToJsonString());
    using var core = new Process { StartInfo = new(bundle.SingBox) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true, ArgumentList = { "run", "-c", configPath } } };
    core.Start(); var output = core.StandardOutput.ReadToEndAsync(); var error = core.StandardError.ReadToEndAsync();
    try
    {
        for (var attempt = 0; attempt < 80 && CoreRuntime.IsPortAvailable(inboundPort); attempt++) await Task.Delay(50, timeout.Token);
        Check(!core.HasExited, "Routing fixture core exited.");
        var targetTask = Task.Run(async () =>
        {
            // Port probes can create empty forwarded connections; serve a real request.
            while (true)
            {
                using var peer = await target.AcceptTcpClientAsync(timeout.Token);
                await using var stream = peer.GetStream();
                try { await ReadHeaders(stream, timeout.Token); } catch (IOException) { continue; }
                await stream.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nNAVA-DIRECT"), timeout.Token);
                break;
            }
        }, timeout.Token);
        foreach (var selected in new[] { true, false })
        {
            using var worker = new Process { StartInfo = new(selected ? executable : unselectedExecutable) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true, ArgumentList = { "--http-worker", $"http://127.0.0.1:{inboundPort}/" } } };
            worker.Start(); var workerOutput = worker.StandardOutput.ReadToEndAsync(); var workerError = worker.StandardError.ReadToEndAsync();
            await worker.WaitForExitAsync(timeout.Token);
            var body = await workerOutput;
            var shouldBeDirect = routingMode == RoutingMode.OnlySelected ? !selected : selected;
            Check(shouldBeDirect ? worker.ExitCode == 0 && body.Contains("NAVA-DIRECT") : worker.ExitCode == 17,
                $"{(selected ? "Selected" : "Unselected")} process used the wrong route: {worker.ExitCode} {body} {await workerError}");
        }
        await targetTask;
    }
    finally { if (!core.HasExited) core.Kill(true); await core.WaitForExitAsync(); var coreText = await output + await error; if (core.ExitCode != 0 && !timeout.IsCancellationRequested && coreText.Contains("FATAL")) Console.WriteLine(new LogSanitizer().Clean(coreText)); }
});

await Test("Unexpected core exit releases runtime state without a UI listener", async () =>
{
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
    var profile = new ProxyProfile { Host = "127.0.0.1", Port = 1080, Protocol = "direct", Engine = ProxyEngine.SingBox, OutboundJson = "{\"type\":\"direct\"}" };
    var port = CoreRuntime.FreePort();
    using var runtime = new CoreRuntime(bundle, Path.Combine(testRoot, "unexpected-exit"));
    var exited = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
    runtime.UnexpectedExit += _ => exited.TrySetResult();
    await runtime.StartAsync(profile, new() { TunnelMode = TunnelMode.LocalProxy, RoutingMode = RoutingMode.All, ProxyPort = port }, [], [], timeout.Token);
    var processes = (System.Collections.IEnumerable)typeof(CoreRuntime).GetField("_processes", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!.GetValue(runtime)!;
    var native = processes.Cast<object>().Single();
    var process = (Process)native.GetType().GetField("_process", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!.GetValue(native)!;
    process.Kill(true);
    await exited.Task.WaitAsync(timeout.Token);
    Check(!runtime.IsRunning && runtime.ConnectedAt is null && CoreRuntime.IsPortAvailable(port), "Unexpected exit left active connection state or listeners.");
    await runtime.StartAsync(profile, new() { TunnelMode = TunnelMode.LocalProxy, RoutingMode = RoutingMode.All, ProxyPort = port }, [], [], timeout.Token);
    Check(runtime.IsRunning, "Runtime could not reconnect after core failure.");
    await runtime.StopAsync();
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
