using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Nava.Core;

public static class ShareLinkParser
{
    public const int MaxImportBytes = 4 * 1024 * 1024;
    private static readonly HashSet<string> XrayProtocols = ["vless", "vmess", "trojan", "shadowsocks", "socks", "http"];
    private static readonly HashSet<string> SingProtocols = ["vless", "vmess", "trojan", "shadowsocks", "socks", "http", "hysteria", "hysteria2", "tuic", "anytls", "ssh", "shadowtls"];

    public static ImportResult Parse(string input)
    {
        if (Encoding.UTF8.GetByteCount(input) > MaxImportBytes) throw new FormatException("Import is larger than 4 MB.");
        input = input.Trim().TrimStart('\uFEFF');
        if (string.IsNullOrWhiteSpace(input)) return new([], [new(1, "Paste a share link, subscription content, or JSON configuration.")]);
        if (!input.Contains("://", StringComparison.Ordinal) && !input.StartsWith('{') && !input.StartsWith('['))
        {
            try { input = DecodeBase64(input).Trim().TrimStart('\uFEFF'); }
            catch (FormatException) { return new([], [new(1, "This is not a supported share link or a Base64 subscription.")]); }
        }
        if (input.StartsWith('{') || input.StartsWith('[')) return ParseJson(input);
        var profiles = new List<ProxyProfile>();
        var issues = new List<ImportIssue>();
        var lines = input.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        for (var index = 0; index < lines.Length; index++)
        {
            if (lines[index].StartsWith('#')) continue;
            try { profiles.Add(ParseLink(lines[index])); }
            catch (Exception ex) when (ex is FormatException or JsonException or ArgumentException or InvalidOperationException)
            { issues.Add(new(index + 1, SanitizeError(ex.Message))); }
        }
        return new(profiles, issues);
    }

    public static ProxyProfile ParseLink(string link)
    {
        link = link.Trim();
        var separator = link.IndexOf("://", StringComparison.Ordinal);
        if (separator < 1) throw new FormatException("Missing protocol (for example vless:// or vmess://).");
        var scheme = link[..separator].ToLowerInvariant();
        return scheme switch
        {
            "vmess" => ParseVmess(link),
            "vless" or "trojan" => ParseXrayUri(link, scheme),
            "ss" => ParseShadowsocks(link),
            "hysteria2" or "hy2" or "hysteria" or "tuic" or "anytls" or "socks" or "socks5" or "http" or "https" => ParseNativeUri(link, scheme),
            "ssr" => throw new FormatException("ShadowsocksR (SSR) is not supported by the bundled cores."),
            _ => throw new FormatException("Unsupported share-link protocol.")
        };
    }

    private static ProxyProfile ParseXrayUri(string link, string protocol)
    {
        var uri = GetUri(link);
        var query = Query(uri.Query);
        var credential = Decode(uri.UserInfo);
        if (protocol == "vless" && !Guid.TryParse(credential, out _)) throw new FormatException("The VLESS user ID must be a UUID.");
        if (string.IsNullOrEmpty(credential)) throw new FormatException("The link has no credential.");
        var transport = Get(query, "type", "tcp").ToLowerInvariant();
        var security = Get(query, "security", protocol == "trojan" ? "tls" : "none").ToLowerInvariant();
        var user = new JsonObject { [protocol == "vless" ? "id" : "password"] = credential };
        if (protocol == "vless")
        {
            user["encryption"] = Get(query, "encryption", "none");
            if (Get(query, "flow") is { Length: > 0 } flow) user["flow"] = flow;
        }
        var outbound = new JsonObject { ["tag"] = "proxy", ["protocol"] = protocol };
        var server = new JsonObject { ["address"] = uri.Host.Trim('[', ']'), ["port"] = Port(uri, 443) };
        if (protocol == "vless")
        {
            server["users"] = new JsonArray(user);
            outbound["settings"] = new JsonObject { ["vnext"] = new JsonArray(server) };
        }
        else
        {
            server["password"] = credential;
            outbound["settings"] = new JsonObject { ["servers"] = new JsonArray(server) };
        }
        outbound["streamSettings"] = XrayTransport(transport, security, query, uri.Host.Trim('[', ']'));
        // The legacy HTTP/2 transport is still supported by sing-box, but was removed from Xray.
        if (transport is "h2" or "http")
        {
            if (security == "reality") throw new FormatException("Legacy HTTP/2 cannot be combined with Reality.");
            var native = new JsonObject { ["type"] = protocol, ["tag"] = "proxy", ["server"] = uri.Host.Trim('[', ']'), ["server_port"] = Port(uri, 443) };
            native[protocol == "vless" ? "uuid" : "password"] = credential;
            if (protocol == "vless" && Get(query, "flow").Length > 0) native["flow"] = Get(query, "flow");
            native["transport"] = new JsonObject { ["type"] = "http", ["path"] = Get(query, "path", "/"), ["host"] = Strings(Get(query, "host", uri.Host)) };
            if (security == "tls") native["tls"] = NativeTls(query, uri.Host);
            return Profile(uri, protocol, ProxyEngine.SingBox, native, transport, security, link);
        }
        return Profile(uri, protocol, ProxyEngine.Xray, outbound, transport, security, link);
    }

    private static ProxyProfile ParseVmess(string link)
    {
        var payload = link[8..];
        var fragment = payload.IndexOf('#');
        if (fragment >= 0) payload = payload[..fragment];
        var node = JsonNode.Parse(DecodeBase64(payload)) as JsonObject ?? throw new FormatException("VMess link must contain a Base64 JSON object.");
        var host = Text(node, "add");
        if (string.IsNullOrWhiteSpace(host)) throw new FormatException("VMess server address is missing.");
        if (!int.TryParse(Text(node, "port"), out var port) || port is < 1 or > 65535) throw new FormatException("Invalid VMess port.");
        var id = Text(node, "id");
        if (!Guid.TryParse(id, out _)) throw new FormatException("VMess user ID must be a UUID.");
        if (int.TryParse(Text(node, "aid", "0"), out var aid) && aid != 0) throw new FormatException("Legacy VMess alterId > 0 is not supported. Ask for an AEAD link (alterId 0).");
        var transport = Text(node, "net", "tcp").ToLowerInvariant();
        var security = Text(node, "tls", "none").ToLowerInvariant();
        if (security == "") security = "none";
        var query = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var key in new[] { "host", "path", "sni", "alpn", "fp", "serviceName", "allowInsecure" }) query[key] = Text(node, key);
        query["headerType"] = Text(node, "type", "none");
        if (transport == "grpc" && query["serviceName"].Length == 0) query["serviceName"] = Text(node, "path").TrimStart('/');
        var uri = GetUri($"vmess://{id}@{HostForUri(host)}:{port}#{Uri.EscapeDataString(Text(node, "ps", "VMess"))}");
        if (transport is "h2" or "http")
        {
            var native = new JsonObject { ["type"] = "vmess", ["tag"] = "proxy", ["server"] = host, ["server_port"] = port, ["uuid"] = id, ["security"] = Text(node, "scy", "auto"), ["alter_id"] = 0,
                ["transport"] = new JsonObject { ["type"] = "http", ["host"] = Strings(Get(query, "host", host)), ["path"] = Get(query, "path", "/") } };
            if (security == "tls") native["tls"] = NativeTls(query, host);
            return Profile(uri, "vmess", ProxyEngine.SingBox, native, transport, security, link);
        }
        var outbound = new JsonObject { ["tag"] = "proxy", ["protocol"] = "vmess",
            ["settings"] = new JsonObject { ["vnext"] = new JsonArray(new JsonObject { ["address"] = host, ["port"] = port,
                ["users"] = new JsonArray(new JsonObject { ["id"] = id, ["alterId"] = 0, ["security"] = Text(node, "scy", "auto") }) }) },
            ["streamSettings"] = XrayTransport(transport, security, query, host) };
        return Profile(uri, "vmess", ProxyEngine.Xray, outbound, transport, security, link);
    }

    private static ProxyProfile ParseShadowsocks(string link)
    {
        var raw = link[5..];
        var fragment = raw.IndexOf('#');
        var name = fragment >= 0 ? Decode(raw[(fragment + 1)..]) : "Shadowsocks";
        if (fragment >= 0) raw = raw[..fragment];
        var queryIndex = raw.IndexOf('?');
        var query = queryIndex >= 0 ? Query(raw[(queryIndex + 1)..]) : new Dictionary<string, string>();
        if (queryIndex >= 0) raw = raw[..queryIndex];
        if (query.ContainsKey("plugin")) throw new FormatException("External Shadowsocks plugins are not supported. Use a native transport or import a compatible outbound.");
        if (!raw.Contains('@')) raw = DecodeBase64(raw.TrimEnd('/'));
        var at = raw.LastIndexOf('@');
        if (at < 0) throw new FormatException("Shadowsocks link has no server address.");
        var auth = raw[..at];
        if (!auth.Contains(':')) auth = DecodeBase64(auth);
        var colon = auth.IndexOf(':');
        if (colon < 1) throw new FormatException("Missing Shadowsocks cipher/password.");
        var method = Decode(auth[..colon]);
        var password = Decode(auth[(colon + 1)..]);
        var uri = GetUri("ss://" + raw[(at + 1)..].TrimEnd('/') + "#" + Uri.EscapeDataString(name));
        var outbound = new JsonObject { ["type"] = "shadowsocks", ["tag"] = "proxy", ["server"] = uri.Host.Trim('[', ']'), ["server_port"] = Port(uri, 8388), ["method"] = method, ["password"] = password };
        return Profile(uri, "shadowsocks", ProxyEngine.SingBox, outbound, "tcp + udp", method, link);
    }

    private static ProxyProfile ParseNativeUri(string link, string scheme)
    {
        var uri = GetUri(link);
        var query = Query(uri.Query);
        var type = scheme switch { "hy2" => "hysteria2", "socks5" => "socks", "https" => "http", _ => scheme };
        var tls = type is "hysteria" or "hysteria2" or "tuic" or "anytls" || scheme == "https";
        var outbound = new JsonObject { ["type"] = type, ["tag"] = "proxy", ["server"] = uri.Host.Trim('[', ']'), ["server_port"] = Port(uri, type == "socks" ? 1080 : tls ? 443 : 8080) };
        var auth = uri.UserInfo;
        if (type is "socks" or "http")
        {
            var parts = auth.Split(':', 2);
            if (parts[0].Length > 0) outbound["username"] = Decode(parts[0]);
            if (parts.Length > 1) outbound["password"] = Decode(parts[1]);
            if (type == "socks") outbound["version"] = "5";
        }
        else if (type == "tuic")
        {
            var parts = auth.Split(':', 2);
            if (!Guid.TryParse(Decode(parts[0]), out _)) throw new FormatException("TUIC needs uuid:password credentials.");
            outbound["uuid"] = Decode(parts[0]);
            outbound["password"] = parts.Length > 1 ? Decode(parts[1]) : "";
            outbound["congestion_control"] = Get(query, "congestion_control", "cubic");
            outbound["udp_relay_mode"] = Get(query, "udp_relay_mode", "native");
        }
        else if (type == "hysteria")
        {
            outbound["auth_str"] = Get(query, "auth", Decode(auth));
            outbound["up_mbps"] = PositiveInt(query, "upmbps", 100);
            outbound["down_mbps"] = PositiveInt(query, "downmbps", 100);
            if (Get(query, "obfs").Length > 0) outbound["obfs"] = Get(query, "obfs");
        }
        else
        {
            outbound["password"] = Decode(auth);
            if (type == "hysteria2" && Get(query, "obfs").Length > 0)
                outbound["obfs"] = new JsonObject { ["type"] = Get(query, "obfs"), ["password"] = Get(query, "obfs-password") };
        }
        if (tls) outbound["tls"] = NativeTls(query, uri.Host.Trim('[', ']'));
        return Profile(uri, type, ProxyEngine.SingBox, outbound, type is "tuic" or "hysteria" or "hysteria2" ? "quic" : "tcp", tls ? "tls" : "none", link);
    }

    private static JsonObject XrayTransport(string type, string security, Dictionary<string, string> query, string host)
    {
        type = type switch { "websocket" => "ws", "raw" => "tcp", "splithttp" => "xhttp", "mkcp" => "kcp", _ => type };
        if (type == "quic") throw new FormatException("Legacy V2Ray QUIC was removed from current Xray. Use Hysteria2/TUIC or ask for a modern link.");
        if (type is not ("tcp" or "ws" or "grpc" or "httpupgrade" or "xhttp" or "kcp" or "h2" or "http")) throw new FormatException("Unsupported transport in this share link. A native JSON outbound may be imported for advanced transports.");
        if (security is not ("none" or "tls" or "reality" or "")) throw new FormatException("Unsupported TLS mode. Legacy XTLS is not supported; use Vision/Reality.");
        var stream = new JsonObject { ["network"] = type, ["security"] = security.Length == 0 ? "none" : security };
        var serverName = Get(query, "sni", Get(query, "peer", host));
        if (security == "tls")
        {
            var settings = new JsonObject { ["serverName"] = serverName, ["allowInsecure"] = Flag(query, "allowInsecure") || Flag(query, "insecure") };
            if (Get(query, "fp").Length > 0) settings["fingerprint"] = Get(query, "fp");
            if (Get(query, "alpn").Length > 0) settings["alpn"] = Strings(Get(query, "alpn"));
            stream["tlsSettings"] = settings;
        }
        if (security == "reality")
        {
            if (Get(query, "pbk").Length == 0) throw new FormatException("Reality public key (pbk) is missing.");
            stream["realitySettings"] = new JsonObject { ["serverName"] = serverName, ["fingerprint"] = Get(query, "fp", "chrome"), ["publicKey"] = Get(query, "pbk"), ["shortId"] = Get(query, "sid"), ["spiderX"] = Get(query, "spx", "/") };
        }
        switch (type)
        {
            case "ws":
            case "httpupgrade":
                var settings = new JsonObject { ["path"] = Get(query, "path", "/") };
                if (Get(query, "host").Length > 0) settings["headers"] = new JsonObject { ["Host"] = Get(query, "host") };
                stream[type == "ws" ? "wsSettings" : "httpupgradeSettings"] = settings;
                break;
            case "grpc": stream["grpcSettings"] = new JsonObject { ["serviceName"] = Get(query, "serviceName"), ["multiMode"] = Get(query, "mode") == "multi" }; break;
            case "xhttp":
                var xhttp = new JsonObject { ["host"] = Get(query, "host"), ["path"] = Get(query, "path", "/"), ["mode"] = Get(query, "mode", "auto") };
                if (Get(query, "extra").Length > 0) xhttp["extra"] = JsonNode.Parse(Get(query, "extra")) ?? throw new FormatException("Invalid XHTTP extra options.");
                stream["xhttpSettings"] = xhttp;
                break;
            case "kcp": stream["kcpSettings"] = new JsonObject { ["seed"] = Get(query, "seed"), ["header"] = new JsonObject { ["type"] = Get(query, "headerType", "none") } }; break;
            case "tcp" when Get(query, "headerType") == "http":
                stream["tcpSettings"] = new JsonObject { ["header"] = new JsonObject { ["type"] = "http", ["request"] = new JsonObject { ["path"] = Strings(Get(query, "path", "/")), ["headers"] = new JsonObject { ["Host"] = Strings(Get(query, "host", host)) } } } }; break;
        }
        return stream;
    }

    private static JsonObject NativeTls(Dictionary<string, string> query, string host)
    {
        var tls = new JsonObject { ["enabled"] = true, ["server_name"] = Get(query, "sni", Get(query, "peer", host)), ["insecure"] = Flag(query, "insecure") || Flag(query, "allowInsecure") };
        if (Get(query, "alpn").Length > 0) tls["alpn"] = Strings(Get(query, "alpn"));
        if (Get(query, "fp").Length > 0) tls["utls"] = new JsonObject { ["enabled"] = true, ["fingerprint"] = Get(query, "fp") };
        return tls;
    }

    private static ImportResult ParseJson(string input)
    {
        try
        {
            var root = JsonNode.Parse(input, documentOptions: new() { AllowTrailingCommas = true, CommentHandling = JsonCommentHandling.Skip, MaxDepth = 64 });
            var nodes = root is JsonArray array ? array.ToList() : root?["outbounds"] is JsonArray outbounds ? outbounds.ToList() : new List<JsonNode?> { root };
            var result = new List<ProxyProfile>();
            var issues = new List<ImportIssue>();
            foreach (var node in nodes)
            {
                if (node is not JsonObject obj) continue;
                var protocol = Text(obj, "protocol");
                var nativeType = Text(obj, "type");
                if (protocol is "freedom" or "blackhole" or "dns" || nativeType is "direct" or "block" or "dns" or "selector" or "urltest") continue;
                var engine = protocol.Length > 0 ? ProxyEngine.Xray : ProxyEngine.SingBox;
                if (engine == ProxyEngine.Xray && !XrayProtocols.Contains(protocol) || engine == ProxyEngine.SingBox && !SingProtocols.Contains(nativeType))
                { issues.Add(new(1, "A JSON outbound has an unsupported protocol and was skipped.")); continue; }
                if (obj["proxySettings"] is not null || obj["detour"] is not null)
                { issues.Add(new(1, "Chained JSON outbounds must be flattened before import.")); continue; }
                var clone = (JsonObject)obj.DeepClone();
                var name = Text(clone, "tag", "Imported server");
                clone["tag"] = "proxy";
                var host = engine == ProxyEngine.SingBox ? Text(clone, "server") : Text(clone["settings"]?["vnext"]?[0] ?? clone["settings"]?["servers"]?[0], "address");
                var portText = engine == ProxyEngine.SingBox ? Text(clone, "server_port") : Text(clone["settings"]?["vnext"]?[0] ?? clone["settings"]?["servers"]?[0], "port");
                if (host.Length == 0 || !int.TryParse(portText, out var port) || port is < 1 or > 65535)
                { issues.Add(new(1, "A JSON outbound has no valid server address/port.")); continue; }
                result.Add(new() { Name = CleanName(name), Host = host, Port = port, Protocol = protocol.Length > 0 ? protocol : nativeType, Engine = engine,
                    Transport = Text(clone["streamSettings"], "network", Text(clone["transport"], "type", "tcp")),
                    Security = Text(clone["streamSettings"], "security", clone["tls"] is not null ? "tls" : "none"), OutboundJson = clone.ToJsonString(), Source = obj.ToJsonString() });
            }
            if (result.Count == 0 && issues.Count == 0) issues.Add(new(1, "No supported proxy outbounds were found. Full JSON configs are imported as server outbounds only."));
            return new(result, issues);
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException or ArgumentException) { return new([], [new(1, "Invalid JSON configuration. Check its syntax and outbound fields.")]); }
    }

    private static ProxyProfile Profile(Uri uri, string protocol, ProxyEngine engine, JsonObject outbound, string transport, string security, string source) =>
        new() { Name = CleanName(uri.Fragment.Length > 1 ? Decode(uri.Fragment[1..]) : $"{protocol.ToUpperInvariant()} · {uri.Host}"), Host = uri.Host.Trim('[', ']'), Port = outbound["server_port"]?.GetValue<int>() ?? Port(uri, 443), Protocol = protocol, Engine = engine, OutboundJson = outbound.ToJsonString(), Transport = transport, Security = security, Source = source };
    private static Uri GetUri(string link) { if (!Uri.TryCreate(link, UriKind.Absolute, out var uri) || uri.Host.Length == 0) throw new FormatException("Invalid server link or host."); return uri; }
    private static int Port(Uri uri, int fallback) { var port = uri.Port > 0 ? uri.Port : fallback; if (port > 65535) throw new FormatException("Invalid server port."); return port; }
    public static string DecodeBase64(string input) { input = string.Concat(input.Where(c => !char.IsWhiteSpace(c))).Replace('-', '+').Replace('_', '/'); input = input.PadRight((input.Length + 3) / 4 * 4, '='); return Encoding.UTF8.GetString(Convert.FromBase64String(input)); }
    private static string Decode(string value) => Uri.UnescapeDataString(value);
    private static Dictionary<string, string> Query(string query)
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var item in query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries)) { var parts = item.Split('=', 2); result[Decode(parts[0])] = parts.Length > 1 ? Decode(parts[1]) : ""; }
        return result;
    }
    private static string Get(Dictionary<string, string> query, string key, string fallback = "") => query.TryGetValue(key, out var value) && value.Length > 0 ? value : fallback;
    private static bool Flag(Dictionary<string, string> query, string key) => Get(query, key).ToLowerInvariant() is "1" or "true";
    private static int PositiveInt(Dictionary<string, string> query, string key, int fallback) => int.TryParse(Get(query, key), out var value) && value > 0 ? value : fallback;
    private static JsonArray Strings(string value) => new(value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Select(x => (JsonNode?)JsonValue.Create(x)).ToArray());
    private static string Text(JsonNode? node, string key, string fallback = "") => node?[key]?.ToString() is { Length: > 0 } text ? text : fallback;
    private static string HostForUri(string host) => IPAddress.TryParse(host.Trim('[', ']'), out var ip) && ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? $"[{ip}]" : host;
    private static string CleanName(string name) => new(name.Where(c => !char.IsControl(c)).Take(160).ToArray());
    private static string SanitizeError(string message) => message.Contains("://", StringComparison.Ordinal) ? "Invalid share link. Check the address, credentials and encoding." : message.Length > 220 ? message[..220] : message;
}
