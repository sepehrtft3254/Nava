using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Nava.Core;

public static class ConfigurationBuilder
{
    public static readonly JsonSerializerOptions Pretty = new() { WriteIndented = true };
    public static RuntimeConfig Build(ProxyProfile profile, AppSettings settings, IEnumerable<AppRule> apps,
        IEnumerable<DestinationRule> destinations, RuntimePorts ports, string? resolvedEndpoint = null)
    {
        if (ports.Proxy is < 1024 or > 65535 || ports.Bridge is < 1024 or > 65535 || ports.Api is < 1024 or > 65535 || new[] { ports.Proxy, ports.Bridge, ports.Api }.Distinct().Count() != 3)
            throw new ArgumentException("Proxy, bridge and API ports must be distinct and between 1024 and 65535.");
        var selectedApps = apps.Where(x => x.Enabled).ToList();
        var destinationRules = destinations.ToList();
        foreach (var rule in destinationRules) ValidateDestination(rule);
        if (settings.RoutingMode != RoutingMode.All && settings.TunnelMode == TunnelMode.LocalProxy)
            throw new InvalidOperationException("Per-app routing requires TUN mode. Choose TUN or switch routing to All traffic for a local proxy.");
        if (settings.RoutingMode == RoutingMode.OnlySelected && selectedApps.Count == 0 && !destinationRules.Any(x => x.Action == RuleAction.Proxy))
            throw new InvalidOperationException("Select at least one app or add a Tunnel destination rule.");

        var outbound = JsonNode.Parse(profile.OutboundJson)?.AsObject() ?? throw new FormatException("Invalid profile configuration.");
        outbound["tag"] = "proxy";
        var apiSecret = Convert.ToHexString(RandomNumberGenerator.GetBytes(24)).ToLowerInvariant();
        string? xrayConfig = null;
        JsonObject proxyOutbound;
        if (profile.Engine == ProxyEngine.Xray)
        {
            if (resolvedEndpoint is not null) PinXrayEndpoint(outbound, resolvedEndpoint, profile.Host);
            xrayConfig = new JsonObject
            {
                ["log"] = new JsonObject { ["loglevel"] = "warning" },
                ["inbounds"] = new JsonArray(new JsonObject { ["tag"] = "bridge-in", ["listen"] = "127.0.0.1", ["port"] = ports.Bridge, ["protocol"] = "socks",
                    ["settings"] = new JsonObject { ["auth"] = "noauth", ["udp"] = true, ["ip"] = "127.0.0.1" } }),
                ["outbounds"] = new JsonArray(outbound)
            }.ToJsonString(Pretty);
            proxyOutbound = new JsonObject { ["type"] = "socks", ["tag"] = "proxy", ["server"] = "127.0.0.1", ["server_port"] = ports.Bridge, ["version"] = "5", ["domain_resolver"] = "dns-direct" };
        }
        else
        {
            outbound["domain_resolver"] = "dns-direct";
            proxyOutbound = outbound;
        }

        var rules = new JsonArray();
        // DNS is handled locally before all application and destination rules.
        rules.Add(new JsonObject { ["protocol"] = "dns", ["action"] = "hijack-dns" });
        rules.Add(new JsonObject { ["port"] = 53, ["action"] = "hijack-dns" });
        // Core-generated outbound sockets must never be sent back to their own proxy.
        rules.Add(new JsonObject { ["inbound"] = Array("tun-in"), ["process_name"] = Array("Nava.exe", "sing-box.exe", "xray.exe"), ["action"] = "route", ["outbound"] = "direct" });
        rules.Add(new JsonObject { ["inbound"] = Array("mixed-in"), ["action"] = "route", ["outbound"] = "proxy" });
        rules.Add(new JsonObject { ["action"] = "sniff", ["timeout"] = "500ms" });
        if (settings.BypassLan) rules.Add(new JsonObject { ["ip_is_private"] = true, ["action"] = "route", ["outbound"] = "direct" });

        foreach (var destination in destinationRules)
        {
            var rule = new JsonObject { [DestinationKey(destination.Kind)] = Array(NormalizeDestination(destination)) };
            if (destination.Action == RuleAction.Block) rule["action"] = "reject";
            else { rule["action"] = "route"; rule["outbound"] = destination.Action == RuleAction.Proxy ? "proxy" : "direct"; }
            rules.Add(rule);
        }
        if (settings.RoutingMode != RoutingMode.All)
        {
            var target = settings.RoutingMode == RoutingMode.OnlySelected ? "proxy" : "direct";
            var names = selectedApps.Where(x => !x.IsPath).Select(x => x.Match.Trim()).Where(x => x.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
            var paths = selectedApps.Where(x => x.IsPath).Select(x => Path.GetFullPath(x.Match)).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
            if (names.Length > 0) rules.Add(new JsonObject { ["process_name"] = Array(names), ["action"] = "route", ["outbound"] = target });
            if (paths.Length > 0) rules.Add(new JsonObject { ["process_path"] = Array(paths), ["action"] = "route", ["outbound"] = target });
        }

        var dnsRules = new JsonArray();
        if (!IPAddress.TryParse(profile.Host, out _)) dnsRules.Add(new JsonObject { ["domain"] = Array(profile.Host), ["action"] = "route", ["server"] = "dns-direct" });
        foreach (var destination in destinationRules.Where(x => x.Kind != RuleKind.IpCidr && x.Action != RuleAction.Block))
            dnsRules.Add(new JsonObject { [DestinationKey(destination.Kind)] = Array(NormalizeDestination(destination)), ["action"] = "route", ["server"] = destination.Action == RuleAction.Proxy ? "dns-proxy" : "dns-direct" });
        // Windows often attributes DNS to svchost rather than the originating app.
        // Known Discord domains get proxy DNS when Discord is included; other DNS remains direct in allow-list mode.
        if (settings.RoutingMode == RoutingMode.OnlySelected && selectedApps.Any(x => Path.GetFileName(x.Match).StartsWith("Discord", StringComparison.OrdinalIgnoreCase)))
            dnsRules.Add(new JsonObject { ["domain_suffix"] = Array("discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media", "discordcdn.com"), ["action"] = "route", ["server"] = "dns-proxy" });

        var inbounds = new JsonArray(new JsonObject { ["type"] = "mixed", ["tag"] = "mixed-in", ["listen"] = "127.0.0.1", ["listen_port"] = ports.Proxy });
        if (settings.TunnelMode == TunnelMode.Tun)
            inbounds.Add(new JsonObject { ["type"] = "tun", ["tag"] = "tun-in", ["interface_name"] = "Nava", ["address"] = Array("172.29.192.1/30", "fd58:6e61:7661::1/126"),
                ["mtu"] = 1500, ["auto_route"] = true, ["strict_route"] = true, ["dns_mode"] = "hijack", ["stack"] = "mixed" });

        var config = new JsonObject
        {
            ["log"] = new JsonObject { ["level"] = "info", ["timestamp"] = true },
            ["dns"] = new JsonObject
            {
                ["servers"] = new JsonArray(DnsServer("dns-direct", "direct"), DnsServer("dns-proxy", "proxy")),
                ["rules"] = dnsRules, ["final"] = settings.ProxyDns || settings.RoutingMode != RoutingMode.OnlySelected ? "dns-proxy" : "dns-direct",
                ["strategy"] = "prefer_ipv4", ["reverse_mapping"] = true
            },
            ["inbounds"] = inbounds,
            ["outbounds"] = new JsonArray(proxyOutbound, new JsonObject { ["type"] = "direct", ["tag"] = "direct", ["domain_resolver"] = "dns-direct" }),
            ["route"] = new JsonObject { ["rules"] = rules, ["final"] = settings.RoutingMode == RoutingMode.OnlySelected ? "direct" : "proxy", ["auto_detect_interface"] = true, ["default_domain_resolver"] = "dns-direct" },
            ["experimental"] = new JsonObject { ["clash_api"] = new JsonObject { ["external_controller"] = $"127.0.0.1:{ports.Api}", ["secret"] = apiSecret } }
        };
        return new(config.ToJsonString(Pretty), xrayConfig, apiSecret);
    }

    private static JsonObject DnsServer(string tag, string detour) => new()
    {
        ["type"] = "https", ["tag"] = tag, ["server"] = "1.1.1.1", ["server_port"] = 443, ["path"] = "/dns-query", ["detour"] = detour,
        ["tls"] = new JsonObject { ["enabled"] = true, ["server_name"] = "cloudflare-dns.com" }
    };

    private static void PinXrayEndpoint(JsonObject outbound, string address, string originalHost)
    {
        var servers = outbound["settings"]?["vnext"] as JsonArray ?? outbound["settings"]?["servers"] as JsonArray;
        if (servers is null || servers.Count != 1) return;
        servers[0]!["address"] = address;
        var stream = outbound["streamSettings"];
        foreach (var key in new[] { "tlsSettings", "realitySettings" })
            if (stream?[key] is JsonObject tls && string.IsNullOrWhiteSpace(tls["serverName"]?.ToString())) tls["serverName"] = originalHost;
    }

    public static void ValidateDestination(DestinationRule rule)
    {
        var value = rule.Value.Trim().TrimStart('.');
        if (rule.Kind == RuleKind.IpCidr)
        {
            var parts = value.Split('/');
            if (!IPAddress.TryParse(parts[0], out var address) || parts.Length > 2 || parts.Length == 2 && (!int.TryParse(parts[1], out var prefix) || prefix < 0 || prefix > (address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 32 : 128)))
                throw new FormatException("Enter an IP address or CIDR, for example 203.0.113.0/24.");
        }
        else if (value.Length > 253 || value.Contains('/') || value.Contains(':') || value.Contains('*') || Uri.CheckHostName(value) != UriHostNameType.Dns)
            throw new FormatException("Enter a domain without https://, a path, or wildcards; for example discord.com.");
    }
    private static string NormalizeDestination(DestinationRule rule)
    {
        var value = rule.Value.Trim().TrimStart('.').ToLowerInvariant();
        return rule.Kind == RuleKind.IpCidr && !value.Contains('/') && IPAddress.TryParse(value, out var address)
            ? value + (address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? "/32" : "/128") : value;
    }
    private static string DestinationKey(RuleKind kind) => kind switch { RuleKind.DomainSuffix => "domain_suffix", RuleKind.IpCidr => "ip_cidr", _ => "domain" };
    private static JsonArray Array(params string[] values) => new(values.Select(x => (JsonNode?)JsonValue.Create(x)).ToArray());
}
