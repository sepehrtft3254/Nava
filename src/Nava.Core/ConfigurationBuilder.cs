using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Nava.Core;

public static class ConfigurationBuilder
{
    public static readonly JsonSerializerOptions Pretty = new() { WriteIndented = true };
    public static RuntimeConfig Build(ProxyProfile profile, AppSettings settings, IEnumerable<AppRule> apps,
        IEnumerable<DestinationRule> destinations, RuntimePorts ports, string? resolvedEndpoint = null, bool enableTunIpv6 = true, string tunInterfaceName = "Nava-TUN", string? directInterface = null)
    {
        if (ports.Proxy is < 1024 or > 65535 || ports.Bridge is < 1024 or > 65535 || ports.Api is < 1024 or > 65535 || new[] { ports.Proxy, ports.Bridge, ports.Api }.Distinct().Count() != 3)
            throw new ArgumentException("Proxy, bridge and API ports must be distinct and between 1024 and 65535.");
        var selectedApps = apps.Where(x => x.Enabled).ToList();
        var destinationRules = destinations.ToList();
        if (!Enum.IsDefined(settings.RoutingMode) || !Enum.IsDefined(settings.TunnelMode)) throw new ArgumentException("Choose a valid tunnel and routing mode.");
        var names = selectedApps.Where(x => !x.IsPath).Select(x => x.Match.Trim()).Where(x => x.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        var paths = selectedApps.Where(x => x.IsPath).Select(x => Path.GetFullPath(x.Match)).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        foreach (var rule in destinationRules) ValidateDestination(rule);
        if (settings.RoutingMode != RoutingMode.All && settings.TunnelMode == TunnelMode.LocalProxy)
            throw new InvalidOperationException("Per-app routing requires TUN mode. Choose TUN or switch routing to All traffic for a local proxy.");
        if (settings.RoutingMode == RoutingMode.OnlySelected && names.Length + paths.Length == 0 && !destinationRules.Any(x => x.Action == RuleAction.Proxy))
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
        // Core-generated outbound sockets must never be sent back to their own proxy.
        rules.Add(new JsonObject { ["inbound"] = Array("tun-in"), ["process_name"] = Array("Nava.exe", "sing-box.exe", "xray.exe"), ["action"] = "route", ["outbound"] = "direct" });
        rules.Add(new JsonObject { ["inbound"] = Array("tun-in"), ["process_path_regex"] = Array(NamePattern("Nava.exe"), NamePattern("sing-box.exe"), NamePattern("xray.exe")), ["action"] = "route", ["outbound"] = "direct" });
        rules.Add(new JsonObject { ["inbound"] = Array("mixed-in"), ["action"] = "route", ["outbound"] = "proxy" });
        rules.Add(new JsonObject { ["inbound"] = Array("tun-in"), ["port"] = 53, ["action"] = "hijack-dns" });
        // Process and IP routing need no payload inspection or per-connection sniff timeout.
        if (destinationRules.Any(x => x.Kind != RuleKind.IpCidr))
            rules.Add(new JsonObject { ["action"] = "sniff", ["timeout"] = "100ms" });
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
            if (names.Length > 0) rules.Add(new JsonObject { ["process_name"] = Array(names), ["action"] = "route", ["outbound"] = target });
            if (paths.Length > 0) rules.Add(new JsonObject { ["process_path"] = Array(paths), ["action"] = "route", ["outbound"] = target });
            // The engine's exact match is case sensitive; Windows executable
            // names and paths are not. Keep the fast exact match and a fallback.
            if (names.Length + paths.Length > 0) rules.Add(new JsonObject { ["process_path_regex"] = Array(names.Select(NamePattern).Concat(paths.Select(PathPattern)).ToArray()), ["action"] = "route", ["outbound"] = target });
        }

        var dnsRules = new JsonArray();
        if (!IPAddress.TryParse(profile.Host, out _)) dnsRules.Add(new JsonObject { ["domain"] = Array(profile.Host), ["action"] = "route", ["server"] = "dns-direct" });
        foreach (var destination in destinationRules.Where(x => x.Kind != RuleKind.IpCidr && x.Action != RuleAction.Block))
            dnsRules.Add(new JsonObject { [DestinationKey(destination.Kind)] = Array(NormalizeDestination(destination)), ["action"] = "route", ["server"] = destination.Action == RuleAction.Proxy ? "dns-proxy" : "dns-direct" });
        // Windows can attribute DNS to svchost. Keep its shared resolver independent
        // of proxy health in both split modes; route identifiable app DNS separately.
        if (settings.RoutingMode != RoutingMode.All)
        {
            var dnsTarget = settings.RoutingMode == RoutingMode.OnlySelected ? "dns-proxy" : "dns-direct";
            if (names.Length > 0) dnsRules.Add(new JsonObject { ["process_name"] = Array(names), ["action"] = "route", ["server"] = dnsTarget });
            if (paths.Length > 0) dnsRules.Add(new JsonObject { ["process_path"] = Array(paths), ["action"] = "route", ["server"] = dnsTarget });
            if (names.Length + paths.Length > 0) dnsRules.Add(new JsonObject { ["process_path_regex"] = Array(names.Select(NamePattern).Concat(paths.Select(PathPattern)).ToArray()), ["action"] = "route", ["server"] = dnsTarget });
            if (selectedApps.Any(x => new[] { "Discord.exe", "DiscordCanary.exe", "DiscordPTB.exe" }.Contains(Path.GetFileName(x.Match), StringComparer.OrdinalIgnoreCase)))
                dnsRules.Add(new JsonObject { ["domain_suffix"] = Array("discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media", "discordcdn.com"), ["action"] = "route", ["server"] = dnsTarget });
        }

        var inbounds = new JsonArray(new JsonObject { ["type"] = "mixed", ["tag"] = "mixed-in", ["listen"] = "127.0.0.1", ["listen_port"] = ports.Proxy });
        if (settings.TunnelMode == TunnelMode.Tun)
            inbounds.Add(new JsonObject { ["type"] = "tun", ["tag"] = "tun-in", ["interface_name"] = tunInterfaceName, ["address"] = enableTunIpv6 ? Array("172.29.192.1/30", "fd58:6e61:7661::1/126") : Array("172.29.192.1/30"),
                // /2 routes win over the /1 split defaults installed by existing
                // VPNs. Core sockets still use the detected physical interface,
                // and ordinary private/LAN routes retain their longer prefixes.
                ["route_address"] = enableTunIpv6 ? Array("0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/2", "192.0.0.0/2", "::/2", "4000::/2", "8000::/2", "c000::/2") : Array("0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/2", "192.0.0.0/2"),
                ["mtu"] = 1500, ["auto_route"] = true, ["strict_route"] = settings.RoutingMode == RoutingMode.All, ["dns_mode"] = "hijack", ["stack"] = "mixed" });

        var directOutbound = new JsonObject { ["type"] = "direct", ["tag"] = "direct", ["domain_resolver"] = "dns-direct" };
        if (settings.TunnelMode == TunnelMode.Tun && !string.IsNullOrWhiteSpace(directInterface))
            directOutbound["bind_interface"] = directInterface;

        var config = new JsonObject
        {
            ["log"] = new JsonObject { ["level"] = "warn", ["timestamp"] = true },
            ["dns"] = new JsonObject
            {
                ["servers"] = new JsonArray(new JsonObject { ["type"] = "local", ["tag"] = "dns-direct", ["prefer_go"] = true }, DnsServer("dns-proxy", "proxy")),
                ["rules"] = dnsRules, ["final"] = settings.ProxyDns && settings.RoutingMode == RoutingMode.All ? "dns-proxy" : "dns-direct",
                ["strategy"] = "prefer_ipv4", ["reverse_mapping"] = true
            },
            ["inbounds"] = inbounds,
            ["outbounds"] = new JsonArray(proxyOutbound, directOutbound),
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
        if (!Enum.IsDefined(rule.Kind) || !Enum.IsDefined(rule.Action)) throw new FormatException("Choose a valid destination type and action.");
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
    private static string EscapePattern(string value) => string.Concat(value.Select(character => "\\.+*?()|[]{}^$".Contains(character) ? "\\" + character : character.ToString()));
    private static string NamePattern(string value) => "(?i)(^|[\\\\/])" + EscapePattern(value) + "$";
    private static string PathPattern(string value) => "(?i)^" + EscapePattern(value) + "$";
    private static JsonArray Array(params string[] values) => new(values.Select(x => (JsonNode?)JsonValue.Create(x)).ToArray());
}
