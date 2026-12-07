using System.Text.Json;
using Nava.Core;

var options = new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase, PropertyNameCaseInsensitive = true };
try
{
    var input = await Console.In.ReadToEndAsync();
    var request = JsonSerializer.Deserialize<BridgeRequest>(input, options) ?? throw new FormatException("Empty request.");
    if (request.Action == "import")
    {
        var imported = ShareLinkParser.Parse(request.Text ?? "");
        Console.WriteLine(JsonSerializer.Serialize(new { profiles = imported.Profiles.Select(Server.FromProfile), issues = imported.Issues.Select(x => $"Line {x.Line}: {x.Message}") }, options));
    }
    else if (request.Action == "build")
    {
        var server = request.Server ?? throw new FormatException("Choose a server.");
        var settings = new AppSettings { TunnelMode = TunnelMode.LocalProxy, RoutingMode = RoutingMode.All, ProxyPort = request.ProxyPort, BypassLan = true, ProxyDns = request.ProxyDns };
        var config = ConfigurationBuilder.Build(server.ToProfile(), settings, [], [], new(request.ProxyPort, request.BridgePort, request.ApiPort));
        Console.WriteLine(JsonSerializer.Serialize(new { singBox = config.SingBox, xray = config.Xray, apiSecret = config.ApiSecret }, options));
    }
    else throw new FormatException("Unknown operation.");
}
catch (Exception ex) when (ex is FormatException or ArgumentException or InvalidOperationException or JsonException)
{
    Console.Error.WriteLine(ex.Message);
    Environment.ExitCode = 1;
}

internal sealed record BridgeRequest(string Action, string? Text, Server? Server, int ProxyPort = 20808, int BridgePort = 20809, int ApiPort = 20810, bool ProxyDns = true);
internal sealed record Server(Guid Id, string Name, string Protocol, string Host, int Port, string Transport, string Security, ProxyEngine Engine, string Outbound)
{
    public static Server FromProfile(ProxyProfile profile) => new(profile.Id, profile.Name, profile.Protocol, profile.Host, profile.Port, profile.Transport, profile.Security, profile.Engine, profile.OutboundJson);
    public ProxyProfile ToProfile() => new() { Id = Id, Name = Name, Protocol = Protocol, Host = Host, Port = Port, Transport = Transport, Security = Security, Engine = Engine, OutboundJson = Outbound };
}
