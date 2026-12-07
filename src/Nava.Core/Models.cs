using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Text.Json.Serialization;

namespace Nava.Core;

public abstract class ObservableObject : INotifyPropertyChanged
{
    public event PropertyChangedEventHandler? PropertyChanged;
    protected bool Set<T>(ref T field, T value, [CallerMemberName] string? name = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value)) return false;
        field = value;
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
        return true;
    }
    protected void Changed([CallerMemberName] string? name = null) => PropertyChanged?.Invoke(this, new(name));
}

public enum ProxyEngine { Xray, SingBox }
public enum TunnelMode { Tun, LocalProxy }
public enum RoutingMode { OnlySelected, ExceptSelected, All }
public enum RuleAction { Proxy, Direct, Block }
public enum RuleKind { DomainSuffix, Domain, IpCidr }

public sealed class ProxyProfile : ObservableObject
{
    private string _name = "Untitled";
    private int? _latency;
    private string _testStatus = "Not tested";
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get => _name; set => Set(ref _name, value); }
    public string Protocol { get; set; } = "";
    public string Host { get; set; } = "";
    public int Port { get; set; }
    public string Transport { get; set; } = "tcp";
    public string Security { get; set; } = "none";
    public ProxyEngine Engine { get; set; }
    [JsonIgnore] public string OutboundJson { get; set; } = "";
    [JsonIgnore] public string Source { get; set; } = "";
    public Guid? SubscriptionId { get; set; }
    public int? Latency { get => _latency; set { if (Set(ref _latency, value)) Changed(nameof(LatencyLabel)); } }
    public string TestStatus { get => _testStatus; set { if (Set(ref _testStatus, value)) Changed(nameof(LatencyLabel)); } }
    public string LatencyLabel => Latency is { } latency ? $"{latency} ms TCP" : TestStatus;
    public string Subtitle => $"{Host}:{Port}";
    public string ProtocolLabel => Protocol.ToUpperInvariant();
    public string Detail => $"{Transport.ToUpperInvariant()}  ·  {Security.ToUpperInvariant()}  ·  {Engine}";
}

public sealed class AppRule : ObservableObject
{
    private bool _enabled;
    public string Name { get; set; } = "";
    public string Match { get; set; } = "";
    public bool IsPath { get; set; }
    public bool Enabled { get => _enabled; set => Set(ref _enabled, value); }
    public string Detail => IsPath ? Match : $"Process · {Match}";
    public string Initial => string.IsNullOrEmpty(Name) ? "?" : Name[..1].ToUpperInvariant();
}

public sealed class DestinationRule
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public RuleKind Kind { get; set; }
    public RuleAction Action { get; set; }
    public string Value { get; set; } = "";
    public string KindLabel => Kind switch { RuleKind.DomainSuffix => "Domain + subdomains", RuleKind.IpCidr => "IP / CIDR", _ => "Exact domain" };
    public string ActionLabel => Action.ToString();
}

public sealed class Subscription
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = "Subscription";
    [JsonIgnore] public string Url { get; set; } = "";
    public DateTimeOffset? LastUpdated { get; set; }
    public string UpdatedLabel => LastUpdated is { } date ? date.ToLocalTime().ToString("MMM d · HH:mm") : "Never updated";
}

public sealed class AppSettings
{
    public TunnelMode TunnelMode { get; set; } = TunnelMode.Tun;
    public RoutingMode RoutingMode { get; set; } = RoutingMode.OnlySelected;
    public int ProxyPort { get; set; } = 20808;
    public bool BypassLan { get; set; } = true;
    public bool ProxyDns { get; set; } = true;
    public bool MinimizeToTray { get; set; } = true;
    public Guid? SelectedProfileId { get; set; }
}

public sealed class AppState
{
    public List<ProxyProfile> Profiles { get; set; } = [];
    public List<AppRule> Apps { get; set; } = DefaultApps();
    public List<DestinationRule> Rules { get; set; } = [];
    public List<Subscription> Subscriptions { get; set; } = [];
    public AppSettings Settings { get; set; } = new();
    public static List<AppRule> DefaultApps() =>
    [
        new() { Name = "Discord", Match = "Discord.exe", Enabled = true },
        new() { Name = "Discord Canary", Match = "DiscordCanary.exe" },
        new() { Name = "Discord PTB", Match = "DiscordPTB.exe" },
        new() { Name = "Telegram", Match = "Telegram.exe" },
        new() { Name = "Google Chrome", Match = "chrome.exe" },
        new() { Name = "Microsoft Edge", Match = "msedge.exe" },
        new() { Name = "Mozilla Firefox", Match = "firefox.exe" },
        new() { Name = "Spotify", Match = "Spotify.exe" },
        new() { Name = "Steam", Match = "steam.exe" },
        new() { Name = "Steam Web Helper", Match = "steamwebhelper.exe" },
        new() { Name = "WhatsApp", Match = "WhatsApp.exe" }
    ];
}

public sealed record ImportIssue(int Line, string Message);
public sealed record ImportResult(IReadOnlyList<ProxyProfile> Profiles, IReadOnlyList<ImportIssue> Issues);
public sealed record CoreBundle(string SingBox, string Xray, string Wintun);
public sealed record RuntimePorts(int Proxy, int Bridge, int Api);
public sealed record RuntimeConfig(string SingBox, string? Xray, string ApiSecret);
public sealed record TrafficStats(long Download, long Upload, long DownloadRate, long UploadRate, int Connections);
