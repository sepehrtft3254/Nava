using System.Collections.ObjectModel;
using System.Collections.Specialized;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net.Sockets;
using System.Reflection;
using System.Windows;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using Nava.Core;

namespace Nava.App;

public sealed class RelayCommand(Action execute, Func<bool>? canExecute = null) : ICommand
{
    public event EventHandler? CanExecuteChanged { add => CommandManager.RequerySuggested += value; remove => CommandManager.RequerySuggested -= value; }
    public bool CanExecute(object? parameter) => canExecute?.Invoke() ?? true;
    public void Execute(object? parameter) => execute();
}

public sealed class MainViewModel : ObservableObject, IDisposable, IAsyncDisposable
{
    private readonly SecureStore _store;
    private readonly AppState _state;
    private readonly CoreRuntime _runtime;
    private readonly SubscriptionClient _subscriptions = new();
    private readonly DispatcherTimer _saveTimer;
    private readonly DispatcherTimer _statsTimer;
    private readonly DispatcherTimer _logTimer;
    private readonly Dispatcher _dispatcher = System.Windows.Application.Current.Dispatcher;
    private readonly BoundedLogBuffer _pendingLogs = new();
    private readonly CancellationTokenSource _lifetime = new();
    private int _logFlushScheduled;
    private bool _monitoring;
    private readonly Queue<double> _history = new(60);
    private readonly Queue<double> _uploadHistory = new(60);
    private CancellationTokenSource? _operation;
    private ProxyProfile? _selectedProfile;
    private DestinationRule? _selectedRule;
    private Subscription? _selectedSubscription;
    private bool _busy;
    private bool _connected;
    private bool _checking;
    private bool _statsBusy;
    private volatile bool _disposed;
    private string _notification = "Welcome to Nava. Import a server link to get started.";
    private string _status = "Disconnected";
    private string _checkResult = "Not checked";
    private string _download = "0 B";
    private string _upload = "0 B";
    private string _downloadRate = "0 B/s";
    private string _uploadRate = "0 B/s";
    private string _uptime = "00:00:00";
    private string _coreStatus = "Checking bundled cores…";
    private string _connectionCount = "0";
    private string _ruleValue = "";
    private int _ruleKind;
    private int _ruleAction;
    private long _lastDownload;
    private long _lastUpload;
    private DateTimeOffset? _lastStatsAt;
    private PointCollection _chart = [new(0, 98), new(700, 98)];
    private PointCollection _uploadChart = [new(0, 98), new(700, 98)];

    public ObservableCollection<ProxyProfile> Profiles { get; }
    public ObservableCollection<AppRule> Apps { get; }
    public ObservableCollection<DestinationRule> Rules { get; }
    public ObservableCollection<Subscription> Subscriptions { get; }
    public LogCollection Logs { get; } = [];
    public IReadOnlyList<string> RoutingModes { get; } = ["Only selected apps", "Everything except selected apps", "All traffic"];
    public IReadOnlyList<string> TunnelModes { get; } = ["TUN · per-app routing", "Local HTTP / SOCKS5 proxy"];
    public IReadOnlyList<string> RuleKinds { get; } = ["Domain + subdomains", "Exact domain", "IP / CIDR"];
    public IReadOnlyList<string> RuleActions { get; } = ["Tunnel", "Direct", "Block"];
    public ICommand ConnectCommand { get; }
    public ICommand TestCommand { get; }
    public ICommand CheckCommand { get; }
    public ICommand RemoveCommand { get; }
    public ICommand RemoveRuleCommand { get; }
    public ICommand AddRuleCommand { get; }
    public ICommand RefreshCommand { get; }
    public ICommand RemoveSubscriptionCommand { get; }
    public ICommand ClearLogsCommand { get; }
    public ICommand DiscordPresetCommand { get; }
    public event Action? ElevationRequested;

    public MainViewModel(SecureStore store, AppState state)
    {
        _store = store; _state = state;
        Profiles = new(state.Profiles); Apps = new(state.Apps); Rules = new(state.Rules); Subscriptions = new(state.Subscriptions);
        _selectedProfile = Profiles.FirstOrDefault(x => x.Id == state.Settings.SelectedProfileId) ?? Profiles.FirstOrDefault();
        _runtime = new(CoreRuntime.LocateBundle(AppContext.BaseDirectory), store.DirectoryPath);
        _runtime.Log += AddLog;
        _runtime.UnexpectedExit += message => OnUi(() => HandleUnexpectedExit(message));
        _saveTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(450) };
        _saveTimer.Tick += (_, _) => { _saveTimer.Stop(); Save(); };
        _statsTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _statsTimer.Tick += async (_, _) => await UpdateStatsAsync();
        _logTimer = new DispatcherTimer(DispatcherPriority.Background, _dispatcher) { Interval = TimeSpan.FromMilliseconds(250) };
        _logTimer.Tick += (_, _) =>
        {
            _logTimer.Stop();
            FlushLogs();
            Interlocked.Exchange(ref _logFlushScheduled, 0);
            if (_pendingLogs.HasPending) ScheduleLogFlush();
        };
        foreach (var app in Apps) app.PropertyChanged += AppChanged;
        foreach (var profile in Profiles) profile.PropertyChanged += ProfileChanged;
        Apps.CollectionChanged += CollectionChanged;
        Profiles.CollectionChanged += CollectionChanged;
        Rules.CollectionChanged += CollectionChanged;
        Subscriptions.CollectionChanged += CollectionChanged;
        ConnectCommand = new RelayCommand(() => _ = ToggleConnectionAsync(), () => !IsBusy && (IsConnected || SelectedProfile is not null));
        TestCommand = new RelayCommand(() => _ = TestProfilesAsync(), () => !IsBusy && Profiles.Count > 0);
        CheckCommand = new RelayCommand(() => _ = CheckAsync(), () => IsConnected && !_checking && !IsBusy);
        RemoveCommand = new RelayCommand(RemoveSelected, () => CanEdit && SelectedProfile is not null);
        RemoveRuleCommand = new RelayCommand(() => { if (SelectedRule is { } rule) Rules.Remove(rule); }, () => CanEdit && SelectedRule is not null);
        AddRuleCommand = new RelayCommand(AddRule, () => CanEdit && !string.IsNullOrWhiteSpace(RuleValue));
        RefreshCommand = new RelayCommand(() => _ = RefreshSubscriptionsAsync(), () => CanEdit && Subscriptions.Count > 0);
        RemoveSubscriptionCommand = new RelayCommand(RemoveSubscription, () => CanEdit && SelectedSubscription is not null);
        ClearLogsCommand = new RelayCommand(() => { _pendingLogs.Clear(); Logs.Clear(); });
        DiscordPresetCommand = new RelayCommand(ApplyDiscordPreset, () => CanEdit);
    }

    public async Task InitializeAsync()
    {
        try { await _runtime.VerifyBundleAsync(); CoreStatus = "Cores verified · ready"; AddLog("Official core bundle verified: sing-box 1.14.8 + Xray 26.11.9."); }
        catch (Exception ex) { CoreStatus = "Core bundle needs attention"; Notification = ex.Message; AddLog(ex.Message); }
    }
    public ProxyProfile? SelectedProfile
    {
        get => _selectedProfile;
        set { if (Set(ref _selectedProfile, value)) { _state.Settings.SelectedProfileId = value?.Id; Changed(nameof(SelectedName)); Changed(nameof(SelectedDetail)); ScheduleSave(); CommandManager.InvalidateRequerySuggested(); } }
    }
    public DestinationRule? SelectedRule { get => _selectedRule; set { Set(ref _selectedRule, value); CommandManager.InvalidateRequerySuggested(); } }
    public Subscription? SelectedSubscription { get => _selectedSubscription; set { Set(ref _selectedSubscription, value); CommandManager.InvalidateRequerySuggested(); } }
    public bool IsBusy { get => _busy; private set { if (Set(ref _busy, value)) { Changed(nameof(CanEdit)); Changed(nameof(CanChangeProxyDns)); Changed(nameof(ConnectLabel)); Changed(nameof(ConnectionHeadline)); Changed(nameof(IndicatorColor)); CommandManager.InvalidateRequerySuggested(); } } }
    public bool IsConnected { get => _connected; private set { if (Set(ref _connected, value)) { UpdateMonitoring(); Changed(nameof(CanEdit)); Changed(nameof(CanChangeProxyDns)); Changed(nameof(ConnectLabel)); Changed(nameof(ConnectColor)); Changed(nameof(ConnectionHeadline)); Changed(nameof(ConnectionHint)); Changed(nameof(IndicatorColor)); CommandManager.InvalidateRequerySuggested(); } } }
    public bool CanEdit => !IsBusy && !IsConnected;
    public string ConnectLabel => IsBusy ? "Please wait…" : IsConnected ? "Disconnect" : "Connect";
    public string ConnectColor => IsConnected ? "#FF9AAB" : "#A5F3CD";
    public string IndicatorColor => IsBusy ? "#C4B5FD" : IsConnected ? "#A5F3CD" : "#9AA9BF";
    public string ConnectionHeadline => IsBusy ? "Finding your route…" : IsConnected ? "Your route is active." : "A world of possibilities.\nYour own connection.";
    public string ConnectionHint => IsConnected ? "Your routing rules are active. Check connectivity below to verify internet access." : "Choose a server, set your routing rules, and connect when you're ready.";
    public string SelectedName => SelectedProfile?.Name ?? "No server selected";
    public string SelectedDetail => SelectedProfile is { } p ? $"{p.ProtocolLabel}  /  {p.Subtitle}" : "Add a share link or a subscription to begin.";
    public string ProfileCount => Profiles.Count.ToString();
    public string AppVersion => typeof(MainViewModel).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "1.0.0";
    public string VersionLabel => "VERSION " + AppVersion;
    public bool NoProfiles => Profiles.Count == 0;
    public string SelectedAppsCount => Apps.Count(x => x.Enabled).ToString();
    public string SelectedAppsSummary => Apps.Any(x => x.Enabled) ? string.Join(", ", Apps.Where(x => x.Enabled).Select(x => x.Name)) : "No apps selected";
    public string RoutingSummary => _state.Settings.RoutingMode switch { RoutingMode.OnlySelected => "Only selected apps use the tunnel. Everything else connects directly.", RoutingMode.ExceptSelected => "Selected apps connect directly. Everything else uses the tunnel.", _ => "All supported TCP / UDP traffic uses the tunnel." };
    public string RoutingLabel => RoutingModes[RoutingIndex];
    public string ModeLabel => _state.Settings.TunnelMode == TunnelMode.Tun ? "TUN MODE" : "LOCAL PROXY";
    public string AdminLabel => CoreRuntime.IsAdministrator() ? "Administrator" : "Standard user · TUN asks for elevation";
    public string LocalProxyLabel => $"127.0.0.1:{_state.Settings.ProxyPort}";
    public string DataDirectory => _store.DirectoryPath;
    public string Notification { get => _notification; set => Set(ref _notification, value); }
    public string Status { get => _status; private set => Set(ref _status, value); }
    public string CheckResult { get => _checkResult; private set => Set(ref _checkResult, value); }
    public string Download { get => _download; private set => Set(ref _download, value); }
    public string Upload { get => _upload; private set => Set(ref _upload, value); }
    public string DownloadRate { get => _downloadRate; private set => Set(ref _downloadRate, value); }
    public string UploadRate { get => _uploadRate; private set => Set(ref _uploadRate, value); }
    public string Uptime { get => _uptime; private set => Set(ref _uptime, value); }
    public string CoreStatus { get => _coreStatus; private set => Set(ref _coreStatus, value); }
    public string ConnectionCount { get => _connectionCount; private set => Set(ref _connectionCount, value); }
    public PointCollection Chart { get => _chart; private set => Set(ref _chart, value); }
    public PointCollection UploadChart { get => _uploadChart; private set => Set(ref _uploadChart, value); }
    public string RuleValue { get => _ruleValue; set { Set(ref _ruleValue, value); CommandManager.InvalidateRequerySuggested(); } }
    public int RuleKindIndex { get => _ruleKind; set => Set(ref _ruleKind, value); }
    public int RuleActionIndex { get => _ruleAction; set => Set(ref _ruleAction, value); }
    public int RoutingIndex
    {
        get => (int)_state.Settings.RoutingMode;
        set { if (!CanEdit || value is < 0 or > 2) return; _state.Settings.RoutingMode = (RoutingMode)value; Changed(); Changed(nameof(RoutingSummary)); Changed(nameof(RoutingLabel)); Changed(nameof(CanChangeProxyDns)); ScheduleSave(); }
    }
    public int TunnelIndex
    {
        get => (int)_state.Settings.TunnelMode;
        set { if (!CanEdit || value is < 0 or > 1) return; _state.Settings.TunnelMode = (TunnelMode)value; if (value == 1) RoutingIndex = 2; Changed(); Changed(nameof(ModeLabel)); ScheduleSave(); }
    }
    public bool BypassLan { get => _state.Settings.BypassLan; set { _state.Settings.BypassLan = value; Changed(); ScheduleSave(); } }
    public bool ProxyDns { get => _state.Settings.ProxyDns; set { _state.Settings.ProxyDns = value; Changed(); ScheduleSave(); } }
    public bool CanChangeProxyDns => CanEdit && _state.Settings.RoutingMode == RoutingMode.All;
    public bool MinimizeToTray { get => _state.Settings.MinimizeToTray; set { _state.Settings.MinimizeToTray = value; Changed(); ScheduleSave(); } }
    public string ProxyPort
    {
        get => _state.Settings.ProxyPort.ToString();
        set { if (int.TryParse(value, out var port) && port is >= 1024 and <= 65535) { _state.Settings.ProxyPort = port; Changed(); Changed(nameof(LocalProxyLabel)); ScheduleSave(); } else Notification = "Local port must be a number from 1024 to 65535."; }
    }

    public void ImportText(string input)
    {
        if (!CanEdit) return;
        try
        {
            var result = ShareLinkParser.Parse(input);
            var added = AddProfiles(result.Profiles);
            SelectedProfile ??= Profiles.FirstOrDefault();
            Notification = added > 0 ? $"Imported {added} server(s). Select a server, choose your apps, then Connect." : "No new servers were imported (duplicates are skipped).";
            foreach (var issue in result.Issues) AddLog($"Import line {issue.Line}: {issue.Message}");
            if (result.Issues.Count > 0) Notification = $"Imported {added}; {result.Issues.Count} issue(s). {result.Issues[0].Message}";
            Save();
        }
        catch (Exception ex) { NotifyError(ex); }
    }
    private int AddProfiles(IEnumerable<ProxyProfile> profiles)
    {
        var added = 0;
        foreach (var profile in profiles)
        {
            if (Profiles.Any(x => x.OutboundJson == profile.OutboundJson && x.SubscriptionId == profile.SubscriptionId)) continue;
            Profiles.Add(profile); added++;
        }
        return added;
    }
    public async Task AddSubscriptionAsync(string url, string name)
    {
        if (!CanEdit) return;
        IsBusy = true;
        try
        {
            Notification = "Fetching subscription securely…";
            var result = await _subscriptions.FetchAsync(url, _lifetime.Token);
            if (result.Profiles.Count == 0) throw new FormatException(result.Issues.FirstOrDefault()?.Message ?? "Subscription contains no supported servers.");
            var subscription = new Subscription { Name = string.IsNullOrWhiteSpace(name) ? "Subscription" : name, Url = url.Trim(), LastUpdated = DateTimeOffset.Now };
            Subscriptions.Add(subscription);
            foreach (var profile in result.Profiles) profile.SubscriptionId = subscription.Id;
            var count = AddProfiles(result.Profiles);
            SelectedProfile ??= Profiles.FirstOrDefault();
            Notification = $"Added {count} server(s) from {subscription.Name}.";
            foreach (var issue in result.Issues) AddLog("Subscription import: " + issue.Message);
            Save();
        }
        catch (Exception ex) { NotifyError(ex); }
        finally { IsBusy = false; }
    }
    private async Task RefreshSubscriptionsAsync()
    {
        if (!CanEdit) return;
        IsBusy = true;
        try
        {
            foreach (var subscription in Subscriptions.ToList())
            {
                Notification = $"Refreshing {subscription.Name}…";
                var result = await _subscriptions.FetchAsync(subscription.Url, _lifetime.Token);
                // A malformed subscription never replaces working profiles.
                if (result.Profiles.Count == 0 || result.Issues.Count > 0)
                    throw new FormatException("Subscription could not be fully parsed; existing servers were kept. " + result.Issues.FirstOrDefault()?.Message);
                var selectedOutbound = SelectedProfile?.OutboundJson;
                foreach (var profile in Profiles.Where(x => x.SubscriptionId == subscription.Id).ToList()) Profiles.Remove(profile);
                foreach (var profile in result.Profiles) profile.SubscriptionId = subscription.Id;
                AddProfiles(result.Profiles);
                SelectedProfile = Profiles.FirstOrDefault(x => x.OutboundJson == selectedOutbound) ?? Profiles.FirstOrDefault();
                subscription.LastUpdated = DateTimeOffset.Now;
            }
            var copy = Subscriptions.ToList(); Subscriptions.Clear(); foreach (var item in copy) Subscriptions.Add(item);
            Notification = "Subscriptions updated."; Save();
        }
        catch (Exception ex) { NotifyError(ex); }
        finally { IsBusy = false; }
    }
    private void RemoveSubscription()
    {
        if (SelectedSubscription is not { } subscription) return;
        foreach (var profile in Profiles.Where(x => x.SubscriptionId == subscription.Id).ToList()) Profiles.Remove(profile);
        Subscriptions.Remove(subscription); SelectedProfile = Profiles.FirstOrDefault(); Save();
    }
    private void RemoveSelected() { if (SelectedProfile is { } profile) { Profiles.Remove(profile); SelectedProfile = Profiles.FirstOrDefault(); Save(); } }
    public void RenameSelected(string name) { if (SelectedProfile is not null && !string.IsNullOrWhiteSpace(name)) { SelectedProfile.Name = name.Trim(); Changed(nameof(SelectedName)); Save(); } }
    public void AddApp(string executablePath)
    {
        if (!CanEdit || !Path.IsPathFullyQualified(executablePath) || !executablePath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) return;
        if (Apps.Any(x => x.IsPath && string.Equals(x.Match, executablePath, StringComparison.OrdinalIgnoreCase))) { Notification = "That app is already listed."; return; }
        Apps.Add(new() { Name = Path.GetFileNameWithoutExtension(executablePath), Match = executablePath, IsPath = true, Enabled = true });
        Notification = "App added by exact executable path. Add helper executables too if the app uses them.";
    }
    public void RemoveApp(AppRule app) { if (CanEdit) Apps.Remove(app); }
    private void ApplyDiscordPreset()
    {
        TunnelIndex = 0; RoutingIndex = 0;
        foreach (var app in Apps) app.Enabled = false;
        foreach (var name in new[] { "Discord.exe", "DiscordCanary.exe", "DiscordPTB.exe" })
        {
            var app = Apps.FirstOrDefault(x => !x.IsPath && x.Match.Equals(name, StringComparison.OrdinalIgnoreCase));
            if (app is null) Apps.Add(new() { Name = Path.GetFileNameWithoutExtension(name), Match = name, Enabled = true }); else app.Enabled = true;
        }
        Notification = "Discord-only preset applied. Discord processes use the tunnel; other apps stay direct. Existing destination rules still take priority.";
    }
    private void AddRule()
    {
        try { var rule = new DestinationRule { Kind = (RuleKind)RuleKindIndex, Action = (RuleAction)RuleActionIndex, Value = RuleValue.Trim() }; ConfigurationBuilder.ValidateDestination(rule); Rules.Add(rule); RuleValue = ""; Notification = "Destination rule added. Rules are applied from top to bottom, before app selection."; }
        catch (Exception ex) { NotifyError(ex); }
    }
    private async Task ToggleConnectionAsync()
    {
        if (IsBusy) return;
        if (IsConnected)
        {
            IsBusy = true; Status = "Disconnecting…";
            try { _operation?.Cancel(); await _runtime.StopAsync(); IsConnected = false; Status = "Disconnected"; Notification = "Disconnected. Nava's TUN routes have been released."; }
            catch (Exception ex) { NotifyError(ex); }
            finally { IsBusy = false; }
            return;
        }
        if (SelectedProfile is null) return;
        if (_state.Settings.TunnelMode == TunnelMode.Tun && !CoreRuntime.IsAdministrator()) { Save(); ElevationRequested?.Invoke(); return; }
        IsBusy = true; Status = "Starting…"; CheckResult = "Not checked";
        _operation?.Dispose(); _operation = CancellationTokenSource.CreateLinkedTokenSource(_lifetime.Token);
        try
        {
            Save();
            await _runtime.StartAsync(SelectedProfile, _state.Settings, Apps.ToArray(), Rules.ToArray(), _operation.Token);
            if (_disposed) return;
            if (!_runtime.IsRunning) throw new InvalidOperationException("The network core stopped during startup. Check Diagnostics.");
            IsConnected = true; Status = _state.Settings.TunnelMode == TunnelMode.Tun ? (_runtime.IsIpv4OnlyTunnel ? "IPv4 tunnel active" : "Tunnel active") : "Proxy ready";
            _lastDownload = 0; _lastUpload = 0; _lastStatsAt = null; _history.Clear(); _uploadHistory.Clear();
            Chart = [new(0, 98), new(700, 98)]; UploadChart = [new(0, 98), new(700, 98)];
            Notification = _state.Settings.TunnelMode == TunnelMode.Tun ? "Tunnel active. Restart Discord (or reconnect its voice call) so existing sockets use the new route." : $"Proxy ready at {LocalProxyLabel}. Configure HTTP or SOCKS5 in your app; Windows system proxy is unchanged.";
            if (_runtime.IsIpv4OnlyTunnel) Notification = "The IPv4 tunnel is active. IPv6 is unavailable on this Windows configuration and is not captured. Restart Discord or reconnect its voice call.";
        }
        catch (Exception ex) { IsConnected = false; Status = "Connection failed"; NotifyError(ex); }
        finally { IsBusy = false; }
    }
    private void HandleUnexpectedExit(string message)
    {
        if (_disposed || _runtime.IsRunning) return;
        IsConnected = false; Status = "Core stopped"; Notification = message;
    }
    private async Task TestProfilesAsync()
    {
        IsBusy = true;
        try
        {
            Notification = "Testing TCP reachability. This does not verify proxy authentication or UDP.";
            using var concurrency = new SemaphoreSlim(6);
            await Task.WhenAll(Profiles.ToList().Select(async profile =>
            {
                await concurrency.WaitAsync(_lifetime.Token);
                try { profile.Latency = null; profile.TestStatus = "Testing…"; profile.Latency = await CoreRuntime.ProbeTcpAsync(profile, _lifetime.Token); }
                catch (Exception ex) when (ex is SocketException or OperationCanceledException) { profile.Latency = null; profile.TestStatus = "Unreachable"; }
                finally { concurrency.Release(); }
            }));
            Notification = "TCP tests complete. Use Check connection after connecting for an end-to-end HTTPS test.";
        }
        catch (Exception ex) { if (!_disposed) NotifyError(ex); }
        finally { IsBusy = false; }
    }
    private async Task CheckAsync()
    {
        _checking = true; CheckResult = "Checking…"; CommandManager.InvalidateRequerySuggested();
        try { var duration = await _runtime.CheckConnectivityAsync(_operation?.Token ?? default); CheckResult = $"Verified · {(int)duration.TotalMilliseconds} ms"; Notification = "HTTPS connectivity through the proxy is verified. This does not test every app or UDP voice traffic."; }
        catch (Exception ex) { CheckResult = "Check failed"; Notification = "Could not verify connectivity. Check the server and Diagnostics. " + SafeError(ex); AddLog(Notification); }
        finally { _checking = false; CommandManager.InvalidateRequerySuggested(); }
    }
    private async Task UpdateStatsAsync()
    {
        if (_disposed || _statsBusy || !IsConnected || !_monitoring) return;
        _statsBusy = true;
        try
        {
            Uptime = _runtime.ConnectedAt is { } started ? (DateTimeOffset.UtcNow - started).ToString(@"hh\:mm\:ss") : "00:00:00";
            var stats = await _runtime.GetStatsAsync(_lifetime.Token);
            if (stats is null || _disposed || !IsConnected || !_monitoring) return;
            var now = DateTimeOffset.UtcNow;
            var seconds = _lastStatsAt is { } last ? Math.Max(0.1, (now - last).TotalSeconds) : 1;
            var rate = Math.Max(0, stats.Download - _lastDownload) / seconds;
            var uploadRate = Math.Max(0, stats.Upload - _lastUpload) / seconds;
            Download = Bytes(stats.Download); Upload = Bytes(stats.Upload);
            DownloadRate = Bytes((long)rate) + "/s"; UploadRate = Bytes((long)uploadRate) + "/s";
            ConnectionCount = stats.Connections.ToString();
            _lastDownload = stats.Download; _lastUpload = stats.Upload; _lastStatsAt = now;
            _history.Enqueue(rate); while (_history.Count > 60) _history.Dequeue();
            _uploadHistory.Enqueue(uploadRate); while (_uploadHistory.Count > 60) _uploadHistory.Dequeue();
            var peak = Math.Max(1024, Math.Max(_history.DefaultIfEmpty().Max(), _uploadHistory.DefaultIfEmpty().Max()));
            Chart = BuildChart(_history, peak); UploadChart = BuildChart(_uploadHistory, peak);
        }
        catch (Exception ex) { if (!_disposed) AddLog("Statistics unavailable: " + SafeError(ex)); }
        finally { _statsBusy = false; }
    }
    private static PointCollection BuildChart(IEnumerable<double> samples, double peak)
    {
        var history = samples.ToArray();
        var points = new PointCollection { new(0, 98) };
        var start = 60 - history.Length;
        for (var index = 0; index < history.Length; index++) points.Add(new((start + index) * 700d / 59, 98 - history[index] / peak * 80));
        if (history.Length == 0) points.Add(new(700, 98));
        return points;
    }
    public static string Bytes(long size)
    {
        var value = (double)size; var units = new[] { "B", "KB", "MB", "GB", "TB" }; var index = 0;
        while (value >= 1024 && index < units.Length - 1) { value /= 1024; index++; }
        return $"{value:0.#} {units[index]}";
    }
    private void AppChanged(object? sender, PropertyChangedEventArgs args) { Changed(nameof(SelectedAppsCount)); Changed(nameof(SelectedAppsSummary)); ScheduleSave(); }
    private void ProfileChanged(object? sender, PropertyChangedEventArgs args) { if (args.PropertyName == nameof(ProxyProfile.Name)) ScheduleSave(); }
    private void CollectionChanged(object? sender, NotifyCollectionChangedEventArgs args)
    {
        if (args.NewItems is not null) foreach (var item in args.NewItems) { if (item is AppRule app) app.PropertyChanged += AppChanged; if (item is ProxyProfile profile) profile.PropertyChanged += ProfileChanged; }
        if (args.OldItems is not null) foreach (var item in args.OldItems) { if (item is AppRule app) app.PropertyChanged -= AppChanged; if (item is ProxyProfile profile) profile.PropertyChanged -= ProfileChanged; }
        Changed(nameof(ProfileCount)); Changed(nameof(NoProfiles)); Changed(nameof(SelectedAppsCount)); Changed(nameof(SelectedAppsSummary));
        ScheduleSave(); CommandManager.InvalidateRequerySuggested();
    }
    private void ScheduleSave() { if (!_disposed) { _saveTimer.Stop(); _saveTimer.Start(); } }
    public void Save()
    {
        _state.Profiles = Profiles.ToList(); _state.Apps = Apps.ToList(); _state.Rules = Rules.ToList(); _state.Subscriptions = Subscriptions.ToList();
        try { _store.Save(_state); } catch (Exception ex) { Notification = "Could not save settings: " + SafeError(ex); }
    }
    private void NotifyError(Exception ex) { Notification = SafeError(ex); AddLog(Notification); }
    private static string SafeError(Exception ex) => ex is OperationCanceledException ? "The operation timed out or was cancelled." : new LogSanitizer().Clean(ex.Message);
    private void AddLog(string text)
    {
        if (_disposed) return;
        _pendingLogs.Write($"{DateTime.Now:HH:mm:ss}  {_runtime.Sanitize(text)}");
        ScheduleLogFlush();
    }
    private void ScheduleLogFlush()
    {
        if (_disposed || _dispatcher.HasShutdownStarted || Interlocked.CompareExchange(ref _logFlushScheduled, 1, 0) != 0) return;
        _dispatcher.BeginInvoke(DispatcherPriority.Background, () => { if (!_disposed) _logTimer.Start(); });
    }
    private void FlushLogs() => Logs.AppendBatch(_pendingLogs.Drain());
    private void OnUi(Action action)
    {
        if (!_disposed && !_dispatcher.HasShutdownStarted) _dispatcher.BeginInvoke(() => { if (!_disposed) action(); });
    }
    public void SetMonitoring(bool enabled) { _monitoring = enabled; UpdateMonitoring(); }
    private void UpdateMonitoring() { _statsTimer.Stop(); if (IsConnected && _monitoring && !_disposed) _statsTimer.Start(); }
    public string ExportDiagnostics()
    {
        FlushLogs();
        return $"Nava {AppVersion} | {Environment.OSVersion}\n{CoreStatus}\nMode: {ModeLabel}; Routing: {RoutingLabel}\nStatus: {Status}\n\n" + string.Join(Environment.NewLine, Logs);
    }
    public async ValueTask DisposeAsync()
    {
        if (_disposed) return;
        _disposed = true;
        _operation?.Cancel(); _lifetime.Cancel();
        _saveTimer.Stop(); _statsTimer.Stop(); _logTimer.Stop();
        Save();
        await _runtime.DisposeAsync().ConfigureAwait(false);
        _subscriptions.Dispose(); _operation?.Dispose();
    }
    public void Dispose() => DisposeAsync().AsTask().GetAwaiter().GetResult();
}
