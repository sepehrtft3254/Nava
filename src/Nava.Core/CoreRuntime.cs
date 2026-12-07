using System.Collections.Concurrent;
using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

namespace Nava.Core;

public sealed partial class LogSanitizer
{
    private string[] _secrets = [];
    public void SetProfile(ProxyProfile profile)
    {
        var secrets = new List<string> { profile.Source };
        Collect(JsonNode.Parse(profile.OutboundJson), secrets);
        _secrets = secrets.Where(x => x.Length > 2).Distinct().ToArray();
    }
    private static void Collect(JsonNode? node, List<string> secrets)
    {
        if (node is JsonObject obj)
            foreach (var pair in obj)
                if (pair.Key is "id" or "uuid" or "password" or "auth_str" or "private_key" or "privateKey")
                { if (pair.Value?.ToString() is { Length: > 2 } value) secrets.Add(value); }
                else Collect(pair.Value, secrets);
        else if (node is JsonArray array) foreach (var item in array) Collect(item, secrets);
    }
    public string Clean(string value)
    {
        value = Ansi().Replace(value, "");
        foreach (var secret in _secrets) value = value.Replace(secret, "[redacted]", StringComparison.Ordinal);
        value = Link().Replace(value, "[private link]");
        value = Uuid().Replace(value, "[user id]");
        return value.Length > 1600 ? value[..1600] + "…" : value;
    }
    [GeneratedRegex(@"\x1B\[[0-?]*[ -/]*[@-~]")] private static partial Regex Ansi();
    [GeneratedRegex(@"(?i)(?:vless|vmess|trojan|ss|ssr|hysteria2?|hy2|tuic|anytls)://\S+")] private static partial Regex Link();
    [GeneratedRegex(@"(?i)\b[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\b")] private static partial Regex Uuid();
}

public sealed class CoreRuntime : IDisposable, IAsyncDisposable
{
    private readonly CoreBundle _bundle;
    private readonly string _dataRoot;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly List<NativeCoreProcess> _processes = [];
    private readonly LogSanitizer _sanitizer = new();
    private readonly ConcurrentQueue<string> _recent = new();
    private KillJob? _job;
    private string? _runDirectory;
    private HttpClient? _api;
    private volatile bool _stopping;
    private volatile bool _running;
    private volatile bool _disposed;
    private int _generation;
    private TaskCompletionSource<bool>? _startupFailed;
    public bool IsRunning => _running;
    public bool IsIpv4OnlyTunnel { get; private set; }
    public DateTimeOffset? ConnectedAt { get; private set; }
    public int LocalProxyPort { get; private set; }
    public event Action<string>? Log;
    public event Action<string>? UnexpectedExit;
    public CoreRuntime(CoreBundle bundle, string dataRoot) { _bundle = bundle; _dataRoot = dataRoot; }
    public static bool IsAdministrator() => new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
    public static CoreBundle LocateBundle(string baseDirectory) => new(Path.Combine(baseDirectory, "cores", "sing-box.exe"), Path.Combine(baseDirectory, "cores", "xray.exe"), Path.Combine(baseDirectory, "cores", "wintun.dll"));

    public async Task VerifyBundleAsync(CancellationToken cancellationToken = default)
    {
        var coreDirectory = Path.GetDirectoryName(_bundle.SingBox)!;
        var manifestPath = Path.Combine(coreDirectory, "manifest.json");
        if (!File.Exists(manifestPath)) throw new FileNotFoundException("Core manifest is missing. Extract the entire Nava package, including the cores folder.");
        var manifest = JsonNode.Parse(await File.ReadAllTextAsync(manifestPath, cancellationToken).ConfigureAwait(false))?.AsArray() ?? throw new FormatException("Invalid core manifest.");
        foreach (var path in new[] { _bundle.SingBox, _bundle.Xray, _bundle.Wintun })
        {
            if (!File.Exists(path)) throw new FileNotFoundException($"{Path.GetFileName(path)} is missing. Extract the entire package.");
            var expected = manifest.FirstOrDefault(x => x?["file"]?.ToString() == Path.GetFileName(path))?["sha256"]?.ToString();
            await using var stream = File.OpenRead(path);
            var hash = Convert.ToHexString(await SHA256.HashDataAsync(stream, cancellationToken).ConfigureAwait(false));
            if (expected is null || !hash.Equals(expected, StringComparison.OrdinalIgnoreCase)) throw new InvalidOperationException($"Integrity check failed for {Path.GetFileName(path)}. Re-extract a trusted package.");
        }
    }

    public async Task StartAsync(ProxyProfile profile, AppSettings settings, IEnumerable<AppRule> apps, IEnumerable<DestinationRule> rules, CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_running || _processes.Count > 0) throw new InvalidOperationException("Disconnect before starting another connection.");
            if (settings.TunnelMode == TunnelMode.Tun && !IsAdministrator()) throw new UnauthorizedAccessException("TUN needs administrator access. Relaunch Nava as administrator, then connect.");
            var selectedApps = apps.ToArray();
            var destinations = rules.ToArray();
            var tryIpv6 = CanConfigureTunIpv6();
            if (settings.TunnelMode == TunnelMode.Tun && !tryIpv6) Emit("IPv6 is disabled in Windows. Starting an IPv4-only tunnel.");
            try
            {
                for (var attempt = 0; attempt < 2; attempt++)
                {
                    try
                    {
                        await StartAttemptAsync(profile, settings, selectedApps, destinations, tryIpv6 && attempt == 0, cancellationToken).ConfigureAwait(false);
                        break;
                    }
                    catch (InvalidOperationException) when (attempt == 0 && tryIpv6 && settings.TunnelMode == TunnelMode.Tun &&
                        _recent.Any(line => line.Contains("configure tun interface: set ipv6 address:", StringComparison.OrdinalIgnoreCase)))
                    {
                        await Task.Run(StopInternal).ConfigureAwait(false);
                        Emit("Windows could not configure IPv6 on the TUN adapter. Retrying with IPv4 only; IPv6 traffic will not be captured by this tunnel.");
                    }
                }
            }
            catch { await Task.Run(StopInternal).ConfigureAwait(false); throw; }
        }
        finally { _gate.Release(); }
    }

    private async Task StartAttemptAsync(ProxyProfile profile, AppSettings settings, AppRule[] apps, DestinationRule[] rules, bool enableTunIpv6, CancellationToken cancellationToken)
    {
            Interlocked.Increment(ref _generation);
            _stopping = false;
            _startupFailed = new(TaskCreationOptions.RunContinuationsAsynchronously);
            while (_recent.TryDequeue(out _)) { }
            _sanitizer.SetProfile(profile);
            await VerifyBundleAsync(cancellationToken).ConfigureAwait(false);
            if (!IsPortAvailable(settings.ProxyPort)) throw new InvalidOperationException($"Port {settings.ProxyPort} is already in use. Choose another local port in Settings.");
            var bridgePort = FreePort(settings.ProxyPort);
            var apiPort = FreePort(settings.ProxyPort, bridgePort);
            string? endpoint = null;
            if (profile.Engine == ProxyEngine.Xray && !IPAddress.TryParse(profile.Host, out _))
            {
                Emit("Resolving the server before enabling TUN…");
                using var dnsTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                dnsTimeout.CancelAfter(TimeSpan.FromSeconds(10));
                var addresses = await Dns.GetHostAddressesAsync(profile.Host, dnsTimeout.Token).ConfigureAwait(false);
                endpoint = (addresses.FirstOrDefault(x => x.AddressFamily == AddressFamily.InterNetwork) ?? addresses.FirstOrDefault())?.ToString()
                    ?? throw new InvalidOperationException("The server hostname returned no IP address.");
            }
            // Windows can retain an adapter name briefly after its handle closes.
            // Each connection attempt owns a fresh adapter, including IPv4 retry.
            var directInterface = settings.TunnelMode == TunnelMode.Tun ? WindowsNetwork.FindDirectInterface() : null;
            if (directInterface is not null) Emit($"Direct traffic keeps the existing Windows internet interface: {directInterface}.");
            var configuration = ConfigurationBuilder.Build(profile, settings, apps, rules, new(settings.ProxyPort, bridgePort, apiPort), endpoint, enableTunIpv6, "Nava-" + Guid.NewGuid().ToString("N")[..8], directInterface);
            _runDirectory = Path.Combine(_dataRoot, "runtime", Guid.NewGuid().ToString("N"));
            WindowsProtection.SecureDirectory(_runDirectory);
            var singPath = Path.Combine(_runDirectory, "sing-box.json");
            await File.WriteAllTextAsync(singPath, configuration.SingBox, cancellationToken).ConfigureAwait(false);
            var xrayPath = Path.Combine(_runDirectory, "xray.json");
            if (configuration.Xray is not null) await File.WriteAllTextAsync(xrayPath, configuration.Xray, cancellationToken).ConfigureAwait(false);
            await ValidateFileAsync(_bundle.SingBox, ["check", "-c", singPath], cancellationToken).ConfigureAwait(false);
            if (configuration.Xray is not null) await ValidateFileAsync(_bundle.Xray, ["run", "-test", "-c", xrayPath], cancellationToken).ConfigureAwait(false);
            _job = new KillJob();
            if (configuration.Xray is not null)
            {
                var xray = StartChild(_bundle.Xray, ["run", "-c", xrayPath]);
                await WaitForPortAsync(bridgePort, xray, cancellationToken).ConfigureAwait(false);
            }
            _api = new HttpClient(new SocketsHttpHandler { UseProxy = false }) { BaseAddress = new Uri($"http://127.0.0.1:{apiPort}/"), Timeout = TimeSpan.FromSeconds(2) };
            _api.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", configuration.ApiSecret);
            var singbox = StartChild(_bundle.SingBox, ["run", "-c", singPath]);
            await WaitForCoreStartedAsync(singbox, cancellationToken).ConfigureAwait(false);
            await WaitForPortAsync(settings.ProxyPort, singbox, cancellationToken).ConfigureAwait(false);
            if (_processes.Any(x => x.HasExited) || _startupFailed!.Task.IsCompleted)
                throw new InvalidOperationException("A network core stopped during startup. " + string.Join(" ", _recent.TakeLast(6)));
            LocalProxyPort = settings.ProxyPort;
            ConnectedAt = DateTimeOffset.UtcNow;
            _running = true;
            IsIpv4OnlyTunnel = settings.TunnelMode == TunnelMode.Tun && !enableTunIpv6;
            Emit(settings.TunnelMode == TunnelMode.Tun ? (enableTunIpv6 ? "Tunnel started. New connections follow your routing rules." : "IPv4-only tunnel started. IPv6 traffic is not captured. New IPv4 connections follow your routing rules.") : $"Local HTTP / SOCKS5 proxy listening on 127.0.0.1:{settings.ProxyPort}.");
    }

    public async Task StopAsync()
    {
        await _gate.WaitAsync().ConfigureAwait(false);
        try { await Task.Run(StopInternal).ConfigureAwait(false); } finally { _gate.Release(); }
    }
    private void StopInternal()
    {
        _stopping = true;
        _running = false;
        IsIpv4OnlyTunnel = false;
        _startupFailed = null;
        ConnectedAt = null;
        LocalProxyPort = 0;
        _api?.Dispose(); _api = null;
        foreach (var process in _processes.AsEnumerable().Reverse())
        {
            try { process.StopGracefully(); } catch (InvalidOperationException) { } catch (Win32Exception) { }
            process.Dispose();
        }
        _processes.Clear();
        _job?.Dispose(); _job = null;
        if (_runDirectory is not null)
        {
            try { Directory.Delete(_runDirectory, true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            _runDirectory = null;
        }
    }

    private NativeCoreProcess StartChild(string executable, string[] arguments)
    {
        var generation = _generation;
        var process = NativeCoreProcess.Start(executable, arguments, _job!, line =>
        {
            if (!_stopping && generation == _generation) Emit(line);
        }, () =>
        {
            if (!_stopping && generation == _generation)
            {
                _startupFailed?.TrySetResult(false);
                _ = HandleCoreExitAsync(generation, executable);
            }
        });
        _processes.Add(process);
        return process;
    }
    private async Task HandleCoreExitAsync(int generation, string executable)
    {
        string? message = null;
        await _gate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (!_disposed && !_stopping && generation == _generation && _running)
            {
                message = $"{Path.GetFileName(executable)} stopped unexpectedly. The tunnel has been released; check Diagnostics.";
                await Task.Run(StopInternal).ConfigureAwait(false);
            }
        }
        finally { _gate.Release(); }
        if (message is not null) { Emit(message); UnexpectedExit?.Invoke(message); }
    }
    private async Task ValidateFileAsync(string executable, string[] arguments, CancellationToken cancellationToken)
    {
        using var process = new Process { StartInfo = StartInfo(executable, arguments) };
        if (!process.Start()) throw new InvalidOperationException("Could not validate the core configuration.");
        var output = process.StandardOutput.ReadToEndAsync(cancellationToken);
        var error = process.StandardError.ReadToEndAsync(cancellationToken);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(15));
        try { await process.WaitForExitAsync(timeout.Token).ConfigureAwait(false); }
        catch { try { process.Kill(true); } catch (InvalidOperationException) { } throw; }
        var result = await output.ConfigureAwait(false) + await error.ConfigureAwait(false);
        if (process.ExitCode != 0) throw new InvalidOperationException("Configuration rejected: " + _sanitizer.Clean(result));
    }
    private static ProcessStartInfo StartInfo(string executable, IEnumerable<string> arguments)
    {
        var info = new ProcessStartInfo(executable) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardError = true, RedirectStandardOutput = true,
            WorkingDirectory = Path.GetDirectoryName(executable)! };
        foreach (var argument in arguments) info.ArgumentList.Add(argument);
        info.Environment["NO_COLOR"] = "1";
        return info;
    }
    private async Task WaitForPortAsync(int port, NativeCoreProcess process, CancellationToken cancellationToken)
    {
        for (var i = 0; i < 80; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (process.HasExited) throw new InvalidOperationException("Core failed to start. " + string.Join(" ", _recent.TakeLast(4)));
            using var tcp = new TcpClient();
            try { await tcp.ConnectAsync(IPAddress.Loopback, port, cancellationToken).ConfigureAwait(false); return; } catch (SocketException) { }
            await Task.Delay(100, cancellationToken).ConfigureAwait(false);
        }
        throw new TimeoutException("Core startup timed out. Check Diagnostics for details.");
    }
    private async Task WaitForCoreStartedAsync(NativeCoreProcess process, CancellationToken cancellationToken)
    {
        var failed = _startupFailed!.Task;
        var deadline = Stopwatch.StartNew();
        while (deadline.Elapsed < TimeSpan.FromSeconds(20))
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (process.HasExited)
            {
                await process.OutputCompletion.WaitAsync(TimeSpan.FromSeconds(1), cancellationToken).ConfigureAwait(false);
                throw new InvalidOperationException("Core failed to start. " + string.Join(" ", _recent.TakeLast(6)));
            }
            if (failed.IsCompleted) throw new InvalidOperationException("Core failed to start. " + string.Join(" ", _recent.TakeLast(6)));
            // In the pinned sing-box build the authenticated API starts in the
            // final Started stage, after every inbound (including TUN) succeeds.
            // Readiness therefore works with warning-only logs.
            using var probeTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            probeTimeout.CancelAfter(TimeSpan.FromMilliseconds(500));
            try
            {
                using var response = await _api!.GetAsync("version", HttpCompletionOption.ResponseHeadersRead, probeTimeout.Token).ConfigureAwait(false);
                if (response.IsSuccessStatusCode) return;
            }
            catch (HttpRequestException) { }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested) { }
            await Task.Delay(100, cancellationToken).ConfigureAwait(false);
        }
        throw new TimeoutException("The network core did not confirm startup. " + string.Join(" ", _recent.TakeLast(4)));
    }
    public async Task<TrafficStats?> GetStatsAsync(CancellationToken cancellationToken = default)
    {
        var api = _api;
        if (!_running || api is null) return null;
        try
        {
            await using var stream = await api.GetStreamAsync("connections", cancellationToken).ConfigureAwait(false);
            using var document = await JsonDocument.ParseAsync(stream, cancellationToken: cancellationToken).ConfigureAwait(false);
            var root = document.RootElement;
            return new(root.GetProperty("downloadTotal").GetInt64(), root.GetProperty("uploadTotal").GetInt64(), 0, 0, root.GetProperty("connections").GetArrayLength());
        }
        catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException or ObjectDisposedException or JsonException or InvalidOperationException or KeyNotFoundException or IOException) { return null; }
    }
    public async Task<TimeSpan> CheckConnectivityAsync(CancellationToken cancellationToken = default)
    {
        if (!_running) throw new InvalidOperationException("Connect first.");
        using var handler = new HttpClientHandler { Proxy = new WebProxy($"http://127.0.0.1:{LocalProxyPort}"), UseProxy = true, AllowAutoRedirect = false };
        using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(12) };
        var stopwatch = Stopwatch.StartNew();
        using var response = await client.GetAsync("https://www.gstatic.com/generate_204", cancellationToken).ConfigureAwait(false);
        if (response.StatusCode != HttpStatusCode.NoContent) throw new HttpRequestException($"Connectivity check returned HTTP {(int)response.StatusCode}.");
        return stopwatch.Elapsed;
    }
    public static async Task<int> ProbeTcpAsync(ProxyProfile profile, CancellationToken cancellationToken = default)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(5));
        using var tcp = new TcpClient();
        var stopwatch = Stopwatch.StartNew();
        await tcp.ConnectAsync(profile.Host, profile.Port, timeout.Token).ConfigureAwait(false);
        return (int)stopwatch.ElapsedMilliseconds;
    }
    private void Emit(string message)
    {
        var clean = _sanitizer.Clean(message);
        _recent.Enqueue(clean);
        if (clean.Contains("FATAL", StringComparison.OrdinalIgnoreCase)) _startupFailed?.TrySetResult(false);
        while (_recent.Count > 25) _recent.TryDequeue(out _);
        Log?.Invoke(clean);
    }
    public static bool IsPortAvailable(int port)
    {
        if (port is < 1024 or > 65535) return false;
        var listener = new TcpListener(IPAddress.Loopback, port);
        try { listener.Start(); return true; } catch (SocketException) { return false; } finally { listener.Stop(); }
    }
    public static int FreePort(params int[] exclude)
    {
        for (var i = 0; i < 20; i++)
        {
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start(); var port = ((IPEndPoint)listener.LocalEndpoint).Port; listener.Stop();
            if (!exclude.Contains(port)) return port;
        }
        throw new InvalidOperationException("No local port is available.");
    }
    public string Sanitize(string text) => _sanitizer.Clean(text);
    private static bool CanConfigureTunIpv6()
    {
        if (!Socket.OSSupportsIPv6) return false;
        try
        {
            var value = Microsoft.Win32.Registry.GetValue(@"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters", "DisabledComponents", 0);
            // Bit 0x10 disables IPv6 on native/virtual non-transition interfaces.
            return value is not int disabled || (disabled & 0x10) == 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException) { return true; }
    }
    public async ValueTask DisposeAsync()
    {
        await _gate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_disposed) return;
            _disposed = true;
            await Task.Run(StopInternal).ConfigureAwait(false);
        }
        finally { _gate.Release(); }
    }
    public void Dispose() => DisposeAsync().AsTask().GetAwaiter().GetResult();
}

internal sealed class KillJob : IDisposable
{
    private readonly SafeFileHandle _handle;
    public KillJob()
    {
        _handle = CreateJobObject(IntPtr.Zero, null);
        if (_handle.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
        var info = new ExtendedLimit { Basic = new BasicLimit { LimitFlags = 0x2000 } };
        var size = Marshal.SizeOf<ExtendedLimit>();
        var pointer = Marshal.AllocHGlobal(size);
        try { Marshal.StructureToPtr(info, pointer, false); if (!SetInformationJobObject(_handle, 9, pointer, (uint)size)) throw new Win32Exception(Marshal.GetLastWin32Error()); }
        catch { _handle.Dispose(); throw; }
        finally { Marshal.FreeHGlobal(pointer); }
    }
    public void Assign(Process process) { if (!AssignProcessToJobObject(_handle, process.SafeHandle)) throw new Win32Exception(Marshal.GetLastWin32Error(), "Cannot attach the network core to the crash cleanup job."); }
    public void Dispose() => _handle.Dispose();
    [StructLayout(LayoutKind.Sequential)] private struct BasicLimit { public long PerProcessUserTime; public long PerJobUserTime; public uint LimitFlags; public UIntPtr MinimumWorkingSetSize; public UIntPtr MaximumWorkingSetSize; public uint ActiveProcessLimit; public UIntPtr Affinity; public uint PriorityClass; public uint SchedulingClass; }
    [StructLayout(LayoutKind.Sequential)] private struct IoCounters { public ulong ReadOps; public ulong WriteOps; public ulong OtherOps; public ulong ReadBytes; public ulong WriteBytes; public ulong OtherBytes; }
    [StructLayout(LayoutKind.Sequential)] private struct ExtendedLimit { public BasicLimit Basic; public IoCounters Io; public UIntPtr ProcessMemoryLimit; public UIntPtr JobMemoryLimit; public UIntPtr PeakProcessMemoryUsed; public UIntPtr PeakJobMemoryUsed; }
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern SafeFileHandle CreateJobObject(IntPtr attributes, string? name);
    [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool SetInformationJobObject(SafeFileHandle handle, int infoClass, IntPtr information, uint length);
    [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool AssignProcessToJobObject(SafeFileHandle job, SafeProcessHandle process);
}
