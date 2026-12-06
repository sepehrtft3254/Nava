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
    private readonly List<string> _secrets = [];
    public void SetProfile(ProxyProfile profile)
    {
        _secrets.Clear();
        _secrets.Add(profile.Source);
        Collect(JsonNode.Parse(profile.OutboundJson));
    }
    private void Collect(JsonNode? node)
    {
        if (node is JsonObject obj)
            foreach (var pair in obj)
                if (pair.Key is "id" or "uuid" or "password" or "auth_str" or "private_key" or "privateKey")
                { if (pair.Value?.ToString() is { Length: > 2 } value) _secrets.Add(value); }
                else Collect(pair.Value);
        else if (node is JsonArray array) foreach (var item in array) Collect(item);
    }
    public string Clean(string value)
    {
        value = Ansi().Replace(value, "");
        foreach (var secret in _secrets.Where(x => x.Length > 2)) value = value.Replace(secret, "[redacted]", StringComparison.Ordinal);
        value = Link().Replace(value, "[private link]");
        value = Uuid().Replace(value, "[user id]");
        return value.Length > 1600 ? value[..1600] + "…" : value;
    }
    [GeneratedRegex(@"\x1B\[[0-?]*[ -/]*[@-~]")] private static partial Regex Ansi();
    [GeneratedRegex(@"(?i)(?:vless|vmess|trojan|ss|ssr|hysteria2?|hy2|tuic|anytls)://\S+")] private static partial Regex Link();
    [GeneratedRegex(@"(?i)\b[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\b")] private static partial Regex Uuid();
}

public sealed class CoreRuntime : IDisposable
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
    private bool _stopping;
    private bool _running;
    public bool IsRunning => _running;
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
        var manifest = JsonNode.Parse(await File.ReadAllTextAsync(manifestPath, cancellationToken))?.AsArray() ?? throw new FormatException("Invalid core manifest.");
        foreach (var path in new[] { _bundle.SingBox, _bundle.Xray, _bundle.Wintun })
        {
            if (!File.Exists(path)) throw new FileNotFoundException($"{Path.GetFileName(path)} is missing. Extract the entire package.");
            var expected = manifest.FirstOrDefault(x => x?["file"]?.ToString() == Path.GetFileName(path))?["sha256"]?.ToString();
            await using var stream = File.OpenRead(path);
            var hash = Convert.ToHexString(await SHA256.HashDataAsync(stream, cancellationToken));
            if (expected is null || !hash.Equals(expected, StringComparison.OrdinalIgnoreCase)) throw new InvalidOperationException($"Integrity check failed for {Path.GetFileName(path)}. Re-extract a trusted package.");
        }
    }

    public async Task StartAsync(ProxyProfile profile, AppSettings settings, IEnumerable<AppRule> apps, IEnumerable<DestinationRule> rules, CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            if (_running || _processes.Count > 0) throw new InvalidOperationException("Disconnect before starting another connection.");
            if (settings.TunnelMode == TunnelMode.Tun && !IsAdministrator()) throw new UnauthorizedAccessException("TUN needs administrator access. Relaunch Nava as administrator, then connect.");
            _stopping = false;
            while (_recent.TryDequeue(out _)) { }
            _sanitizer.SetProfile(profile);
            await VerifyBundleAsync(cancellationToken);
            if (!IsPortAvailable(settings.ProxyPort)) throw new InvalidOperationException($"Port {settings.ProxyPort} is already in use. Choose another local port in Settings.");
            var bridgePort = FreePort(settings.ProxyPort);
            var apiPort = FreePort(settings.ProxyPort, bridgePort);
            string? endpoint = null;
            if (profile.Engine == ProxyEngine.Xray && !IPAddress.TryParse(profile.Host, out _))
            {
                Emit("Resolving the server before enabling TUN…");
                using var dnsTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                dnsTimeout.CancelAfter(TimeSpan.FromSeconds(10));
                var addresses = await Dns.GetHostAddressesAsync(profile.Host, dnsTimeout.Token);
                endpoint = (addresses.FirstOrDefault(x => x.AddressFamily == AddressFamily.InterNetwork) ?? addresses.FirstOrDefault())?.ToString()
                    ?? throw new InvalidOperationException("The server hostname returned no IP address.");
            }
            var configuration = ConfigurationBuilder.Build(profile, settings, apps, rules, new(settings.ProxyPort, bridgePort, apiPort), endpoint);
            _runDirectory = Path.Combine(_dataRoot, "runtime", Guid.NewGuid().ToString("N"));
            WindowsProtection.SecureDirectory(_runDirectory);
            var singPath = Path.Combine(_runDirectory, "sing-box.json");
            await File.WriteAllTextAsync(singPath, configuration.SingBox, cancellationToken);
            var xrayPath = Path.Combine(_runDirectory, "xray.json");
            if (configuration.Xray is not null) await File.WriteAllTextAsync(xrayPath, configuration.Xray, cancellationToken);
            await ValidateFileAsync(_bundle.SingBox, ["check", "-c", singPath], cancellationToken);
            if (configuration.Xray is not null) await ValidateFileAsync(_bundle.Xray, ["run", "-test", "-c", xrayPath], cancellationToken);
            _job = new KillJob();
            if (configuration.Xray is not null)
            {
                var xray = StartChild(_bundle.Xray, ["run", "-c", xrayPath]);
                await WaitForPortAsync(bridgePort, xray, cancellationToken);
            }
            var singbox = StartChild(_bundle.SingBox, ["run", "-c", singPath]);
            await WaitForPortAsync(settings.ProxyPort, singbox, cancellationToken);
            _api = new HttpClient(new SocketsHttpHandler { UseProxy = false }) { BaseAddress = new Uri($"http://127.0.0.1:{apiPort}/"), Timeout = TimeSpan.FromSeconds(2) };
            _api.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", configuration.ApiSecret);
            LocalProxyPort = settings.ProxyPort;
            ConnectedAt = DateTimeOffset.UtcNow;
            _running = true;
            Emit(settings.TunnelMode == TunnelMode.Tun ? "Tunnel started. New connections follow your routing rules." : $"Local HTTP / SOCKS5 proxy listening on 127.0.0.1:{settings.ProxyPort}.");
        }
        catch { StopInternal(); throw; }
        finally { _gate.Release(); }
    }

    public async Task StopAsync()
    {
        await _gate.WaitAsync();
        try { await Task.Run(StopInternal); } finally { _gate.Release(); }
    }
    private void StopInternal()
    {
        _stopping = true;
        _running = false;
        ConnectedAt = null;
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
        var process = NativeCoreProcess.Start(executable, arguments, _job!, Emit, () =>
        {
            if (!_stopping)
            {
                _running = false;
                UnexpectedExit?.Invoke($"{Path.GetFileName(executable)} stopped unexpectedly. Disconnect and check Diagnostics.");
            }
        });
        _processes.Add(process);
        return process;
    }
    private async Task ValidateFileAsync(string executable, string[] arguments, CancellationToken cancellationToken)
    {
        using var process = new Process { StartInfo = StartInfo(executable, arguments) };
        if (!process.Start()) throw new InvalidOperationException("Could not validate the core configuration.");
        var output = process.StandardOutput.ReadToEndAsync(cancellationToken);
        var error = process.StandardError.ReadToEndAsync(cancellationToken);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(15));
        try { await process.WaitForExitAsync(timeout.Token); }
        catch { try { process.Kill(true); } catch (InvalidOperationException) { } throw; }
        var result = await output + await error;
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
            try { await tcp.ConnectAsync(IPAddress.Loopback, port, cancellationToken); return; } catch (SocketException) { }
            await Task.Delay(100, cancellationToken);
        }
        throw new TimeoutException("Core startup timed out. Check Diagnostics for details.");
    }
    public async Task<TrafficStats?> GetStatsAsync(CancellationToken cancellationToken = default)
    {
        var api = _api;
        if (!_running || api is null) return null;
        try
        {
            var root = JsonNode.Parse(await api.GetStringAsync("connections", cancellationToken));
            return new(root?["downloadTotal"]?.GetValue<long>() ?? 0, root?["uploadTotal"]?.GetValue<long>() ?? 0, 0, 0, (root?["connections"] as JsonArray)?.Count ?? 0);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or ObjectDisposedException or JsonException) { return null; }
    }
    public async Task<TimeSpan> CheckConnectivityAsync(CancellationToken cancellationToken = default)
    {
        if (!_running) throw new InvalidOperationException("Connect first.");
        using var handler = new HttpClientHandler { Proxy = new WebProxy($"http://127.0.0.1:{LocalProxyPort}"), UseProxy = true, AllowAutoRedirect = false };
        using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(12) };
        var stopwatch = Stopwatch.StartNew();
        using var response = await client.GetAsync("https://www.gstatic.com/generate_204", cancellationToken);
        if (response.StatusCode != HttpStatusCode.NoContent) throw new HttpRequestException($"Connectivity check returned HTTP {(int)response.StatusCode}.");
        return stopwatch.Elapsed;
    }
    public static async Task<int> ProbeTcpAsync(ProxyProfile profile, CancellationToken cancellationToken = default)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(5));
        using var tcp = new TcpClient();
        var stopwatch = Stopwatch.StartNew();
        await tcp.ConnectAsync(profile.Host, profile.Port, timeout.Token);
        return (int)stopwatch.ElapsedMilliseconds;
    }
    private void Emit(string message)
    {
        var clean = _sanitizer.Clean(message);
        _recent.Enqueue(clean);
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
    public void Dispose() { StopInternal(); _gate.Dispose(); }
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
