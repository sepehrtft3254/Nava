using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using Nava.Core;

internal static class TunIntegrationTests
{
    public static async Task<int> RunAsync(string projectRoot, string report)
    {
        var lines = new List<string>();
        void Pass(string text) { lock (lines) { lines.Add("PASS " + text); File.WriteAllLines(report, lines); } }
        try
        {
            if (!CoreRuntime.IsAdministrator()) throw new UnauthorizedAccessException("This test requires an administrator token.");
            Environment.SetEnvironmentVariable("DOTNET_ROOT", Path.GetFullPath(Path.Combine(RuntimeEnvironment.GetRuntimeDirectory(), "../../..")));
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(90));
            var selectedExe = Path.Combine(AppContext.BaseDirectory, "Nava.Tun.Selected.exe");
            var unselectedExe = Path.Combine(AppContext.BaseDirectory, "Nava.Tun.Unselected.exe");
            foreach (var file in new[] { selectedExe, unselectedExe }) File.Copy(Path.Combine(AppContext.BaseDirectory, "Nava.Tests.exe"), file, true);
            var directProbes = new List<(string Url, string Body)>();
            foreach (var probe in new[] { (Url: "http://www.msftconnecttest.com/connecttest.txt", Body: "Microsoft Connect Test"), (Url: "http://www.msftncsi.com/ncsi.txt", Body: "Microsoft NCSI") })
            {
                var result = await Worker(unselectedExe, ["--http-worker", probe.Url], timeout.Token);
                if (result.ExitCode == 0 && result.Output.Contains(probe.Body)) directProbes.Add(probe);
            }
            if (directProbes.Count == 0) throw new Exception("No direct internet baseline was available before enabling TUN.");
            Pass("Direct internet baseline before TUN: " + string.Join(", ", directProbes.Select(x => x.Url)));
            async Task VerifyDirect(string executable, string stage)
            {
                var failures = new List<string>();
                foreach (var probe in directProbes)
                {
                    var result = await Worker(executable, ["--http-worker", probe.Url], timeout.Token);
                    if (result.ExitCode == 0 && result.Output.Contains(probe.Body)) return;
                    failures.Add(probe.Url + ": " + result);
                }
                throw new Exception(stage + ": " + string.Join("; ", failures));
            }
            // The mock proxy serves test payloads, not the rest of the desktop.
            // Keep already-running apps direct during the ExceptSelected test.
            var desktopApps = Process.GetProcesses().Select(process => { using (process) return process.ProcessName + ".exe"; }).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
            await using var runtime = new CoreRuntime(CoreRuntime.LocateBundle(projectRoot), Path.Combine(Path.GetDirectoryName(report)!, "nava-tun-test-" + Guid.NewGuid().ToString("N")));
            runtime.Log += text => { lock (lines) { lines.Add(new LogSanitizer().Clean(text)); } };
            // Reuse the same runtime across routing changes and a third connect.
            foreach (var mode in new[] { RoutingMode.OnlySelected, RoutingMode.ExceptSelected, RoutingMode.OnlySelected })
            {
                await using var proxy = new EchoSocksProxy();
                var port = CoreRuntime.FreePort(proxy.Port);
                var profile = ShareLinkParser.ParseLink($"socks5://127.0.0.1:{proxy.Port}");
                var selectedApps = new List<AppRule> { new() { Name = "Selected test executable", Match = Path.GetFileName(selectedExe), Enabled = true } };
                if (mode == RoutingMode.ExceptSelected)
                    selectedApps.AddRange(desktopApps.Where(name => name != Path.GetFileName(unselectedExe)).Select(name => new AppRule { Name = name, Match = name, Enabled = true }));
                await runtime.StartAsync(profile, new() { RoutingMode = mode, ProxyPort = port, ProxyDns = true },
                    selectedApps, [], timeout.Token);
                Pass($"{mode}: actual TUN started, IPv4 fallback={runtime.IsIpv4OnlyTunnel}");
                var proxyWorker = mode == RoutingMode.OnlySelected ? selectedExe : unselectedExe;
                var directWorker = mode == RoutingMode.OnlySelected ? unselectedExe : selectedExe;
                // Benchmark/documentation addresses are deliberately covered by
                // the private-network bypass. Use a public destination here.
                var tcpRequest = Worker(proxyWorker, ["--http-worker", "http://1.1.1.1/"], timeout.Token);
                await Task.Delay(200, timeout.Token);
                var api = (HttpClient)typeof(CoreRuntime).GetField("_api", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!.GetValue(runtime)!;
                var connectionSnapshot = await api.GetStringAsync("connections", timeout.Token);
                var tcp = await tcpRequest;
                if (tcp.ExitCode != 0 || !tcp.Output.Contains("NAVA-TUN-PROXY")) throw new Exception($"{mode}: selected TCP did not traverse TUN and SOCKS: {tcp}; {connectionSnapshot}; SOCKS requests={proxy.ConnectRequests}");
                Pass($"{mode}: TCP follows the app's proxy route through Wintun");
                var udp = await Worker(proxyWorker, ["--udp-worker", "1.1.1.1", "4444"], timeout.Token);
                if (udp.ExitCode != 0 || !udp.Output.Contains("NAVA-TUN-UDP")) throw new Exception($"{mode}: UDP did not traverse TUN and SOCKS: {udp}");
                Pass($"{mode}: UDP follows the app's proxy route through Wintun");
                await VerifyDirect(directWorker, $"{mode}: direct application lost internet");
                Pass($"{mode}: direct app retains internet and Windows DNS");
                await proxy.DisposeAsync();
                var rejected = await Worker(proxyWorker, ["--http-worker", "http://1.1.1.1/"], timeout.Token);
                if (rejected.ExitCode != 17) throw new Exception($"{mode}: broken proxy fixture was not actually broken.");
                await VerifyDirect(directWorker, $"{mode}: dead proxy interrupted the direct app");
                Pass($"{mode}: dead proxy leaves the direct app online");
                var dns = await Worker(directWorker, ["--dns-worker", new Uri(directProbes[0].Url).Host], timeout.Token);
                if (dns.ExitCode != 0 || !dns.Output.Contains("NAVA-DNS-PASS")) throw new Exception($"{mode}: shared DNS failed with the proxy stopped: {dns}");
                Pass($"{mode}: fresh DNS query through TUN succeeds with proxy stopped");
                await runtime.StopAsync();
                if (!CoreRuntime.IsPortAvailable(port)) throw new Exception("TUN disconnect left the proxy listener open.");
                await VerifyDirect(directWorker, "Internet was not restored after disconnect");
                Pass($"{mode}: disconnect releases the adapter and preserves internet");
            }
            lock (lines) File.WriteAllLines(report, lines);
            return 0;
        }
        catch (Exception ex)
        {
            lock (lines) { lines.Add("FAIL " + new LogSanitizer().Clean(ex.ToString())); File.WriteAllLines(report, lines); }
            return 1;
        }
    }

    private static async Task<(int ExitCode, string Output)> Worker(string executable, string[] arguments, CancellationToken token)
    {
        using var process = new Process { StartInfo = new(executable) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true } };
        foreach (var argument in arguments) process.StartInfo.ArgumentList.Add(argument);
        process.Start();
        var output = process.StandardOutput.ReadToEndAsync(); var error = process.StandardError.ReadToEndAsync();
        try { await process.WaitForExitAsync(token); return (process.ExitCode, await output + await error); }
        finally { if (!process.HasExited) process.Kill(true); }
    }

    private sealed class EchoSocksProxy : IAsyncDisposable
    {
        private readonly CancellationTokenSource _stop = new();
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly UdpClient _udp = new(new IPEndPoint(IPAddress.Loopback, 0));
        private readonly ConcurrentBag<Task> _clients = [];
        private readonly Task _accept;
        private readonly Task _echo;
        private bool _disposed;
        private int _connectRequests;
        public int Port { get; }
        public int ConnectRequests => _connectRequests;

        public EchoSocksProxy()
        {
            _listener.Start(); Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _accept = AcceptAsync(); _echo = EchoAsync();
        }
        private async Task AcceptAsync()
        {
            try { while (!_stop.IsCancellationRequested) _clients.Add(ServeAsync(await _listener.AcceptTcpClientAsync(_stop.Token))); }
            catch (Exception ex) when (ex is OperationCanceledException or SocketException) { }
        }
        private async Task EchoAsync()
        {
            try
            {
                while (!_stop.IsCancellationRequested)
                {
                    var packet = await _udp.ReceiveAsync(_stop.Token);
                    await _udp.SendAsync(packet.Buffer, packet.RemoteEndPoint, _stop.Token);
                }
            }
            catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or SocketException) { }
        }
        private async Task ServeAsync(TcpClient client)
        {
            using (client)
            try
            {
                await using var stream = client.GetStream();
                var greeting = new byte[2]; await stream.ReadExactlyAsync(greeting, _stop.Token);
                await stream.ReadExactlyAsync(new byte[greeting[1]], _stop.Token);
                await stream.WriteAsync(new byte[] { 5, 0 }, _stop.Token);
                var header = new byte[4]; await stream.ReadExactlyAsync(header, _stop.Token);
                var length = header[3] switch { 1 => 4, 4 => 16, 3 => stream.ReadByte(), _ => throw new IOException("Invalid SOCKS address") };
                await stream.ReadExactlyAsync(new byte[length + 2], _stop.Token);
                var port = header[1] == 3 ? ((IPEndPoint)_udp.Client.LocalEndPoint!).Port : Port;
                if (header[1] == 1) Interlocked.Increment(ref _connectRequests);
                await stream.WriteAsync(new byte[] { 5, 0, 0, 1, 127, 0, 0, 1, (byte)(port >> 8), (byte)port }, _stop.Token);
                if (header[1] == 3) { var buffer = new byte[16]; while (await stream.ReadAsync(buffer, _stop.Token) != 0) { } return; }
                using var reader = new StreamReader(stream, Encoding.ASCII, false, 1024, leaveOpen: true);
                while (await reader.ReadLineAsync(_stop.Token) is { Length: > 0 }) { }
                const string body = "NAVA-TUN-PROXY";
                await stream.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n{body}"), _stop.Token);
            }
            catch (Exception ex) when (ex is IOException or OperationCanceledException or SocketException or ObjectDisposedException) { }
        }
        public async ValueTask DisposeAsync()
        {
            if (_disposed) return;
            _disposed = true; _stop.Cancel(); _listener.Stop(); _udp.Dispose();
            await Task.WhenAll(_accept, _echo);
            await Task.WhenAll(_clients);
        }
    }
}
