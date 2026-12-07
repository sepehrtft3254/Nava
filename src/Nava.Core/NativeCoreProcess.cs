using System.ComponentModel;
using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Text;

namespace Nava.Core;

// Each core gets a hidden console so CTRL+C reaches Go's signal handler and its
// TUN cleanup. The process starts suspended and joins the kill-on-close job first.
internal sealed class NativeCoreProcess : IDisposable
{
    private readonly Process _process;
    private readonly AnonymousPipeServerStream _output;
    private readonly AnonymousPipeServerStream _error;
    private readonly Task _outputPump;
    private readonly Task _errorPump;
    public Task OutputCompletion { get; }
    public bool HasExited => _process.HasExited;
    private NativeCoreProcess(Process process, AnonymousPipeServerStream output, AnonymousPipeServerStream error, Action<string> log, Action exited)
    {
        _process = process; _output = output; _error = error;
        _process.EnableRaisingEvents = true;
        _process.Exited += (_, _) => exited();
        _outputPump = PumpAsync(output, log);
        _errorPump = PumpAsync(error, log);
        OutputCompletion = Task.WhenAll(_outputPump, _errorPump);
    }
    public static NativeCoreProcess Start(string executable, string[] arguments, KillJob job, Action<string> log, Action exited)
    {
        var output = new AnonymousPipeServerStream(PipeDirection.In, HandleInheritability.Inheritable);
        var error = new AnonymousPipeServerStream(PipeDirection.In, HandleInheritability.Inheritable);
        var startup = new StartupInfo { Size = Marshal.SizeOf<StartupInfo>(), Flags = 0x101, ShowWindow = 0,
            StandardOutput = output.ClientSafePipeHandle.DangerousGetHandle(), StandardError = error.ClientSafePipeHandle.DangerousGetHandle() };
        var command = new StringBuilder(string.Join(" ", new[] { executable }.Concat(arguments).Select(QuoteArgument)));
        if (!CreateProcess(executable, command, IntPtr.Zero, IntPtr.Zero, true, 0x14, IntPtr.Zero, Path.GetDirectoryName(executable), ref startup, out var info))
        { output.Dispose(); error.Dispose(); throw new Win32Exception(Marshal.GetLastWin32Error(), "Could not launch the network core."); }
        Process? process = null;
        try
        {
            process = Process.GetProcessById((int)info.ProcessId);
            job.Assign(process);
            var result = new NativeCoreProcess(process, output, error, log, exited);
            output.DisposeLocalCopyOfClientHandle(); error.DisposeLocalCopyOfClientHandle();
            if (ResumeThread(info.Thread) == uint.MaxValue) throw new Win32Exception(Marshal.GetLastWin32Error());
            return result;
        }
        catch
        {
            try { process?.Kill(true); } catch (InvalidOperationException) { }
            process?.Dispose(); output.Dispose(); error.Dispose(); throw;
        }
        finally { CloseHandle(info.Process); CloseHandle(info.Thread); }
    }
    private static async Task PumpAsync(Stream stream, Action<string> log)
    {
        try
        {
            using var reader = new StreamReader(stream, Encoding.UTF8, true, 4096, leaveOpen: true);
            while (await reader.ReadLineAsync() is { } line) if (!string.IsNullOrWhiteSpace(line)) log(line);
        }
        catch (IOException) { }
        catch (ObjectDisposedException) { }
    }
    public void StopGracefully()
    {
        if (_process.HasExited) return;
        var attached = false;
        try
        {
            // Never broadcast to an existing caller's console (for example a CLI test).
            if (GetConsoleWindow() == IntPtr.Zero && AttachConsole((uint)_process.Id))
            {
                attached = true;
                SetConsoleCtrlHandler(IntPtr.Zero, true);
                GenerateConsoleCtrlEvent(0, 0);
                if (_process.WaitForExit(4000)) return;
            }
        }
        finally { if (attached) { FreeConsole(); SetConsoleCtrlHandler(IntPtr.Zero, false); } }
        if (!_process.HasExited) { _process.Kill(true); _process.WaitForExit(3000); }
    }
    public void Dispose()
    {
        _output.Dispose(); _error.Dispose();
        try { Task.WaitAll([_outputPump, _errorPump], 1000); } catch (AggregateException) { }
        _process.Dispose();
    }
    private static string QuoteArgument(string value)
    {
        if (value.Length > 0 && !value.Any(c => char.IsWhiteSpace(c) || c == '"')) return value;
        var result = new StringBuilder("\""); var slashes = 0;
        foreach (var character in value)
        {
            if (character == '\\') { slashes++; continue; }
            if (character == '"') result.Append('\\', slashes * 2 + 1).Append('"');
            else result.Append('\\', slashes).Append(character);
            slashes = 0;
        }
        return result.Append('\\', slashes * 2).Append('"').ToString();
    }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] private struct StartupInfo
    {
        public int Size; public string? Reserved; public string? Desktop; public string? Title;
        public int X; public int Y; public int XSize; public int YSize; public int XChars; public int YChars; public int FillAttribute;
        public int Flags; public short ShowWindow; public short ReservedBytes; public IntPtr ReservedPointer;
        public IntPtr StandardInput; public IntPtr StandardOutput; public IntPtr StandardError;
    }
    [StructLayout(LayoutKind.Sequential)] private struct ProcessInformation { public IntPtr Process; public IntPtr Thread; public uint ProcessId; public uint ThreadId; }
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "CreateProcessW")]
    [return: MarshalAs(UnmanagedType.Bool)] private static extern bool CreateProcess(string application, StringBuilder command, IntPtr processAttributes, IntPtr threadAttributes, [MarshalAs(UnmanagedType.Bool)] bool inheritHandles, uint flags, IntPtr environment, string? directory, ref StartupInfo startup, out ProcessInformation info);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern uint ResumeThread(IntPtr thread);
    [DllImport("kernel32.dll")] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32.dll")] private static extern IntPtr GetConsoleWindow();
    [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool AttachConsole(uint processId);
    [DllImport("kernel32.dll")] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool FreeConsole();
    [DllImport("kernel32.dll")] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool GenerateConsoleCtrlEvent(uint ctrlEvent, uint processGroupId);
    [DllImport("kernel32.dll")] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool SetConsoleCtrlHandler(IntPtr handler, [MarshalAs(UnmanagedType.Bool)] bool add);
}
