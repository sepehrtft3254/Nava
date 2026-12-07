using System.IO;
using System.Threading;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Threading;
using System.Runtime.InteropServices;
using Nava.Core;
using Application = System.Windows.Application;
using MessageBox = System.Windows.MessageBox;

namespace Nava.App;

public partial class App : Application
{
    private Mutex? _instance;
    private bool _handlingFailure;
    private string? _dataDirectory;
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        _instance = new Mutex(true, @"Local\Nava-" + Environment.UserName + (e.Args.Contains("--demo") ? "-UI-Review" : ""), out var first);
        if (!first) { MessageBox.Show("Nava is already running. Open it from the system tray.", "Nava"); Shutdown(); return; }
        DispatcherUnhandledException += HandleDispatcherFailure;
        var store = new SecureStore(e.Args.Contains("--demo") ? Path.Combine(Path.GetTempPath(), "Nava-UI-Review") : null);
        _dataDirectory = store.DirectoryPath;
        AppState state;
        try { state = store.Load(); }
        catch (Exception ex) when (ex is IOException or FormatException or System.Text.Json.JsonException or System.ComponentModel.Win32Exception)
        { MessageBox.Show("Saved settings could not be read. They will not be overwritten.\n\n" + ex.Message + "\n\nSettings: " + store.FilePath, "Nava", MessageBoxButton.OK, MessageBoxImage.Error); Shutdown(); return; }
        var viewModel = new MainViewModel(store, state);
        var window = new MainWindow(viewModel);
        MainWindow = window;
        window.Show();
    }
    private async void HandleDispatcherFailure(object sender, DispatcherUnhandledExceptionEventArgs args)
    {
        args.Handled = true;
        if (_handlingFailure) return;
        _handlingFailure = true;
        ShutdownMode = ShutdownMode.OnExplicitShutdown;
        var report = _dataDirectory is null ? null : Path.Combine(_dataDirectory, "last-error.txt");
        try
        {
            if (report is not null)
            {
                Directory.CreateDirectory(_dataDirectory!);
                var sanitizer = new LogSanitizer();
                var lines = args.Exception.ToString().Split('\n').Take(80).Select(sanitizer.Clean);
                File.WriteAllText(report, DateTimeOffset.Now + "\n" + string.Join("\n", lines));
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { report = null; }
        try
        {
            if (MainWindow is MainWindow window) await window.ExitAsync();
            MessageBox.Show("Nava stopped after an unexpected error.\n\n" + (report is null ? "See Windows application events for details." : "Error report: " + report), "Nava", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally { Shutdown(1); }
    }
    protected override void OnExit(ExitEventArgs e) { _instance?.Dispose(); base.OnExit(e); }
    public static void DarkTitleBar(Window window)
    {
        var handle = new WindowInteropHelper(window).Handle;
        var enabled = 1;
        DwmSetWindowAttribute(handle, 20, ref enabled, sizeof(int));
        var color = 0x0017100D;
        DwmSetWindowAttribute(handle, 35, ref color, sizeof(int));
        var corners = 2;
        DwmSetWindowAttribute(handle, 33, ref corners, sizeof(int));
    }
    [DllImport("dwmapi.dll")] private static extern int DwmSetWindowAttribute(IntPtr window, int attribute, ref int value, int size);
}
