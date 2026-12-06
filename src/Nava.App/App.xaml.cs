using System.IO;
using System.Threading;
using System.Windows;
using System.Windows.Interop;
using System.Runtime.InteropServices;
using Nava.Core;
using Application = System.Windows.Application;
using MessageBox = System.Windows.MessageBox;

namespace Nava.App;

public partial class App : Application
{
    private Mutex? _instance;
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        _instance = new Mutex(true, @"Local\Nava-" + Environment.UserName + (e.Args.Contains("--demo") ? "-UI-Review" : ""), out var first);
        if (!first) { MessageBox.Show("Nava is already running. Open it from the system tray.", "Nava"); Shutdown(); return; }
        DispatcherUnhandledException += (_, args) => { MessageBox.Show("Nava encountered a problem.\n\n" + args.Exception.Message, "Nava", MessageBoxButton.OK, MessageBoxImage.Error); args.Handled = true; };
        var store = new SecureStore(e.Args.Contains("--demo") ? Path.Combine(Path.GetTempPath(), "Nava-UI-Review") : null);
        AppState state;
        try { state = store.Load(); }
        catch (Exception ex) when (ex is IOException or FormatException or System.Text.Json.JsonException or System.ComponentModel.Win32Exception)
        { MessageBox.Show("Saved settings could not be read. They will not be overwritten.\n\n" + ex.Message + "\n\nSettings: " + store.FilePath, "Nava", MessageBoxButton.OK, MessageBoxImage.Error); Shutdown(); return; }
        var viewModel = new MainViewModel(store, state);
        var window = new MainWindow(viewModel);
        MainWindow = window;
        window.Show();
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
