using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using System.Windows.Markup;
using System.Xml.Linq;
using Nava.App;
using Nava.Core;

internal static class Program
{
    [STAThread]
    private static void Main()
    {
        var app = new Application();
        var resources = XDocument.Load(Path.Combine(AppContext.BaseDirectory, "TestTheme.xaml")).Root!.Elements().Single().Elements().Single();
        resources.SetAttributeValue(XNamespace.Xmlns + "x", "http://schemas.microsoft.com/winfx/2006/xaml");
        app.Resources = (ResourceDictionary)XamlReader.Parse(resources.ToString());
        using var watchdog = new CancellationTokenSource();
        _ = Task.Run(async () => { try { await Task.Delay(TimeSpan.FromSeconds(45), watchdog.Token); Console.WriteLine("FAIL UI test timed out"); Environment.Exit(1); } catch (OperationCanceledException) { } });
        app.ShutdownMode = ShutdownMode.OnExplicitShutdown;
        app.DispatcherUnhandledException += (_, args) =>
        {
            Console.WriteLine("FAIL Dispatcher: " + args.Exception);
            args.Handled = true;
            Environment.Exit(1);
        };
        app.Dispatcher.BeginInvoke(async () =>
        {
            var root = Path.Combine(Path.GetTempPath(), "Nava-App-Tests-" + Guid.NewGuid().ToString("N"));
            MainViewModel? viewModel = null;
            MainWindow? window = null;
            try
            {
                viewModel = new MainViewModel(new SecureStore(root), new AppState { Settings = new() { MinimizeToTray = false } });
                window = new MainWindow(viewModel);
                window.Show();
                await Task.Delay(400);
                var pages = (System.Windows.Controls.Grid)window.FindName("Pages");
                var logs = (System.Windows.Controls.ListBox)window.FindName("LogList");
                var navigation = FindNavigation(window, "Diagnostics");
                navigation.IsChecked = true;
                await Task.Delay(100);
                var runtime = (CoreRuntime)typeof(MainViewModel).GetField("_runtime", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(viewModel)!;
                var emit = (Action<string>)typeof(CoreRuntime).GetMethod("Emit", BindingFlags.Instance | BindingFlags.NonPublic)!.CreateDelegate(typeof(Action<string>), runtime);
                var notifications = 0;
                viewModel.Logs.CollectionChanged += (_, _) => notifications++;
                // Identical messages and a rolling full buffer exercise recycling and scroll layout.
                for (var round = 0; round < 16; round++)
                {
                    await Task.Run(() => Parallel.For(0, 2000, line => emit("Repeated network diagnostic " + new string('x', line % 3 == 0 ? 1500 : 240))));
                    await Task.Delay(300);
                    if (viewModel.Logs.Count > 400) throw new Exception("Log memory is not bounded.");
                    window.UpdateLayout();
                    await Dispatcher.Yield(DispatcherPriority.ApplicationIdle);
                    FindNavigation(window, round % 2 == 0 ? "Overview" : "Diagnostics").IsChecked = true;
                    await Task.Delay(10);
                }
                navigation.IsChecked = true;
                window.UpdateLayout();
                if (!logs.IsVisible || pages.Children[4].Visibility != Visibility.Visible) throw new Exception("Diagnostics did not open.");
                if (notifications > 100) throw new Exception("Log batching still notifies the UI for individual messages.");
                Console.WriteLine($"PASS Diagnostics navigation under 32,000 log messages ({notifications} UI batches, {viewModel.Logs.Count} retained)");
                viewModel.ClearLogsCommand.Execute(null);
                emit("Last diagnostic before export");
                if (!viewModel.ExportDiagnostics().Contains("Last diagnostic before export")) throw new Exception("Export lost queued diagnostics.");
                Console.WriteLine("PASS Clear and export include pending diagnostics");
                await window.ExitAsync();
                window = null;
                viewModel = null;
                Console.WriteLine("PASS UI shutdown");
            }
            catch (Exception ex) { Console.WriteLine("FAIL " + ex); Environment.ExitCode = 1; }
            finally
            {
                if (window is not null) await window.ExitAsync();
                if (viewModel is not null) await viewModel.DisposeAsync();
                try { if (Directory.Exists(root)) Directory.Delete(root, true); } catch (IOException) { }
                app.Shutdown(Environment.ExitCode);
            }
        });
        app.Run();
        watchdog.Cancel();
    }

    private static RadioButton FindNavigation(MainWindow window, string name)
    {
        var root = (System.Windows.Controls.Grid)window.Content;
        var border = (Border)root.Children[0];
        var grid = (System.Windows.Controls.Grid)border.Child;
        var navigation = grid.Children.OfType<StackPanel>().Single(x => System.Windows.Controls.Grid.GetRow(x) == 1);
        return navigation.Children.OfType<RadioButton>().Single(x => System.Windows.Automation.AutomationProperties.GetName(x) == name);
    }
}
