using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Collections.Specialized;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;
using Microsoft.Win32;
using Nava.Core;
using MessageBox = System.Windows.MessageBox;

namespace Nava.App;

public partial class MainWindow : Window
{
    private readonly MainViewModel _viewModel;
    private readonly System.Windows.Forms.NotifyIcon _tray;
    private bool _exiting;
    private bool _trayNoticeShown;
    private bool _shutdownComplete;
    private Task? _shutdownTask;
    private DispatcherOperation? _logScroll;
    private ScrollViewer? _logViewer;
    private bool _followLogs = true;
    private int _pageIndex;
    public MainWindow(MainViewModel viewModel)
    {
        _viewModel = viewModel;
        InitializeComponent();
        DataContext = viewModel;
        using var iconStream = System.Windows.Application.GetResourceStream(new Uri("pack://application:,,,/Assets/Nava.ico")).Stream;
        _tray = new System.Windows.Forms.NotifyIcon { Text = "Nava · Your traffic. Your rules.", Icon = new System.Drawing.Icon(iconStream, 32, 32), Visible = true };
        var menu = new System.Windows.Forms.ContextMenuStrip
        {
            Renderer = new System.Windows.Forms.ToolStripProfessionalRenderer(new TrayMenuColors()),
            ForeColor = System.Drawing.Color.FromArgb(242, 245, 251),
            ShowImageMargin = false,
            Padding = new System.Windows.Forms.Padding(5)
        };
        menu.Items.Add("Open Nava", null, (_, _) => Dispatcher.Invoke(Restore));
        menu.Items.Add("Disconnect", null, (_, _) => Dispatcher.Invoke(() => { if (_viewModel.IsConnected) _viewModel.ConnectCommand.Execute(null); }));
        menu.Items.Add(new System.Windows.Forms.ToolStripSeparator());
        menu.Items.Add("Exit", null, (_, _) => Dispatcher.Invoke(() => { _exiting = true; Close(); }));
        _tray.ContextMenuStrip = menu;
        _tray.DoubleClick += (_, _) => Dispatcher.Invoke(Restore);
        _viewModel.ElevationRequested += Elevate;
        _viewModel.PropertyChanged += (_, args) =>
        {
            if (args.PropertyName == nameof(MainViewModel.Status)) _tray.Text = "Nava · " + _viewModel.Status;
        };
        _viewModel.Logs.CollectionChanged += LogsChanged;
        LogList.IsVisibleChanged += (_, _) => { if (LogList.IsVisible) ScheduleLogScroll(); };
        LogList.AddHandler(ScrollViewer.ScrollChangedEvent, new ScrollChangedEventHandler((_, args) =>
        {
            if (args.ExtentHeightChange == 0 && args.VerticalChange != 0 && args.OriginalSource is ScrollViewer viewer)
                _followLogs = viewer.VerticalOffset >= viewer.ScrollableHeight - 20;
        }));
        IsVisibleChanged += (_, _) => UpdateMonitoring();
    }
    private void LogsChanged(object? sender, NotifyCollectionChangedEventArgs args) => ScheduleLogScroll();
    private void ScheduleLogScroll()
    {
        if (_exiting || !LogList.IsVisible || !_followLogs || _logScroll?.Status == DispatcherOperationStatus.Pending) return;
        _logScroll = Dispatcher.BeginInvoke(DispatcherPriority.ContextIdle, () =>
        {
            if (_exiting || !LogList.IsVisible || !_followLogs) return;
            _logViewer ??= FindScrollViewer(LogList);
            _logViewer?.ScrollToEnd();
        });
    }
    private static ScrollViewer? FindScrollViewer(DependencyObject parent)
    {
        if (parent is ScrollViewer viewer) return viewer;
        for (var index = 0; index < VisualTreeHelper.GetChildrenCount(parent); index++)
            if (FindScrollViewer(VisualTreeHelper.GetChild(parent, index)) is { } child) return child;
        return null;
    }
    private void UpdateMonitoring() => _viewModel.SetMonitoring(IsVisible && WindowState != WindowState.Minimized && _pageIndex == 0 && !_exiting);
    private void Restore() { Show(); WindowState = WindowState.Normal; Activate(); }
    private void Window_SourceInitialized(object? sender, EventArgs e) => App.DarkTitleBar(this);
    private async void Window_Loaded(object sender, RoutedEventArgs e) => await _viewModel.InitializeAsync();
    private void Navigate(object sender, RoutedEventArgs e)
    {
        if (Pages is null || sender is not RadioButton { Tag: string tag } || !int.TryParse(tag, out var index)) return;
        for (var page = 0; page < Pages.Children.Count; page++) Pages.Children[page].Visibility = page == index ? Visibility.Visible : Visibility.Collapsed;
        _pageIndex = index;
        UpdateMonitoring();
        var titles = new[] { "Connection overview", "Your servers", "Split tunneling", "Destination rules", "Diagnostics", "Settings" };
        var subtitles = new[] { "A quieter connection. Built around you.", "Your servers and subscriptions, in one place.", "Choose exactly what goes through the tunnel.", "Fine-tune domains and IP addresses.", "Real events. Clear answers.", "Small details. A better experience." };
        PageTitle.Text = titles[index]; PageSubtitle.Text = subtitles[index];
    }
    private void ShowServers(object sender, RoutedEventArgs e) => ServersNav.IsChecked = true;
    private void ShowApps(object sender, RoutedEventArgs e) => AppsNav.IsChecked = true;
    private void ImportLink(object sender, RoutedEventArgs e)
    {
        var dialog = new InputDialog("Import a connection", "Paste one or more share links, a Base64 subscription, or a JSON config.", "Import", multiline: true) { Owner = this };
        if (dialog.ShowDialog() == true) _viewModel.ImportText(dialog.Value);
    }
    private void ImportFile(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog { Filter = "Proxy configurations|*.txt;*.json;*.conf|All files|*.*", Multiselect = false };
        if (dialog.ShowDialog(this) == true) ImportPath(dialog.FileName);
    }
    private void ImportPath(string path)
    {
        try { if (new FileInfo(path).Length > ShareLinkParser.MaxImportBytes) throw new IOException("Configuration file exceeds 4 MB."); _viewModel.ImportText(File.ReadAllText(path)); }
        catch (Exception ex) { _viewModel.Notification = ex.Message; }
    }
    private void Window_Drop(object sender, DragEventArgs e)
    {
        if (!_viewModel.CanEdit) return;
        if (e.Data.GetData(DataFormats.FileDrop) is string[] files) foreach (var file in files.Take(10)) ImportPath(file);
    }
    private async void AddSubscription(object sender, RoutedEventArgs e)
    {
        var dialog = new InputDialog("Add a subscription", "Paste the HTTPS subscription URL from your provider.", "Add subscription") { Owner = this };
        if (dialog.ShowDialog() != true) return;
        var name = Uri.TryCreate(dialog.Value, UriKind.Absolute, out var uri) ? uri.Host : "Subscription";
        await _viewModel.AddSubscriptionAsync(dialog.Value, name);
    }
    private void RenameProfile(object sender, RoutedEventArgs e)
    {
        if (_viewModel.SelectedProfile is not { } profile) return;
        var dialog = new InputDialog("Rename server", "Give this connection a name you'll recognize.", "Save", initialValue: profile.Name) { Owner = this };
        if (dialog.ShowDialog() == true) _viewModel.RenameSelected(dialog.Value);
    }
    private void ChooseApp(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog { Filter = "Windows applications|*.exe", Multiselect = true, Title = "Select applications to add to routing" };
        if (dialog.ShowDialog(this) == true) foreach (var path in dialog.FileNames) _viewModel.AddApp(path);
    }
    private void RemoveApp(object sender, RoutedEventArgs e) { if (sender is Button { Tag: AppRule app }) _viewModel.RemoveApp(app); }
    private void ExportLog(object sender, RoutedEventArgs e)
    {
        var dialog = new SaveFileDialog { Filter = "Text log|*.txt", FileName = $"Nava-diagnostics-{DateTime.Now:yyyyMMdd-HHmm}.txt" };
        if (dialog.ShowDialog(this) == true)
        {
            try { File.WriteAllText(dialog.FileName, _viewModel.ExportDiagnostics()); _viewModel.Notification = "Diagnostics exported. Review server addresses before sharing."; }
            catch (IOException ex) { _viewModel.Notification = ex.Message; }
        }
    }
    private void OpenDataFolder(object sender, RoutedEventArgs e) { Directory.CreateDirectory(_viewModel.DataDirectory); Process.Start(new ProcessStartInfo("explorer.exe") { ArgumentList = { _viewModel.DataDirectory }, UseShellExecute = true }); }
    private void Window_StateChanged(object? sender, EventArgs e) { if (WindowState == WindowState.Minimized && _viewModel.MinimizeToTray) Hide(); UpdateMonitoring(); }
    private void Window_Closing(object? sender, CancelEventArgs e)
    {
        if (!_exiting && _viewModel.MinimizeToTray)
        {
            e.Cancel = true; Hide();
            if (!_trayNoticeShown) { _tray.ShowBalloonTip(3000, "Nava is in your tray", "Open Nava or choose Exit from its tray icon.", System.Windows.Forms.ToolTipIcon.Info); _trayNoticeShown = true; }
            return;
        }
        if (_shutdownComplete) return;
        e.Cancel = true;
        _ = ExitAsync();
    }
    public Task ExitAsync() => _shutdownTask ??= ShutdownAsync();
    private async Task ShutdownAsync()
    {
        _exiting = true;
        UpdateMonitoring();
        _viewModel.Logs.CollectionChanged -= LogsChanged;
        _logScroll?.Abort();
        IsEnabled = false;
        try { await _viewModel.DisposeAsync(); }
        finally
        {
            _tray.Visible = false; _tray.Dispose();
            _shutdownComplete = true;
            Close();
        }
    }
    private void Elevate()
    {
        if (MessageBox.Show(this, "Per-app routing uses a virtual network adapter and needs administrator access.\n\nRelaunch Nava as administrator? After it opens, click Connect again.", "Enable TUN", MessageBoxButton.YesNo, MessageBoxImage.Information) != MessageBoxResult.Yes) return;
        _viewModel.Save();
        // Launch after this instance releases its single-instance mutex.
        var executable = Environment.ProcessPath ?? throw new InvalidOperationException("Cannot locate Nava.exe.");
        var escaped = executable.Replace("'", "''");
        var command = $"Start-Sleep -Milliseconds 1500; Start-Process -FilePath '{escaped}' -Verb RunAs";
        var encoded = Convert.ToBase64String(System.Text.Encoding.Unicode.GetBytes(command));
        try
        {
            Process.Start(new ProcessStartInfo("powershell.exe") { UseShellExecute = false, CreateNoWindow = true, ArgumentList = { "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded } });
            _exiting = true; Close();
        }
        catch (Win32Exception) { _viewModel.Notification = "Elevation was cancelled. You can also right-click Nava.exe and choose Run as administrator."; }
    }
}
