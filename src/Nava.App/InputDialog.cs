using System.Windows;
using System.Windows.Controls;

namespace Nava.App;

public sealed class InputDialog : Window
{
    private readonly TextBox _input;
    public string Value => _input.Text.Trim();
    public InputDialog(string title, string description, string action, bool multiline = false, string initialValue = "")
    {
        Background = (System.Windows.Media.Brush)FindResource("Bg");
        Foreground = (System.Windows.Media.Brush)FindResource("Text");
        FontFamily = new System.Windows.Media.FontFamily("Segoe UI"); FontSize = 14;
        Icon = System.Windows.Media.Imaging.BitmapFrame.Create(new Uri("pack://application:,,,/Assets/Nava.ico"));
        UseLayoutRounding = true;
        Title = title; Width = multiline ? 680 : 580; Height = multiline ? 490 : 325;
        ResizeMode = ResizeMode.NoResize; WindowStartupLocation = WindowStartupLocation.CenterOwner; ShowInTaskbar = false;
        var grid = new Grid { Margin = new Thickness(26) };
        grid.RowDefinitions.Add(new() { Height = GridLength.Auto }); grid.RowDefinitions.Add(new() { Height = new GridLength(1, GridUnitType.Star) }); grid.RowDefinitions.Add(new() { Height = GridLength.Auto });
        var heading = new StackPanel { Margin = new Thickness(0, 0, 0, 22) };
        heading.Children.Add(new TextBlock { Text = title, FontSize = 23, FontWeight = FontWeights.SemiBold, Margin = new Thickness(0, 0, 0, 10) });
        heading.Children.Add(new TextBlock { Text = description, Style = (Style)FindResource("MutedText") });
        grid.Children.Add(heading);
        _input = new TextBox { Text = initialValue, AcceptsReturn = multiline, TextWrapping = multiline ? TextWrapping.Wrap : TextWrapping.NoWrap,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto, VerticalContentAlignment = multiline ? VerticalAlignment.Top : VerticalAlignment.Center,
            Height = multiline ? double.NaN : 44, VerticalAlignment = multiline ? VerticalAlignment.Stretch : VerticalAlignment.Top };
        System.Windows.Automation.AutomationProperties.SetAutomationId(_input, "ImportInput");
        Grid.SetRow(_input, 1); grid.Children.Add(_input);
        var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 20, 0, 0) };
        var cancel = new Button { Content = "Cancel", IsCancel = true, Style = (Style)FindResource("GhostButton"), Margin = new Thickness(0, 0, 10, 0) };
        var submit = new Button { Content = action, Style = (Style)FindResource("PrimaryButton"), IsDefault = !multiline };
        submit.IsEnabled = !string.IsNullOrWhiteSpace(_input.Text);
        _input.TextChanged += (_, _) => submit.IsEnabled = !string.IsNullOrWhiteSpace(_input.Text);
        System.Windows.Automation.AutomationProperties.SetAutomationId(submit, "SubmitInput");
        submit.Click += (_, _) => { if (!string.IsNullOrWhiteSpace(Value)) DialogResult = true; };
        buttons.Children.Add(cancel); buttons.Children.Add(submit); Grid.SetRow(buttons, 2); grid.Children.Add(buttons); Content = grid;
        SourceInitialized += (_, _) => App.DarkTitleBar(this);
        Loaded += (_, _) => { _input.Focus(); _input.SelectAll(); };
    }
}
