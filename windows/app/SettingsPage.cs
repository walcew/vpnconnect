using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Automation.Peers;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media.Imaging;
using uniffi.vpnconnect_core;
using Windows.System;

namespace VPNConnect;

/// Settings, numa página no lugar do painel: os ajustes, que valem na hora, o Helper e o About, que faz o papel do
/// menu do app do macOS.
sealed partial class SettingsPage : Grid
{
    readonly TextBlock title = new() { Style = Styles.Get("SubtitleTextBlockStyle"), Margin = new Thickness(32, 16, 32, 8) };
    readonly TextBlock generalTitle = InfoSectionView.Heading();
    readonly SwitchRow autoReconnect;
    readonly SwitchRow dnsFallback;
    readonly ErrorLine generalError = new() { Margin = new Thickness(0, 4, 0, 0) };
    readonly TextBlock helperTitle = InfoSectionView.Heading();
    readonly HelperCard helper;
    readonly ScrollViewer scroller;

    public SettingsPage(Action<Command> perform)
    {
        AutomationProperties.SetHeadingLevel(title, AutomationHeadingLevel.Level1);
        autoReconnect = new SwitchRow(on => perform(new Command.SetAutoReconnect(on)));
        dnsFallback = new SwitchRow(on => perform(new Command.SetDnsFallback(on)));
        helper = new HelperCard(perform);
        // Com o `Spacing`, o título fica a 8 do cartão dele e a 20 do anterior.
        generalTitle.Margin = new Thickness(0, 0, 0, 4);
        helperTitle.Margin = new Thickness(0, 16, 0, 4);
        var texts = VpnconnectCoreMethods.AppMenuTexts();
        var about = texts.Credits;
        var aboutTitle = InfoSectionView.Heading();
        aboutTitle.Text = about.Title;
        aboutTitle.Margin = new Thickness(0, 16, 0, 4);
        scroller = new ScrollViewer
        {
            Content = new StackPanel
            {
                Margin = new Thickness(32, 8, 32, 24),
                Spacing = 4,
                Children =
                {
                    generalTitle, Card(autoReconnect), Card(dnsFallback), generalError,
                    helperTitle, helper,
                    aboutTitle, About(texts),
                },
            },
        };
        RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        RowDefinitions.Add(new RowDefinition());
        SetRow(scroller, 1);
        Children.Add(title);
        Children.Add(scroller);

        // O atalho do painel não vale com ele escondido.
        KeyboardAcceleratorPlacementMode = KeyboardAcceleratorPlacementMode.Hidden;
        var showLog = new KeyboardAccelerator { Key = VirtualKey.L, Modifiers = VirtualKeyModifiers.Control };
        showLog.Invoked += (_, e) =>
        {
            e.Handled = true;
            perform(new Command.ShowLog());
        };
        KeyboardAccelerators.Add(showLog);
    }

    public void Render(SettingsPanel settings)
    {
        title.Text = settings.Title;
        generalTitle.Text = settings.GeneralTitle;
        autoReconnect.Render(settings.AutoReconnect);
        dnsFallback.Render(settings.DnsFallback);
        generalError.Render(settings.GeneralError);
        helperTitle.Text = settings.Helper.Title;
        helper.Render(settings.Helper);
    }

    public void ScrollToTop() => scroller.ChangeView(null, 0, null, true);

    static Border Card(FrameworkElement content) => new() { Style = Styles.Get("CardStyle"), Child = content };

    static Border About(AppMenuTexts texts)
    {
        var about = texts.Credits;
        var icon = new Image
        {
            Width = 32,
            Height = 32,
            Source = new BitmapImage(new Uri(Path.Combine(AppContext.BaseDirectory, "AppIcon.ico"))),
        };
        AutomationProperties.SetAccessibilityView(icon, AccessibilityView.Raw);
        var names = new StackPanel
        {
            Children =
            {
                new TextBlock { Style = Styles.Get("BodyTextBlockStyle"), Text = about.Name },
                new TextBlock { Style = Styles.Get("SecondaryCaptionStyle"), Text = about.Summary },
            },
        };
        var links = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Children = { Link(texts.Help, texts.HelpUrl), Link(about.Link, about.Url) },
        };
        var disclaimer = new TextBlock { Style = Styles.Get("SecondaryCaptionStyle"), Text = about.Disclaimer };
        return Card(new StackPanel { Spacing = 12, Children = { new TrailingRow(icon, names, links), disclaimer } });
    }

    static HyperlinkButton Link(string text, string url) => new() { Content = text, NavigateUri = new Uri(url) };
}
