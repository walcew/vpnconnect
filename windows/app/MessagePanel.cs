using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Automation.Peers;
using Microsoft.UI.Xaml.Controls;
using uniffi.vpnconnect_core;

namespace VPNConnect;

/// Um lugar sem nada para mostrar: por que, e o que fazer.
sealed partial class MessagePanel : StackPanel
{
    readonly TextBlock title = new() { Style = Styles.Get("SubtitleTextBlockStyle"), TextAlignment = TextAlignment.Center };
    readonly TextBlock text = new() { Style = Styles.Get("SecondaryBodyStyle"), TextAlignment = TextAlignment.Center };
    readonly CommandButton button;

    public MessagePanel(Action<Command> perform, FrameworkElement icon)
    {
        button = new CommandButton(perform)
        {
            HorizontalAlignment = HorizontalAlignment.Center,
            Margin = new Thickness(0, 12, 0, 0),
        };
        VerticalAlignment = VerticalAlignment.Center;
        MaxWidth = 360;
        Spacing = 4;
        AutomationProperties.SetHeadingLevel(title, AutomationHeadingLevel.Level2);
        icon.Margin = new Thickness(0, 0, 0, 8);
        Children.Add(icon);
        Children.Add(title);
        Children.Add(text);
        Children.Add(button);
    }

    public void Render(string title, string text, PanelButton? button)
    {
        this.title.Text = title;
        this.text.Text = text;
        this.button.Visibility = button is null ? Visibility.Collapsed : Visibility.Visible;
        if (button is not null)
            this.button.Render(button);
    }
}
