using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Automation.Peers;
using Microsoft.UI.Xaml.Controls;
using uniffi.vpnconnect_core;
using Panel = uniffi.vpnconnect_core.Panel;

namespace VPNConnect;

/// O painel sem Profile para mostrar: por que, e o que fazer.
sealed partial class MessagePanel : StackPanel
{
    readonly TextBlock title = new() { Style = Styles.Get("SubtitleTextBlockStyle"), TextAlignment = TextAlignment.Center };
    readonly TextBlock text = new() { Style = Styles.Get("SecondaryBodyStyle"), TextAlignment = TextAlignment.Center };
    // Sem ação até existir a tela que ele abre.
    readonly Button button = new()
    {
        Style = Styles.Get("AccentButtonStyle"),
        HorizontalAlignment = HorizontalAlignment.Center,
        Margin = new Thickness(0, 12, 0, 0),
    };

    public MessagePanel()
    {
        VerticalAlignment = VerticalAlignment.Center;
        MaxWidth = 360;
        Spacing = 4;
        AutomationProperties.SetHeadingLevel(title, AutomationHeadingLevel.Level1);
        Children.Add(new FontIcon { Style = Styles.Get("EmptyIconStyle"), Glyph = "\uEA18", Margin = new Thickness(0, 0, 0, 8) });
        Children.Add(title);
        Children.Add(text);
        Children.Add(button);
    }

    public void Render(Panel.Message message)
    {
        title.Text = message.Title;
        text.Text = message.Text;
        button.Visibility = message.Button is null ? Visibility.Collapsed : Visibility.Visible;
        button.Content = message.Button?.Label;
        button.IsEnabled = message.Button?.Enabled ?? false;
    }
}
