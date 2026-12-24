using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Automation.Peers;
using Microsoft.UI.Xaml.Controls;
using uniffi.vpnconnect_core;

namespace VPNConnect;

/// O aviso da Sessão, com o botão ao lado do texto. Não é um `InfoBar`: o dele desce o botão quando o texto não
/// cabe numa linha, e o painel deixa de caber na janela padrão.
sealed partial class SessionNoticeView : Grid
{
    /// A largura mínima do texto para o botão ficar ao lado dele.
    const double TextWidth = 220;

    readonly FontIcon icon = new() { Style = Styles.Get("CautionIconStyle"), Glyph = "\uE7BA" };
    readonly TextBlock title = new() { Style = Styles.Get("BodyStrongTextBlockStyle") };
    readonly TextBlock text = new() { Style = Styles.Get("BodyTextBlockStyle") };
    readonly CommandButton button;
    readonly Border box;

    public SessionNoticeView(Action<Command> perform)
    {
        button = new CommandButton(perform) { HorizontalAlignment = HorizontalAlignment.Left };
        // O Narrator diz o aviso quando ele aparece.
        AutomationProperties.SetLiveSetting(title, AutomationLiveSetting.Polite);
        var texts = new StackPanel { Children = { title, text } };
        SetColumn(texts, 1);
        var content = new Grid
        {
            ColumnSpacing = 12,
            ColumnDefinitions =
            {
                new ColumnDefinition { Width = GridLength.Auto },
                new ColumnDefinition(),
                new ColumnDefinition { Width = GridLength.Auto },
            },
            RowDefinitions = { new RowDefinition { Height = GridLength.Auto }, new RowDefinition { Height = GridLength.Auto } },
            Children = { icon, texts, button },
        };
        box = new Border { Style = Styles.Get("CautionStyle"), Child = content };
        Children.Add(box);
        SizeChanged += (_, _) => PlaceButton();
        button.SizeChanged += (_, _) => PlaceButton();
        Visibility = Visibility.Collapsed;
    }

    public void Render(Notice? notice)
    {
        var appeared = notice is not null && Visibility == Visibility.Collapsed;
        Visibility = notice is null ? Visibility.Collapsed : Visibility.Visible;
        if (notice is null)
            return;
        title.Text = notice.Title;
        text.Text = notice.Text;
        button.Render(notice.Button);
        PlaceButton();
        if (appeared)
            FrameworkElementAutomationPeer.CreatePeerForElement(title).RaiseAutomationEvent(AutomationEvents.LiveRegionChanged);
    }

    /// Sem largura para o texto ao lado, o botão desce.
    void PlaceButton()
    {
        var around = box.Padding.Left + box.Padding.Right + icon.ActualWidth + button.ActualWidth + 2 * 12;
        var beside = ActualWidth - around >= TextWidth;
        SetRow(button, beside ? 0 : 1);
        SetColumn(button, beside ? 2 : 1);
        button.VerticalAlignment = VerticalAlignment.Center;
        button.Margin = new Thickness(0, beside ? 0 : 8, 0, 0);
    }
}
