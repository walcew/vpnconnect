using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Automation.Peers;
using Microsoft.UI.Xaml.Controls;
using uniffi.vpnconnect_core;
using Windows.UI.ViewManagement;

namespace VPNConnect;

/// O estado do Profile selecionado e o que dá para fazer agora.
sealed partial class PanelHeaderView : Grid
{
    /// A largura mínima do texto para os botões ficarem ao lado dele.
    const double TextWidth = 220;

    readonly Action<Command> perform;
    readonly FontIcon icon = new() { Style = Styles.Get("ToneIconStyle") };
    readonly Border circle;
    readonly TextBlock title = new() { Style = Styles.Get("SubtitleTextBlockStyle") };
    readonly TextBlock subtitle = Detail();
    readonly TextBlock error = Detail();
    readonly LiveText live;
    readonly StackPanel buttons = new()
    {
        Orientation = Orientation.Horizontal,
        Spacing = 8,
        HorizontalAlignment = HorizontalAlignment.Left,
        VerticalAlignment = VerticalAlignment.Center,
    };
    readonly long doubleClick = new UISettings().DoubleClickTime;
    long lastClick;

    public PanelHeaderView(Action<Command> perform)
    {
        this.perform = perform;
        circle = new Border { Width = 40, Height = 40, CornerRadius = new CornerRadius(20), Child = icon };
        live = new LiveText(subtitle);
        // O Narrator diz o estado novo sem o foco estar aqui.
        AutomationProperties.SetLiveSetting(title, AutomationLiveSetting.Polite);
        AutomationProperties.SetHeadingLevel(title, AutomationHeadingLevel.Level2);
        ColumnSpacing = 16;
        ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        ColumnDefinitions.Add(new ColumnDefinition());
        ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        var texts = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Children = { title, subtitle, error } };
        SetColumn(texts, 1);
        Children.Add(circle);
        Children.Add(texts);
        Children.Add(buttons);
        SizeChanged += (_, _) => PlaceButtons();
        buttons.SizeChanged += (_, _) => PlaceButtons();
        PlaceButtons();
    }

    public void Render(PanelHeader header)
    {
        circle.Style = Styles.Tone(header.Tone);
        icon.Glyph = Glyph(header.Tone);
        if (title.Text != header.Title)
        {
            title.Text = header.Title;
            FrameworkElementAutomationPeer.CreatePeerForElement(title).RaiseAutomationEvent(AutomationEvents.LiveRegionChanged);
        }
        live.Render(header.Subtitle, header.SubtitleTime);
        error.Text = header.Error ?? "";
        error.Visibility = header.Error is null ? Visibility.Collapsed : Visibility.Visible;
        // O principal é o último: contando do fim, ele segue sendo o mesmo botão e não perde o foco.
        // O foco de um que sai, como o Open Browser Again no fim do login, passa para ele.
        if (buttons.Children.SkipLast(Math.Max(header.Buttons.Length, 1)).Any(button => button.FocusState != FocusState.Unfocused))
            buttons.Children[^1].Focus(FocusState.Programmatic);
        // Enquanto desconecta não há botão: o que tem o foco espera ali, desabilitado, pelo Connect.
        var waiting = header.Buttons.Length == 0 && buttons.Children.LastOrDefault() is { FocusState: not FocusState.Unfocused };
        while (buttons.Children.Count > (waiting ? 1 : header.Buttons.Length))
            buttons.Children.RemoveAt(0);
        if (waiting)
            ((CommandButton)buttons.Children[0]).Suspend();
        while (buttons.Children.Count < header.Buttons.Length)
            buttons.Children.Insert(0, new CommandButton(PerformOnce));
        foreach (var (button, shown) in header.Buttons.Zip(buttons.Children))
            ((CommandButton)shown).Render(button);
    }

    /// O símbolo de um estado, para a cor não ser o único sinal.
    public static string Glyph(Tone tone) => tone switch
    {
        Tone.Off => "\uE7E8",
        Tone.Busy => "\uE895",
        Tone.Connected => "\uE73E",
        Tone.Failed => "\uE8C9",
        _ => throw new ArgumentOutOfRangeException(nameof(tone)),
    };

    /// Sem largura para o texto ao lado dos botões, eles descem: senão ele vira uma coluna fina.
    void PlaceButtons()
    {
        var beside = ActualWidth - circle.Width - buttons.ActualWidth - 2 * ColumnSpacing >= TextWidth;
        SetRow(buttons, beside ? 0 : 1);
        SetColumn(buttons, beside ? 2 : 1);
        buttons.Margin = new Thickness(0, beside ? 0 : 12, 0, 0);
    }

    /// O segundo clique de um duplo clique em Connect cairia no Cancel que toma o lugar dele.
    void PerformOnce(Command command)
    {
        var now = Environment.TickCount64;
        var first = now - lastClick > doubleClick;
        lastClick = now;
        if (first)
            perform(command);
    }

    static TextBlock Detail() => new() { Style = Styles.Get("SecondaryBodyStyle"), IsTextSelectionEnabled = true };
}
