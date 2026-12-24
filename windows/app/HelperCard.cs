using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using uniffi.vpnconnect_core;

namespace VPNConnect;

/// O Helper em Settings: o estado em palavras, o que dá para fazer com ele e como foi a última vez.
sealed partial class HelperCard : StackPanel
{
    readonly Action<Command> perform;
    readonly FontIcon icon = new() { Style = Styles.Get("ToneIconStyle"), FontSize = 12 };
    readonly Border circle;
    readonly TextBlock state = new() { Style = Styles.Get("BodyTextBlockStyle") };
    readonly TextBlock detail = new() { Style = Styles.Get("SecondaryCaptionStyle"), IsTextSelectionEnabled = true };
    readonly StackPanel buttons = new() { Orientation = Orientation.Horizontal, Spacing = 8 };
    readonly ProgressRing ring = new() { Width = 16, Height = 16, MinWidth = 16, MinHeight = 16, IsActive = false };
    readonly TextBlock progress = new() { Style = Styles.Get("BodyTextBlockStyle") };
    readonly StackPanel working;
    readonly ErrorLine error = new();
    readonly TextBlock help = new() { Style = Styles.Get("SecondaryCaptionStyle") };
    readonly TextBlock hint = new() { Style = Styles.Get("CaptionTextBlockStyle") };

    public HelperCard(Action<Command> perform)
    {
        this.perform = perform;
        circle = new Border { Width = 20, Height = 20, CornerRadius = new CornerRadius(10), Child = icon, VerticalAlignment = VerticalAlignment.Center };
        working = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, Children = { ring, progress } };
        var texts = new StackPanel { Children = { state, detail } };
        var top = new StackPanel
        {
            Margin = new Thickness(16, 14, 16, 14),
            Spacing = 12,
            Children = { new TrailingRow(circle, texts, buttons), working, error },
        };
        var bottom = new Border
        {
            Style = Styles.Get("SidebarFooterStyle"),
            Padding = new Thickness(16, 12, 16, 12),
            Child = new StackPanel { Spacing = 4, Children = { help, hint } },
        };
        Children.Add(new Border
        {
            Style = Styles.Get("CardStyle"),
            Padding = new Thickness(0),
            Child = new StackPanel { Children = { top, bottom } },
        });
    }

    public void Render(HelperPanel helper)
    {
        circle.Style = Styles.Tone(helper.Tone);
        icon.Glyph = PanelHeaderView.Glyph(helper.Tone);
        state.Text = helper.State;
        detail.Text = helper.Detail ?? "";
        detail.Visibility = helper.Detail is null ? Visibility.Collapsed : Visibility.Visible;
        help.Text = helper.Help;
        hint.Text = helper.Hint ?? "";
        hint.Visibility = helper.Hint is null ? Visibility.Collapsed : Visibility.Visible;
        progress.Text = helper.Progress ?? "";
        ring.IsActive = helper.Progress is not null;
        // Sem as animações do Windows, o anel giraria assim mesmo: fica o texto.
        ring.Visibility = new Windows.UI.ViewManagement.UISettings().AnimationsEnabled ? Visibility.Visible : Visibility.Collapsed;
        working.Visibility = ring.IsActive ? Visibility.Visible : Visibility.Collapsed;
        error.Render(helper.Error);
        // Cada botão fica no lugar e, desabilitado, segue com o foco.
        while (buttons.Children.Count < helper.Buttons.Length)
            buttons.Children.Add(new CommandButton(perform) { KeepsFocus = true });
        foreach (var (button, shown) in helper.Buttons.Zip(buttons.Children))
            ((CommandButton)shown).Render(button);
        while (buttons.Children.Count > helper.Buttons.Length)
        {
            var last = (CommandButton)buttons.Children[^1];
            if (last.FocusState != FocusState.Unfocused && buttons.Children.Count > 1)
                ((CommandButton)buttons.Children[0]).Focus(FocusState.Programmatic);
            buttons.Children.Remove(last);
        }
    }
}
