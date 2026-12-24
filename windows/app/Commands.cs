using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using uniffi.vpnconnect_core;

namespace VPNConnect;

static class Commands
{
    public static StackPanel IconAndText(string glyph, string text, double spacing) => new()
    {
        Orientation = Orientation.Horizontal,
        Spacing = spacing,
        Children = { new FontIcon { Glyph = glyph, FontSize = 16 }, new TextBlock { Text = text } },
    };
}

/// Um botão do snapshot. Com `glyph`, leva o ícone ao lado do rótulo, e o estilo é de quem o cria.
sealed partial class CommandButton : Button
{
    readonly string? glyph;
    readonly double spacing;
    PanelButton? shown;

    /// Desabilitado, segue com o foco, em vez de o passar ao vizinho.
    public bool KeepsFocus { get; init; }

    public CommandButton(Action<Command> perform, string? glyph = null, double spacing = 8)
    {
        this.glyph = glyph;
        this.spacing = spacing;
        Click += (_, _) =>
        {
            if (shown is not null)
                perform(shown.Command);
        };
    }

    public void Render(PanelButton button)
    {
        if (button == shown)
            return;
        shown = button;
        Content = glyph is null ? button.Label : Commands.IconAndText(glyph, button.Label, spacing);
        AutomationProperties.SetName(this, button.Label);
        Shortcut.Describe(this, button.Label, Shortcut.Of(button.Command));
        if (glyph is null)
            Style = Styles.Get(button.Prominent ? "AccentButtonStyle" : "DefaultButtonStyle");
        IsEnabled = button.Enabled;
        AllowFocusWhenDisabled = KeepsFocus;
    }

    /// Sem comando até o próximo `Render`, mas ainda com o foco.
    public void Suspend()
    {
        shown = null;
        AllowFocusWhenDisabled = true;
        IsEnabled = false;
    }
}

/// Um botão do snapshot como item de menu. Muda no lugar, também com o menu aberto.
sealed partial class CommandMenuItem : MenuFlyoutItem
{
    PanelButton? shown;

    public CommandMenuItem(Action<Command> perform) => Click += (_, _) =>
    {
        if (shown is not null)
            perform(shown.Command);
    };

    public void Render(PanelButton button)
    {
        shown = button;
        Text = button.Label;
        IsEnabled = button.Enabled;
    }
}
