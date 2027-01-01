using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using uniffi.vpnconnect_core;
using Windows.System;
using Windows.UI.ViewManagement;

namespace VPNConnect;

/// A linha de um Profile. O clique só seleciona; o duplo clique e o Enter conectam.
sealed partial class ProfileRowItem : ListViewItem
{
    readonly CommandMenuItem session;
    readonly CommandMenuItem edit;
    readonly CommandMenuItem export;
    readonly CommandMenuItem delete;

    public ProfileRow Row { get; private set; }

    public ProfileRowItem(ProfileRow row, Action<Command> perform)
    {
        Row = row;
        (session, edit, export, delete) = (new(perform), new(perform), new(perform), new(perform));
        // 56, mais os 4 que o ListViewItem deixa livres em volta do realce.
        MinHeight = 60;
        Padding = new Thickness(12, 0, 12, 0);
        HorizontalContentAlignment = HorizontalAlignment.Stretch;
        ContextFlyout = new MenuFlyout { Items = { session, new MenuFlyoutSeparator(), edit, export, delete } };
        DoubleTapped += (_, _) => perform(new Command.Connect(Row.Id));
        // Antes da lista, que usa o Enter para a seleção.
        PreviewKeyDown += (_, e) =>
        {
            if (e.Key != VirtualKey.Enter)
                return;
            e.Handled = true;
            if (!e.KeyStatus.WasKeyDown)
                perform(new Command.Connect(Row.Id));
        };
        Draw();
    }

    public void Render(ProfileRow row)
    {
        if (row == Row)
            return;
        Row = row;
        Draw();
    }

    public void Draw()
    {
        var connected = Row.Status?.Tone == Tone.Connected;
        var texts = new StackPanel
        {
            VerticalAlignment = VerticalAlignment.Center,
            Children =
            {
                new TextBlock { Text = Row.Name, Style = Styles.Get("BodyTextBlockStyle"), TextWrapping = TextWrapping.NoWrap },
                Detail(connected),
            },
        };
        Grid.SetColumn(texts, 1);
        Content = new Grid
        {
            ColumnSpacing = 12,
            ColumnDefinitions = { new ColumnDefinition { Width = GridLength.Auto }, new ColumnDefinition() },
            Children = { EngineTile.Create(Row.Engine, connected), texts },
        };
        AutomationProperties.SetName(this, Row.SpokenLabel);
        // O nome e o host podem estar cortados na linha.
        ToolTipService.SetToolTip(this, $"{Row.Name}\n{Row.Host}");
        session.Render(Row.Menu.Session);
        edit.Render(Row.Menu.Edit);
        export.Render(Row.Menu.Export);
        delete.Render(Row.Menu.Delete);
    }

    /// O estado, com o ponto colorido, ou o host de quem não tem a Sessão.
    UIElement Detail(bool connected)
    {
        var text = new TextBlock
        {
            Text = Row.Status?.Text ?? Row.Host,
            // No contraste alto, a cor é a que a linha dá a cada estado dela: outra sumiria no realce.
            Style = Styles.Get(new AccessibilitySettings().HighContrast ? "CaptionTextBlockStyle"
                : connected ? "ConnectedCaptionStyle" : "SecondaryCaptionStyle"),
            TextWrapping = TextWrapping.NoWrap,
        };
        if (Row.Status is not { } status)
            return text;
        Grid.SetColumn(text, 1);
        return new Grid
        {
            ColumnSpacing = 6,
            ColumnDefinitions = { new ColumnDefinition { Width = GridLength.Auto }, new ColumnDefinition() },
            Children =
            {
                new Border { Style = Styles.Tone(status.Tone), Width = 8, Height = 8, CornerRadius = new CornerRadius(4) },
                text,
            },
        };
    }
}
