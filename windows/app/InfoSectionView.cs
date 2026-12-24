using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Automation.Peers;
using Microsoft.UI.Xaml.Controls;
using uniffi.vpnconnect_core;

namespace VPNConnect;

/// Uma seção do painel: o título e, num cartão, os campos em três colunas, o rótulo acima do valor.
sealed partial class InfoSectionView : StackPanel
{
    const int Columns = 3;

    readonly TextBlock heading = Heading();
    readonly Grid grid = new() { ColumnSpacing = 16, RowSpacing = 12 };
    readonly List<(TextBlock Label, TextBlock Value, LiveText Live)> fields = [];

    public InfoSectionView()
    {
        Spacing = 8;
        for (var i = 0; i < Columns; i++)
            grid.ColumnDefinitions.Add(new ColumnDefinition());
        Children.Add(heading);
        Children.Add(new Border { Style = Styles.Get("CardStyle"), Child = grid });
    }

    public static TextBlock Heading()
    {
        var heading = new TextBlock { Style = Styles.Get("BodyStrongTextBlockStyle") };
        AutomationProperties.SetHeadingLevel(heading, AutomationHeadingLevel.Level2);
        return heading;
    }

    public void Render(InfoSection? section)
    {
        Visibility = section is null ? Visibility.Collapsed : Visibility.Visible;
        if (section is null)
        {
            // Para os relógios dos valores.
            foreach (var field in fields)
                field.Live.Render("", null);
            return;
        }
        heading.Text = section.Title;
        // As seções do Rust têm um número fixo de campos: os textos são reaproveitados.
        while (fields.Count < section.Fields.Length)
            AddField();
        foreach (var (field, shown) in section.Fields.Zip(fields))
        {
            shown.Label.Text = field.Label;
            shown.Live.Render(field.Value, field.Time);
        }
    }

    void AddField()
    {
        var label = new TextBlock { Style = Styles.Get("SecondaryCaptionStyle") };
        // Um valor sem onde quebrar, como um host comprido, quebra no meio: o estilo do WinUI já pede isso.
        var value = new TextBlock { Style = Styles.Get("BodyTextBlockStyle"), IsTextSelectionEnabled = true };
        var cell = new StackPanel { Spacing = 2, Children = { label, value } };
        if (fields.Count % Columns == 0)
            grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        Grid.SetRow(cell, fields.Count / Columns);
        Grid.SetColumn(cell, fields.Count % Columns);
        grid.Children.Add(cell);
        fields.Add((label, value, new LiveText(value)));
    }
}
