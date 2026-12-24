using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Automation.Peers;
using Microsoft.UI.Xaml.Controls;
using uniffi.vpnconnect_core;

namespace VPNConnect;

/// Uma seção do painel: o título e, num cartão, os campos em três colunas, ou em menos se não cabem, o rótulo
/// acima do valor.
sealed partial class InfoSectionView : StackPanel
{
    /// A largura mínima de uma coluna: cabe um host com a porta, como "vpn.example:443".
    const double ColumnWidth = 130;

    readonly TextBlock heading = Heading();
    readonly Grid grid = new() { ColumnSpacing = 16, RowSpacing = 12 };
    readonly List<(StackPanel Cell, TextBlock Label, LiveText Live)> fields = [];

    public InfoSectionView()
    {
        Spacing = 8;
        grid.SizeChanged += (_, _) => Arrange();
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
        if (fields.Count < section.Fields.Length)
        {
            while (fields.Count < section.Fields.Length)
                AddField();
            Arrange();
        }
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
        grid.Children.Add(cell);
        fields.Add((cell, label, new LiveText(value)));
    }

    void Arrange()
    {
        var columns = Math.Clamp((int)((grid.ActualWidth + grid.ColumnSpacing) / (ColumnWidth + grid.ColumnSpacing)), 1, 3);
        if (grid.ActualWidth == 0)
            columns = 3;
        while (grid.ColumnDefinitions.Count < columns)
            grid.ColumnDefinitions.Add(new ColumnDefinition());
        while (grid.ColumnDefinitions.Count > columns)
            grid.ColumnDefinitions.RemoveAt(columns);
        var rows = (fields.Count + columns - 1) / columns;
        while (grid.RowDefinitions.Count < rows)
            grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        // Uma linha vazia ainda levaria o `RowSpacing`.
        while (grid.RowDefinitions.Count > rows)
            grid.RowDefinitions.RemoveAt(rows);
        foreach (var (i, field) in fields.Index())
        {
            Grid.SetRow(field.Cell, i / columns);
            Grid.SetColumn(field.Cell, i % columns);
        }
    }
}
