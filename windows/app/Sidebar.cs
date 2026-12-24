using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Automation.Peers;
using Microsoft.UI.Xaml.Controls;
using uniffi.vpnconnect_core;

namespace VPNConnect;

/// A lista de Profiles, com New Profile e Settings num rodapé que não rola.
sealed partial class Sidebar : Grid
{
    readonly Action<string> onSelect;
    readonly TextBlock title = new() { Style = Styles.Get("BodyStrongTextBlockStyle"), Margin = new Thickness(16, 14, 16, 8) };
    readonly ListView list = new() { Padding = new Thickness(0) };
    // Sem ação até existirem as telas que eles abrem.
    readonly Button newProfile = FooterButton();
    readonly Button settings = FooterButton();
    /// O que está na lista, uma linha para cada item.
    readonly List<(ListViewItem Item, ProfileRow Row)> rows = [];
    /// O selecionado: o do último snapshot ou, até chegar o próximo, o que a pessoa acabou de escolher.
    string? selectedId;

    public Sidebar(Action<string> onSelect)
    {
        this.onSelect = onSelect;
        RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        RowDefinitions.Add(new RowDefinition());
        RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        AutomationProperties.SetHeadingLevel(title, AutomationHeadingLevel.Level1);
        Children.Add(title);
        SetRow(list, 1);
        Children.Add(list);
        var footer = new Border
        {
            Style = Styles.Get("SidebarFooterStyle"),
            Child = new StackPanel { Children = { newProfile, settings } },
        };
        SetRow(footer, 2);
        Children.Add(footer);

        list.SelectionChanged += (_, _) =>
        {
            var picked = list.SelectedIndex < 0 ? null : rows[list.SelectedIndex].Row.Id;
            // Ctrl+clique tira a seleção: escolher de novo a atual a traz de volta.
            if (picked != selectedId && (picked ?? selectedId) is { } id)
            {
                selectedId = id;
                onSelect(id);
            }
        };
    }

    public void Render(Snapshot snapshot)
    {
        selectedId = snapshot.SelectedId;
        title.Text = snapshot.SidebarTitle;
        AutomationProperties.SetName(list, snapshot.SidebarTitle);
        // Só as linhas que mudaram, para a lista não perder o foco nem a rolagem.
        while (rows.Count > snapshot.Profiles.Length)
        {
            rows.RemoveAt(rows.Count - 1);
            list.Items.RemoveAt(rows.Count);
        }
        foreach (var (i, row) in snapshot.Profiles.Index())
        {
            if (i == rows.Count)
            {
                rows.Add((NewItem(), row));
                list.Items.Add(rows[i].Item);
            }
            else if (rows[i].Row == row)
                continue;
            rows[i] = (rows[i].Item, row);
            RenderRow(rows[i].Item, row);
        }
        list.SelectedIndex = Array.FindIndex(snapshot.Profiles, row => row.Id == selectedId);
        SetFooterButton(newProfile, "\uE710", snapshot.NewProfile.Label);
        newProfile.IsEnabled = snapshot.NewProfile.Enabled;
        SetFooterButton(settings, "\uE713", snapshot.Settings.Title);
    }

    static ListViewItem NewItem() => new()
    {
        Height = 56,
        Padding = new Thickness(12, 0, 12, 0),
        HorizontalContentAlignment = HorizontalAlignment.Stretch,
    };

    static void RenderRow(ListViewItem item, ProfileRow row)
    {
        var texts = new StackPanel
        {
            VerticalAlignment = VerticalAlignment.Center,
            Children =
            {
                new TextBlock { Text = row.Name, Style = Styles.Get("BodyTextBlockStyle"), TextWrapping = TextWrapping.NoWrap },
                new TextBlock { Text = row.Host, Style = Styles.Get("SecondaryCaptionStyle"), TextWrapping = TextWrapping.NoWrap },
            },
        };
        SetColumn(texts, 1);
        item.Content = new Grid
        {
            ColumnSpacing = 12,
            ColumnDefinitions = { new ColumnDefinition { Width = GridLength.Auto }, new ColumnDefinition() },
            Children = { EngineTile.Create(row.Engine), texts },
        };
        AutomationProperties.SetName(item, row.SpokenLabel);
        // O nome e o host podem estar cortados na linha.
        ToolTipService.SetToolTip(item, $"{row.Name}\n{row.Host}");
    }

    static Button FooterButton() => new()
    {
        Style = Styles.Get("SubtleButtonStyle"),
        Height = 40,
        Padding = new Thickness(14, 0, 14, 0),
        HorizontalAlignment = HorizontalAlignment.Stretch,
        HorizontalContentAlignment = HorizontalAlignment.Left,
    };

    static void SetFooterButton(Button button, string glyph, string label)
    {
        if (AutomationProperties.GetName(button) == label)
            return;
        AutomationProperties.SetName(button, label);
        button.Content = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Spacing = 14,
            Children = { new FontIcon { Glyph = glyph, FontSize = 16 }, new TextBlock { Text = label } },
        };
    }
}
