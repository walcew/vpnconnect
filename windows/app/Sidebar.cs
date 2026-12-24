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
    readonly CommandButton newProfile;
    // Desabilitado até existir a tela que ele abre.
    readonly Button settings = new() { IsEnabled = false };
    readonly Action<Command> perform;
    readonly List<ProfileRowItem> rows = [];
    /// O selecionado: o do último snapshot ou, até chegar o próximo, o que a pessoa acabou de escolher.
    string? selectedId;

    public Sidebar(Action<string> onSelect, Action<Command> perform)
    {
        this.onSelect = onSelect;
        this.perform = perform;
        newProfile = new CommandButton(perform, "\uE710", 14);
        foreach (var button in new[] { newProfile, settings })
        {
            button.Style = Styles.Get("SubtleButtonStyle");
            button.Height = 40;
            button.Padding = new Thickness(14, 0, 14, 0);
            button.HorizontalAlignment = HorizontalAlignment.Stretch;
            button.HorizontalContentAlignment = HorizontalAlignment.Left;
        }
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

        // O esmaecido da lista travada é o do `Render`: o de cada linha some quando ela é redesenhada.
        list.Resources["ListViewItemDisabledThemeOpacity"] = 1.0;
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

    public void FocusNewProfile() => newProfile.Focus(FocusState.Programmatic);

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
                rows.Add(new ProfileRowItem(row, perform));
                list.Items.Add(rows[i]);
            }
            else
                rows[i].Render(row);
        }
        list.SelectedIndex = Array.FindIndex(snapshot.Profiles, row => row.Id == selectedId);
        // Com o editor aberto, a lista espera o Save ou o Cancel.
        list.IsEnabled = snapshot.Editor is null;
        list.Opacity = list.IsEnabled ? 1 : 0.45;
        newProfile.Render(snapshot.NewProfile);
        if (settings.Content is null)
        {
            settings.Content = Commands.IconAndText("\uE713", snapshot.Settings.Title, 14);
            AutomationProperties.SetName(settings, snapshot.Settings.Title);
        }
    }
}
