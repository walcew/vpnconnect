using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Automation.Peers;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using uniffi.vpnconnect_core;
using Windows.System;

namespace VPNConnect;

/// A lista de Profiles, com New Profile e Settings num rodapé que não rola.
sealed partial class Sidebar : Grid
{
    readonly Action<string> onSelect;
    readonly TextBlock title = new() { Style = Styles.Get("BodyStrongTextBlockStyle"), Margin = new Thickness(16, 14, 16, 8) };
    readonly ListView list = new() { Padding = new Thickness(0) };
    readonly CommandButton newProfile;
    readonly Button settings = new();
    /// A marca de que a página de Settings está aberta.
    readonly Border mark = new() { Style = Styles.Get("SelectionMarkStyle"), Visibility = Visibility.Collapsed };
    readonly Action<Command> perform;
    readonly List<ProfileRowItem> rows = [];
    /// O selecionado: o do último snapshot ou, até chegar o próximo, o que a pessoa acabou de escolher.
    string? selectedId;
    /// Com a página de Settings aberta, nenhuma linha fica marcada.
    bool inSettings;
    /// O nome da página de Settings, e o que o botão dela diz ao leitor de tela enquanto está aberta.
    (string Title, string Current) page;

    public Sidebar(Action<string> onSelect, Action<Command> perform, Action onSettings)
    {
        this.onSelect = onSelect;
        this.perform = perform;
        newProfile = new CommandButton(perform, "\uE710", 14);
        settings.Click += (_, _) => onSettings();
        // Ctrl+vírgula, que o `VirtualKey` não nomeia. No botão, a dica fica só nele, e com ele desabilitado o
        // atalho não vale.
        settings.KeyboardAccelerators.Add(new KeyboardAccelerator { Key = (VirtualKey)188, Modifiers = VirtualKeyModifiers.Control });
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
            // Escolher qualquer linha, também a selecionada, sai de Settings.
            if (inSettings)
            {
                if (picked is not null)
                {
                    selectedId = picked;
                    onSelect(picked);
                }
                return;
            }
            // Ctrl+clique tira a seleção: escolher de novo a atual a traz de volta.
            if (picked != selectedId && (picked ?? selectedId) is { } id)
            {
                selectedId = id;
                onSelect(id);
            }
        };
    }

    public void FocusNewProfile() => newProfile.Focus(FocusState.Programmatic);

    public void FocusSettings() => settings.Focus(FocusState.Programmatic);

    public void ShowSettings(bool open)
    {
        inSettings = open;
        mark.Visibility = open ? Visibility.Visible : Visibility.Collapsed;
        settings.Style = Styles.Get(open ? "SelectedButtonStyle" : "SubtleButtonStyle");
        AutomationProperties.SetItemStatus(settings, open ? page.Current : "");
        // O foco fica no botão, e sem isto abrir a página não diz nada.
        if (open)
            Announce(page.Title);
        Select();
    }

    /// O leitor de tela diz o que mudou longe do foco.
    public void Announce(string text) => FrameworkElementAutomationPeer.CreatePeerForElement(settings).RaiseNotificationEvent(
        AutomationNotificationKind.Other, AutomationNotificationProcessing.ImportantAll, text, "settings");

    void Select() => list.SelectedIndex = inSettings ? -1 : rows.FindIndex(row => row.Row.Id == selectedId);

    public void Render(Snapshot snapshot)
    {
        selectedId = snapshot.SelectedId;
        page = (snapshot.Settings.Title, snapshot.Settings.CurrentPage);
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
        Select();
        // Com o editor aberto, a lista espera o Save ou o Cancel.
        list.IsEnabled = snapshot.Editor is null;
        list.Opacity = list.IsEnabled ? 1 : 0.45;
        settings.IsEnabled = list.IsEnabled;
        newProfile.Render(snapshot.NewProfile);
        if (settings.Content is null)
        {
            // A marca fica na borda do botão, fora da folga dele.
            mark.Margin = new Thickness(-14, 0, 0, 0);
            settings.Content = new Grid { Children = { mark, Commands.IconAndText("\uE713", snapshot.Settings.Title, 14) } };
            AutomationProperties.SetName(settings, snapshot.Settings.Title);
        }
    }
}
