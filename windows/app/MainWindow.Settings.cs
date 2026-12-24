using Microsoft.UI.Xaml;
using uniffi.vpnconnect_core;

namespace VPNConnect;

/// Settings na janela: quando a página está no lugar do painel, e o que acontece nela e o leitor de tela diz de
/// onde estiver o foco.
sealed partial class MainWindow
{
    SettingsPage settings = null!;
    UninstallConfirmation uninstall = null!;
    SettingsPanel? said;

    void SetUpSettings(DialogSlot slot)
    {
        settings = new SettingsPage(command =>
        {
            // Uma nova tentativa: a recusa seguinte é dita, mesmo com o mesmo motivo.
            if (said is not null && command is Command.SetAutoReconnect or Command.SetDnsFallback)
                said = said with { GeneralError = null };
            Perform(command);
        }) { Visibility = Visibility.Collapsed };
        pages.Children.Add(settings);
        uninstall = new UninstallConfirmation(slot, Perform);
    }

    /// Com o editor aberto, Settings fica travado.
    void ShowSettings()
    {
        if (editor is not null)
            return;
        // A CLI também grava os ajustes e troca o Helper.
        facade.Reload();
        if (settings.Visibility == Visibility.Collapsed)
        {
            settings.Visibility = Visibility.Visible;
            panel.Visibility = Visibility.Collapsed;
            sidebar.ShowSettings(true);
            settings.ScrollToTop();
        }
        sidebar.FocusSettings();
    }

    void CloseSettings()
    {
        if (settings.Visibility == Visibility.Collapsed)
            return;
        settings.Visibility = Visibility.Collapsed;
        panel.Visibility = Visibility.Visible;
        sidebar.ShowSettings(false);
    }

    void RenderSettings(SettingsPanel shown)
    {
        settings.Render(shown);
        uninstall.Render(shown.Helper.Confirmation);
        Say(shown.Helper.Announcement, said?.Helper.Announcement);
        Say(shown.Helper.Error, said?.Helper.Error);
        Say(shown.GeneralError, said?.GeneralError);
        said = shown;
    }

    void Say(string? text, string? before)
    {
        if (text is not null && text != before)
            sidebar.Announce(text);
    }
}
