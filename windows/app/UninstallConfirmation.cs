using Microsoft.UI.Xaml.Controls;
using uniffi.vpnconnect_core;

namespace VPNConnect;

/// A confirmação do Uninstall do snapshot, na vaga de diálogo. O Cancel é o padrão.
sealed class UninstallConfirmation(DialogSlot slot, Action<Command> perform)
{
    /// A pergunta do snapshot que já abriu: respondida, ela não reabre com um snapshot de antes da resposta.
    ContentDialog? asked;

    public async void Render(Confirmation? confirmation)
    {
        if (confirmation is null)
        {
            // O Rust a retirou, ou já recebeu a resposta.
            var closing = asked;
            asked = null;
            if (closing is not null)
                slot.Close(closing);
            return;
        }
        if (asked is not null)
            return;
        var dialog = asked = new ContentDialog
        {
            Title = confirmation.Title,
            // Com a margem do ContentDialog, os 448 do desenho.
            Content = new TextBlock { Style = Styles.Get("BodyTextBlockStyle"), Text = confirmation.Message, Width = 398 },
            PrimaryButtonText = confirmation.Confirm,
            CloseButtonText = confirmation.Cancel,
            DefaultButton = ContentDialogButton.Close,
        };
        var answer = await slot.Confirm(dialog);
        if (asked == dialog)
            perform(answer == ContentDialogResult.Primary ? new Command.UninstallHelper() : new Command.CancelUninstallHelper());
    }
}
