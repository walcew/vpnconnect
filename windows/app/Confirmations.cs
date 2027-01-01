using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using uniffi.vpnconnect_core;
using WinRT;

namespace VPNConnect;

/// As confirmações da janela na vaga de diálogo: a da exclusão, que o Rust abre e retira, e a de sair. Nas duas, o
/// Cancel é o padrão, e só o outro botão é um sim. Os avisos saem pela mesma vaga.
sealed class Confirmations(DialogSlot slot, Facade facade)
{
    /// A da exclusão, até o Rust a retirar: já respondida, um snapshot de antes da resposta não a reabre.
    ContentDialog? deletion;

    /// Depois dos pedidos de login, para um que saiu neste snapshot já ter deixado a vaga.
    public void Render(ProfileEditor? editor)
    {
        if (editor?.DeleteConfirmation is not { } question)
        {
            if (deletion is { } retired)
            {
                deletion = null;
                slot.Close(retired);
            }
        }
        else if (deletion is null)
            AskToDelete(editor.Id, question);
        else
            // A CLI pode ter mudado o nome com a pergunta aberta.
            Fill(deletion, question);
    }

    /// `false` se a pessoa prefere ficar, e também sem resposta: com um pedido de login na vaga, a pergunta não abre,
    /// e um que chegue a fecha.
    public async Task<bool> MayQuit(Confirmation question) =>
        await slot.Confirm(Dialog(question)) == ContentDialogResult.Primary;

    /// Um aviso sem nada a decidir. Espera a vez: com um pedido de login na vaga ele se perderia, e de outra
    /// confirmação tomaria o lugar.
    public void Tell(Alert alert)
    {
        if (!slot.Busy)
        {
            _ = slot.Confirm(Dialog(new Confirmation(alert.Title, alert.Message, alert.Close, "")));
            return;
        }
        void Later()
        {
            slot.Emptied -= Later;
            Tell(alert);
        }
        slot.Emptied += Later;
    }

    async void AskToDelete(ulong editor, Confirmation question)
    {
        var dialog = deletion = Dialog(question);
        var answer = await slot.Confirm(dialog);
        // O Rust já a tinha retirado.
        if (deletion != dialog)
            return;
        if (answer == ContentDialogResult.Primary)
            facade.DeleteProfile(editor);
        else
            facade.CancelDeleteProfile(editor);
    }

    static ContentDialog Dialog(Confirmation question)
    {
        // Com a margem do ContentDialog, os 448 do desenho.
        var message = new TextBlock { Width = 398, Style = Styles.Get("BodyTextBlockStyle") };
        // Um TextBlock no título: de um texto solto o modelo mostra só duas linhas, e o fim de um nome comprido sumiria.
        var title = new TextBlock { Width = 398, TextWrapping = TextWrapping.Wrap };
        var dialog = new ContentDialog { Title = title, Content = message, DefaultButton = ContentDialogButton.Close };
        Fill(dialog, question);
        return dialog;
    }

    static void Fill(ContentDialog dialog, Confirmation question)
    {
        dialog.Title.As<TextBlock>().Text = question.Title;
        AutomationProperties.SetName(dialog, question.Title);
        dialog.Content.As<TextBlock>().Text = question.Message;
        dialog.PrimaryButtonText = question.Confirm;
        dialog.CloseButtonText = question.Cancel;
    }
}
