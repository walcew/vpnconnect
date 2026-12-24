using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using uniffi.vpnconnect_core;

namespace VPNConnect;

/// Um aviso do snapshot, com o botão que o resolve. Quem o fecha é o Rust.
sealed partial class NoticeBar : Grid
{
    readonly CommandButton button;
    // Dentro, e não herdada: o estilo do InfoBar não se aplica a uma classe que herda dele.
    readonly InfoBar bar = new() { IsClosable = false };

    public NoticeBar(Action<Command> perform)
    {
        button = new CommandButton(perform) { KeepsFocus = true };
        bar.ActionButton = button;
        Children.Add(bar);
        Visibility = Visibility.Collapsed;
    }

    public void Render(Notice? notice, Tone tone)
    {
        if (notice is not null)
        {
            bar.Severity = tone == Tone.Failed ? InfoBarSeverity.Error : InfoBarSeverity.Warning;
            bar.Title = notice.Title;
            bar.Message = notice.Text;
            button.Render(notice.Button);
        }
        // Fechada, ela ainda ocuparia a margem.
        Visibility = notice is null ? Visibility.Collapsed : Visibility.Visible;
        bar.IsOpen = notice is not null;
    }
}
