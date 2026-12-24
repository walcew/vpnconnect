using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using uniffi.vpnconnect_core;

namespace VPNConnect;

/// Um texto do Rust num `TextBlock`, pedido de novo a cada segundo se envelhece. Com a janela minimizada ou
/// escondida, o relógio para.
sealed class LiveText
{
    readonly TextBlock block;
    readonly DispatcherQueueTimer clock;
    TimeText? time;

    public LiveText(TextBlock block)
    {
        this.block = block;
        clock = block.DispatcherQueue.CreateTimer();
        clock.IsRepeating = false;
        clock.Tick += (_, _) => Tell();
        block.Loaded += (_, _) =>
        {
            // O `Loaded` volta a cada vez que o texto sai da janela e entra de novo.
            block.XamlRoot.Changed -= OnHostChanged;
            block.XamlRoot.Changed += OnHostChanged;
            Tell();
        };
    }

    void OnHostChanged(XamlRoot root, XamlRootChangedEventArgs args) => Tell();

    public void Render(string value, TimeText? time)
    {
        this.time = time;
        if (time is null)
            Show(value);
        Tell();
    }

    void Tell()
    {
        clock.Stop();
        if (time is null)
            return;
        Show(VpnconnectCoreMethods.TimeText(time));
        if (block.XamlRoot?.IsHostVisible != true)
            return;
        // Na virada do segundo, que é quando a duração muda.
        clock.Interval = TimeSpan.FromMilliseconds(1000 - DateTime.UtcNow.Millisecond);
        clock.Start();
    }

    /// Escrever o mesmo texto tiraria a seleção.
    void Show(string text)
    {
        if (block.Text != text)
            block.Text = text;
    }
}
