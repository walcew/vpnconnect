using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace VPNConnect;

/// A vaga única de diálogo de uma janela: o WinUI lança uma exceção se um segundo `ContentDialog` abre por cima do
/// primeiro. O seguinte só abre com o anterior fora da tela. Todo diálogo passa por aqui, e ninguém mais chama
/// `ShowAsync`.
///
/// Uma confirmação se pede com `await dialogs.Confirm(dialog)`. Só `Primary` é um sim: qualquer outro jeito de
/// fechar, inclusive um pedido de login que toma a vaga, volta como `None`, o mesmo do Cancel. Quem a abre a fecha
/// com `Close` se o Rust a retira antes da resposta.
sealed class DialogSlot
{
    readonly FrameworkElement host;
    /// O que deve estar na tela.
    Entry? wanted;
    /// O que está, até o fim da animação de fechar.
    Entry? open;

    /// Há um diálogo na tela ou à espera dela.
    public bool Busy => (open ?? wanted) is not null;

    /// O último diálogo saiu da tela e nenhum espera a vez.
    public event Action? Emptied;

    /// `host` é o conteúdo da janela.
    public DialogSlot(FrameworkElement host)
    {
        this.host = host;
        // O primeiro snapshot já pode trazer um pedido, antes de a janela ter onde o pôr.
        host.Loaded += (_, _) => ShowNext();
        host.ActualThemeChanged += (_, _) =>
        {
            if (open is not null)
                open.Dialog.RequestedTheme = host.ActualTheme;
        };
    }

    /// Uma pergunta da janela. Toma o lugar de outra confirmação, mas não abre por cima de um pedido de login.
    public Task<ContentDialogResult> Confirm(ContentDialog dialog) =>
        wanted is { Login: true } ? Task.FromResult(ContentDialogResult.None) : Take(new Entry(dialog, false));

    /// Um pedido de login: cancela o que estiver na vaga. A resposta vem pelos botões dele.
    public void ShowLogin(ContentDialog dialog) => Take(new Entry(dialog, true));

    /// Tira o diálogo da tela ou da espera. Sem efeito se ele já saiu.
    public void Close(ContentDialog dialog)
    {
        if (wanted?.Dialog == dialog)
            Replace(null);
    }

    Task<ContentDialogResult> Take(Entry entry)
    {
        Replace(entry);
        ShowNext();
        return entry.Answer.Task;
    }

    void Replace(Entry? entry)
    {
        var before = wanted;
        wanted = entry;
        if (before is null)
            return;
        // Já fechando, o `Hide` não faz nada. O que nem chegou a abrir acaba aqui.
        if (before == open)
            before.Dialog.Hide();
        else
            before.Answer.SetResult(ContentDialogResult.None);
    }

    async void ShowNext()
    {
        if (open is not null || wanted is null || !host.IsLoaded)
            return;
        var entry = open = wanted;
        entry.Dialog.XamlRoot = host.XamlRoot;
        entry.Dialog.Style = Styles.Get("DefaultContentDialogStyle");
        // Sem o tema dito, depois de uma passagem pelo contraste alto o fundo dele sai de um tema e os botões de outro.
        entry.Dialog.RequestedTheme = host.ActualTheme;
        // Volta com a animação de fechar já no fim.
        var answer = await entry.Dialog.ShowAsync();
        open = null;
        if (wanted == entry)
            wanted = null;
        entry.Answer.SetResult(answer);
        ShowNext();
        if (open is null && wanted is null)
            Emptied?.Invoke();
    }

    sealed class Entry(ContentDialog dialog, bool login)
    {
        public ContentDialog Dialog => dialog;
        public bool Login => login;
        public TaskCompletionSource<ContentDialogResult> Answer { get; } = new();
    }
}
