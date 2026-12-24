using Microsoft.Win32;
using Microsoft.Windows.AppNotifications;
using Microsoft.Windows.AppNotifications.Builder;

namespace VPNConnect;

/// As notificações do sistema que o Rust pede, pelo Windows App SDK. Sem pacote, o `Register` grava em HKCU o nome, o
/// ícone e quem o clique chama. Com o app aberto como administrador, o Windows não notifica. Nenhuma falha daqui pode
/// derrubar o app.
static class Notifications
{
    static AppNotificationManager? manager;

    /// `clicked` chega numa thread do Windows. Com o app fechado ele não é chamado: o clique abre o app, já com a janela.
    public static void Register(Action clicked)
    {
        try
        {
            var found = AppNotificationManager.Default;
            // Antes do `Register`: sem ouvinte, o clique abriria outro processo.
            found.NotificationInvoked += (_, _) => clicked();
            found.Register("VPN Connect", new Uri(Path.Combine(AppContext.BaseDirectory, "AppIcon.ico")));
            manager = found;
        }
        catch (Exception) { }
    }

    /// Entrega já, na thread de quem chama, a do Rust, antes de o app sair: no logoff a da interface está presa à
    /// espera, e o que fosse para a fila dela se perderia.
    public static void Show(string title, string body)
    {
        try
        {
            manager?.Show(new AppNotificationBuilder().AddText(title).AddText(body).BuildNotification());
        }
        // Na thread do Rust, a exceção viraria um pânico dele.
        catch (Exception) { }
    }

    /// Antes de sair: o clique seguinte abre o app de novo.
    public static void Unregister()
    {
        try
        {
            manager?.Unregister();
        }
        catch (Exception) { }
    }

    /// Na desinstalação, apaga o que o `Register` gravou para quem a pede. Pelo registro, porque o `UnregisterAll` não
    /// faz nada com a desinstalação elevada e deixa a chave do caminho do executável.
    public static void Forget()
    {
        using var classes = Registry.CurrentUser.OpenSubKey(@"Software\Classes", true)!;
        // Só um GUID vira nome de chave: um valor vazio apagaria a árvore inteira.
        string? Id(string key, string name) =>
            classes.OpenSubKey(key)?.GetValue(name) is string value && Guid.TryParse(value, out _) ? value : null;

        var byPath = @"AppUserModelId\" + Environment.ProcessPath!.Replace('\\', '.');
        if (Id(byPath, "NotificationGUID") is not { } id)
            return;
        if (Id(@"AppUserModelId\" + id, "CustomActivator") is { } activator)
            classes.DeleteSubKeyTree(@"CLSID\" + activator, false);
        classes.DeleteSubKeyTree(@"AppUserModelId\" + id, false);
        classes.DeleteSubKeyTree(byPath, false);
    }
}
