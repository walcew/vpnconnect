using System.Runtime.InteropServices;
using Microsoft.Win32;
using Microsoft.Windows.AppNotifications;
using Microsoft.Windows.AppNotifications.Builder;

namespace VPNConnect;

/// As notificações do sistema que o Rust pede, pelo Windows App SDK. Sem pacote, o `Register` grava em HKCU o nome, o
/// ícone e quem o clique chama. Com o app aberto como administrador, o Windows não notifica. Nenhuma falha daqui pode
/// derrubar o app.
static partial class Notifications
{
    static AppNotificationManager? manager;

    /// Encerrando, a janela some logo: o aviso tem de aparecer na tela.
    public static volatile bool Quitting;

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
            var notification = new AppNotificationBuilder().AddText(title).AddText(body).BuildNotification();
            // Com uma janela do app à frente, o aviso vai só para a Central, como no macOS.
            notification.SuppressDisplay = !Quitting && InFront();
            manager?.Show(notification);
        }
        // Na thread do Rust, a exceção viraria um pânico dele.
        catch (Exception) { }
    }

    /// Só conta janela visível: a do ícone, que nunca aparece, fica à frente depois do menu dele.
    static bool InFront()
    {
        var front = GetForegroundWindow();
        GetWindowThreadProcessId(front, out var process);
        return process == Environment.ProcessId && IsWindowVisible(front) != 0;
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

    [LibraryImport("user32.dll")]
    private static partial nint GetForegroundWindow();
    [LibraryImport("user32.dll")]
    private static partial uint GetWindowThreadProcessId(nint window, out uint process);
    [LibraryImport("user32.dll")]
    private static partial int IsWindowVisible(nint window);
}
