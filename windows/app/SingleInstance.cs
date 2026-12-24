using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace VPNConnect;

/// Um app por usuário. O evento é ao mesmo tempo a marca de que já há um e o jeito de o segundo o chamar. O nome sai do
/// diretório dos dados, e o Windows o apaga quando o processo acaba.
/// shortcut: aberto enquanto o primeiro sai (até 10 s, com o Helper mudo), o segundo só o chama e some; se isso
/// incomodar, faça-o esperar o primeiro acabar.
static partial class SingleInstance
{
    static EventWaitHandle? called;
    static RegisteredWaitHandle? waiting;

    /// `false` se já havia um, que então vem para a frente.
    public static bool Claim(string? dataDir)
    {
        var id = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(Path.GetFullPath(dataDir ?? "VPN Connect").ToUpperInvariant())));
        try
        {
            called = new EventWaitHandle(false, EventResetMode.AutoReset, $@"Local\VPNConnect-{id}", out var first);
            if (first)
                return true;
        }
        // Já há um, aberto como administrador, e daqui não dá para o chamar.
        catch (UnauthorizedAccessException)
        {
            return false;
        }
        // Quem a pessoa acabou de abrir é este processo: só ele pode deixar o outro vir para a frente.
        AllowSetForegroundWindow(ASFW_ANY);
        called.Set();
        return false;
    }

    /// Numa thread do pool. A chamada de antes daqui não se perde.
    public static void OnCalled(Action show) =>
        waiting = ThreadPool.RegisterWaitForSingleObject(called!, (_, _) => show(), null, Timeout.Infinite, false);

    const uint ASFW_ANY = uint.MaxValue;

    [LibraryImport("user32.dll")]
    private static partial int AllowSetForegroundWindow(uint process);
}
