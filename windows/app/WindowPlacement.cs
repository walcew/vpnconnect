using System.Runtime.InteropServices;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Windows.Graphics;

namespace VPNConnect;

/// O tamanho e o lugar da janela entre execuções, num arquivo ao lado dos Profiles.
static unsafe partial class WindowPlacement
{
    static readonly string? file = uniffi.vpnconnect_core.VpnconnectCoreMethods.DataDir() is { } dir ? Path.Combine(dir, "window-placement") : null;

    public static void SavePlacement(this Window window)
    {
        var placement = new Placement { Length = (uint)sizeof(Placement) };
        if (file is null || GetWindowPlacement(Handle(window), &placement) == 0)
            return;
        try
        {
            File.WriteAllBytes(file, new ReadOnlySpan<byte>(&placement, sizeof(Placement)));
        }
        // Na próxima vez ela abre onde estava antes.
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
    }

    /// `false` se não há o que restaurar.
    public static bool RestorePlacement(this Window window)
    {
        var placement = new Placement();
        try
        {
            if (file is null || File.ReadAllBytes(file) is not { } saved || saved.Length != sizeof(Placement))
                return false;
            saved.CopyTo(new Span<byte>(&placement, sizeof(Placement)));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return false;
        }
        var maximized = placement.Show == SW_SHOWMAXIMIZED
            || placement.Show == SW_SHOWMINIMIZED && (placement.Flags & WPF_RESTORETOMAXIMIZED) != 0;
        // Escondida, para só aparecer já desenhada, com o `Activate`.
        placement.Show = maximized ? SW_SHOWMAXIMIZED : SW_HIDE;
        placement.Length = (uint)sizeof(Placement);
        KeepReachable(placement.Normal);
        return SetWindowPlacement(Handle(window), &placement) != 0;
    }

    /// Sem uma tela no meio da barra de título, não haveria por onde arrastar a janela: ela vai para o meio da tela mais
    /// próxima. O Windows só faz isso com a que ficou toda de fora.
    static void KeepReachable(int* at)
    {
        var (w, h) = (at[2] - at[0], at[3] - at[1]);
        if (DisplayArea.GetFromPoint(new PointInt32(at[0] + w / 2, at[1] + 16), DisplayAreaFallback.None) is not null)
            return;
        var area = DisplayArea.GetFromRect(new RectInt32(at[0], at[1], w, h), DisplayAreaFallback.Nearest).WorkArea;
        (w, h) = (Math.Min(w, area.Width), Math.Min(h, area.Height));
        (at[0], at[1]) = (area.X + (area.Width - w) / 2, area.Y + (area.Height - h) / 2);
        (at[2], at[3]) = (at[0] + w, at[1] + h);
    }

    static nint Handle(Window window) => WinRT.Interop.WindowNative.GetWindowHandle(window);

    const uint SW_HIDE = 0, SW_SHOWMINIMIZED = 2, SW_SHOWMAXIMIZED = 3, WPF_RESTORETOMAXIMIZED = 2;

    /// WINDOWPLACEMENT.
    struct Placement
    {
        public uint Length, Flags, Show;
        public fixed int MinimizedAt[2], MaximizedAt[2], Normal[4];
    }

    [LibraryImport("user32.dll")]
    private static partial int GetWindowPlacement(nint window, Placement* placement);
    [LibraryImport("user32.dll")]
    private static partial int SetWindowPlacement(nint window, Placement* placement);
}
