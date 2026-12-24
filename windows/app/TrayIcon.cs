using System.Runtime.InteropServices;
using Microsoft.Win32;
using uniffi.vpnconnect_core;
using Windows.UI.ViewManagement;

namespace VPNConnect;

/// O ícone na área de notificação e o menu dele, os dois do Win32. A janela é só dele e nunca aparece: abrir o menu
/// exige trazer para a frente a dona dele, e a principal não pode subir com um botão direito. É também por ela que o
/// Windows diz que a barra de tarefas voltou e que a pessoa está saindo da conta.
sealed unsafe partial class TrayIcon
{
    const uint IconMessage = WM_APP, MenuMessage = WM_APP + 1;
    const int MenuTimer = 1, AddTimer = 2;

    static TrayIcon? current;
    static readonly uint taskbarCreated = RegisterWindowMessageW("TaskbarCreated");

    readonly Action open, reload, quit, endSession, settings;
    readonly Action<Command> perform;
    readonly AccessibilitySettings accessibility = new();
    readonly nint window;
    nint icon;
    Menu? shown;
    /// Onde abrir o menu pedido, até chegar o snapshot que responde ao `reload`.
    (int X, int Y)? menuAt;

    public TrayIcon(Action open, Action reload, Action quit, Action endSession, Action<Command> perform, Action settings)
    {
        (this.open, this.reload, this.quit, this.endSession, this.perform, this.settings) =
            (open, reload, quit, endSession, perform, settings);
        current = this;
        fixed (char* name = "VPNConnectTray")
        {
            var type = new WindowClass
            {
                Size = (uint)sizeof(WindowClass),
                Procedure = &OnMessage,
                Instance = GetModuleHandleW(0),
                Name = name,
            };
            RegisterClassExW(&type);
            // De topo, e não só de mensagens: uma dessas não recebe o que o Windows avisa a todas.
            window = CreateWindowExW(0, name, null, WS_POPUP, 0, 0, 0, 0, 0, 0, type.Instance, 0);
        }
        // Com o app aberto como administrador, o Windows barraria o aviso do Explorer de que a barra voltou.
        ChangeWindowMessageFilterEx(window, taskbarCreated, MSGFLT_ALLOW, 0);
    }

    public void Render(Menu menu)
    {
        var before = shown;
        shown = menu;
        if (before is null)
            Add();
        else if (before.Icon != menu.Icon || before.SpokenLabel != menu.SpokenLabel)
            Update();
        // Fora daqui: o menu fica num laço próprio até fechar, e seguraria a fila da interface.
        if (menuAt is not null)
            PostMessageW(window, MenuMessage, 0, 0);
    }

    /// Sem isto, o ícone ficaria lá até o mouse passar por ele. Sem a janela, nada o põe de volta.
    public void Remove()
    {
        Tell(NIM_DELETE);
        DestroyWindow(window);
    }

    /// Falha com a barra de tarefas ocupada ou ausente. Só este ícone tem o Quit: tenta até ele entrar.
    void Add()
    {
        KillTimer(window, AddTimer);
        // O retorno não diz tudo: o ícone pode ter entrado depois do prazo.
        Tell(NIM_ADD);
        if (!Tell(NIM_SETVERSION) || !Tell(NIM_MODIFY))
            SetTimer(window, AddTimer, 2000, 0);
    }

    void Update()
    {
        if (!Tell(NIM_MODIFY))
            SetTimer(window, AddTimer, 2000, 0);
    }

    bool Tell(uint what)
    {
        if (shown is null)
            return false;
        var data = new IconData
        {
            Size = (uint)sizeof(IconData),
            Window = window,
            Flags = NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP,
            Message = IconMessage,
            Version = NOTIFYICON_VERSION_4,
        };
        var before = icon;
        if (what is NIM_ADD or NIM_MODIFY)
            data.Icon = icon = LoadIcon(shown.Icon);
        // O leitor de tela diz sempre, antes do texto atual, o de quando o ícone entrou: esse não leva o estado.
        var tip = what == NIM_ADD ? "VPN Connect" : shown.SpokenLabel;
        tip.AsSpan(0, Math.Min(tip.Length, 127)).CopyTo(new Span<char>(data.Tip, 128));
        var done = Shell_NotifyIconW(what, &data) != 0;
        // A barra de tarefas tem a cópia dela.
        if (before != icon && before != 0)
            DestroyIcon(before);
        return done;
    }

    nint LoadIcon(MenuIcon state)
    {
        var bar = BarIsDark() ? "dark" : "light";
        // A escala da tela em que está a barra de tarefas.
        var dpi = GetDpiForWindow(FindWindowW("Shell_TrayWnd", null));
        var size = GetSystemMetricsForDpi(SM_CXSMICON, dpi == 0 ? 96 : dpi);
        return LoadImageW(0, Path.Combine(AppContext.BaseDirectory, $"Tray{state}-{bar}.ico"), IMAGE_ICON, size, size, LR_LOADFROMFILE);
    }

    /// O tema da barra de tarefas é escolhido à parte do dos apps, e nenhuma API o diz.
    bool BarIsDark()
    {
        if (accessibility.HighContrast)
        {
            var color = GetSysColor(COLOR_WINDOW);
            return (color & 0xFF) + (color >> 8 & 0xFF) + (color >> 16 & 0xFF) < 3 * 128;
        }
        const string key = @"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize";
        return Registry.GetValue(key, "SystemUsesLightTheme", 1) is 0;
    }

    void AskForMenu(nint at)
    {
        menuAt = ((short)at, (short)(at >> 16));
        // A CLI também grava Profiles.
        reload();
        // Se a fachada parou, o Quit ainda tem que estar ao alcance.
        SetTimer(window, MenuTimer, 500, 0);
    }

    void ShowMenu()
    {
        KillTimer(window, MenuTimer);
        if (menuAt is not { } at || shown is not { } menu)
            return;
        menuAt = null;
        var actions = new List<Action>();
        var popup = CreatePopupMenu();
        // Sem ação, é só texto.
        void Item(string text, Action? action = null, bool picked = false)
        {
            if (action is not null)
                actions.Add(action);
            var flags = (action is null ? MF_GRAYED : 0) | (picked ? MF_CHECKED : 0);
            AppendMenuW(popup, flags, (nuint)(action is null ? 0 : actions.Count), text.Replace("&", "&&").Replace('\t', ' '));
        }
        void Separator() => AppendMenuW(popup, MF_SEPARATOR, 0, null);

        Item(menu.State);
        foreach (var detail in menu.Details)
            Item(detail);
        Separator();
        Item(menu.ProfilesTitle);
        foreach (var profile in menu.Profiles)
            Item(profile.Label, profile.Enabled ? () => perform(profile.Command) : null, profile.Checked);
        if (menu.Empty is not null)
            Item(menu.Empty);
        Separator();
        Item(menu.Disconnect.Label, Commands.CanPerform(menu.Disconnect) ? () => perform(menu.Disconnect.Command) : null);
        Separator();
        Item(menu.Open, open);
        SetMenuDefaultItem(popup, (uint)actions.Count, 0);
        Item(menu.Settings, settings);
        Item(menu.Quit, quit);

        // Sem isto, o menu não fecharia com um clique fora dele.
        SetForegroundWindow(window);
        var align = GetSystemMetrics(SM_MENUDROPALIGNMENT) != 0 ? TPM_RIGHTALIGN : 0;
        var picked = TrackPopupMenuEx(popup, TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON | TPM_BOTTOMALIGN | align, at.X, at.Y, window, 0);
        // Com o Esc, o teclado volta para a área de notificação; com um clique, ele já tem outro dono.
        if (picked == 0 && GetKeyState(VK_ESCAPE) < 0)
            Tell(NIM_SETFOCUS);
        DestroyMenu(popup);
        if (picked != 0)
            actions[picked - 1]();
    }

    [UnmanagedCallersOnly]
    static nint OnMessage(nint window, uint message, nint wParam, nint lParam)
    {
        if (current is { } tray && window == tray.window)
            switch (message)
            {
                case IconMessage:
                    switch ((uint)lParam & 0xFFFF)
                    {
                        case NIN_SELECT or NIN_KEYSELECT:
                            tray.open();
                            break;
                        // O botão direito, ou Shift+F10 e a tecla de menu.
                        case WM_CONTEXTMENU:
                            tray.AskForMenu(wParam);
                            break;
                    }
                    return 0;
                case WM_TIMER when wParam == AddTimer:
                    tray.Add();
                    return 0;
                case MenuMessage or WM_TIMER:
                    tray.ShowMenu();
                    return 0;
                // O tema, o contraste alto e a escala.
                case WM_SETTINGCHANGE or WM_SYSCOLORCHANGE or WM_DISPLAYCHANGE:
                    tray.Update();
                    break;
                // A pessoa sai da conta, desliga o PC ou instala outra versão. Depois desta resposta o Windows pode
                // encerrar o processo.
                case WM_ENDSESSION when wParam != 0:
                    tray.endSession();
                    return 0;
                case var _ when message == taskbarCreated:
                    tray.Add();
                    return 0;
            }
        return DefWindowProcW(window, message, wParam, lParam);
    }

    const uint WM_SYSCOLORCHANGE = 0x15, WM_ENDSESSION = 0x16, WM_SETTINGCHANGE = 0x1A, WM_CONTEXTMENU = 0x7B, WM_DISPLAYCHANGE = 0x7E,
        WM_TIMER = 0x113, NIN_SELECT = 0x400, NIN_KEYSELECT = 0x401, WM_APP = 0x8000, WS_POPUP = 0x80000000;
    const uint NIM_ADD = 0, NIM_MODIFY = 1, NIM_DELETE = 2, NIM_SETFOCUS = 3, NIM_SETVERSION = 4, NOTIFYICON_VERSION_4 = 4,
        NIF_MESSAGE = 1, NIF_ICON = 2, NIF_TIP = 4, NIF_SHOWTIP = 0x80, MSGFLT_ALLOW = 1;
    const uint MF_GRAYED = 1, MF_CHECKED = 8, MF_SEPARATOR = 0x800,
        TPM_RIGHTBUTTON = 2, TPM_RIGHTALIGN = 8, TPM_BOTTOMALIGN = 0x20, TPM_NONOTIFY = 0x80, TPM_RETURNCMD = 0x100;
    const uint IMAGE_ICON = 1, LR_LOADFROMFILE = 0x10;
    const int SM_MENUDROPALIGNMENT = 40, SM_CXSMICON = 49, COLOR_WINDOW = 5, VK_ESCAPE = 0x1B;

    /// WNDCLASSEXW.
    struct WindowClass
    {
        public uint Size, Style;
        public delegate* unmanaged<nint, uint, nint, nint, nint> Procedure;
        public int ClassExtra, WindowExtra;
        public nint Instance, Icon, Cursor, Background;
        public char* MenuName, Name;
        public nint SmallIcon;
    }

    /// NOTIFYICONDATAW.
    struct IconData
    {
        public uint Size;
        public nint Window;
        public uint Id, Flags, Message;
        public nint Icon;
        public fixed char Tip[128];
        public uint State, StateMask;
        public fixed char Info[256];
        public uint Version;
        public fixed char InfoTitle[64];
        public uint InfoFlags;
        public Guid Guid;
        public nint BalloonIcon;
    }

    [LibraryImport("shell32.dll")]
    private static partial int Shell_NotifyIconW(uint what, IconData* data);
    [LibraryImport("kernel32.dll")]
    private static partial nint GetModuleHandleW(nint name);
    [LibraryImport("user32.dll")]
    private static partial ushort RegisterClassExW(WindowClass* type);
    [LibraryImport("user32.dll")]
    private static partial nint CreateWindowExW(
        uint extendedStyle, char* type, char* name, uint style, int x, int y, int width, int height, nint parent, nint menu, nint instance, nint data);
    [LibraryImport("user32.dll")]
    private static partial int DestroyWindow(nint window);
    [LibraryImport("user32.dll")]
    private static partial nint DefWindowProcW(nint window, uint message, nint wParam, nint lParam);
    [LibraryImport("user32.dll")]
    private static partial int ChangeWindowMessageFilterEx(nint window, uint message, uint action, nint status);
    [LibraryImport("user32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial uint RegisterWindowMessageW(string name);
    [LibraryImport("user32.dll")]
    private static partial int PostMessageW(nint window, uint message, nint wParam, nint lParam);
    [LibraryImport("user32.dll")]
    private static partial nuint SetTimer(nint window, nuint id, uint milliseconds, nint procedure);
    [LibraryImport("user32.dll")]
    private static partial int KillTimer(nint window, nuint id);
    [LibraryImport("user32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial nint FindWindowW(string type, string? name);
    [LibraryImport("user32.dll")]
    private static partial uint GetDpiForWindow(nint window);
    [LibraryImport("user32.dll")]
    private static partial int GetSystemMetrics(int metric);
    [LibraryImport("user32.dll")]
    private static partial int GetSystemMetricsForDpi(int metric, uint dpi);
    [LibraryImport("user32.dll")]
    private static partial uint GetSysColor(int color);
    [LibraryImport("user32.dll")]
    private static partial short GetKeyState(int key);
    [LibraryImport("user32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial nint LoadImageW(nint instance, string path, uint type, int width, int height, uint flags);
    [LibraryImport("user32.dll")]
    private static partial int DestroyIcon(nint icon);
    [LibraryImport("user32.dll")]
    private static partial nint CreatePopupMenu();
    [LibraryImport("user32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int AppendMenuW(nint menu, uint flags, nuint id, string? text);
    [LibraryImport("user32.dll")]
    private static partial int SetMenuDefaultItem(nint menu, uint item, uint byPosition);
    [LibraryImport("user32.dll")]
    private static partial int SetForegroundWindow(nint window);
    [LibraryImport("user32.dll")]
    private static partial int TrackPopupMenuEx(nint menu, uint flags, int x, int y, nint window, nint parameters);
    [LibraryImport("user32.dll")]
    private static partial int DestroyMenu(nint menu);
}
