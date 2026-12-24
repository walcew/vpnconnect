using System.Runtime.InteropServices;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Imaging;
using Windows.Graphics;
using Windows.UI;
using Windows.UI.ViewManagement;
using WinRT;

namespace VPNConnect;

/// O que as janelas do app têm em comum: a moldura, o tamanho e vir para a frente.
static partial class WindowFrame
{
    /// O título, o ícone e o Mica. A barra devolvida ainda vai para o topo do conteúdo.
    public static TitleBar DressUp(this Window window, string title)
    {
        window.Title = title;
        var icon = Path.Combine(AppContext.BaseDirectory, "AppIcon.ico");
        window.AppWindow.SetIcon(icon);
        var titleBar = new TitleBar
        {
            Title = title,
            IconSource = new ImageIconSource { ImageSource = new BitmapImage(new Uri(icon)) },
        };
        window.ExtendsContentIntoTitleBar = true;
        window.SetTitleBar(titleBar);
        FollowTheme(window, titleBar);
        window.SystemBackdrop = new MicaBackdrop();
        return titleBar;
    }

    /// Os botões da janela na cor do tema; no contraste alto, nas do sistema. O `PreferredTheme` faria isto sozinho,
    /// mas repinta numa thread do pool e derruba o app numa troca do contraste alto: aqui é na da interface.
    static void FollowTheme(Window window, TitleBar titleBar)
    {
        var settings = new UISettings();
        var accessibility = new AccessibilitySettings();
        var ui = window.DispatcherQueue;
        var buttons = window.AppWindow.TitleBar;
        var open = true;
        void Paint()
        {
            if (!open)
                return;
            Color? text = accessibility.HighContrast ? null : settings.GetColorValue(UIColorType.Foreground);
            buttons.ButtonForegroundColor = buttons.ButtonHoverForegroundColor = buttons.ButtonPressedForegroundColor = text;
            buttons.ButtonHoverBackgroundColor = Faded(text, 0x17);
            buttons.ButtonPressedBackgroundColor = Faded(text, 0x0F);
        }
        void OnColorsChanged(UISettings sender, object args) => ui.TryEnqueue(Paint);
        settings.ColorValuesChanged += OnColorsChanged;
        // Não no `Closed`, que pode ser recusado para a janela só se esconder.
        window.AppWindow.Destroying += (_, _) =>
        {
            open = false;
            settings.ColorValuesChanged -= OnColorsChanged;
        };
        // Prende o `settings` à janela: solto, o coletor o levaria, e com ele o aviso.
        titleBar.ActualThemeChanged += (_, _) => Paint();
        Paint();
    }

    static Color? Faded(Color? color, byte alpha) => color is { } c ? Color.FromArgb(alpha, c.R, c.G, c.B) : null;

    /// Abre ou traz para a frente, também minimizada. Com a pessoa em outro app, o Windows pode só piscar o botão
    /// na barra de tarefas.
    public static void ShowInFront(this Window window)
    {
        var presenter = window.AppWindow.Presenter.As<OverlappedPresenter>();
        if (presenter.State == OverlappedPresenterState.Minimized)
            presenter.Restore();
        window.Activate();
    }

    /// No meio da tela em que está `near`, no tamanho pedido ou no que couber.
    public static void Place(this Window window, Window near, int width, int height)
    {
        var area = DisplayArea.GetFromWindowId(near.AppWindow.Id, DisplayAreaFallback.Nearest).WorkArea;
        var (w, h) = (Math.Min(Pixels(near, width), area.Width), Math.Min(Pixels(near, height), area.Height));
        window.AppWindow.MoveAndResize(new RectInt32(area.X + (area.Width - w) / 2, area.Y + (area.Height - h) / 2, w, h));
    }

    public static void KeepMinimumSize(this Window window, FrameworkElement content, int width, int height)
    {
        void Set()
        {
            var presenter = window.AppWindow.Presenter.As<OverlappedPresenter>();
            presenter.PreferredMinimumWidth = Pixels(window, width);
            presenter.PreferredMinimumHeight = Pixels(window, height);
        }
        Set();
        // A escala muda quando a janela vai para outra tela.
        content.Loaded += (_, _) => content.XamlRoot.Changed += (_, _) => Set();
    }

    /// O `AppWindow` mede em pixels físicos.
    static int Pixels(Window window, int size) =>
        (int)(size * GetDpiForWindow(WinRT.Interop.WindowNative.GetWindowHandle(window)) / 96);

    [LibraryImport("user32.dll")]
    private static partial uint GetDpiForWindow(nint window);
}
