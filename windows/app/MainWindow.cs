using System.Runtime.InteropServices;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Imaging;
using uniffi.vpnconnect_core;
using Windows.Graphics;
using WinRT;

namespace VPNConnect;

/// A janela: a lista de Profiles e, ao lado, o painel do selecionado. Desenha cada snapshot do Rust e devolve
/// ações.
sealed partial class MainWindow : Window
{
    readonly Grid root = new();
    readonly Sidebar sidebar;
    readonly ProfilePanel panel;
    readonly Facade facade;
    readonly LoginDialogs logins;

    public MainWindow()
    {
        Title = "VPN Connect";
        var icon = Path.Combine(AppContext.BaseDirectory, "AppIcon.ico");
        AppWindow.SetIcon(icon);
        var titleBar = new TitleBar
        {
            Title = Title,
            IconSource = new ImageIconSource { ImageSource = new BitmapImage(new Uri(icon)) },
        };
        ExtendsContentIntoTitleBar = true;
        SetTitleBar(titleBar);
        // Sem isto, os botões da janela ficam na cor do tema em que ela abriu.
        AppWindow.TitleBar.PreferredTheme = TitleBarTheme.UseDefaultAppMode;
        SystemBackdrop = new MicaBackdrop();

        sidebar = new Sidebar(id => facade!.SelectProfile(id), Perform);
        panel = new ProfilePanel(Perform);
        var layer = new Border { Style = Styles.Get("PanelStyle"), Child = panel };
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        root.RowDefinitions.Add(new RowDefinition());
        root.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(280) });
        root.ColumnDefinitions.Add(new ColumnDefinition());
        Grid.SetColumnSpan(titleBar, 2);
        Grid.SetRow(sidebar, 1);
        Grid.SetRow(layer, 1);
        Grid.SetColumn(layer, 1);
        root.Children.Add(titleBar);
        root.Children.Add(sidebar);
        root.Children.Add(layer);
        Content = root;

        var area = DisplayArea.GetFromWindowId(AppWindow.Id, DisplayAreaFallback.Nearest).WorkArea;
        var (width, height) = (Math.Min(Pixels(1040), area.Width), Math.Min(Pixels(760), area.Height));
        AppWindow.MoveAndResize(new RectInt32(
            area.X + (area.Width - width) / 2, area.Y + (area.Height - height) / 2, width, height));
        SetMinimumSize();
        // A escala muda quando a janela vai para outra tela.
        root.Loaded += (_, _) => root.XamlRoot.Changed += (_, _) => SetMinimumSize();

        facade = new Facade(new Observer(DispatcherQueue, Render, panel.RenderThroughput, ShowInFront));
        logins = new LoginDialogs(new DialogSlot(root), facade);
        facade.WindowOpened();
        // A CLI também grava Profiles: relê quando a janela volta a ficar ativa.
        Activated += (_, e) =>
        {
            if (e.WindowActivationState != WindowActivationState.Deactivated)
                facade.Reload();
        };
    }

    void Perform(Command command) => facade.Perform(command);

    void Render(Snapshot snapshot)
    {
        sidebar.Render(snapshot);
        panel.Render(snapshot);
        logins.Render(snapshot);
    }

    /// Também minimizada. Com a pessoa em outro app, o Windows pode só piscar o botão na barra de tarefas.
    void ShowInFront()
    {
        var presenter = AppWindow.Presenter.As<OverlappedPresenter>();
        if (presenter.State == OverlappedPresenterState.Minimized)
            presenter.Restore();
        Activate();
    }

    /// O navegador padrão. Se ele não abrir, fica o Open Browser Again.
    public static void OpenUrl(string url)
    {
        if (Uri.TryCreate(url, UriKind.Absolute, out var address))
            _ = Windows.System.Launcher.LaunchUriAsync(address);
    }

    void SetMinimumSize()
    {
        var presenter = AppWindow.Presenter.As<OverlappedPresenter>();
        presenter.PreferredMinimumWidth = Pixels(720);
        presenter.PreferredMinimumHeight = Pixels(480);
    }

    /// O `AppWindow` mede em pixels físicos.
    int Pixels(int size) => (int)(size * GetDpiForWindow(WinRT.Interop.WindowNative.GetWindowHandle(this)) / 96);

    [LibraryImport("user32.dll")]
    private static partial uint GetDpiForWindow(nint window);

    /// Recebe os snapshots na thread do Rust e os leva, na ordem, para a da interface. Os outros avisos chegam
    /// às telas que ainda não existem.
    sealed class Observer(DispatcherQueue ui, Action<Snapshot> render, Action<Throughput> renderThroughput, Action showWindow) : FacadeObserver
    {
        public void OnSnapshot(Snapshot snapshot) => ui.TryEnqueue(() => render(snapshot));
        public void OnThroughput(Throughput throughput) => ui.TryEnqueue(() => renderThroughput(throughput));
        public void OnOpenUrl(string url) => ui.TryEnqueue(() => OpenUrl(url));
        public void OnShowWindow() => ui.TryEnqueue(() => showWindow());
        public void OnNotify(string title, string body) { }
        public void OnLogChanged() { }
        public void OnReadyToQuit() { }
    }
}
