using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using uniffi.vpnconnect_core;

namespace VPNConnect;

/// A janela: a lista de Profiles e, ao lado, o painel do selecionado ou uma página. Desenha cada snapshot do Rust e devolve
/// ações. O X só a esconde, e o app segue na área de notificação até o Quit.
sealed partial class MainWindow : Window
{
    readonly Grid root = new();
    readonly Sidebar sidebar;
    readonly ProfilePanel panel;
    readonly Facade facade;
    readonly LoginDialogs logins;
    readonly Confirmations confirmations;
    /// O painel ou, com um editor aberto, a página dele.
    readonly Grid pages = new();
    EditorPage? editor;
    readonly TrayIcon tray;
    readonly ManualResetEventSlim readyToQuit = new();
    LogWindow? log;

    public MainWindow()
    {
        var titleBar = this.DressUp("VPN Connect");

        // O que se escolhe na lista sai de Settings.
        sidebar = new Sidebar(
            id =>
            {
                CloseSettings();
                facade!.SelectProfile(id);
            },
            command =>
            {
                CloseSettings();
                Perform(command);
            },
            ShowSettings);
        panel = new ProfilePanel(Perform);
        var layer = new Border { Style = Styles.Get("PanelStyle"), Child = pages };
        pages.Children.Add(panel);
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

        if (!this.RestorePlacement())
            this.Place(this, 1040, 760);
        this.KeepMinimumSize(root, 720, 480);

        facade = new Facade(new Observer(
            DispatcherQueue, Render, panel.RenderThroughput, Open, alert => confirmations!.Tell(alert), () => log?.Read(), readyToQuit, Leave));
        var slot = new DialogSlot(root);
        slot.Emptied += () => editor?.TakeFocus();
        logins = new LoginDialogs(slot, facade);
        confirmations = new Confirmations(slot, facade);
        SetUpSettings(slot);
        SetUpShortcuts(slot);
        tray = new TrayIcon(Open, facade.Reload, Quit, EndSession, Perform, () =>
        {
            Open();
            ShowSettings();
        });
        SingleInstance.OnCalled(() => DispatcherQueue.TryEnqueue(Open));
        Notifications.Register(() => DispatcherQueue.TryEnqueue(Open));
        facade.WindowOpened();
        AppWindow.Closing += (_, e) =>
        {
            e.Cancel = true;
            this.SavePlacement();
            AppWindow.Hide();
            this.ForgetMouse();
        };
        // A CLI também grava Profiles: relê quando a janela volta a ficar ativa.
        Activated += (_, e) =>
        {
            if (e.WindowActivationState != WindowActivationState.Deactivated)
                facade.Reload();
        };
    }

    void Perform(Command command)
    {
        switch (command)
        {
            // A janela de Log e os seletores de arquivo são da casca: o Rust só diz quando os comandos deles valem.
            case Command.ShowLog:
                ShowLog();
                break;
            case Command.ImportProfile:
                ImportProfile();
                break;
            case Command.ExportProfile export:
                ExportProfile(export.ProfileId, export.FileName);
                break;
            default:
                facade.Perform(command);
                break;
        }
    }

    /// Abre a que o X escondeu, no painel, ou traz para a frente a que já está aberta.
    void Open()
    {
        if (!AppWindow.IsVisible)
        {
            CloseSettings();
            facade.WindowOpened();
        }
        this.ShowInFront();
    }

    /// O Quit, do menu da área de notificação. Com algo no editor que o Save gravaria, pergunta antes. Com um
    /// pedido de login na vaga, a pergunta não abre e o app fica, com o pedido à vista: respondido ou cancelado ele,
    /// o Quit pergunta. O fim da sessão do Windows não passa por aqui.
    ///
    /// Depois, o Rust encerra a Sessão e diz quando sair. Se ele parou, ninguém vai dizer.
    async void Quit()
    {
        if (editor?.QuitQuestion() is { } question)
        {
            Open();
            if (!await confirmations.MayQuit(question))
                return;
        }
        Notifications.Quitting = true;
        if (!facade.Quit())
            Leave();
    }

    /// O Windows não espera por mais nada depois que isto volta. O aviso do Rust vem de outra thread, dentro de um
    /// prazo.
    void EndSession()
    {
        Notifications.Quitting = true;
        if (facade.Quit())
            readyToQuit.Wait();
        Leave();
    }

    void Leave()
    {
        this.SavePlacement();
        Notifications.Unregister();
        tray.Remove();
        Application.Current.Exit();
    }

    /// Uma só: pedir de novo a traz para a frente.
    void ShowLog()
    {
        if (log is null)
        {
            log = new LogWindow(facade, this);
            log.Closed += (_, _) => log = null;
        }
        log.ShowInFront();
    }

    void Render(Snapshot snapshot)
    {
        commands = snapshot.Commands;
        sidebar.Render(snapshot);
        panel.Render(snapshot);
        RenderEditor(snapshot.Editor);
        RenderSettings(snapshot.Settings);
        logins.Render(snapshot);
        confirmations.Render(snapshot.Editor);
        tray.Render(snapshot.Menu);
    }

    void RenderEditor(ProfileEditor? shown)
    {
        // Um arquivo importado recomeça a página, e o que estava digitado vai embora com a anterior.
        if (shown?.Id != editor?.Id || shown?.Fills != editor?.Fills)
        {
            var closed = editor;
            editor = shown is null ? null : new EditorPage(shown, facade, Perform);
            if (editor is not null)
                CloseSettings();
            panel.Visibility = editor is null ? Visibility.Visible : Visibility.Collapsed;
            if (editor is not null)
                pages.Children.Add(editor);
            else if (!panel.FocusEdit())
                sidebar.FocusNewProfile();
            if (closed is not null)
                pages.Children.Remove(closed);
        }
        if (shown is not null)
            editor!.Render(shown);
    }

    /// O navegador padrão. Se ele não abrir, fica o Open Browser Again.
    public static void OpenUrl(string url)
    {
        if (Uri.TryCreate(url, UriKind.Absolute, out var address))
            _ = Windows.System.Launcher.LaunchUriAsync(address);
    }

    /// Recebe os snapshots na thread do Rust e os leva, na ordem, para a da interface.
    sealed class Observer(
        DispatcherQueue ui, Action<Snapshot> render, Action<Throughput> renderThroughput, Action showWindow,
        Action<Alert> tell, Action readLog, ManualResetEventSlim readyToQuit, Action leave) : FacadeObserver
    {
        public void OnSnapshot(Snapshot snapshot) => ui.TryEnqueue(() => render(snapshot));
        public void OnThroughput(Throughput throughput) => ui.TryEnqueue(() => renderThroughput(throughput));
        public void OnOpenUrl(string url) => ui.TryEnqueue(() => OpenUrl(url));
        public void OnShowWindow() => ui.TryEnqueue(() => showWindow());
        public void OnAlert(Alert alert) => ui.TryEnqueue(() => tell(alert));
        public void OnNotify(string title, string body) => Notifications.Show(title, body);
        // Atrás do desenho e do teclado, para uma rajada de linhas não os atrasar.
        public void OnLogChanged() => ui.TryEnqueue(DispatcherQueuePriority.Low, () => readLog());
        public void OnReadyToQuit()
        {
            readyToQuit.Set();
            ui.TryEnqueue(() => leave());
        }
    }
}
